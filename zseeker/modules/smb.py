from __future__ import annotations

import json
import re
from pathlib import Path

from . import state
from .logger import OUT, log
from .util import have, run


def null_session(ip: str) -> str:
    return run(f"smbclient -L //{ip} -N", "smb_null", ip=ip, port=445, kind="smb")


def enumerate_host(ip: str) -> dict:
    # enum4linux-ng JSON output name can vary by version; check common names
    run(f"enum4linux-ng -A {ip} -oJ out/enum4linux", "enum4linux", timeout=1800, ip=ip, port=445, kind="smb")
    return parse_enum()


def _find_enum_json() -> Path | None:
    candidates = sorted(OUT.glob("enum4linux*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0] if candidates else None


def parse_enum(path: Path | None = None) -> dict:
    p = path or _find_enum_json()
    if not p or not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(errors="ignore"))
    except (json.JSONDecodeError, OSError):
        return {}

    def names(items, key="username", alt="name"):
        out = []
        for it in items or []:
            if isinstance(it, dict):
                v = it.get(key) or it.get(alt)
                if v:
                    out.append(str(v))
            elif isinstance(it, str):
                out.append(it)
        return out

    shares_raw = data.get("shares") or []
    shares = []
    for s in shares_raw:
        if isinstance(s, dict):
            shares.append({
                "name": s.get("name") or s.get("share") or "",
                "type": s.get("type", ""),
                "access": s.get("access") or s.get("comment") or "",
            })
        elif isinstance(s, str):
            shares.append({"name": s, "type": "", "access": ""})

    users = names(data.get("users"), "username", "name")
    groups = names(data.get("groups"), "groupname", "name")
    os_info = data.get("os_info") or {}
    target = data.get("target") or {}
    smb1 = data.get("smb1_only") or data.get("smb_dialect")

    info = {
        "os": os_info.get("os") or data.get("os") or "",
        "hostname": target.get("hostname") or data.get("hostname") or "",
        "domain": target.get("workgroup") or data.get("workgroup") or "",
        "signing": str((data.get("smb") or {}).get("signing") or data.get("signing") or ""),
        "users": users,
        "groups": groups,
        "shares": shares,
        "null_session": bool((data.get("sessions") or {}).get("null")),
        "raw_smb": str(smb1 or ""),
    }
    return info


def list_share(ip: str, share: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", share)
    return run(
        f"smbclient //{ip}/{share} -N -c ls",
        f"smb_ls_{safe}", timeout=300, ip=ip, port=445, kind="smb",
    )


def download_share(ip: str, share: str, dest: str = "out/loot") -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", share)
    target = Path(dest) / f"{ip.replace('.', '_')}_{safe}"
    target.mkdir(parents=True, exist_ok=True)
    # run in target dir via shell not needed; use smbclient's lcd/tar-like recurse
    cmd = f"smbclient //{ip}/{share} -N -c prompt OFF;recurse ON;lcd {target};mget *"
    run(cmd, f"smb_get_{safe}", timeout=1800, ip=ip, port=445, kind="smb")
    return target


def check_ms17(ip: str) -> bool:
    out = run(
        f"nmap -p445 --script smb-vuln-ms17-010 -Pn {ip}",
        "smb_ms17", timeout=900, ip=ip, port=445, kind="smb",
    )
    upper = (out or "").upper()
    return "VULNERABLE" in upper and "MS17-010" in upper


def rid_cycle(ip: str, start: int = 500, end: int = 2000) -> list[str]:
    # prefer netexec/nxc, fall back to crackmapexec name, then rpcclient
    if have("nxc"):
        out = run(f"nxc smb {ip} -u '' -p '' --rid-brute {start}-{end}", "smb_rid",
                  timeout=1800, ip=ip, port=445, kind="smb")
    elif have("netexec"):
        out = run(f"netexec smb {ip} -u '' -p '' --rid-brute {start}-{end}", "smb_rid",
                  timeout=1800, ip=ip, port=445, kind="smb")
    elif have("crackmapexec"):
        out = run(f"crackmapexec smb {ip} -u '' -p '' --rid-brute {start}-{end}", "smb_rid",
                  timeout=1800, ip=ip, port=445, kind="smb")
    else:
        log.warning("no nxc/netexec/crackmapexec for RID cycling")
        return []
    return parse_rid(out)


def parse_rid(text: str) -> list[str]:
    users: set[str] = set()
    for line in (text or "").splitlines():
        # ... DOMAIN\user (SidTypeUser)
        m = re.search(r"\\([A-Za-z0-9._$-]+)\s+\(SidTypeUser\)", line)
        if m:
            users.add(m.group(1))
            continue
        # netexec format variants
        m = re.search(r":\s+\d+\s+\S+\\([A-Za-z0-9._$-]+)\s+\(", line)
        if m:
            users.add(m.group(1))
    return sorted(users)


def report(ip: str, info: dict, ms17: bool, rid_users: list[str]) -> None:
    print("\n=== SMB ===")
    if info.get("os"):
        print(f"  OS:       {info['os']}")
    if info.get("hostname"):
        print(f"  Hostname: {info['hostname']}")
    if info.get("domain"):
        print(f"  Domain:   {info['domain']}")
    if info.get("signing"):
        print(f"  Signing:  {info['signing']}")
    print(f"  Null session: {'YES' if info.get('null_session') else 'unknown/no'}")
    if ms17:
        print("  >>> MS17-010: VULNERABLE (check manually before exploiting)")
    shares = info.get("shares") or []
    if shares:
        print("  Shares:")
        for s in shares:
            name = s.get("name", "?")
            access = s.get("access", "")
            print(f"    //{ip}/{name}  {access}")
    if info.get("users"):
        print(f"  Users ({len(info['users'])}): {', '.join(info['users'][:25])}")
    if rid_users:
        print(f"  RID users ({len(rid_users)}): {', '.join(rid_users[:25])}")


def run_full(ip: str, loot_dir: str = "out/loot") -> dict:
    state.add_target(ip)
    info = enumerate_host(ip)
    null_session(ip)
    ms17 = check_ms17(ip)
    rid_users = rid_cycle(ip)
    report(ip, info, ms17, rid_users)

    # save discovered users
    if info.get("users") or rid_users:
        all_users = sorted(set((info.get("users") or []) + rid_users))
        (OUT / "smb_users.txt").write_text("\n".join(all_users) + "\n")
        log.info("saved SMB users -> out/smb_users.txt")

    fetched: list[Path] = []
    for s in info.get("shares") or []:
        name = (s.get("name") or "").strip()
        if not name or name.lower() in {"print$", "ipc$"}:
            continue
        # attempt list first; download is opt-in by caller via loot flow
        list_share(ip, name)
    return {"info": info, "ms17": ms17, "users": rid_users, "loot": fetched}
