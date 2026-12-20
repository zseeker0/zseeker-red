"""Kali-first dependency resolver.

Order: already present+OK -> apt (Kali/distro repo) -> upstream fallback (go/pip/release) -> verify.
No silent installs unless auto=True.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .logger import log

GOPATH_BIN = Path.home() / "go" / "bin"
LOCAL_BIN = Path.home() / ".local" / "bin"


@dataclass
class Tool:
    bins: list[str]
    why: str
    apt: str | None = None
    min_version: str | None = None
    go_pkg: str | None = None
    pip_pkg: str | None = None
    required: bool = True


REGISTRY: dict[str, Tool] = {
    "nmap": Tool(["nmap"], "port and service scanning", apt="nmap", min_version="7.80"),
    "ffuf": Tool(["ffuf"], "content and vhost discovery", apt="ffuf", min_version="1.5.0"),
    "curl": Tool(["curl"], "HTTP fetch / headers", apt="curl"),
    "whatweb": Tool(["whatweb"], "web fingerprinting", apt="whatweb"),
    "nikto": Tool(["nikto"], "web misconfig scan", apt="nikto", required=False),
    "hydra": Tool(["hydra"], "credential spraying", apt="hydra"),
    "sshpass": Tool(["sshpass"], "password SSH delivery (for privesc)", apt="sshpass"),
    "smbclient": Tool(["smbclient"], "SMB share access", apt="smbclient"),
    "rpcclient": Tool(["rpcclient"], "RPC enumeration", apt="smbclient"),
    "enum4linux-ng": Tool(["enum4linux-ng", "enum4linux"], "SMB/RPC enumeration",
                          apt="enum4linux-ng", pip_pkg="enum4linux-ng", required=False),
    "netexec": Tool(["nxc", "netexec", "crackmapexec"], "SMB auth / RID cycling",
                    apt="netexec", pip_pkg="netexec", required=False),
    "nuclei": Tool(["nuclei"], "CVE/misconfig templates", apt="nuclei", min_version="3.0.0",
                   go_pkg="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", required=False),
    "go": Tool(["go"], "needed to build Go tools (fallback)", apt="golang-go", required=False),
}


def _run(cmd: list[str], timeout: int = 120) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, OSError) as e:
        return 1, str(e)


def is_kali() -> bool:
    try:
        return "kali" in Path("/etc/os-release").read_text().lower()
    except OSError:
        return False


def has_apt() -> bool:
    return shutil.which("apt-get") is not None


def _sudo() -> list[str]:
    if os.geteuid() == 0:
        return []
    # non-interactive check
    rc, _ = _run(["sudo", "-n", "true"], timeout=5)
    if rc != 0:
        log.warning("sudo may prompt for password")
    return ["sudo"]


def _which(bin_name: str) -> str | None:
    p = shutil.which(bin_name)
    if p:
        return p
    # also check common user bins (go/pip --user)
    for base in (GOPATH_BIN, LOCAL_BIN):
        cand = base / bin_name
        if cand.exists() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _version(binary: str) -> str | None:
    for flag in ("--version", "-version", "-V", "version"):
        rc, out = _run([binary, flag], timeout=15)
        if not out.strip():
            continue
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", out)
        if m:
            return m.group(1)
    return None


def _at_least(have: str | None, want: str | None) -> bool:
    if not want:
        return True
    if not have:
        return False
    def parts(v: str) -> list[int]:
        return [int(x) for x in re.findall(r"\d+", v)]
    a, b = parts(have), parts(want)
    n = max(len(a), len(b))
    a += [0] * (n - len(a))
    b += [0] * (n - len(b))
    return a >= b


def probe(name: str) -> dict:
    tool = REGISTRY[name]
    path = None
    for b in tool.bins:
        path = _which(b)
        if path:
            break
    if not path:
        return {"name": name, "status": "missing", "why": tool.why, "apt": tool.apt}
    ver = _version(path)
    if not _at_least(ver, tool.min_version):
        return {"name": name, "status": "outdated", "version": ver, "need": tool.min_version,
                "path": path, "why": tool.why}
    return {"name": name, "status": "ok", "version": ver, "path": path, "why": tool.why}


def probe_all() -> list[dict]:
    return [probe(n) for n in REGISTRY]


def _apt_candidate(pkg: str) -> str | None:
    if not shutil.which("apt-cache"):
        return None
    rc, out = _run(["apt-cache", "policy", pkg], timeout=30)
    if rc != 0:
        return None
    m = re.search(r"Candidate:\s*(\S+)", out)
    if not m or m.group(1) in ("(none)", ""):
        return None
    return m.group(1)


def _apt_install(pkg: str) -> bool:
    cand = _apt_candidate(pkg)
    if not cand:
        return False
    log.info("apt: installing %s (candidate %s)", pkg, cand)
    rc, out = _run(_sudo() + ["apt-get", "install", "-y", pkg], timeout=1800)
    if rc != 0:
        log.error("apt install failed for %s: %s", pkg, out.splitlines()[-1] if out else "")
    return rc == 0


def _go_install(pkg: str) -> bool:
    if not _which("go"):
        log.info("go not found; trying apt golang-go")
        if not _apt_install("golang-go") and not shutil.which("go"):
            return False
    log.info("go install: %s", pkg)
    rc, out = _run(["go", "install", pkg], timeout=1800)
    if rc != 0:
        log.error("go install failed: %s", out.splitlines()[-1] if out else "")
        return False
    if str(GOPATH_BIN) not in os.environ.get("PATH", ""):
        log.warning("add to PATH: export PATH=\"$HOME/go/bin:$PATH\"")
    return True


def _pip_install(pkg: str) -> bool:
    candidates = []
    if shutil.which("pipx"):
        candidates.append(["pipx", "install", pkg])
    candidates.append(["python3", "-m", "pip", "install", "--user", pkg])
    # newer distros may need --break-system-packages for user installs; only use as last resort
    candidates.append(["python3", "-m", "pip", "install", "--user", "--break-system-packages", pkg])
    for cmd in candidates:
        rc, out = _run(cmd, timeout=900)
        if rc == 0:
            return True
        log.debug("pip attempt failed: %s", cmd)
    log.error("pip install failed for %s", pkg)
    return False


def install(name: str, auto: bool = False) -> bool:
    if name not in REGISTRY:
        log.error("unknown tool: %s", name)
        return False
    tool = REGISTRY[name]
    current = probe(name)
    if current["status"] == "ok":
        log.info("%s already present (%s) %s", name, current.get("version") or "?", current.get("path", ""))
        return True

    if not auto and not is_kali():
        log.warning("not on Kali; will still try apt/upstream for %s", name)

    # 1) apt (Kali-first)
    if tool.apt and has_apt() and _apt_candidate(tool.apt):
        if _apt_install(tool.apt) and probe(name)["status"] == "ok":
            return True

    # 2) upstream fallbacks
    if tool.go_pkg and _go_install(tool.go_pkg) and probe(name)["status"] == "ok":
        return True
    if tool.pip_pkg and _pip_install(tool.pip_pkg) and probe(name)["status"] == "ok":
        return True

    # re-probe in case binary landed in non-PATH location
    final = probe(name)
    if final["status"] == "ok":
        return True
    log.error("could not install %s. install manually (%s)", name, tool.why)
    return False


def install_missing(names: list[str] | None = None, auto: bool = False) -> dict[str, bool]:
    targets = names or list(REGISTRY.keys())
    results: dict[str, bool] = {}
    for name in targets:
        if name not in REGISTRY:
            continue
        p = probe(name)
        if p["status"] == "ok":
            continue
        log.info("resolving %s (%s)", name, REGISTRY[name].why)
        results[name] = install(name, auto=auto)
    return results


def report_table(rows: list[dict] | None = None) -> None:
    rows = rows or probe_all()
    print(f"{'TOOL':16} {'STATUS':10} {'VERSION':12} PURPOSE")
    print("-" * 78)
    for r in rows:
        ver = str(r.get("version") or r.get("need") or "-")
        print(f"{r['name']:16} {r['status']:10} {ver:12} {r.get('why','')}")


def require(names: list[str]) -> bool:
    missing = [n for n in names if probe(n)["status"] != "ok"]
    if missing:
        log.error("missing required tools: %s", ", ".join(missing))
        log.error("run: zseeker deps check   /   zseeker deps install --yes")
        return False
    return True
