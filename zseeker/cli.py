from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import __version__
from .config import resolve_passlist, resolve_userlist, resolve_wordlist
from .modules import creds, deps, loot, nuclei, privesc, recon, report, smb, state, suggest, webscan
from .modules.logger import OUT, log


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="zseeker",
        description="zseeker-red: Kali-native recon & playbook generator for THM/HTB labs (authorized use only).",
    )
    p.add_argument("target", nargs="?", help="target IP or hostname")
    p.add_argument("--profile", choices=["quick", "full"], default="quick", help="nmap scan profile")
    p.add_argument("--only", action="append", default=[], type=int, metavar="PORT",
                   help="skip recon; assume these ports are open (repeatable)")
    p.add_argument("--web", action="store_true", help="run web fingerprint + content/vhost discovery")
    p.add_argument("--vhost", action="append", default=[], metavar="HOST",
                   help="add vhost entry mapping to target IP (repeatable)")
    p.add_argument("--nuclei", action="store_true", help="run nuclei on web ports")
    p.add_argument("--smb", action="store_true", help="run SMB enum module (445)")
    p.add_argument("--spray", action="store_true", help="run safe credential spray for supported services")
    p.add_argument("--privesc", metavar="USER", help="SSH as USER and run linpeas (needs --privesc-pass or --privesc-key)")
    p.add_argument("--privesc-pass", metavar="PASS", help="SSH password for --privesc")
    p.add_argument("--privesc-key", metavar="PATH", help="SSH private key for --privesc")
    p.add_argument("--ssh-port", type=int, default=22, help="SSH port for --privesc (default 22)")
    p.add_argument("--lport", type=int, default=8888, help="local HTTP port for payload serving")
    p.add_argument("--loot", metavar="DIR", help="scan a local directory for flags/loot")
    p.add_argument("--wordlist", help="web wordlist path")
    p.add_argument("--userlist", help="username list path")
    p.add_argument("--passlist", help="password list path")
    p.add_argument("--report", action="store_true", help="write out/report.md")
    p.add_argument("--json", action="store_true", help="print JSON summary")
    p.add_argument("--resume", action="store_true", help="skip actions already marked done in out/state.db")
    p.add_argument("--auto-deps", action="store_true", help="install missing required deps automatically")
    p.add_argument("--version", action="version", version=f"zseeker {__version__}")
    return p


def _handle_deps(argv: list[str]) -> int:
    # zseeker deps [check|install] [--yes]
    action = argv[1] if len(argv) > 1 else "check"
    yes = "--yes" in argv or "-y" in argv
    if action == "check":
        deps.report_table()
        return 0
    if action == "install":
        results = deps.install_missing(auto=yes)
        if results:
            print()
        deps.report_table()
        failed = [k for k, v in results.items() if not v]
        return 1 if failed else 0
    print("usage: zseeker deps [check|install] [--yes]")
    return 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "deps":
        return _handle_deps(argv)

    args = build_parser().parse_args(argv)
    if not args.target:
        build_parser().print_help()
        return 1

    OUT.mkdir(parents=True, exist_ok=True)
    state.connect()
    state.RESUME = bool(args.resume)
    state.add_target(args.target)
    log.info("target=%s profile=%s resume=%s", args.target, args.profile, args.resume)

    # Resolve wordlists lazily (only when needed) but compute defaults safely
    wl = ul = pl = None
    def get_wl():
        nonlocal wl
        if wl is None: wl = str(resolve_wordlist(args.wordlist))
        return wl
    def get_ul():
        nonlocal ul
        if ul is None: ul = str(resolve_userlist(args.userlist))
        return ul
    def get_pl():
        nonlocal pl
        if pl is None: pl = str(resolve_passlist(args.passlist))
        return pl

    # Dependency plan based on requested actions
    needed = ["nmap", "curl"]
    if args.web:
        needed += ["ffuf"]
        # whatweb/nikto optional; warn only
    if args.smb:
        needed += ["smbclient"]
    if args.spray:
        needed += ["hydra"]
    if args.privesc and not args.privesc_key:
        needed += ["sshpass"]
    if args.nuclei:
        needed += ["nuclei"]

    missing = [n for n in needed if deps.probe(n)["status"] != "ok"]
    if missing:
        log.warning("missing tools: %s", ", ".join(missing))
        if args.auto_deps:
            deps.install_missing(missing, auto=True)
        elif sys.stdin.isatty():
            ans = input(f"Install missing tools now? ({', '.join(missing)}) [y/N] ").strip().lower()
            if ans == "y":
                deps.install_missing(missing, auto=True)
            else:
                log.info("continuing without installing; some modules may fail")
        else:
            log.info("non-interactive; rerun with --auto-deps or: zseeker deps install --yes")
    if not deps.require([n for n in needed if deps.REGISTRY.get(n) and deps.REGISTRY[n].required]):
        return 1

    # Recon
    if args.only:
        host = {
            "ip": args.target,
            "ports": [
                {"port": p, "proto": "tcp", "state": "open", "service": "unknown",
                 "product": "", "version": "", "extrainfo": "", "scripts": {}}
                for p in args.only
            ],
        }
        hosts = [host]
    else:
        hosts = recon.scan(args.target, args.profile)
        (OUT / "scan.json").write_text(json.dumps(hosts, indent=2))

    if not hosts or not hosts[0].get("ports"):
        log.warning("no open ports found")
        if args.report:
            report.write({"ip": args.target, "ports": []}, [])
        return 1

    host = hosts[0]
    # Web
    for p in host["ports"]:
        svc = p.get("service", "")
        if webscan.is_web(p["port"], svc):
            webscan.fingerprint(args.target, p["port"])
            for hn in args.vhost:
                webscan.add_vhost(hn, args.target)
            if args.web:
                try:
                    webscan.discover(args.target, p["port"], Path(get_wl()))
                except SystemExit as e:
                    log.warning("%s", e)

    # Playbook
    try:
        steps = suggest.build(host, get_wl(), get_ul(), get_pl())
    except SystemExit:
        # allow missing wordlists if not needed
        steps = suggest.build(host, args.wordlist or "(no-wordlist)", args.userlist or "(no-userlist)", args.passlist or "(no-passlist)")
    suggest.print_playbook(steps)

    # Nuclei
    if args.nuclei:
        if nuclei.ensure_templates():
            hits = []
            for p in host["ports"]:
                if webscan.is_web(p["port"], p.get("service", "")):
                    hits += nuclei.scan(args.target, p["port"])
            nuclei.report(hits)
        else:
            log.warning("nuclei unavailable; skipping")

    # SMB
    if args.smb or any(p["port"] == 445 for p in host["ports"]):
        if args.smb:
            result = smb.run_full(args.target, loot_dir=args.loot or "out/loot")
            if args.loot:
                for path in result.get("loot", []):
                    loot.scan_tree(args.target, path)
        else:
            log.info("445 open; rerun with --smb for SMB enum")

    # Spray
    if args.spray:
        for step in steps:
            if step.get("auto") == "spray":
                try:
                    creds.spray(args.target, step["port"], step["service"], get_ul(), get_pl())
                except SystemExit as e:
                    log.warning("spray skipped: %s", e)

    # Privesc
    if args.privesc:
        if not args.privesc_pass and not args.privesc_key:
            if not sys.stdin.isatty():
                log.error("use --privesc-key or run interactively to enter the SSH password securely")
                return 1
            args.privesc_pass = getpass.getpass("SSH password: ")
            if not args.privesc_pass:
                log.error("empty SSH password; aborting")
                return 1
        # make sure payload exists
        payload = Path("payloads/linpeas.sh")
        if not payload.exists():
            log.warning("payloads/linpeas.sh missing. Run: ./scripts/install.sh  (or download it)")
        bind_host = privesc.lhost(args.target)
        if bind_host == "127.0.0.1":
            log.error("could not determine a reachable local interface; refusing to expose payload server")
            return 1
        proc = privesc.serve("payloads", args.lport, bind_host=bind_host)
        try:
            text = privesc.deliver_and_run(
                args.target, args.privesc,
                password=args.privesc_pass,
                key=args.privesc_key,
                port=args.lport,
                ssh_port=args.ssh_port,
            )
            if text:
                privesc_path = OUT / "privesc.txt"
                privesc_path.write_text(text)
                try:
                    privesc_path.chmod(0o600)
                except OSError:
                    pass
                hits = privesc.parse(text)
                privesc.report(hits)
                if args.loot:
                    loot.scan_tree(args.target, args.loot)
        finally:
            proc.terminate()

    # Loot-only scan
    if args.loot and not args.privesc:
        loot.scan_tree(args.target, args.loot)

    # Report
    if args.report:
        path = report.write(host, steps)
        log.info("report: %s", path)

    summary = state.summary(args.target)
    print(f"\nsummary: {json.dumps(summary)}")
    if args.json:
        # already printed as JSON-ish; keep it clean
        pass
    log.info("artifacts in %s", OUT.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
