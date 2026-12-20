import ipaddress
import re
import subprocess
from pathlib import Path

from .logger import log
from .util import have, run

WEB_PORTS = {80, 81, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888, 9000}


def is_web(port: int, service: str) -> bool:
    s = (service or "").lower()
    return port in WEB_PORTS or s.startswith("http") or s in ("ssl/http", "http-proxy", "http-alt")


def fingerprint(target: str, port: int) -> None:
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{target}:{port}"
    run(f"curl -skI -m 15 {url}/", f"headers_{port}", ip=target, port=port, kind="web")
    if have("whatweb"):
        run(f"whatweb -a 3 --color=never {url}", f"whatweb_{port}", ip=target, port=port, kind="web")


def discover(target: str, port: int, wordlist: Path, threads: int = 40) -> None:
    scheme = "https" if port in (443, 8443) else "http"
    base = f"{scheme}://{target}:{port}"
    run(
        f"ffuf -u {base}/FUZZ -w {wordlist} -mc 200,204,301,302,307,401,403 "
        f"-t {threads} -of csv -o out/ffuf_{port}.csv",
        f"ffuf_{port}", timeout=2400, ip=target, port=port, kind="web",
    )
    # vhost fuzz (filter size 0 as baseline; noisy on some hosts so logged but non-fatal)
    run(
        f"ffuf -u {base}/ -H Host:FUZZ.{target} -w {wordlist} -mc 200,301,302,401,403 "
        f"-fs 0 -t {threads}",
        f"vhost_{port}", timeout=2400, ip=target, port=port, kind="web",
    )


def add_vhost(hostname: str, target_ip: str) -> None:
    """Map hostname -> target IP in /etc/hosts (for HTB/THM vhosts)."""
    hosts = Path("/etc/hosts")
    try:
        current = hosts.read_text()
    except OSError:
        log.warning("cannot read /etc/hosts")
        return
    try:
        ipaddress.ip_address(target_ip)
    except ValueError:
        log.warning("invalid target IP for hosts entry: %s", target_ip)
        return
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", hostname):
        log.warning("invalid hostname: %s", hostname)
        return
    entry = f"{target_ip} {hostname}"
    if any(hostname in line.split() for line in current.splitlines() if not line.lstrip().startswith("#")):
        log.info("vhost already present: %s", hostname)
        return
    log.info("adding vhost: %s", entry)
    try:
        result = subprocess.run(["sudo", "tee", "-a", str(hosts)], input=entry + chr(10), text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    except OSError as exc:
        log.warning("could not add vhost: %s", exc)
        return
    if result.returncode:
        log.warning("could not add vhost (sudo/tee exit %s)", result.returncode)
