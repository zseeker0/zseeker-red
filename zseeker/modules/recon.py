import xml.etree.ElementTree as ET

from .logger import log
from .util import run

PROFILES = {
    "quick": ["-sV", "-sC", "-T4", "--top-ports", "1000", "--open"],
    "full": ["-sV", "-sC", "-T4", "-p-", "--min-rate", "1500", "--open"],
}


def scan(target: str, profile: str = "quick") -> list[dict]:
    if profile == "full":
        # staged: fast sweep to find ports, then service scan only on them
        sweep = run(
            f"nmap -p- --min-rate 3000 -T4 --open -Pn -oG - {target}",
            "sweep", timeout=1200, ip=target, kind="recon",
        )
        ports = sorted({line.split("/")[0].split()[-1] for line in sweep.splitlines() if "/open/" in line})
        if not ports:
            log.warning("full sweep found no open ports")
            return []
        args = ["-sV", "-sC", "-T4", "-Pn", "-p", ",".join(ports)]
    else:
        args = PROFILES.get(profile, PROFILES["quick"]) + ["-Pn"]

    xml = run(
        "nmap " + " ".join(args) + f" -oX - {target}",
        "nmap", timeout=3600, ip=target, kind="recon",
    )
    return parse(xml)


def parse(xml_text: str) -> list[dict]:
    if not (xml_text or "").strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        log.error("could not parse nmap XML")
        return []

    hosts: list[dict] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address")
        ip = addr_el.get("addr") if addr_el is not None else "unknown"

        ports: list[dict] = []
        for port in host.findall("ports/port"):
            st = port.find("state")
            if st is not None and st.get("state") != "open":
                continue
            svc = port.find("service")
            scripts = {s.get("id", ""): (s.get("output") or "") for s in port.findall("script")}
            ports.append({
                "port": int(port.get("portid", "0")),
                "proto": port.get("protocol", "tcp"),
                "state": "open",
                "service": (svc.get("name", "unknown") if svc is not None else "unknown"),
                "product": (svc.get("product", "") if svc is not None else ""),
                "version": (svc.get("version", "") if svc is not None else ""),
                "extrainfo": (svc.get("extrainfo", "") if svc is not None else ""),
                "scripts": scripts,
            })
        hosts.append({"ip": ip, "ports": ports})
    return hosts
