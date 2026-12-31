from __future__ import annotations

import re
from pathlib import Path

from . import state
from .logger import log

THM = re.compile(r"THM\{[^}\n]{1,120}\}")
HTB = re.compile(r"HTB\{[^}\n]{1,120}\}")
HEX32 = re.compile(r"\b[a-f0-9]{32}\b")
NAMED = re.compile(r"^(?:user|root|flag|local|proof)[\w.-]*\.txt$", re.IGNORECASE)
INTERESTING_NAME = re.compile(r"(flag|user|root|proof|password|cred|secret|id_rsa|\.kdbx|\.ovpn|todo|note)", re.IGNORECASE)


def scan_tree(ip: str, root: str | Path) -> int:
    rootp = Path(root)
    if not rootp.exists():
        log.warning("loot path not found: %s", rootp)
        return 0
    found = 0
    for p in rootp.rglob("*"):
        if not p.is_file():
            continue
        try:
            size = p.stat().st_size
        except OSError:
            continue
        if size > 5_000_000:
            continue
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue

        for m in THM.finditer(text):
            if state.add_flag(ip, "THM", m.group(0)):
                log.info("FLAG (THM) in %s: %s", p, m.group(0))
                found += 1
        for m in HTB.finditer(text):
            if state.add_flag(ip, "HTB", m.group(0)):
                log.info("FLAG (HTB) in %s: %s", p, m.group(0))
                found += 1

        # HTB-style user/root flags are often plain 32-hex in named files
        if NAMED.match(p.name):
            for m in HEX32.finditer(text):
                if state.add_flag(ip, f"hex-{p.name}", m.group(0)):
                    log.info("FLAG-LIKE (%s) in %s: %s", p.name, p, m.group(0))
                    found += 1

        # note interesting files (not flags, just useful)
        if INTERESTING_NAME.search(p.name) and p.suffix.lower() not in {".png", ".jpg", ".gif"}:
            log.debug("interesting file: %s (%d bytes)", p, size)

    if not found:
        log.info("no flags found under %s", rootp)
    return found
