import logging
import sys
from pathlib import Path

OUT = Path("out")


def _build() -> logging.Logger:
    OUT.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        OUT.chmod(0o700)
    except OSError:
        pass
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S")
    log = logging.getLogger("zseeker")
    log.setLevel(logging.DEBUG)
    if log.handlers:
        return log
    log_path = OUT / "session.log"
    fh = logging.FileHandler(log_path)
    try:
        log_path.chmod(0o600)
    except OSError:
        pass
    fh.setFormatter(fmt)
    fh.setLevel(logging.DEBUG)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    sh.setLevel(logging.INFO)
    log.addHandler(fh)
    log.addHandler(sh)
    return log


log = _build()
