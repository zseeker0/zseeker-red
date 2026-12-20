import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

from . import state
from .logger import OUT, log


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def lhost(target: str) -> str:
    """Best local source IP for reaching target."""
    try:
        out = subprocess.run(["ip", "route", "get", target], capture_output=True, text=True, timeout=10).stdout
    except OSError:
        return "127.0.0.1"
    m = re.search(r"src\s+([\d.]+)", out)
    return m.group(1) if m else "127.0.0.1"


def run(cmd: str, name: str = "cmd", timeout: int = 1200, save: bool = True,
        ip: str | None = None, port: int | None = None, kind: str = "shell",
        env: dict | None = None) -> str:
    """Run a command, log it, optionally save output, respect --resume."""
    if state.was_tried(ip, kind, name):
        log.info("skip (done): %s", name)
        cached = OUT / f"{name}.txt"
        return cached.read_text(errors="ignore") if cached.exists() else ""

    log.info("$ %s", cmd)
    argv = shlex.split(cmd)
    if not argv:
        return ""
    if not have(argv[0]):
        log.error("missing binary: %s", argv[0])
        return ""

    if ip:
        state.start_action(ip, port, kind, name, cmd)

    proc = None
    status = "failed"
    try:
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=merged_env)
        status = "done" if proc.returncode == 0 else "failed"
    except subprocess.TimeoutExpired:
        log.error("timeout: %s", cmd)
        status = "timeout"
    except OSError as e:
        log.error("exec error: %s (%s)", cmd, e)
        status = "error"

    if ip:
        state.end_action(ip, kind, name, status)

    if proc is None:
        return ""

    out = proc.stdout or ""
    err = proc.stderr or ""
    if save:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / f"{name}.txt").write_text(out + "\n--- stderr ---\n" + err)
    for line in out.splitlines()[:40]:
        log.debug("  %s", line)
    if proc.returncode != 0 and err.strip():
        for line in err.splitlines()[:10]:
            log.debug("  ! %s", line)
    return out
