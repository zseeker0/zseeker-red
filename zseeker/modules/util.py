from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time

from . import state
from .logger import OUT, log


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def lhost(target: str) -> str:
    """Best local source IP for reaching target."""
    try:
        out = subprocess.run(["ip", "route", "get", target], check=False, capture_output=True, text=True, timeout=10).stdout
    except OSError:
        return "127.0.0.1"
    m = re.search(r"src\s+([\d.]+)", out)
    return m.group(1) if m else "127.0.0.1"


def _fmt_elapsed(seconds: int) -> str:
    m, s = divmod(max(0, seconds), 60)
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def _spinner(stop: threading.Event, label: str, status_ref: dict) -> None:
    chars = "|/-\\"
    i = 0
    start = time.time()
    tty = sys.stdout.isatty()
    last_heartbeat = -1
    while not stop.is_set():
        elapsed = int(time.time() - start)
        msg = f"    [{chars[i % len(chars)]}] {label} running... {_fmt_elapsed(elapsed)}"
        if tty:
            sys.stdout.write("\r" + msg + "   ")
            sys.stdout.flush()
        else:
            # for non-tty logs, print a heartbeat every 30s
            if elapsed % 30 == 0 and elapsed != last_heartbeat and elapsed > 0:
                sys.stdout.write(msg + "\n")
                sys.stdout.flush()
                last_heartbeat = elapsed
        i += 1
        stop.wait(1)
    elapsed = int(time.time() - start)
    st = status_ref.get("status", "done")
    mark = "+" if st == "done" else "!"
    final = f"    [{mark}] {label} {st} ({_fmt_elapsed(elapsed)})"
    if tty:
        sys.stdout.write("\r" + final + " " * 20 + "\n")
    else:
        sys.stdout.write(final + "\n")
    sys.stdout.flush()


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
        state.start_action(ip, port, kind, name, argv[0])

    out = ""
    err = ""
    status = "failed"
    status_ref = {"status": "running"}
    stop = threading.Event()
    spinner = threading.Thread(target=_spinner, args=(stop, name, status_ref), daemon=True)
    spinner.start()
    try:
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=merged_env,
        )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            status = "timeout"
        except KeyboardInterrupt:
            proc.kill()
            try:
                out, err = proc.communicate(timeout=5)
            except (subprocess.TimeoutExpired, OSError):
                out, err = "", ""
            status = "interrupted"
            status_ref["status"] = status
            stop.set()
            spinner.join(timeout=2)
            if ip:
                state.end_action(ip, kind, name, status)
            if save:
                OUT.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    OUT.chmod(0o700)
                except OSError:
                    pass
                interrupted_path = OUT / f"{name}.txt"
                interrupted_path.write_text((out or "") + "\\n--- stderr ---\\n" + (err or "") + "\\n[interrupted]\\n")
                try:
                    interrupted_path.chmod(0o600)
                except OSError:
                    pass
            log.warning("interrupted: %s", name)
            raise
        else:
            status = "done" if proc.returncode == 0 else "failed"
        out = out or ""
        err = err or ""
    except KeyboardInterrupt:
        raise
    except OSError as e:
        log.error("exec error: %s (%s)", cmd, e)
        status = "error"
        out, err = "", str(e)
    finally:
        status_ref["status"] = status
        stop.set()
        spinner.join(timeout=2)

    if ip:
        state.end_action(ip, kind, name, status)

    if save:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / f"{name}.txt").write_text(out + "\n--- stderr ---\n" + err)
        try:
            (OUT / f"{name}.txt").chmod(0o600)
        except OSError:
            pass

    if status == "timeout":
        log.error("timeout after %ss: %s", timeout, name)
    if status == "failed":
        # show a useful hint (ffuf etc. often only prints to stderr)
        tail = [l for l in (err or "").splitlines() if l.strip()][-3:]
        if not tail:
            tail = [l for l in (out or "").splitlines() if l.strip()][-3:]
        for line in tail:
            log.warning("  %s", line[:300])

    for line in out.splitlines()[:40]:
        log.debug("  %s", line)
    if status not in ("done", "timeout") and err.strip():
        for line in err.splitlines()[:10]:
            log.debug("  ! %s", line)
    return out
