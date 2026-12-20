from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from .logger import log

DB = Path("out") / "state.db"
RESUME = False
_con: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets(ip TEXT PRIMARY KEY, added_at REAL);
CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY, ip TEXT, port INT, kind TEXT,
  name TEXT, cmd TEXT, status TEXT, started REAL, finished REAL);
CREATE TABLE IF NOT EXISTS creds(id INTEGER PRIMARY KEY, ip TEXT, port INT, service TEXT,
  user TEXT, password TEXT, key_path TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, ip TEXT, port INT, severity TEXT,
  template TEXT, name TEXT, matched TEXT, refs TEXT);
CREATE TABLE IF NOT EXISTS flags(id INTEGER PRIMARY KEY, ip TEXT, kind TEXT, value TEXT, found REAL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_act ON actions(ip, port, kind, name);
"""


def connect() -> sqlite3.Connection:
    global _con
    if _con is None:
        DB.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _con = sqlite3.connect(DB)
        try:
            DB.chmod(0o600)
        except OSError:
            pass
        _con.executescript(SCHEMA)
        _migrate(_con)
    return _con


def _migrate(con: sqlite3.Connection) -> None:
    cols = {r[1] for r in con.execute("PRAGMA table_info(creds)")}
    if "key_path" not in cols:
        con.execute("ALTER TABLE creds ADD COLUMN key_path TEXT")
    # Scrub secrets written by earlier application versions.
    con.execute("UPDATE creds SET password='', key_path='' WHERE password!='' OR key_path!=''")
    con.commit()


def reset() -> None:
    """For tests."""
    global _con
    if _con is not None:
        _con.close()
    _con = None


def add_target(ip: str) -> None:
    c = connect()
    c.execute("INSERT OR IGNORE INTO targets VALUES(?,?)", (ip, time.time()))
    c.commit()


def was_tried(ip: str | None, kind: str, name: str) -> bool:
    if not RESUME or ip is None:
        return False
    row = connect().execute(
        "SELECT status FROM actions WHERE ip=? AND kind=? AND name=?", (ip, kind, name)
    ).fetchone()
    return bool(row and row[0] == "done")


def start_action(ip: str | None, port: int | None, kind: str, name: str, cmd: str) -> None:
    if ip is None:
        return
    c = connect()
    c.execute(
        "INSERT OR REPLACE INTO actions(ip,port,kind,name,cmd,status,started) "
        "VALUES(?,?,?,?,?,'running',?)",
        (ip, port, kind, name, cmd, time.time()),
    )
    c.commit()


def end_action(ip: str | None, kind: str, name: str, status: str = "done") -> None:
    if ip is None:
        return
    c = connect()
    c.execute(
        "UPDATE actions SET status=?,finished=? WHERE ip=? AND kind=? AND name=?",
        (status, time.time(), ip, kind, name),
    )
    c.commit()


def add_cred(ip: str, port: int | None, service: str, user: str, password: str = "",
             key_path: str = "", source: str = "manual") -> None:
    c = connect()
    c.execute(
        "INSERT INTO creds(ip,port,service,user,password,key_path,source) VALUES(?,?,?,?,?,?,?)",
        (ip, port, service, user, "", "", source),
    )
    c.commit()


def creds_for(ip: str, service: str | None = None) -> list[tuple]:
    q = "SELECT port,service,user,password,key_path FROM creds WHERE ip=?"
    args: list = [ip]
    if service:
        q += " AND service=?"
        args.append(service)
    return connect().execute(q, args).fetchall()


def add_finding(ip: str, port: int | None, severity: str, template: str, name: str,
                matched: str, refs: str) -> None:
    c = connect()
    c.execute(
        "INSERT INTO findings(ip,port,severity,template,name,matched,refs) VALUES(?,?,?,?,?,?,?)",
        (ip, port, severity, template, name, matched, refs),
    )
    c.commit()


def add_flag(ip: str, kind: str, value: str) -> bool:
    c = connect()
    if c.execute("SELECT 1 FROM flags WHERE ip=? AND value=?", (ip, value)).fetchone():
        return False
    c.execute("INSERT INTO flags(ip,kind,value,found) VALUES(?,?,?,?)", (ip, kind, value, time.time()))
    c.commit()
    log.info("FLAG captured: %s", value)
    return True


def summary(ip: str) -> dict:
    c = connect()
    return {
        "actions": c.execute("SELECT count(*) FROM actions WHERE ip=? AND status='done'", (ip,)).fetchone()[0],
        "creds": c.execute("SELECT count(*) FROM creds WHERE ip=?", (ip,)).fetchone()[0],
        "findings": c.execute("SELECT count(*) FROM findings WHERE ip=?", (ip,)).fetchone()[0],
        "flags": [r[0] for r in c.execute("SELECT value FROM flags WHERE ip=?", (ip,))],
    }
