"""Paths and wordlist resolution. Prefer Kali/SecLists, fall back to bundled small lists."""
from __future__ import annotations

from pathlib import Path

PKG = Path(__file__).resolve().parent
REPO = PKG.parent

WEB_WORDLISTS = [
    Path("/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"),
    Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
    Path("/usr/share/dirbuster/wordlists/directory-list-2.3-small.txt"),
    Path("/usr/share/wordlists/dirb/common.txt"),
    REPO / "wordlists" / "common.txt",
]

USER_WORDLISTS = [
    Path("/usr/share/seclists/Usernames/top-usernames-shortlist.txt"),
    Path("/usr/share/wordlists/metasploit/unix_users.txt"),
    REPO / "wordlists" / "usernames.txt",
]

PASS_WORDLISTS = [
    Path("/usr/share/wordlists/rockyou.txt"),
    Path("/usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt"),
]


def _first(paths: list[Path]) -> Path | None:
    for p in paths:
        if p.exists():
            return p
    return None


def resolve_wordlist(override: str | None = None) -> Path:
    p = Path(override).expanduser() if override else _first(WEB_WORDLISTS)
    if not p or not p.exists():
        raise SystemExit("no web wordlist found; pass --wordlist or install seclists")
    return p


def resolve_userlist(override: str | None = None) -> Path:
    p = Path(override).expanduser() if override else _first(USER_WORDLISTS)
    if not p or not p.exists():
        raise SystemExit("no username wordlist found; pass --userlist")
    return p


def resolve_passlist(override: str | None = None) -> Path:
    p = Path(override).expanduser() if override else _first(PASS_WORDLISTS)
    if not p or not p.exists():
        raise SystemExit("no password wordlist found; pass --passlist (rockyou on Kali)")
    return p
