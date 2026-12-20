<div align="center">

# zseeker-red

**Kali-native recon & playbook generator for THM/HTB lab machines.**

`scan` → `fingerprint` → `playbook` → `nuclei/smb` → `privesc hints` → `loot` → `report`

</div>

---

## What it does

zseeker-red automates the repetitive 70% of lab enumeration so you can focus on the actual attack path.

- **Kali-first**: uses tools already on Kali (`nmap`, `ffuf`, `curl`, `hydra`, `smbclient`, etc.)
- **Deps resolver**: `zseeker deps check/install` finds missing tools and installs via `apt` first, with upstream fallback (`go/pip`) only when needed
- **Playbook, not autopwn**: prints exact next commands per service (you stay in control)
- **Evidence**: saves outputs to `out/` + `out/state.db` for `--resume`
- **Modules**: web discovery, nuclei, SMB enum, cred spray, linpeas delivery+parser, loot/flag grep

> **Authorized lab use only** (TryHackMe/HackTheBox/your own machines). Do not use against systems you don't have permission to test.

## Install

```bash
git clone https://github.com/zseeker0/zseeker-red.git
cd zseeker-red
chmod +x scripts/install.sh
./scripts/install.sh
```

The installer uses `pipx` (Kali default) and links `zseeker` into `/usr/local/bin` so `sudo zseeker ...` works.

Manual:

```bash
git clone https://github.com/zseeker0/zseeker-red.git
cd zseeker-red
pipx install -e .   # preferred
# or: python3 -m pip install --user -e .
zseeker deps check
zseeker deps install --yes
sudo ln -sf "$(which zseeker)" /usr/local/bin/zseeker  # if sudo can't find it
```

The installer also downloads `linpeas.sh` and `winPEASx64.exe` into `payloads/` (not vendored in git).

## Usage

```bash
# dependency status
zseeker deps check
zseeker deps install --yes

# quick recon + report
sudo zseeker 10.10.10.10 --profile quick --web --report

# full scan + nuclei
sudo zseeker 10.10.10.10 --profile full --web --nuclei --report

# known ports / resume after reset
sudo zseeker 10.10.10.10 --only 22 --only 80 --only 445 --web --smb --resume

# SMB enum
sudo zseeker 10.10.10.10 --smb --loot out/loot

# privesc (password auth)
sudo zseeker 10.10.10.10 --privesc <user> --privesc-pass '<password>' --lport 8888

# privesc (SSH key auth)
sudo zseeker 10.10.10.10 --privesc user --privesc-key ~/.ssh/id_rsa --lport 8888 --loot ~/loot/box
```

## Flags

| Flag | Description |
|---|---|
| `--profile quick|full` | top 1000 or staged full-port nmap |
| `--only PORT` | skip recon; use this port (repeatable) |
| `--web` | headers/whatweb/ffuf/vhost discovery |
| `--vhost HOST` | add host -> target IP in `/etc/hosts` |
| `--nuclei` | nuclei template sweep on web ports |
| `--smb` | SMB enum (shares, null session, RID, MS17-010) |
| `--spray` | hydra spray for supported services |
| `--privesc USER` | SSH in and run linpeas |
| `--privesc-pass PASS` | password for privesc SSH |
| `--privesc-key PATH` | SSH key for privesc SSH (IdentitiesOnly) |
| `--loot DIR` | scan local dir for flags/loot |
| `--report` | write `out/report.md` |
| `--resume` | skip completed actions (state.db) |
| `--auto-deps` | install missing deps without prompt |
| `--json` | JSON summary |

## Output

```text
out/
  session.log     # every command + logs
  state.db        # actions/creds/findings/flags (resume)
  scan.json       # parsed nmap
  nmap.txt        # raw nmap output
  ffuf_<port>.csv
  nuclei_<port>.jsonl
  privesc.txt
  report.md
```

## Dependencies (Kali-native)

zseeker does **not** bundle these. It detects and uses system/Kali tools:

`nmap`, `ffuf`, `curl`, `whatweb`, `nikto`, `hydra`, `sshpass`, `smbclient`, `rpcclient`, `enum4linux-ng`, `netexec/nxc`, `nuclei`, `go` (only if nuclei fallback build needed)

Install missing ones:

```bash
zseeker deps check
zseeker deps install --yes
```

## Notes / limitations

- Not an autopwn. Boxes need human judgment.
- `--spray` can trigger lockouts/rate limits; use small lists first.
- `--privesc` executes linpeas on the target over SSH (explicit only).
- Nuclei/kernel/CVE hits are **candidates** — verify manually.
- On non-Kali distros, apt names may differ; resolver will try fallbacks.

## Dev

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
pytest -q
```

## Troubleshooting

- **`sudo: zseeker: command not found`** — sudo drops `~/.local/bin` from PATH (Kali secure_path also excludes `/usr/local/bin`).
  ```bash
  sudo ln -sf "$(readlink -f "$(which zseeker)")" /usr/bin/zseeker
  # or run directly:
  sudo "$(readlink -f "$(which zseeker)")" <target> --profile quick --web --report
  ```
- **`ModuleNotFoundError: No module named 'zseeker'` under sudo** — broken old pip shim.
  ```bash
  rm -f ~/.local/bin/zseeker
  pipx install -e . --force
  sudo ln -sf "$(readlink -f ~/.local/bin/zseeker 2>/dev/null || echo /home/$USER/.local/share/pipx/venvs/zseeker-red/bin/zseeker)" /usr/local/bin/zseeker
  ```
- Run scans from an engagement dir so `out/` is created there:
  ```bash
  mkdir -p ~/engagements/target && cd ~/engagements/target
  sudo zseeker <target> --profile quick --web --report
  ```

## Legal

For authorized security testing and lab education only.
