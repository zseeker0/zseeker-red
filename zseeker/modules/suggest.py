from __future__ import annotations

RULES: dict[int, list[tuple[str, str, str | None]]] = {
    21: [
        ("FTP anonymous login", "ftp -n {t} <<< $'user anonymous anonymous\\nls -la\\nbye'", "spray"),
        ("FTP brute (if needed)", "hydra -L {u} -P {p} ftp://{t} -t 4 -f", "spray"),
    ],
    22: [
        ("SSH banner/grab", "nc -nv {t} 22", None),
        ("SSH creds spray (careful)", "hydra -L {u} -P {p} ssh://{t} -t 4 -f", "spray"),
    ],
    53: [("DNS zone transfer", "dig axfr @{t} DOMAIN.THM", None)],
    80: [
        ("Nikto", "nikto -h http://{t}", None),
        ("Dir fuzz", "ffuf -u http://{t}/FUZZ -w {w} -mc 200,204,301,302,307,401,403", None),
        ("Vhost fuzz", "ffuf -u http://{t}/ -H 'Host: FUZZ.{t}' -w {w} -fs 0", None),
        ("Robots/source", "curl -s http://{t}/robots.txt; echo; curl -s http://{t}/", None),
    ],
    88: [("Kerberos enum (AD)", "nmap -p88 --script krb5-enum-users --script-args userdb={u} {t}", None)],
    110: [("POP3 banner", "nc -nv {t} 110", None)],
    111: [("RPC/NFS", "rpcinfo -p {t}; showmount -e {t}", None)],
    139: [("SMB null session", "smbclient -L //{t} -N", None)],
    389: [("LDAP rootdse", "ldapsearch -x -H ldap://{t} -s base namingcontexts", None)],
    443: [
        ("HTTPS headers/cert", "curl -skI https://{t}/; openssl s_client -connect {t}:443 </dev/null 2>/dev/null | openssl x509 -noout -text | head", None),
        ("Dir fuzz", "ffuf -u https://{t}/FUZZ -w {w} -mc 200,204,301,302,307,401,403 -k", None),
    ],
    445: [
        ("SMB enum", "enum4linux-ng -A {t}", None),
        ("Shares (null)", "smbclient -L //{t} -N", None),
        ("MS17-010 check", "nmap -p445 --script smb-vuln-ms17-010 {t}", None),
        ("RID brute", "nxc smb {t} -u '' -p '' --rid-brute 500-2000", None),
    ],
    1433: [("MSSQL", "impacket-mssqlclient user:pass@{t} -windows-auth", None)],
    2049: [("NFS exports", "showmount -e {t}", None)],
    3306: [("MySQL", "mysql -h {t} -u root -p", None)],
    3389: [("RDP", "xfreerdp /v:{t} /u:user /p:pass /cert:ignore", None)],
    5985: [("WinRM", "evil-winrm -i {t} -u user -p pass", None)],
    6379: [("Redis", "redis-cli -h {t} info", None)],
    8080: [("Web alt port", "ffuf -u http://{t}:8080/FUZZ -w {w} -mc 200,204,301,302,307,401,403", None)],
}

POST = [
    "id; whoami; hostname; uname -a; cat /etc/os-release",
    "sudo -l",
    "find / -perm -4000 -type f 2>/dev/null",
    "getcap -r / 2>/dev/null",
    "ls -la /home /opt /var/backups /tmp 2>/dev/null",
    "crontab -l; ls -la /etc/cron* /etc/systemd/system 2>/dev/null",
    "grep -R \"password\" /var/www /opt /home 2>/dev/null | head",
    "linpeas.sh / winPEASx64.exe (download from your box)",
    "check GTFOBins for any SUID/sudo/capability hit",
]


def build(host: dict, wordlist: str, userlist: str, passlist: str) -> list[dict]:
    steps: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for p in host.get("ports", []):
        rules = RULES.get(p["port"], [])
        for title, cmd, auto in rules:
            key = (p["port"], title)
            if key in seen:
                continue
            seen.add(key)
            steps.append({
                "port": p["port"],
                "service": p.get("service", "?"),
                "title": title,
                "cmd": cmd.format(t=host["ip"], w=wordlist, u=userlist, p=passlist),
                "auto": auto,
            })
        if p["port"] not in RULES and p.get("service", "unknown") != "unknown":
            prod = f"{p.get('product','')} {p.get('version','')}".strip()
            steps.append({
                "port": p["port"],
                "service": p.get("service", "?"),
                "title": f"manual enum: {p.get('service')} {prod}".strip(),
                "cmd": f"searchsploit {prod}" if prod else f"nmap -sV -sC -p{p['port']} {host['ip']}",
                "auto": None,
            })
    return steps


def print_playbook(steps: list[dict]) -> None:
    print("\n=== PLAYBOOK ===")
    if not steps:
        print("  (no suggestions)")
    for i, s in enumerate(steps, 1):
        tag = f" [auto:{s['auto']}]" if s.get("auto") else ""
        print(f"{i:2}. [{s['port']}/{s['service']}] {s['title']}{tag}")
        print(f"    {s['cmd']}")
    print("\n=== POST-FOOTHOLD ===")
    for c in POST:
        print(f"  - {c}")
