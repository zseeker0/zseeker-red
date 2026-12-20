from zseeker.modules import privesc

SAMPLE = r"""
Linux version 5.4.0-42-generic (buildd@lcy01-amd64)
Sudo version 1.8.31
-rwsr-xr-x 1 root root 68208 Jan 1  2020 /usr/bin/find
-rwsr-xr-x 1 root root 31032 May 26  2021 /usr/bin/pkexec
/usr/bin/python3.8 = cap_setuid,cap_net_bind_service+eip
User www-data may run the following commands on host:
    (ALL : ALL) NOPASSWD: /usr/bin/awk
/home/user/.ssh/id_rsa: -----BEGIN OPENSSH PRIVATE KEY----- (test fixture)
password = hunter2
/etc/exports: /srv/share *(rw,no_root_squash)
"""


def test_parse_finds_suid():
    hits = privesc.parse(SAMPLE)
    assert "/usr/bin/find" in hits["suid"]
    assert "/usr/bin/pkexec" in hits["suid"]


def test_parse_finds_caps_sudo():
    hits = privesc.parse(SAMPLE)
    assert any("cap_setuid" in c for c in hits["caps"])
    assert any("NOPASSWD" in s and "awk" in s for s in hits["sudo"])


def test_exploit_hints():
    hits = privesc.parse(SAMPLE)
    blob = "\n".join(hits["exploits"])
    assert "GTFOBins" in blob
    assert "PwnKit" in blob
    assert "Baron Samedit" in blob
    assert "no_root_squash" in blob


def test_key_detection():
    hits = privesc.parse(SAMPLE)
    assert hits["keys"] is True
