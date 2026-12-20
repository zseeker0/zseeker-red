from zseeker.modules import recon

SAMPLE = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.10.10.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.41"/>
        <script id="http-title" output="Site doesn't have a title"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="closed"/>
        <service name="microsoft-ds"/>
      </port>
    </ports>
  </host>
</nmaprun>"""


def test_parse_open_ports():
    hosts = recon.parse(SAMPLE)
    assert len(hosts) == 1
    assert hosts[0]["ip"] == "10.10.10.5"
    assert [p["port"] for p in hosts[0]["ports"]] == [22, 80]
    assert hosts[0]["ports"][0]["service"] == "ssh"


def test_parse_script_capture():
    hosts = recon.parse(SAMPLE)
    assert hosts[0]["ports"][1]["scripts"]["http-title"] == "Site doesn't have a title"


def test_parse_bad_xml():
    assert recon.parse("") == []
    assert recon.parse("<not xml") == []
