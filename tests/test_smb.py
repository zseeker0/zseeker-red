from zseeker.modules import smb


def test_parse_rid_netexec_style():
    sample = """
SMB  10.10.10.10 445  DC01  500: CONTOSO\\Administrator (SidTypeUser)
SMB  10.10.10.10 445  DC01  1104: CONTOSO\\svc_backup (SidTypeUser)
SMB  10.10.10.10 445  DC01  513: CONTOSO\\Domain Users (SidTypeGroup)
"""
    users = smb.parse_rid(sample)
    assert "svc_backup" in users
    assert "Administrator" in users
    assert "Domain Users" not in users


def test_parse_enum_missing(tmp_path):
    assert smb.parse_enum(tmp_path / "nope.json") == {}
