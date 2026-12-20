from zseeker.modules import deps


def test_at_least():
    assert deps._at_least("7.95", "7.80")
    assert deps._at_least("3.0.0", "3.0.0")
    assert not deps._at_least("2.9.9", "3.0.0")
    assert deps._at_least("1.0", None)
    assert not deps._at_least(None, "1.0")


def test_probe_shape():
    row = deps.probe("nmap")
    assert row["name"] == "nmap"
    assert row["status"] in {"ok", "missing", "outdated"}
    assert "why" in row
