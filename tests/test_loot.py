from pathlib import Path

from zseeker.modules import loot, state


def setup_tmp_state(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    state.DB = Path("out/state.db")
    state.reset()
    state.connect()
    return tmp_path


def test_thm_flag(tmp_path, monkeypatch):
    setup_tmp_state(tmp_path, monkeypatch)
    (tmp_path / "note.txt").write_text("got THM{abc_def_123} here")
    n = loot.scan_tree("1.2.3.4", tmp_path)
    assert n == 1
    assert "THM{abc_def_123}" in state.summary("1.2.3.4")["flags"]


def test_hex_flag_only_in_named_file(tmp_path, monkeypatch):
    setup_tmp_state(tmp_path, monkeypatch)
    flag = "a" * 32
    (tmp_path / "user.txt").write_text(flag + "\n")
    (tmp_path / "random.txt").write_text(flag + "\n")
    n = loot.scan_tree("5.6.7.8", tmp_path)
    assert n == 1  # only user.txt
