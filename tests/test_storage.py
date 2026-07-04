"""Tests for nmapui.storage — uses a temp HOME so we never touch real ~/.nmapui"""
import sys
import os
import tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Redirect HOME before importing storage, so _app_dir() resolves to a sandbox.
_tmp_home = tempfile.mkdtemp(prefix="nmapui_test_home_")
os.environ["HOME"] = _tmp_home

from nmapui import storage


def test_settings_roundtrip():
    settings = storage.load_settings()
    settings["last_timing"] = "T1 – Sneaky"
    storage.save_settings(settings)
    reloaded = storage.load_settings()
    assert reloaded["last_timing"] == "T1 – Sneaky"


def test_settings_has_defaults():
    storage.reset_settings()
    settings = storage.load_settings()
    assert settings["last_profile_index"] == 1
    assert settings["verbose"] is True


def test_favorites_add_and_load():
    storage.save_favorites([])
    storage.add_favorite("Home Router", "192.168.1.1")
    favs = storage.load_favorites()
    assert any(f["name"] == "Home Router" and f["target"] == "192.168.1.1" for f in favs)


def test_favorites_remove():
    storage.save_favorites([])
    storage.add_favorite("Test Box", "10.0.0.5")
    storage.remove_favorite("Test Box")
    favs = storage.load_favorites()
    assert not any(f["name"] == "Test Box" for f in favs)


def test_favorites_replace_same_name():
    storage.save_favorites([])
    storage.add_favorite("Server", "1.1.1.1")
    storage.add_favorite("Server", "2.2.2.2")
    favs = storage.load_favorites()
    matching = [f for f in favs if f["name"] == "Server"]
    assert len(matching) == 1
    assert matching[0]["target"] == "2.2.2.2"


def test_history_append_and_load():
    storage.clear_history()
    storage.append_history_entry({"ts": "12:00:00", "target": "1.2.3.4", "cmd": "nmap 1.2.3.4",
                                    "hosts": 1, "open_ports": 2, "vuln_count": 0})
    history = storage.load_history()
    assert len(history) == 1
    assert history[0]["target"] == "1.2.3.4"


def test_history_caps_length():
    storage.clear_history()
    for i in range(storage.MAX_HISTORY_ENTRIES + 10):
        storage.append_history_entry({"ts": str(i), "target": "x", "cmd": "nmap x",
                                        "hosts": 0, "open_ports": 0, "vuln_count": 0})
    history = storage.load_history()
    assert len(history) == storage.MAX_HISTORY_ENTRIES


def test_storage_summary_keys():
    summary = storage.storage_summary()
    assert "location" in summary
    assert "history_entries" in summary
    assert "favorites" in summary


if __name__ == "__main__":
    import traceback
    tests = [v for k, v in list(globals().items()) if k.startswith("test_")]
    passed = failed = 0
    for t in tests:
        try:
            t()
            passed += 1
            print(f"PASS: {t.__name__}")
        except Exception:
            failed += 1
            print(f"FAIL: {t.__name__}")
            traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
