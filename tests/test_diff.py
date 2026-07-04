"""Tests for nmapui.diff"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from nmapui.diff import diff_scans


def make_host(host, ports):
    return {"host": host, "ports": ports, "os": "", "state": "up"}


def make_port(port, proto, state, service="", version=""):
    return {"port": port, "proto": proto, "state": state, "service": service, "version": version}


def test_no_changes():
    old = [make_host("1.2.3.4", [make_port("22", "tcp", "open", "ssh")])]
    new = [make_host("1.2.3.4", [make_port("22", "tcp", "open", "ssh")])]
    result = diff_scans(old, new)
    assert not result.has_changes
    assert result.unchanged_hosts == 1
    assert result.unchanged_ports == 1


def test_new_host_appeared():
    old = []
    new = [make_host("1.2.3.5", [make_port("80", "tcp", "open", "http")])]
    result = diff_scans(old, new)
    appeared = [h for h in result.host_changes if h.change == "appeared"]
    assert len(appeared) == 1
    assert appeared[0].host == "1.2.3.5"
    # New host's open port should also be logged
    opened = [p for p in result.port_changes if p.change == "opened"]
    assert len(opened) == 1


def test_host_disappeared():
    old = [make_host("1.2.3.4", [make_port("22", "tcp", "open")])]
    new = []
    result = diff_scans(old, new)
    disappeared = [h for h in result.host_changes if h.change == "disappeared"]
    assert len(disappeared) == 1


def test_port_opened():
    old = [make_host("1.2.3.4", [make_port("22", "tcp", "open")])]
    new = [make_host("1.2.3.4", [make_port("22", "tcp", "open"), make_port("80", "tcp", "open", "http")])]
    result = diff_scans(old, new)
    opened = [p for p in result.port_changes if p.change == "opened"]
    assert len(opened) == 1
    assert opened[0].port == "80"


def test_port_closed():
    old = [make_host("1.2.3.4", [make_port("22", "tcp", "open"), make_port("80", "tcp", "open")])]
    new = [make_host("1.2.3.4", [make_port("22", "tcp", "open")])]
    result = diff_scans(old, new)
    closed = [p for p in result.port_changes if p.change == "closed"]
    assert len(closed) == 1
    assert closed[0].port == "80"


def test_version_changed():
    old = [make_host("1.2.3.4", [make_port("22", "tcp", "open", "ssh", "OpenSSH 7.0")])]
    new = [make_host("1.2.3.4", [make_port("22", "tcp", "open", "ssh", "OpenSSH 8.2")])]
    result = diff_scans(old, new)
    changed = [p for p in result.port_changes if p.change == "version_changed"]
    assert len(changed) == 1
    assert changed[0].old_val == "OpenSSH 7.0"
    assert changed[0].new_val == "OpenSSH 8.2"


def test_state_changed():
    old = [make_host("1.2.3.4", [make_port("22", "tcp", "open")])]
    new = [make_host("1.2.3.4", [make_port("22", "tcp", "filtered")])]
    result = diff_scans(old, new)
    changed = [p for p in result.port_changes if p.change == "state_changed"]
    assert len(changed) == 1


def test_summary_text_no_changes():
    old = [make_host("1.2.3.4", [make_port("22", "tcp", "open")])]
    new = [make_host("1.2.3.4", [make_port("22", "tcp", "open")])]
    result = diff_scans(old, new)
    assert "No changes" in result.summary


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
