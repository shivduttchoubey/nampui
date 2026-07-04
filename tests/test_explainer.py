"""Tests for nmapui.explainer"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from nmapui.explainer import explain_command, explain_command_text


def test_explains_basic_flags():
    results = explain_command("nmap -sV -T4 192.168.1.1")
    flags = [r.flag for r in results]
    assert "-sV" in flags
    assert "-T4" in flags


def test_strips_leading_nmap():
    results_with = explain_command("nmap -sn 10.0.0.1")
    results_without = explain_command("-sn 10.0.0.1")
    assert len(results_with) == len(results_without)


def test_target_is_skipped():
    results = explain_command("nmap -sn scanme.nmap.org")
    flags = [r.flag for r in results]
    assert "scanme.nmap.org" not in flags


def test_combined_flag_with_value():
    results = explain_command("nmap --top-ports 100 192.168.1.1")
    combined = [r.flag for r in results if "top-ports" in r.flag]
    assert len(combined) == 1
    assert "100" in combined[0]


def test_risky_flag_has_risk_note():
    results = explain_command("nmap --script vuln 192.168.1.1")
    script_results = [r for r in results if "script" in r.flag]
    assert len(script_results) == 1
    assert script_results[0].risk_note is not None


def test_unrecognized_flag_gets_generic_note():
    results = explain_command("nmap --totally-made-up-flag 192.168.1.1")
    matches = [r for r in results if r.flag == "--totally-made-up-flag"]
    assert len(matches) == 1
    assert "Unrecognized" in matches[0].explanation


def test_explain_command_text_empty_for_no_flags():
    text = explain_command_text("nmap 192.168.1.1")
    assert "No recognized flags" in text


def test_explain_command_text_nonempty_for_flags():
    text = explain_command_text("nmap -A 192.168.1.1")
    assert len(text) > 0
    assert "-A" in text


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
