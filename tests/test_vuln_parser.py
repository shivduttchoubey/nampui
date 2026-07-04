"""Tests for nmapui.vuln_parser"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from nmapui.vuln_parser import parse_vulns, _classify_severity, _extract_cves, _extract_cvss


SAMPLE_OUTPUT = """
Nmap scan report for 192.168.1.10
Host is up (0.0010s latency).
PORT     STATE SERVICE
80/tcp   open  http
| http-vuln-cve2021-1234: VULNERABLE:
|   Apache mod_cgi Remote Code Execution
|     State: VULNERABLE
|     IDs:  CVE-2021-1234
|     Risk factor: High  CVSS: 9.8
|_    This is a critical remote code execution vulnerability.
443/tcp  open  https
| ssl-cert: Subject: commonName=example.com
|_SHA-1: aabbccdd

Nmap scan report for 192.168.1.11
Host is up.
PORT   STATE SERVICE
22/tcp open  ssh
"""


def test_classify_severity_critical():
    assert _classify_severity("CVSS: 9.8 remote code execution") == "CRITICAL"


def test_classify_severity_high():
    assert _classify_severity("sql injection found") == "HIGH"


def test_classify_severity_medium():
    assert _classify_severity("cross-site scripting possible") == "MEDIUM"


def test_classify_severity_info_fallback():
    assert _classify_severity("just some informational text") == "INFO"


def test_extract_cves():
    cves = _extract_cves("Known issues: CVE-2021-1234 and cve-2020-9999")
    assert "CVE-2021-1234" in cves
    assert len(cves) == 2


def test_extract_cvss():
    assert _extract_cvss("Risk factor: High  CVSS: 9.8") == "9.8"


def test_parse_vulns_finds_finding():
    findings = parse_vulns(SAMPLE_OUTPUT)
    assert len(findings) >= 1
    f = findings[0]
    assert f.host == "192.168.1.10"
    assert f.port == "80/tcp"
    assert "CVE-2021-1234" in f.cves


def test_parse_vulns_severity_sorted():
    findings = parse_vulns(SAMPLE_OUTPUT)
    # CRITICAL findings (if any) should come before lower severities
    severities = [f.severity for f in findings]
    from nmapui.vuln_parser import SEVERITY_ORDER
    ranks = [SEVERITY_ORDER.get(s, 99) for s in severities]
    assert ranks == sorted(ranks)


def test_parse_vulns_no_script_output():
    text = "Nmap scan report for 1.2.3.4\nPORT   STATE SERVICE\n80/tcp open http\n"
    findings = parse_vulns(text)
    assert findings == []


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
