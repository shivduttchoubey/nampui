"""
nmapui.vuln_parser
~~~~~~~~~~~~~~~~~
Parse NSE vulnerability script output from raw nmap text.
Classifies findings by severity and extracts CVEs, CVSS scores, and descriptions.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional

# ── Severity keyword heuristics ──────────────────────────────────────────────
_CRITICAL_PATTERNS = [
    r"cvss.*\b(9\.[0-9]|10\.0)\b",
    r"\bcritical\b",
    r"remote code execution",
    r"\brce\b",
    r"arbitrary code",
    r"unauthenticated.*exec",
]
_HIGH_PATTERNS = [
    r"cvss.*\b[78]\.[0-9]\b",
    r"\bhigh\b",
    r"privilege escalation",
    r"sql injection",
    r"authentication bypass",
    r"command injection",
    r"buffer overflow",
]
_MEDIUM_PATTERNS = [
    r"cvss.*\b[456]\.[0-9]\b",
    r"\bmedium\b",
    r"cross.site",
    r"\bxss\b",
    r"\bcsrf\b",
    r"information disclosure",
    r"denial.of.service",
    r"\bdos\b",
]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLOR = {
    "CRITICAL": "#ff3b3b",
    "HIGH":     "#f97316",
    "MEDIUM":   "#eab308",
    "LOW":      "#22c55e",
    "INFO":     "#64748b",
}
SEVERITY_BG = {
    "CRITICAL": "#3d0000",
    "HIGH":     "#2d1500",
    "MEDIUM":   "#2d2500",
    "LOW":      "#002d10",
    "INFO":     "#1e2435",
}


@dataclass
class VulnFinding:
    host: str
    port: str
    script: str
    title: str
    severity: str
    cves: List[str] = field(default_factory=list)
    cvss: Optional[str] = None
    description: str = ""
    raw: str = ""


def _classify_severity(text: str) -> str:
    lower = text.lower()
    for p in _CRITICAL_PATTERNS:
        if re.search(p, lower):
            return "CRITICAL"
    for p in _HIGH_PATTERNS:
        if re.search(p, lower):
            return "HIGH"
    for p in _MEDIUM_PATTERNS:
        if re.search(p, lower):
            return "MEDIUM"
    if any(w in lower for w in ["vulnerab", "exploit", "cve-", "bypass", "flaw"]):
        return "LOW"
    return "INFO"


def _extract_cves(text: str) -> List[str]:
    return list(set(re.findall(r"CVE-\d{4}-\d+", text, re.IGNORECASE)))


def _extract_cvss(text: str) -> Optional[str]:
    m = re.search(r"(?:cvss|score)[:\s]+([0-9]+\.[0-9])", text, re.IGNORECASE)
    return m.group(1) if m else None


def parse_vulns(nmap_text: str) -> List[VulnFinding]:
    """Extract VulnFinding objects from raw nmap output."""
    findings: List[VulnFinding] = []

    # Split by host blocks
    host_blocks = re.split(r"(?=Nmap scan report for )", nmap_text)

    for block in host_blocks:
        host_m = re.match(r"Nmap scan report for (.+)", block)
        if not host_m:
            continue
        host = host_m.group(1).strip()

        # Find current port context lines like "80/tcp   open  http"
        # Then script output indented below them
        current_port = "unknown"
        lines = block.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            # Port line
            pm = re.match(r"(\d+/(?:tcp|udp))\s+\S+\s+\S+", line)
            if pm:
                current_port = pm.group(1)
                i += 1
                continue

            # Script output starts with |
            if line.strip().startswith("|"):
                # Collect the full script block
                script_lines = []
                while i < len(lines) and (lines[i].strip().startswith("|") or
                                           lines[i].strip().startswith("_")):
                    script_lines.append(lines[i])
                    i += 1
                raw = "\n".join(script_lines)

                # Extract script name from first line: | <script-name>:
                name_m = re.match(r"\|[\s_]*([a-z0-9_\-]+):", script_lines[0].strip())
                script_name = name_m.group(1) if name_m else "unknown-script"

                # Only process vuln-category scripts
                if any(kw in script_name for kw in
                       ["vuln", "exploit", "cve", "ms", "smb", "ssl", "ssh",
                        "ftp", "http", "shellshock", "heartbleed", "eternalblue"]):
                    title_line = script_lines[0].lstrip("| _").strip()
                    title_line = re.sub(r"^[a-z0-9_\-]+:\s*", "", title_line)
                    if not title_line:
                        title_line = script_name.replace("-", " ").title()

                    severity = _classify_severity(raw)
                    cves = _extract_cves(raw)
                    cvss = _extract_cvss(raw)
                    desc_lines = [l.lstrip("| ").strip() for l in script_lines[1:6]]
                    description = " ".join(l for l in desc_lines if l)

                    findings.append(VulnFinding(
                        host=host,
                        port=current_port,
                        script=script_name,
                        title=title_line or script_name,
                        severity=severity,
                        cves=cves,
                        cvss=cvss,
                        description=description,
                        raw=raw,
                    ))
                continue
            i += 1

    # Sort by severity
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return findings
