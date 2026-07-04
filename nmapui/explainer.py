"""
nmapui.explainer
~~~~~~~~~~~~~~~~
Takes any nmap command string and breaks it down flag-by-flag into
plain-English explanations. This is the core of the "learning mode" —
paste a command you found online, and understand exactly what it does
before you run it.
"""

import re
import shlex
from dataclasses import dataclass
from typing import List, Optional

@dataclass
class FlagExplanation:
    flag: str
    explanation: str
    category: str       # "scan_type" | "timing" | "ports" | "detection" | "output" | "scripting" | "other"
    risk_note: Optional[str] = None


# Order matters for multi-character flags (longest/most specific first)
_FLAG_DB = [
    # Scan types
    (r"^-sS$", "TCP SYN scan (\"stealth\" scan) — sends a SYN packet without completing the handshake. Fast and relatively quiet.", "scan_type", "Requires root/admin privileges on most systems."),
    (r"^-sT$", "TCP connect scan — completes a full TCP handshake on each port. Doesn't need special privileges but is more visible in logs.", "scan_type", None),
    (r"^-sU$", "UDP scan — checks UDP ports (DNS, SNMP, DHCP, etc). Much slower than TCP scans because UDP doesn't reply when a port is open.", "scan_type", "Can take a very long time on a /24 network."),
    (r"^-sn$", "Ping scan (host discovery only) — finds which hosts are up, without scanning any ports at all.", "scan_type", None),
    (r"^-sA$", "ACK scan — used to map firewall rule sets rather than find open ports.", "scan_type", None),
    (r"^-sV$", "Service/version detection — probes open ports to identify what software and version is running there (e.g. \"Apache 2.4.41\").", "detection", None),
    (r"^-sC$", "Default script scan — runs Nmap's built-in default-safe NSE scripts.", "scripting", None),
    (r"^-O$",  "OS detection — fingerprints the target to guess its operating system based on how it responds to network probes.", "detection", "Educated guess, not always accurate."),
    (r"^-A$",  "Aggressive scan — shorthand for -O -sV -sC --traceroute combined. Gathers a lot of information in one pass.", "scan_type", "Much noisier and slower than a basic scan."),

    # Timing
    (r"^-T0$", "Paranoid timing — extremely slow, sends one probe every 5 minutes. Used to avoid intrusion detection systems.", "timing", None),
    (r"^-T1$", "Sneaky timing — very slow, designed to evade detection.", "timing", None),
    (r"^-T2$", "Polite timing — slows down to use less bandwidth and target resources.", "timing", None),
    (r"^-T3$", "Normal timing — the default speed, balances speed and reliability.", "timing", None),
    (r"^-T4$", "Aggressive timing — faster scan, assumes a reasonably fast and reliable network.", "timing", "May be inaccurate on slow/unstable networks."),
    (r"^-T5$", "Insane timing — fastest possible, sacrifices accuracy for speed.", "timing", "High chance of missing open ports on slower hosts."),

    # Ports
    (r"^-p-$", "Scan all 65535 TCP ports. Thorough but slow.", "ports", "Can take a long time per host."),
    (r"^-p\d", "Scan specific port(s) or port range.", "ports", None),
    (r"^--top-ports\s*\d+$", "Scan only the N most commonly used ports (based on Nmap's frequency data), instead of all 65535.", "ports", None),
    (r"^-F$",  "Fast mode — scans fewer ports than default (a smaller \"top ports\" list).", "ports", None),
    (r"^--open$", "Only show ports found to be open (hide closed/filtered ports from output).", "output", None),

    # Output
    (r"^-v$",  "Verbose output — shows more detail as the scan runs.", "output", None),
    (r"^-vv$", "Very verbose — even more detail than -v.", "output", None),
    (r"^-oN\s*\S+", "Save results in Nmap's normal (human-readable) format to a file.", "output", None),
    (r"^-oX\s*\S+", "Save results in XML format to a file — useful for feeding into other tools.", "output", None),
    (r"^-oG\s*\S+", "Save results in \"grepable\" format — one line per host, easy to parse with grep/awk.", "output", None),
    (r"^-oA\s*\S+", "Save results in all formats (normal, XML, and grepable) at once.", "output", None),
    (r"^--reason$", "Show why Nmap decided each port is open/closed/filtered.", "output", None),

    # Scripting / NSE
    (r"^--script[= ]vuln", "Run NSE scripts in the \"vuln\" category — checks for known vulnerabilities.", "scripting", "Can be intrusive; some vuln scripts perform active exploitation checks."),
    (r"^--script[= ]safe", "Run NSE scripts in the \"safe\" category — informational checks that shouldn't disrupt the target.", "scripting", None),
    (r"^--script[= ]\S+", "Run one or more named NSE (Nmap Scripting Engine) scripts.", "scripting", "Effect depends entirely on which script(s) are named."),

    # Host discovery / misc
    (r"^-Pn$", "Skip host discovery — treat every target as online and scan it directly, even if it doesn't respond to ping.", "other", "Useful for hosts that block ICMP, but can make scans slower against hosts that are actually down."),
    (r"^-n$",  "Disable DNS resolution — speeds things up by not looking up hostnames.", "other", None),
    (r"^-R$",  "Always resolve DNS names, even for offline hosts.", "other", None),
    (r"^--traceroute$", "Trace the network path (hops) to each target.", "other", None),
    (r"^-6$",  "Scan using IPv6 instead of IPv4.", "other", None),
    (r"^-e\s*\S+", "Use a specific network interface for the scan.", "other", None),
    (r"^-iL\s*\S+", "Read target list from a file instead of the command line.", "other", None),
    (r"^--script-args[= ]\S+", "Pass arguments to NSE scripts.", "scripting", None),
    (r"^-D\s*\S+", "Decoy scan — make it look like the scan is coming from multiple source IPs.", "other", "Can be considered evasive/aggressive behavior."),
    (r"^-f$",  "Fragment packets — splits probes into smaller pieces, sometimes used to slip past simple packet filters.", "other", "May be flagged as evasive by intrusion detection systems."),
]


def explain_command(cmd: str) -> List[FlagExplanation]:
    """
    Parse an nmap command string and return a list of FlagExplanation
    objects, one per recognized flag/token. Unrecognized tokens that
    look like flags get a generic note; the target itself is skipped.
    """
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()

    if tokens and tokens[0].lower() == "nmap":
        tokens = tokens[1:]

    results: List[FlagExplanation] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]

        combined = tok
        consumed_next = False
        if tok in ("-p", "--top-ports", "-oN", "-oX", "-oG", "-oA",
                    "--script", "--script-args", "-e", "-iL", "-D") and i + 1 < len(tokens):
            combined = f"{tok} {tokens[i+1]}"
            consumed_next = True

        matched = False
        for pattern, explanation, category, risk in _FLAG_DB:
            if re.match(pattern, combined) or re.match(pattern, tok):
                results.append(FlagExplanation(
                    flag=combined if consumed_next else tok,
                    explanation=explanation,
                    category=category,
                    risk_note=risk,
                ))
                matched = True
                break

        if not matched and tok.startswith("-"):
            results.append(FlagExplanation(
                flag=tok,
                explanation="Unrecognized flag — check `man nmap` or the cheatsheet for details.",
                category="other",
                risk_note=None,
            ))

        i += 2 if consumed_next else 1

    return results


def explain_command_text(cmd: str) -> str:
    """Convenience: return a human-readable multi-line explanation string."""
    explanations = explain_command(cmd)
    if not explanations:
        return "No recognized flags found — this looks like a plain scan with no special options."
    lines = []
    for e in explanations:
        line = f"{e.flag}\n  -> {e.explanation}"
        if e.risk_note:
            line += f"\n  ! {e.risk_note}"
        lines.append(line)
    return "\n\n".join(lines)
