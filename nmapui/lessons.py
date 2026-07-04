"""
nmapui.lessons
~~~~~~~~~~~~~~
Static content for the "Learn" tab: a short guided curriculum that
takes someone from "what is a port scan" to "I can read these results
confidently," using Nmap's own official practice target so nobody
needs to point a real scan at something they don't own.
"""

from dataclasses import dataclass, field
from typing import List

PRACTICE_TARGET = "scanme.nmap.org"
PRACTICE_TARGET_NOTE = (
    "scanme.nmap.org is a host the Nmap project runs specifically for people "
    "to practice on. It's the only target in this app you can scan without "
    "needing your own network or explicit permission. Be reasonable with it — "
    "stick to light scans, not full port sweeps or heavy script scans."
)


@dataclass
class Lesson:
    id: str
    title: str
    summary: str
    body: str                  # markdown-ish plain text, paragraphs separated by \n\n
    try_command: str           # a real command the user can run for this lesson
    quiz_question: str = ""
    quiz_answer: str = ""


LESSONS: List[Lesson] = [
    Lesson(
        id="basics",
        title="1. What is a port scan?",
        summary="Why scan at all, and what a 'port' actually means here.",
        body=(
            "A computer doesn't have one address for the whole machine — it has "
            "thousands of numbered 'ports', each one a potential door for a specific "
            "service. Port 22 is usually SSH, port 80 is usually a website, port 443 "
            "is usually a website over HTTPS, and so on.\n\n"
            "Scanning means knocking on a list of those doors and noting which ones "
            "answer. If a door answers, the port is 'open' — something is listening "
            "there. If nothing answers and the network says so, it's 'closed'. If "
            "nothing answers at all, it's usually 'filtered' by a firewall.\n\n"
            "This matters day-to-day because: you can check what's actually exposed "
            "on your own router or home server, diagnose why a service isn't "
            "reachable, or verify a firewall rule actually took effect."
        ),
        try_command=f"nmap -F {PRACTICE_TARGET}",
        quiz_question="If a port shows 'filtered' instead of 'closed', what's the most likely cause?",
        quiz_answer="A firewall is silently dropping the packets, rather than the host actively refusing them.",
    ),
    Lesson(
        id="profiles",
        title="2. Picking the right scan for the job",
        summary="Quick discovery vs. deep inspection — they're different tools.",
        body=(
            "Not every situation needs the same scan. A few common day-to-day cases:\n\n"
            "- 'Is anything even on this IP?' → Quick Ping Sweep (-sn). No ports, just "
            "checks who's alive.\n"
            "- 'What's running on my home server?' → Common Ports (-F) or Service & "
            "Version (-sV) to see software + version info.\n"
            "- 'I changed a firewall rule, did it work?' → scan just that port, e.g. "
            "-p 8080, before and after the change.\n"
            "- 'Full audit of a box I own' → Intense Scan, but expect it to take a "
            "while and be noisy in logs.\n\n"
            "The temptation is to always reach for the biggest scan. Resist it — "
            "smaller, targeted scans are faster, less disruptive, and easier to read."
        ),
        try_command=f"nmap -sn {PRACTICE_TARGET}",
        quiz_question="You just want to know if a server is online — no port details needed. Which scan?",
        quiz_answer="A ping sweep / host discovery scan (-sn) — it skips ports entirely.",
    ),
    Lesson(
        id="reading_output",
        title="3. Reading the results",
        summary="What PORT, STATE, and SERVICE columns actually tell you.",
        body=(
            "A typical line looks like: 22/tcp open ssh OpenSSH 8.2p1\n\n"
            "- 22/tcp — the port number and protocol (TCP or UDP).\n"
            "- open — the state: open, closed, or filtered.\n"
            "- ssh — Nmap's guess at what service normally runs there, based on the "
            "port number and/or a response from the service itself.\n"
            "- OpenSSH 8.2p1 — if version detection (-sV) was used, the exact "
            "software and version, when Nmap could determine it.\n\n"
            "The version string is gold for maintenance: it tells you at a glance "
            "if something is running ancient, unpatched software, without logging "
            "into the box."
        ),
        try_command=f"nmap -sV {PRACTICE_TARGET}",
        quiz_question="In '80/tcp open http Apache 2.4.41', what is 'Apache 2.4.41' telling you?",
        quiz_answer="The specific web server software and version detected on that port.",
    ),
    Lesson(
        id="safety",
        title="4. Scanning responsibly",
        summary="What you can scan, what you shouldn't, and why it matters.",
        body=(
            "Only scan systems you own or have clear permission to test. Scanning "
            "other people's infrastructure without permission can be illegal "
            "depending on your country, even if you don't find or use anything.\n\n"
            "Heavier scans (-A, --script vuln, full port sweeps) are noisier and "
            "more likely to trip alerts, get your IP rate-limited, or in shared "
            "environments, draw the attention of whoever runs the network.\n\n"
            "A sane default for your own network: start with a light scan "
            "(Common Ports or Service Detection). Reach for Intense or vuln "
            "scripts only when you specifically need that depth, and only "
            "against something you control."
        ),
        try_command=f"nmap -sn 192.168.1.0/24",
        quiz_question="Why might --script vuln be a bad first scan to run on someone else's server?",
        quiz_answer="It actively probes for exploitable weaknesses, which is intrusive and may be considered an attack.",
    ),
]


def get_lesson(lesson_id: str) -> Lesson:
    for lesson in LESSONS:
        if lesson.id == lesson_id:
            return lesson
    raise KeyError(f"No lesson with id {lesson_id!r}")
