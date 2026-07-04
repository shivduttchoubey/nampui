# Contributing to nmapui

Thanks for considering a contribution. This project intentionally stays
dependency-light (stdlib + tkinter only) so it's easy to install and easy
to audit — please keep that in mind for any PR that adds a new import.

## Setup

```bash
git clone https://github.com/yourname/nmapui.git
cd nmapui
pip install -e ".[dev]"
```

You'll also need the `nmap` binary on your PATH to actually run scans
(not required to run the test suite, since tests only exercise the
pure-Python parsing/storage logic).

## Running tests

```bash
pytest
# or, without pytest installed:
python tests/test_vuln_parser.py
python tests/test_diff.py
python tests/test_explainer.py
python tests/test_storage.py
```

The test suite deliberately avoids importing the GUI module
(`nmapui.gui`) directly so it can run in headless CI environments
without tkinter. If you add logic that belongs in `gui.py`, consider
whether it can be factored into a plain module (like `diff.py` or
`vuln_parser.py`) and tested separately instead.

## Project structure

```
nmapui/
├── gui.py            # Tkinter application — UI only, minimal logic
├── vuln_parser.py     # NSE output parsing + severity classification
├── diff.py           # Scan comparison engine
├── explainer.py       # Flag-by-flag command explanations
├── lessons.py         # Static content for the Learn tab
└── storage.py         # Persistent settings/favorites/history (~/.nmapui/)
```

When adding a feature, prefer putting logic in a dedicated module with
its own tests, and keeping `gui.py` as a thin layer that calls into it.

## Style

- No new third-party dependencies for the core package without discussion —
  this is what keeps `pip install nmapui` fast and the install footprint small.
- Functions in logic modules (`diff.py`, `vuln_parser.py`, `explainer.py`,
  `storage.py`) should be pure where possible and not import `tkinter`.
- Match existing naming/formatting conventions in the file you're editing.

## Reporting issues

Please include:
- Your OS and Python version
- The exact nmap command that triggered the issue (if relevant)
- Whatever error/traceback you saw

## Adding a new scan profile or cheatsheet entry

These live as simple data structures in `gui.py` (`SCAN_PROFILES`,
`CHEATSHEET`) — no code changes needed beyond adding an entry.

## Adding a new lesson

Add a `Lesson(...)` entry to `LESSONS` in `lessons.py`. Keep the
`try_command` field targeting `scanme.nmap.org` (the official Nmap
practice host) unless the lesson is specifically about scanning a
private/local network the user already owns.
