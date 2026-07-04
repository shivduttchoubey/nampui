# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [3.0.0] — Unreleased

### Added
- **Persistent storage** (`nmapui/storage.py`) — settings, favorite targets, and
  scan history now survive restarts, saved as JSON under `~/.nmapui/`.
- **Favorite targets** — name and save targets (e.g. "Home Router") from the
  Scanner tab, recall them from a dropdown instead of retyping IPs.
- **Command Explainer tab** — paste any nmap command and get a flag-by-flag,
  plain-English breakdown, including risk notes for noisy/intrusive flags.
- **Learn tab** — a short guided curriculum (what is a port scan, choosing a
  scan profile, reading results, scanning responsibly) with a built-in "try it"
  action that pre-fills the safe practice target `scanme.nmap.org`.
- **CLI flags**: `nmapui --version`, `nmapui --reset-config`, `nmapui --config-dir`.
- Unit test suite (`tests/`) covering the vuln parser, diff engine, command
  explainer, and storage layer — 33 tests, no GUI dependency required to run them.
- `LICENSE` (MIT), `CONTRIBUTING.md`, and this changelog.
- GitHub Actions CI workflow running tests on Python 3.9–3.12.

### Changed
- `nmapui` package now lazily imports the Tkinter GUI (`NmapX`) so the
  logic modules (`storage`, `diff`, `vuln_parser`, `explainer`) can be
  imported and tested in headless environments without tkinter installed.
- History entries are now split into in-memory (full detail, session-only)
  and persisted (lightweight metadata) representations to keep
  `~/.nmapui/history.json` small.

## [2.0.0]

### Added
- Vulnerability tab with NSE script parsing, CVE extraction, and
  CVSS-based severity classification (CRITICAL/HIGH/MEDIUM/LOW/INFO).
- Scan Diff tab — compare two scans, see hosts/ports that appeared,
  disappeared, opened, closed, or changed version.
- Export to CSV/JSON for ports and vulnerability findings.

## [1.0.0]

### Added
- Initial release: scan profile picker, live command preview, color-coded
  port table, raw output view, in-session scan history, searchable
  nmap flag cheatsheet.
