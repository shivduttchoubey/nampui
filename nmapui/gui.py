"""
nmapui — Modern Nmap GUI
Run: python -m nmapui   OR   nmapui   (after pip install)
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog, simpledialog
import subprocess, threading, json, csv, re, datetime
from typing import List

from .vuln_parser import parse_vulns, SEVERITY_COLOR, SEVERITY_BG, SEVERITY_ORDER, VulnFinding
from .diff import diff_scans, DiffResult
from . import storage
from .explainer import explain_command, explain_command_text
from .lessons import LESSONS, PRACTICE_TARGET, PRACTICE_TARGET_NOTE

C = {
    "bg":"#0f1117","sidebar":"#161b27","card":"#1e2435","card2":"#252d42",
    "accent":"#00d4ff","accent2":"#7c3aed","green":"#22c55e","red":"#ef4444",
    "orange":"#f97316","yellow":"#eab308","text":"#e2e8f0","muted":"#64748b","border":"#2d3748",
}

SCAN_PROFILES = [
    {"name":"Quick Ping Sweep","desc":"Discover live hosts — no ports","cmd":"-sn","icon":"⚡","risk":"low"},
    {"name":"Common Ports","desc":"Top 1000 ports, fast timing","cmd":"-T4 -F","icon":"🔍","risk":"low"},
    {"name":"Full Port Scan","desc":"All 65535 ports","cmd":"-T4 -p-","icon":"🌐","risk":"medium"},
    {"name":"Service & Version","desc":"Detect service versions","cmd":"-sV -T4","icon":"🏷️","risk":"medium"},
    {"name":"OS Detection","desc":"Guess the target OS","cmd":"-O -T4","icon":"💻","risk":"medium"},
    {"name":"Intense (All)","desc":"OS + versions + scripts + traceroute","cmd":"-T4 -A -v","icon":"🔬","risk":"high"},
    {"name":"Stealth SYN","desc":"Half-open scan, less logged","cmd":"-sS -T2","icon":"🥷","risk":"medium"},
    {"name":"UDP Scan","desc":"Common UDP services (DNS, SNMP)","cmd":"-sU --top-ports 100","icon":"📡","risk":"medium"},
    {"name":"Vuln Scripts","desc":"NSE vulnerability category scripts","cmd":"-sV --script vuln","icon":"⚠️","risk":"high"},
    {"name":"Custom","desc":"Build your own command","cmd":"","icon":"⚙️","risk":"custom"},
]
TIMING = [
    ("T0 – Paranoid","-T0"),("T1 – Sneaky","-T1"),("T2 – Polite","-T2"),
    ("T3 – Normal","-T3"),("T4 – Aggressive","-T4"),("T5 – Insane","-T5"),
]
PORT_OPTIONS = [
    ("Top 100","--top-ports 100"),("Top 1000","--top-ports 1000"),
    ("All Ports","-p-"),("Custom","custom"),
]
CHEATSHEET = [
    ("-sS","TCP SYN stealth scan"),("-sT","TCP connect scan"),("-sU","UDP scan"),
    ("-sn","Ping sweep (no ports)"),("-sV","Service/version detection"),("-O","OS detection"),
    ("-A","Aggressive: OS+version+scripts+traceroute"),("-T0 to -T5","Timing (T0=slowest)"),
    ("-p 22,80,443","Specific ports"),("-p-","All 65535 ports"),
    ("--top-ports N","Top N most common ports"),("--script vuln","Vulnerability scripts"),
    ("--script safe","Safe discovery scripts"),("-oN file.txt","Save normal output"),
    ("-oX file.xml","Save XML output"),("-v / -vv","Verbose / very verbose"),
    ("192.168.1.0/24","Scan entire /24 subnet"),("192.168.1.1-50","Scan IP range"),
    ("--open","Show only open ports"),("--reason","Show reason for port state"),
    ("-Pn","Skip host discovery"),("-n","No DNS resolution"),
    ("--traceroute","Trace path to host"),("-6","Enable IPv6 scanning"),
]
CHANGE_COLOR = {
    "opened":C["green"],"closed":C["red"],"disappeared":C["red"],
    "appeared":C["green"],"version_changed":C["yellow"],"state_changed":C["orange"],
}
CHANGE_ICON = {
    "opened":"+ opened","closed":"- closed","disappeared":"x gone",
    "appeared":"+ new host","version_changed":"~ version","state_changed":"~ state",
}


def parse_nmap_output(text):
    hosts, current = [], None
    for line in text.splitlines():
        m = re.match(r"Nmap scan report for (.+)", line)
        if m:
            current = {"host":m.group(1).strip(),"ports":[],"os":"","state":"up"}
            hosts.append(current); continue
        if not current: continue
        pm = re.match(r"(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)", line)
        if pm:
            current["ports"].append({"port":pm.group(1),"proto":pm.group(2),"state":pm.group(3),
                                      "service":pm.group(4),"version":pm.group(5).strip()})
        om = re.search(r"OS details?: (.+)", line)
        if om: current["os"] = om.group(1).strip()
        if "Host seems down" in line: current["state"] = "down"
    return hosts


def _scrolled_tree(parent, cols, headings, widths, height=14):
    f = tk.Frame(parent, bg=C["bg"])
    f.pack(fill="both", expand=True, padx=12, pady=6)
    tree = ttk.Treeview(f, columns=cols, show="headings", height=height)
    for c, h, w in zip(cols, headings, widths):
        tree.heading(c, text=h); tree.column(c, width=w, anchor="w")
    sbv = ttk.Scrollbar(f, orient="vertical", command=tree.yview)
    sbh = ttk.Scrollbar(f, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=sbv.set, xscrollcommand=sbh.set)
    sbh.pack(side="bottom", fill="x")
    tree.pack(side="left", fill="both", expand=True)
    sbv.pack(side="right", fill="y")
    return tree


class NmapX(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("nmapui  -  Network Scanner v2")
        self.geometry("1380x860"); self.minsize(1000, 640)
        self.configure(bg=C["bg"])
        self._scan_proc = None
        self._scan_output: List[str] = []
        self._vuln_findings: List[VulnFinding] = []

        # Persisted state (loaded from ~/.nmapui/*.json)
        self._settings = storage.load_settings()
        self._favorites = storage.load_favorites()
        self._history = self._hydrate_history(storage.load_history())

        self._sel_profile  = tk.IntVar(value=self._settings.get("last_profile_index", 1))
        self._timing_var   = tk.StringVar(value=self._settings.get("last_timing", "T4 – Aggressive"))
        self._port_var     = tk.StringVar(value=self._settings.get("last_ports", "Top 1000"))
        self._os_detect    = tk.BooleanVar(value=self._settings.get("os_detection", False))
        self._svc_detect   = tk.BooleanVar(value=self._settings.get("service_detection", True))
        self._verbose      = tk.BooleanVar(value=self._settings.get("verbose", True))
        self._target_var   = tk.StringVar()
        self._cmd_preview  = tk.StringVar()
        self._cs_search    = tk.StringVar()
        self._diff_a_var   = tk.StringVar(value="")
        self._diff_b_var   = tk.StringVar(value="")
        self._fav_name_var = tk.StringVar()
        self._explain_input = tk.StringVar()
        self._current_lesson_idx = 0

        self._setup_styles()
        self._build_ui()
        self._update_cmd_preview()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _hydrate_history(self, slim_history):
        """Loaded history from disk has no in-memory hosts_data/raw — pad those
        keys so the rest of the UI code (which expects the full shape) doesn't
        need separate branches for persisted vs. session-only entries."""
        out = []
        for h in slim_history:
            entry = dict(h)
            entry.setdefault("hosts_data", [])
            entry.setdefault("vuln_findings", [])
            entry.setdefault("raw", [])
            out.append(entry)
        return out

    def _on_close(self):
        self._settings.update({
            "last_profile_index": self._sel_profile.get(),
            "last_timing": self._timing_var.get(),
            "last_ports": self._port_var.get(),
            "service_detection": self._svc_detect.get(),
            "os_detection": self._os_detect.get(),
            "verbose": self._verbose.get(),
        })
        storage.save_settings(self._settings)
        self.destroy()

    def _setup_styles(self):
        s = ttk.Style(self); s.theme_use("clam")
        s.configure("TFrame", background=C["bg"])
        s.configure("TLabel", background=C["bg"], foreground=C["text"], font=("Consolas",10))
        s.configure("TCheckbutton", background=C["sidebar"], foreground=C["text"], font=("Consolas",10))
        s.map("TCheckbutton", background=[("active",C["sidebar"])])
        s.configure("Treeview", background=C["card"], fieldbackground=C["card"],
                    foreground=C["text"], rowheight=26, font=("Consolas",9))
        s.configure("Treeview.Heading", background=C["card2"], foreground=C["accent"],
                    font=("Consolas",9,"bold"), relief="flat")
        s.map("Treeview", background=[("selected",C["accent2"])], foreground=[("selected","#fff")])
        s.configure("TScrollbar", background=C["card2"], troughcolor=C["bg"], borderwidth=0)
        s.configure("TCombobox", fieldbackground=C["card2"], background=C["card2"],
                    foreground=C["text"], selectbackground=C["accent2"], font=("Consolas",10))
        s.configure("TProgressbar", troughcolor=C["card"], background=C["accent"], borderwidth=0, thickness=5)
        s.configure("TNotebook", background=C["bg"], borderwidth=0)
        s.configure("TNotebook.Tab", background=C["card"], foreground=C["muted"],
                    font=("Consolas",10), padding=(14,7))
        s.map("TNotebook.Tab", background=[("selected",C["card2"])], foreground=[("selected",C["accent"])])

    def _build_ui(self):
        hdr = tk.Frame(self, bg=C["sidebar"], height=52); hdr.pack(fill="x"); hdr.pack_propagate(False)
        tk.Label(hdr, text="nmapui", bg=C["sidebar"], fg=C["accent"],
                 font=("Consolas",16,"bold")).pack(side="left", padx=18, pady=10)
        tk.Label(hdr, text="v2 - Modern Network Scanner", bg=C["sidebar"],
                 fg=C["muted"], font=("Consolas",9)).pack(side="left", pady=10)
        nav = tk.Frame(hdr, bg=C["sidebar"]); nav.pack(side="right", padx=12)
        self._nav_btns = {}
        for lbl, tab in [("Scanner","scanner"), ("Vulns","vulns"), ("Diff","diff"),
                          ("Learn","learn"), ("Explain","explain"),
                          ("History","history"), ("Cheatsheet","cheatsheet")]:
            b = tk.Button(nav, text=lbl, bg=C["sidebar"], fg=C["muted"],
                          font=("Consolas",9), bd=0, cursor="hand2",
                          activebackground=C["card"], activeforeground=C["accent"],
                          command=lambda t=tab: self._switch_tab(t))
            b.pack(side="left", padx=8, pady=10)
            self._nav_btns[tab] = b

        self._content = tk.Frame(self, bg=C["bg"]); self._content.pack(fill="both", expand=True)
        self._pages = {
            "scanner":    self._build_scanner(self._content),
            "vulns":      self._build_vulns(self._content),
            "diff":       self._build_diff(self._content),
            "learn":      self._build_learn(self._content),
            "explain":    self._build_explain(self._content),
            "history":    self._build_history(self._content),
            "cheatsheet": self._build_cheatsheet(self._content),
        }
        self._switch_tab("scanner")

    def _switch_tab(self, tab):
        for p in self._pages.values(): p.pack_forget()
        self._pages[tab].pack(fill="both", expand=True)
        for t, b in self._nav_btns.items():
            b.configure(fg=C["accent"] if t==tab else C["muted"])

    # ── SCANNER ───────────────────────────────────────────────────────────────
    def _build_scanner(self, parent):
        page = tk.Frame(parent, bg=C["bg"])
        left = tk.Frame(page, bg=C["sidebar"], width=340); left.pack(side="left", fill="y"); left.pack_propagate(False)
        self._build_target_bar(left)
        self._build_profiles(left)
        self._build_options(left)
        self._build_cmd_widget(left)
        self._build_scan_btns(left)
        right = tk.Frame(page, bg=C["bg"]); right.pack(side="left", fill="both", expand=True)
        self._build_results(right)
        return page

    def _build_target_bar(self, p):
        f = tk.Frame(p, bg=C["sidebar"], pady=12, padx=14); f.pack(fill="x")
        tk.Label(f, text="TARGET", bg=C["sidebar"], fg=C["muted"],
                 font=("Consolas",8,"bold")).pack(anchor="w")
        e = tk.Entry(f, textvariable=self._target_var, bg=C["card2"], fg=C["text"],
                     insertbackground=C["accent"], font=("Consolas",11), bd=0,
                     highlightthickness=1, highlightbackground=C["border"], highlightcolor=C["accent"])
        e.pack(fill="x", pady=(4,0), ipady=7)
        tk.Label(f, text="IP  hostname  192.168.1.0/24  or  1.1.1.1-50",
                 bg=C["sidebar"], fg=C["muted"], font=("Consolas",8)).pack(anchor="w", pady=(2,0))
        e.bind("<Return>", lambda _: self._start_scan())

        # Favorites row — saved targets persist across restarts (~/.nmapui/favorites.json)
        fav_row = tk.Frame(f, bg=C["sidebar"]); fav_row.pack(fill="x", pady=(8,0))
        tk.Label(fav_row, text="Favorites:", bg=C["sidebar"], fg=C["muted"],
                 font=("Consolas",8,"bold")).pack(side="left")
        self._fav_combo = ttk.Combobox(fav_row, state="readonly", width=16, font=("Consolas",8))
        self._fav_combo.pack(side="left", padx=(4,4))
        self._fav_combo.bind("<<ComboboxSelected>>", self._use_favorite)
        tk.Button(fav_row, text="+", bg=C["card2"], fg=C["accent"], font=("Consolas",9,"bold"),
                  bd=0, width=2, cursor="hand2", command=self._save_favorite).pack(side="left")
        self._refresh_favorites_combo()

    def _refresh_favorites_combo(self):
        labels = [f"{f['name']} ({f['target']})" for f in self._favorites]
        self._fav_combo.configure(values=labels)

    def _use_favorite(self, event=None):
        idx = self._fav_combo.current()
        if idx >= 0 and idx < len(self._favorites):
            self._target_var.set(self._favorites[idx]["target"])
            self._update_cmd_preview()

    def _save_favorite(self):
        target = self._target_var.get().strip()
        if not target:
            messagebox.showinfo("Save Favorite", "Type a target first.")
            return
        name = simpledialog.askstring("Save Favorite", "Name for this target (e.g. 'Home Router'):")
        if not name:
            return
        self._favorites = storage.add_favorite(name.strip(), target)
        self._refresh_favorites_combo()
        self._flash(f"Saved '{name}'")


        tk.Label(parent, text="SCAN PROFILE", bg=C["sidebar"], fg=C["muted"],
                 font=("Consolas",8,"bold")).pack(anchor="w", padx=14, pady=(8,2))
        wrap = tk.Frame(parent, bg=C["sidebar"]); wrap.pack(fill="x", padx=14)
        canvas = tk.Canvas(wrap, bg=C["sidebar"], highlightthickness=0, height=210)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=sb.set)
        inner = tk.Frame(canvas, bg=C["sidebar"])
        canvas.create_window((0,0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.pack(side="left", fill="both", expand=True); sb.pack(side="right", fill="y")
        RCOL = {"low":C["green"],"medium":C["yellow"],"high":C["red"],"custom":C["accent"]}
        self._profile_rows = []
        for i, p in enumerate(SCAN_PROFILES):
            row = tk.Frame(inner, bg=C["sidebar"], cursor="hand2"); row.pack(fill="x", pady=1)
            self._profile_rows.append(row)
            def click(_, idx=i, r=row):
                self._sel_profile.set(idx); self._highlight_profile(r); self._update_cmd_preview()
            col = RCOL.get(p["risk"], C["muted"])
            tk.Label(row, text=p["icon"], bg=C["sidebar"], fg=col, font=("Consolas",11), width=2).pack(side="left", padx=(4,2))
            tf = tk.Frame(row, bg=C["sidebar"]); tf.pack(side="left", fill="x", expand=True)
            tk.Label(tf, text=p["name"], bg=C["sidebar"], fg=C["text"], font=("Consolas",9,"bold"), anchor="w").pack(fill="x")
            tk.Label(tf, text=p["desc"], bg=C["sidebar"], fg=C["muted"], font=("Consolas",8), anchor="w").pack(fill="x")
            for w in [row, tf] + list(tf.winfo_children()):
                w.bind("<Button-1>", click)
        self._highlight_profile(self._profile_rows[1]); self._sel_profile.set(1)

    def _highlight_profile(self, target_row):
        for row in self._profile_rows:
            bg = C["card"] if row is target_row else C["sidebar"]
            row.configure(bg=bg)
            for w in row.winfo_children():
                w.configure(bg=bg)
                if isinstance(w, tk.Frame):
                    for ww in w.winfo_children(): ww.configure(bg=bg)

    def _build_options(self, parent):
        tk.Frame(parent, bg=C["border"], height=1).pack(fill="x", padx=14, pady=6)
        f = tk.Frame(parent, bg=C["sidebar"], padx=14); f.pack(fill="x")
        tk.Label(f, text="OPTIONS", bg=C["sidebar"], fg=C["muted"], font=("Consolas",8,"bold")).pack(anchor="w", pady=(0,4))
        for var, lbl, vals, default in [
            (self._timing_var, "Timing", [t[0] for t in TIMING], "T4 – Aggressive"),
            (self._port_var,   "Ports",  [p[0] for p in PORT_OPTIONS], "Top 1000"),
        ]:
            rf = tk.Frame(f, bg=C["sidebar"]); rf.pack(fill="x", pady=2)
            tk.Label(rf, text=f"{lbl}:", bg=C["sidebar"], fg=C["text"], font=("Consolas",9), width=9, anchor="w").pack(side="left")
            cb = ttk.Combobox(rf, textvariable=var, state="readonly", values=vals, width=20, font=("Consolas",9))
            cb.set(default); cb.pack(side="left"); cb.bind("<<ComboboxSelected>>", lambda _: self._update_cmd_preview())
        cf = tk.Frame(f, bg=C["sidebar"]); cf.pack(fill="x", pady=(4,0))
        for var, lbl in [(self._svc_detect,"Service detection (-sV)"),
                         (self._os_detect, "OS detection (-O)"),
                         (self._verbose,   "Verbose output (-v)")]:
            tk.Checkbutton(cf, text=lbl, variable=var, bg=C["sidebar"], fg=C["text"],
                           activebackground=C["sidebar"], selectcolor=C["card2"],
                           font=("Consolas",9), command=self._update_cmd_preview).pack(anchor="w")

    def _build_cmd_widget(self, parent):
        tk.Frame(parent, bg=C["border"], height=1).pack(fill="x", padx=14, pady=6)
        f = tk.Frame(parent, bg=C["sidebar"], padx=14); f.pack(fill="x")
        tk.Label(f, text="COMMAND PREVIEW", bg=C["sidebar"], fg=C["muted"], font=("Consolas",8,"bold")).pack(anchor="w", pady=(0,4))
        tk.Label(f, textvariable=self._cmd_preview, bg=C["card2"], fg=C["accent"],
                 font=("Consolas",9), wraplength=290, justify="left", anchor="w", padx=8, pady=6).pack(fill="x")
        tk.Button(f, text="Copy", bg=C["card2"], fg=C["muted"], font=("Consolas",8),
                  bd=0, cursor="hand2", command=self._copy_cmd).pack(anchor="e", pady=(2,0))

    def _build_scan_btns(self, parent):
        f = tk.Frame(parent, bg=C["sidebar"], padx=14, pady=10); f.pack(fill="x", side="bottom")
        self._progress = ttk.Progressbar(f, mode="indeterminate"); self._progress.pack(fill="x", pady=(0,6))
        self._status_lbl = tk.Label(f, text="Ready", bg=C["sidebar"], fg=C["muted"], font=("Consolas",8))
        self._status_lbl.pack(anchor="w", pady=(0,4))
        self._scan_btn = tk.Button(f, text="START SCAN", bg=C["accent"], fg=C["bg"],
                                   font=("Consolas",11,"bold"), bd=0, cursor="hand2", pady=8, command=self._start_scan)
        self._scan_btn.pack(fill="x")
        self._stop_btn = tk.Button(f, text="STOP", bg=C["red"], fg="#fff",
                                   font=("Consolas",11,"bold"), bd=0, cursor="hand2", pady=8,
                                   state="disabled", command=self._stop_scan)
        self._stop_btn.pack(fill="x", pady=(4,0))

    def _build_results(self, parent):
        nb = ttk.Notebook(parent); nb.pack(fill="both", expand=True, padx=8, pady=8)

        st = tk.Frame(nb, bg=C["bg"]); nb.add(st, text="  Summary  ")
        self._build_summary_tab(st)

        pt = tk.Frame(nb, bg=C["bg"]); nb.add(pt, text="  Ports  ")
        self._port_tree = _scrolled_tree(pt, ("host","port","proto","state","service","version"),
            ("Host","Port","Proto","State","Service","Version"), (160,60,55,75,100,320))
        self._port_tree.tag_configure("open",    foreground=C["green"])
        self._port_tree.tag_configure("closed",  foreground=C["red"])
        self._port_tree.tag_configure("filtered",foreground=C["orange"])

        rt = tk.Frame(nb, bg=C["bg"]); nb.add(rt, text="  Raw Output  ")
        self._raw_text = scrolledtext.ScrolledText(rt, bg=C["card"], fg=C["text"],
            font=("Consolas",9), insertbackground=C["accent"], bd=0, highlightthickness=0,
            state="disabled", selectbackground=C["accent2"])
        self._raw_text.pack(fill="both", expand=True, padx=12, pady=12)
        for tag, col, bold in [("open",C["green"],False),("closed",C["red"],False),
                                 ("filtered",C["orange"],False),("section",C["accent"],True),("info",C["yellow"],False)]:
            self._raw_text.tag_config(tag, foreground=col,
                font=("Consolas",9,"bold") if bold else ("Consolas",9))

        et = tk.Frame(nb, bg=C["bg"]); nb.add(et, text="  Export  ")
        self._build_export_tab(et)

    def _build_summary_tab(self, parent):
        row = tk.Frame(parent, bg=C["bg"]); row.pack(fill="x", padx=12, pady=12)
        self._stat_vars = {}
        for key, lbl, col in [("hosts_up","Hosts Up",C["green"]),("open_ports","Open Ports",C["accent"]),
                                ("services","Services",C["yellow"]),("vulns_found","Vulns Found",C["red"]),
                                ("scan_time","Scan Time",C["muted"])]:
            card = tk.Frame(row, bg=C["card"], padx=14, pady=10); card.pack(side="left", padx=4, fill="x", expand=True)
            v = tk.StringVar(value="--"); self._stat_vars[key] = v
            tk.Label(card, textvariable=v, bg=C["card"], fg=col, font=("Consolas",20,"bold")).pack()
            tk.Label(card, text=lbl, bg=C["card"], fg=C["muted"], font=("Consolas",8)).pack()
        tk.Label(parent, text="DISCOVERED HOSTS", bg=C["bg"], fg=C["muted"],
                 font=("Consolas",8,"bold")).pack(anchor="w", padx=16, pady=(4,2))
        self._host_tree = _scrolled_tree(parent, ("host","state","open","os"),
            ("Host / IP","State","Open Ports","OS Guess"), (240,70,100,280))

    def _build_export_tab(self, parent):
        f = tk.Frame(parent, bg=C["bg"]); f.pack(fill="both", expand=True, padx=30, pady=24)
        tk.Label(f, text="Export Scan Results", bg=C["bg"], fg=C["accent"],
                 font=("Consolas",13,"bold")).pack(anchor="w", pady=(0,16))
        for icon, lbl, desc, cmd in [
            ("TXT", "Save Raw Text",  "Full nmap terminal output as .txt", self._export_txt),
            ("CSV", "Export CSV",     "Port table as .csv spreadsheet",    self._export_csv),
            ("JSON","Export JSON",    "Structured hosts+ports as JSON",    self._export_json),
            ("VULN","Export Vulns",   "Vulnerability findings as JSON",    self._export_vulns),
        ]:
            r = tk.Frame(f, bg=C["card"], padx=16, pady=10); r.pack(fill="x", pady=4)
            tk.Label(r, text=icon, bg=C["card"], fg=C["accent"], font=("Consolas",12,"bold"), width=5).pack(side="left")
            tf = tk.Frame(r, bg=C["card"]); tf.pack(side="left", fill="x", expand=True)
            tk.Label(tf, text=lbl, bg=C["card"], fg=C["text"], font=("Consolas",10,"bold")).pack(anchor="w")
            tk.Label(tf, text=desc, bg=C["card"], fg=C["muted"], font=("Consolas",9)).pack(anchor="w")
            tk.Button(r, text="Save...", bg=C["accent2"], fg="#fff", font=("Consolas",9),
                      bd=0, padx=10, pady=4, cursor="hand2", command=cmd).pack(side="right")

    # ── VULNS ─────────────────────────────────────────────────────────────────
    def _build_vulns(self, parent):
        page = tk.Frame(parent, bg=C["bg"])
        bar = tk.Frame(page, bg=C["sidebar"], pady=10, padx=16); bar.pack(fill="x")
        tk.Label(bar, text="Vulnerability Findings", bg=C["sidebar"], fg=C["accent"],
                 font=("Consolas",13,"bold")).pack(side="left")
        for sev in ["ALL","CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
            col = SEVERITY_COLOR.get(sev, C["muted"]) if sev != "ALL" else C["muted"]
            tk.Button(bar, text=sev, bg=C["card2"], fg=col, font=("Consolas",8,"bold"),
                      bd=0, padx=8, pady=4, cursor="hand2",
                      command=lambda s=sev: self._filter_vulns(s)).pack(side="right", padx=3)

        self._vuln_badges = tk.Frame(page, bg=C["bg"]); self._vuln_badges.pack(fill="x", padx=16, pady=(8,0))

        paned = tk.PanedWindow(page, orient="horizontal", bg=C["bg"], sashwidth=5, sashrelief="flat")
        paned.pack(fill="both", expand=True, padx=8, pady=8)
        left = tk.Frame(paned, bg=C["bg"]); paned.add(left, width=640)
        right_d = tk.Frame(paned, bg=C["card"]); paned.add(right_d)

        cols = ("sev","host","port","script","cves","cvss")
        self._vuln_tree = ttk.Treeview(left, columns=cols, show="headings")
        for c, h, w in [("sev","Sev",70),("host","Host",165),("port","Port",65),
                         ("script","Script",190),("cves","CVEs",155),("cvss","CVSS",60)]:
            self._vuln_tree.heading(c, text=h); self._vuln_tree.column(c, width=w, anchor="w")
        for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
            self._vuln_tree.tag_configure(sev, foreground=SEVERITY_COLOR[sev])
        sbv = ttk.Scrollbar(left, orient="vertical", command=self._vuln_tree.yview)
        self._vuln_tree.configure(yscrollcommand=sbv.set)
        self._vuln_tree.pack(side="left", fill="both", expand=True); sbv.pack(side="right", fill="y")
        self._vuln_tree.bind("<<TreeviewSelect>>", self._show_vuln_detail)

        self._detail_frame = right_d
        tk.Label(right_d, text="Select a finding to see details", bg=C["card"],
                 fg=C["muted"], font=("Consolas",10)).pack(expand=True)
        return page

    def _rebuild_vuln_badges(self):
        for w in self._vuln_badges.winfo_children(): w.destroy()
        from collections import Counter
        counts = Counter(f.severity for f in self._vuln_findings)
        for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
            n = counts.get(sev, 0)
            col = SEVERITY_COLOR[sev]; bg = SEVERITY_BG.get(sev, C["card"])
            card = tk.Frame(self._vuln_badges, bg=bg, padx=14, pady=6); card.pack(side="left", padx=4)
            tk.Label(card, text=str(n), bg=bg, fg=col, font=("Consolas",18,"bold")).pack()
            tk.Label(card, text=sev, bg=bg, fg=col, font=("Consolas",8)).pack()

    def _populate_vuln_tree(self, findings):
        for item in self._vuln_tree.get_children(): self._vuln_tree.delete(item)
        for f in findings:
            self._vuln_tree.insert("", "end", iid=id(f),
                values=(f.severity, f.host, f.port, f.script,
                        ", ".join(f.cves) if f.cves else "--", f.cvss or "--"),
                tags=(f.severity,))

    def _filter_vulns(self, sev):
        findings = self._vuln_findings if sev == "ALL" else [f for f in self._vuln_findings if f.severity==sev]
        self._populate_vuln_tree(findings)

    def _show_vuln_detail(self, event=None):
        sel = self._vuln_tree.selection()
        if not sel: return
        iid = int(sel[0])
        finding = next((f for f in self._vuln_findings if id(f)==iid), None)
        if not finding: return
        for w in self._detail_frame.winfo_children(): w.destroy()
        col = SEVERITY_COLOR.get(finding.severity, C["text"])
        bg_sev = SEVERITY_BG.get(finding.severity, C["card"])
        tk.Label(self._detail_frame, text=f" {finding.severity} ", bg=col, fg="#000",
                 font=("Consolas",10,"bold"), padx=8, pady=3).pack(anchor="w", padx=14, pady=(14,4))
        tk.Label(self._detail_frame, text=finding.title or finding.script, bg=C["card"],
                 fg=C["text"], font=("Consolas",11,"bold"), wraplength=340, justify="left").pack(anchor="w", padx=14, pady=(0,8))
        for label, val in [("Host",finding.host),("Port",finding.port),
                            ("Script",finding.script),("CVSS",finding.cvss or "N/A"),
                            ("CVEs",", ".join(finding.cves) if finding.cves else "None")]:
            rf = tk.Frame(self._detail_frame, bg=C["card"]); rf.pack(fill="x", padx=14, pady=1)
            tk.Label(rf, text=f"{label}:", bg=C["card"], fg=C["muted"], font=("Consolas",9), width=8, anchor="w").pack(side="left")
            tk.Label(rf, text=val, bg=C["card"], fg=C["text"], font=("Consolas",9), anchor="w").pack(side="left")
        tk.Label(self._detail_frame, text="Description:", bg=C["card"], fg=C["muted"],
                 font=("Consolas",9,"bold")).pack(anchor="w", padx=14, pady=(10,2))
        db = scrolledtext.ScrolledText(self._detail_frame, bg=C["card2"], fg=C["text"],
             font=("Consolas",9), bd=0, height=5, wrap="word", state="disabled")
        db.pack(fill="x", padx=14)
        db.config(state="normal"); db.insert("1.0", finding.description or "No description extracted."); db.config(state="disabled")
        tk.Label(self._detail_frame, text="Raw Script Output:", bg=C["card"], fg=C["muted"],
                 font=("Consolas",9,"bold")).pack(anchor="w", padx=14, pady=(10,2))
        rb = scrolledtext.ScrolledText(self._detail_frame, bg=C["card2"], fg=C["text"],
             font=("Consolas",8), bd=0, wrap="word", state="disabled")
        rb.pack(fill="both", expand=True, padx=14, pady=(0,14))
        rb.config(state="normal"); rb.insert("1.0", finding.raw); rb.config(state="disabled")

    # ── DIFF ──────────────────────────────────────────────────────────────────
    def _build_diff(self, parent):
        page = tk.Frame(parent, bg=C["bg"])
        tk.Label(page, text="Scan Diff — Compare Two Scans", bg=C["bg"], fg=C["accent"],
                 font=("Consolas",13,"bold")).pack(anchor="w", padx=20, pady=(14,6))
        sel = tk.Frame(page, bg=C["sidebar"], pady=10, padx=16); sel.pack(fill="x")
        self._diff_a_combo = None; self._diff_b_combo = None
        for side, var, attr in [("Baseline scan (A):",self._diff_a_var,"_diff_a_combo"),
                                  ("Compare scan (B):",self._diff_b_var,"_diff_b_combo")]:
            sf = tk.Frame(sel, bg=C["sidebar"]); sf.pack(side="left", padx=20)
            tk.Label(sf, text=side, bg=C["sidebar"], fg=C["muted"], font=("Consolas",9,"bold")).pack(anchor="w")
            cb = ttk.Combobox(sf, textvariable=var, state="readonly", width=32, font=("Consolas",9))
            cb.pack(); setattr(self, attr, cb)
        tk.Button(sel, text="Run Diff", bg=C["accent"], fg=C["bg"], font=("Consolas",10,"bold"),
                  bd=0, padx=20, pady=6, cursor="hand2", command=self._run_diff).pack(side="right", padx=10)

        self._diff_summary_lbl = tk.Label(page, text="Select two scans above then click Run Diff.",
                 bg=C["bg"], fg=C["muted"], font=("Consolas",10))
        self._diff_summary_lbl.pack(anchor="w", padx=20, pady=(10,4))

        cols = ("change","host","port","proto","old_val","new_val")
        self._diff_tree = _scrolled_tree(page, cols,
            ("Change","Host","Port","Proto","Old Value","New Value"), (130,200,70,60,220,220))
        for ch, col in CHANGE_COLOR.items():
            self._diff_tree.tag_configure(ch, foreground=col)

        # legend
        leg = tk.Frame(page, bg=C["bg"]); leg.pack(anchor="w", padx=14, pady=(0,8))
        for ch, col in CHANGE_COLOR.items():
            tk.Label(leg, text=f"  {CHANGE_ICON[ch]}  ", bg=C["bg"], fg=col,
                     font=("Consolas",8)).pack(side="left")
        return page

    def _refresh_diff_combos(self):
        labels = [f"{h['ts']}  {h['target']}" for h in self._history]
        self._diff_a_combo.configure(values=labels)
        self._diff_b_combo.configure(values=labels)

    def _run_diff(self):
        labels = [f"{h['ts']}  {h['target']}" for h in self._history]
        try:
            a_idx = labels.index(self._diff_a_var.get())
            b_idx = labels.index(self._diff_b_var.get())
        except ValueError:
            messagebox.showwarning("Diff","Please select two scans."); return
        if a_idx == b_idx:
            messagebox.showinfo("Diff","Select two different scans."); return
        result = diff_scans(self._history[a_idx]["hosts_data"], self._history[b_idx]["hosts_data"])
        self._diff_summary_lbl.configure(
            text=f"Result: {result.summary}  |  {result.unchanged_hosts} unchanged hosts, {result.unchanged_ports} unchanged ports",
            fg=C["accent"] if result.has_changes else C["green"])
        for item in self._diff_tree.get_children(): self._diff_tree.delete(item)
        for hc in result.host_changes:
            self._diff_tree.insert("","end", values=(CHANGE_ICON[hc.change],hc.host,"--","--","",""), tags=(hc.change,))
        for pc in result.port_changes:
            self._diff_tree.insert("","end",
                values=(CHANGE_ICON[pc.change],pc.host,pc.port,pc.proto,pc.old_val,pc.new_val),
                tags=(pc.change,))

    # ── LEARN ─────────────────────────────────────────────────────────────────
    def _build_learn(self, parent):
        page = tk.Frame(parent, bg=C["bg"])
        tk.Label(page, text="Learn Nmap", bg=C["bg"], fg=C["accent"],
                 font=("Consolas",13,"bold")).pack(anchor="w", padx=20, pady=(14,2))
        tk.Label(page, text=PRACTICE_TARGET_NOTE, bg=C["bg"], fg=C["muted"],
                 font=("Consolas",8), wraplength=900, justify="left").pack(anchor="w", padx=20, pady=(0,10))

        body = tk.Frame(page, bg=C["bg"]); body.pack(fill="both", expand=True, padx=20)

        # lesson selector list (left)
        left = tk.Frame(body, bg=C["sidebar"], width=220); left.pack(side="left", fill="y")
        left.pack_propagate(False)
        self._lesson_buttons = []
        for i, lesson in enumerate(LESSONS):
            b = tk.Button(left, text=lesson.title, bg=C["sidebar"], fg=C["text"],
                          font=("Consolas",9), bd=0, anchor="w", justify="left",
                          wraplength=200, cursor="hand2", padx=10, pady=8,
                          command=lambda idx=i: self._show_lesson(idx))
            b.pack(fill="x")
            self._lesson_buttons.append(b)

        # lesson content (right)
        right = tk.Frame(body, bg=C["card"]); right.pack(side="left", fill="both", expand=True, padx=(8,0))
        self._lesson_title_lbl = tk.Label(right, text="", bg=C["card"], fg=C["accent"],
                 font=("Consolas",12,"bold"), wraplength=700, justify="left")
        self._lesson_title_lbl.pack(anchor="w", padx=16, pady=(14,4))

        self._lesson_body_text = scrolledtext.ScrolledText(right, bg=C["card"], fg=C["text"],
            font=("Consolas",10), bd=0, wrap="word", state="disabled", highlightthickness=0)
        self._lesson_body_text.pack(fill="both", expand=True, padx=16, pady=(0,8))

        cmd_row = tk.Frame(right, bg=C["card2"]); cmd_row.pack(fill="x", padx=16, pady=(0,8))
        self._lesson_cmd_lbl = tk.Label(cmd_row, text="", bg=C["card2"], fg=C["accent"],
                 font=("Consolas",9), anchor="w", padx=8, pady=6, wraplength=600, justify="left")
        self._lesson_cmd_lbl.pack(side="left", fill="x", expand=True)
        tk.Button(cmd_row, text="Try it", bg=C["accent"], fg=C["bg"], font=("Consolas",9,"bold"),
                  bd=0, padx=10, cursor="hand2", command=self._try_lesson_command).pack(side="right", padx=6)

        quiz_row = tk.Frame(right, bg=C["card"]); quiz_row.pack(fill="x", padx=16, pady=(0,14))
        self._lesson_quiz_lbl = tk.Label(quiz_row, text="", bg=C["card"], fg=C["yellow"],
                 font=("Consolas",9,"bold"), wraplength=700, justify="left", anchor="w")
        self._lesson_quiz_lbl.pack(anchor="w")
        self._lesson_answer_btn = tk.Button(quiz_row, text="Show answer", bg=C["card2"], fg=C["muted"],
                  font=("Consolas",8), bd=0, padx=8, pady=3, cursor="hand2",
                  command=self._reveal_lesson_answer)
        self._lesson_answer_btn.pack(anchor="w", pady=(4,0))
        self._lesson_answer_lbl = tk.Label(quiz_row, text="", bg=C["card"], fg=C["green"],
                 font=("Consolas",9), wraplength=700, justify="left", anchor="w")
        self._lesson_answer_lbl.pack(anchor="w", pady=(2,0))

        self._show_lesson(0)
        return page

    def _show_lesson(self, idx):
        self._current_lesson_idx = idx
        lesson = LESSONS[idx]
        for i, b in enumerate(self._lesson_buttons):
            b.configure(bg=C["card2"] if i == idx else C["sidebar"])
        self._lesson_title_lbl.configure(text=lesson.title)
        self._lesson_body_text.config(state="normal")
        self._lesson_body_text.delete("1.0", "end")
        self._lesson_body_text.insert("1.0", lesson.body)
        self._lesson_body_text.config(state="disabled")
        self._lesson_cmd_lbl.configure(text=f"Try it yourself:  {lesson.try_command}")
        self._lesson_quiz_lbl.configure(text=f"Quick check: {lesson.quiz_question}" if lesson.quiz_question else "")
        self._lesson_answer_lbl.configure(text="")

    def _reveal_lesson_answer(self):
        lesson = LESSONS[self._current_lesson_idx]
        self._lesson_answer_lbl.configure(text=f"Answer: {lesson.quiz_answer}")

    def _try_lesson_command(self):
        lesson = LESSONS[self._current_lesson_idx]
        self._target_var.set(PRACTICE_TARGET)
        # Best-effort: select the "Custom" profile and stash the exact command,
        # since lesson commands don't always map onto a canned profile.
        for i, p in enumerate(SCAN_PROFILES):
            if p["name"] == "Custom":
                self._sel_profile.set(i)
                self._highlight_profile(self._profile_rows[i])
                break
        self._switch_tab("scanner")
        self._cmd_preview.set(lesson.try_command)
        messagebox.showinfo("Ready to scan",
            f"Target and command are set for this lesson:\n\n{lesson.try_command}\n\n"
            "Click START SCAN to run it.")

    # ── EXPLAIN ───────────────────────────────────────────────────────────────
    def _build_explain(self, parent):
        page = tk.Frame(parent, bg=C["bg"])
        tk.Label(page, text="Explain a Command", bg=C["bg"], fg=C["accent"],
                 font=("Consolas",13,"bold")).pack(anchor="w", padx=20, pady=(14,2))
        tk.Label(page, text="Paste any nmap command — yours, or one you found online — "
                 "to see exactly what each flag does before you run it.",
                 bg=C["bg"], fg=C["muted"], font=("Consolas",9),
                 wraplength=900, justify="left").pack(anchor="w", padx=20, pady=(0,10))

        input_row = tk.Frame(page, bg=C["bg"], padx=20); input_row.pack(fill="x")
        e = tk.Entry(input_row, textvariable=self._explain_input, bg=C["card2"], fg=C["text"],
                     font=("Consolas",10), bd=0, insertbackground=C["accent"],
                     highlightthickness=1, highlightbackground=C["border"], highlightcolor=C["accent"])
        e.pack(side="left", fill="x", expand=True, ipady=6)
        e.bind("<Return>", lambda _: self._run_explain())
        tk.Button(input_row, text="Explain", bg=C["accent"], fg=C["bg"], font=("Consolas",10,"bold"),
                  bd=0, padx=14, cursor="hand2", command=self._run_explain).pack(side="left", padx=(8,0))

        self._explain_tree = _scrolled_tree(page, ("flag","category","explanation"),
            ("Flag", "Category", "What it does"), (160, 100, 600))
        self._explain_tree.tag_configure("risk", foreground=C["orange"])
        return page

    def _run_explain(self):
        cmd = self._explain_input.get().strip()
        for item in self._explain_tree.get_children(): self._explain_tree.delete(item)
        if not cmd:
            return
        explanations = explain_command(cmd)
        if not explanations:
            self._explain_tree.insert("", "end", values=("—", "—",
                "No recognized flags — looks like a plain scan with no special options."))
            return
        for exp in explanations:
            text = exp.explanation + (f"  [Note: {exp.risk_note}]" if exp.risk_note else "")
            tag = "risk" if exp.risk_note else ""
            self._explain_tree.insert("", "end", values=(exp.flag, exp.category, text), tags=(tag,))

    # ── HISTORY ───────────────────────────────────────────────────────────────
    def _build_history(self, parent):
        page = tk.Frame(parent, bg=C["bg"])
        tk.Label(page, text="Scan History", bg=C["bg"], fg=C["accent"],
                 font=("Consolas",13,"bold")).pack(anchor="w", padx=20, pady=(14,6))
        self._hist_tree = _scrolled_tree(page, ("ts","target","cmd","hosts","ports","vulns"),
            ("Time","Target","Command","Hosts","Open Ports","Vulns"), (120,160,280,60,90,60))
        self._hist_tree.bind("<Double-1>", self._load_history_entry)
        tk.Label(page, text="Double-click to reload a scan", bg=C["bg"], fg=C["muted"],
                 font=("Consolas",8)).pack(pady=(0,4))
        tk.Button(page, text="Clear History", bg=C["card"], fg=C["red"], font=("Consolas",9),
                  bd=0, padx=10, pady=4, command=self._clear_history).pack(anchor="e", padx=20, pady=4)
        return page

    def _refresh_history(self):
        for item in self._hist_tree.get_children(): self._hist_tree.delete(item)
        for h in reversed(self._history):
            self._hist_tree.insert("","end", values=(h["ts"],h["target"],h["cmd"],h["hosts"],h["open_ports"],h["vuln_count"]))
        self._refresh_diff_combos()

    def _load_history_entry(self, event=None):
        sel = self._hist_tree.selection()
        if not sel: return
        ts = self._hist_tree.item(sel[0])["values"][0]
        entry = next((h for h in self._history if h["ts"]==ts), None)
        if not entry: return
        if not entry.get("raw"):
            messagebox.showinfo("No Saved Details",
                "This entry was loaded from disk and only has summary stats — "
                "full port/host details aren't kept between restarts.")
            return
        self._scan_output = list(entry["raw"])
        self._populate_results(entry["hosts_data"], 0, entry["vuln_findings"])
        self._switch_tab("scanner")

    def _clear_history(self):
        self._history.clear()
        storage.clear_history()
        self._refresh_history()

    # ── CHEATSHEET ────────────────────────────────────────────────────────────
    def _build_cheatsheet(self, parent):
        page = tk.Frame(parent, bg=C["bg"])
        tk.Label(page, text="Nmap Cheatsheet", bg=C["bg"], fg=C["accent"],
                 font=("Consolas",13,"bold")).pack(anchor="w", padx=20, pady=(14,6))
        sf = tk.Frame(page, bg=C["bg"], padx=16); sf.pack(fill="x")
        tk.Label(sf, text="Search:", bg=C["bg"], fg=C["muted"], font=("Consolas",9)).pack(side="left", padx=(0,6))
        se = tk.Entry(sf, textvariable=self._cs_search, bg=C["card2"], fg=C["text"],
                      font=("Consolas",10), bd=0, insertbackground=C["accent"],
                      highlightthickness=1, highlightbackground=C["border"], highlightcolor=C["accent"])
        se.pack(fill="x", ipady=5); self._cs_search.trace_add("write", lambda *a: self._filter_cs())
        self._cs_tree = _scrolled_tree(page, ("flag","description"), ("Flag / Syntax","What it does"), (220,680))
        for f, d in CHEATSHEET: self._cs_tree.insert("","end", values=(f,d))
        tk.Label(page, text="Click any row to copy flag to clipboard", bg=C["bg"], fg=C["muted"],
                 font=("Consolas",8)).pack(pady=(0,6))
        self._cs_tree.bind("<ButtonRelease-1>", self._copy_cs_flag)
        return page

    def _filter_cs(self):
        q = self._cs_search.get().lower()
        for item in self._cs_tree.get_children(): self._cs_tree.delete(item)
        for f, d in CHEATSHEET:
            if q in f.lower() or q in d.lower(): self._cs_tree.insert("","end", values=(f,d))

    def _copy_cs_flag(self, event):
        sel = self._cs_tree.selection()
        if sel:
            flag = self._cs_tree.item(sel[0])["values"][0]
            self.clipboard_clear(); self.clipboard_append(flag)
            self._flash(f"Copied: {flag}")

    # ── SCAN LOGIC ────────────────────────────────────────────────────────────
    def _build_cmd(self):
        idx = self._sel_profile.get()
        profile = SCAN_PROFILES[idx]
        target = self._target_var.get().strip() or "<target>"
        if profile["name"] == "Custom":
            return f"nmap <your flags here> {target}"
        parts = ["nmap"]
        if profile["cmd"]:
            parts.append(profile["cmd"])
        else:
            for lbl, val in TIMING:
                if lbl == self._timing_var.get(): parts.append(val); break
            else: parts.append("-T4")
            for lbl, val in PORT_OPTIONS:
                if lbl == self._port_var.get() and val != "custom": parts.append(val); break
            if self._svc_detect.get(): parts.append("-sV")
            if self._os_detect.get():  parts.append("-O")
            if self._verbose.get():    parts.append("-v")
        parts.append(target)
        return " ".join(parts)

    def _update_cmd_preview(self):
        self._cmd_preview.set(self._build_cmd())

    def _copy_cmd(self):
        self.clipboard_clear(); self.clipboard_append(self._cmd_preview.get())
        self._flash("Command copied!")

    def _start_scan(self):
        target = self._target_var.get().strip()
        if not target:
            messagebox.showwarning("No Target","Please enter a target."); return
        cmd = self._build_cmd().split()
        self._scan_btn.config(state="disabled"); self._stop_btn.config(state="normal")
        self._progress.start(12); self._status_lbl.configure(text="Scanning...")
        self._clear_results(); self._scan_output = []
        self._scan_start = datetime.datetime.now()
        def run():
            try:
                self._scan_proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, bufsize=1)
                for line in self._scan_proc.stdout:
                    self._scan_output.append(line)
                    self.after(0, self._append_raw, line)
                self._scan_proc.wait()
            except FileNotFoundError:
                self.after(0, self._append_raw, "[ERROR] nmap not found. Install from https://nmap.org/download\n")
            except Exception as ex:
                self.after(0, self._append_raw, f"[ERROR] {ex}\n")
            finally:
                self.after(0, self._scan_finished)
        threading.Thread(target=run, daemon=True).start()

    def _stop_scan(self):
        if self._scan_proc: self._scan_proc.terminate()
        self._scan_finished()

    def _scan_finished(self):
        self._progress.stop()
        self._scan_btn.config(state="normal"); self._stop_btn.config(state="disabled")
        full = "".join(self._scan_output)
        hosts = parse_nmap_output(full)
        elapsed = (datetime.datetime.now() - self._scan_start).total_seconds()
        vulns = parse_vulns(full)
        self._populate_results(hosts, elapsed, vulns)
        self._status_lbl.configure(text=f"Done -- {len(hosts)} host(s), {elapsed:.1f}s")
        open_ports = sum(len([p for p in h["ports"] if p["state"]=="open"]) for h in hosts)
        self._history.append({
            "ts": datetime.datetime.now().strftime("%H:%M:%S"),
            "target": self._target_var.get().strip(),
            "cmd": self._build_cmd(),
            "hosts": len(hosts),
            "open_ports": open_ports,
            "vuln_count": len(vulns),
            "hosts_data": hosts,
            "vuln_findings": vulns,
            "raw": self._scan_output[:],
        })
        # Persist lightweight metadata only (no raw output / full host data) so
        # ~/.nmapui/history.json stays small and the scan log survives restarts.
        storage.append_history_entry({
            "ts": self._history[-1]["ts"],
            "target": self._history[-1]["target"],
            "cmd": self._history[-1]["cmd"],
            "hosts": self._history[-1]["hosts"],
            "open_ports": self._history[-1]["open_ports"],
            "vuln_count": self._history[-1]["vuln_count"],
        })
        self._refresh_history()
        if vulns:
            self._flash(f"{len(vulns)} vulnerability finding(s) - check Vulns tab")

    def _clear_results(self):
        self._raw_text.config(state="normal"); self._raw_text.delete("1.0","end"); self._raw_text.config(state="disabled")
        for t in (self._host_tree, self._port_tree, self._vuln_tree):
            for item in t.get_children(): t.delete(item)
        for k in self._stat_vars: self._stat_vars[k].set("--")

    def _append_raw(self, line):
        self._raw_text.config(state="normal")
        tag = ("open"    if "open"    in line and "/" in line else
               "closed"  if "closed"  in line else
               "filtered"if "filtered"in line else
               "section" if line.startswith(("Nmap scan","Starting")) else
               "info"    if line.startswith(("PORT","Host")) else "")
        self._raw_text.insert("end", line, tag)
        self._raw_text.see("end"); self._raw_text.config(state="disabled")

    def _populate_results(self, hosts, elapsed, vulns=None):
        if vulns is None: vulns = []
        open_count = 0; services = set()
        for h in hosts:
            n_open = len([p for p in h["ports"] if p["state"]=="open"])
            open_count += n_open
            for p in h["ports"]:
                if p["service"]: services.add(p["service"])
            self._host_tree.insert("","end", values=(h["host"],h["state"],str(n_open),h["os"] or "unknown"))
            for p in h["ports"]:
                tag = p["state"] if p["state"] in ("open","closed","filtered") else ""
                self._port_tree.insert("","end",
                    values=(h["host"],p["port"],p["proto"],p["state"],p["service"],p["version"]),
                    tags=(tag,))
        self._stat_vars["hosts_up"].set(str(len(hosts)))
        self._stat_vars["open_ports"].set(str(open_count))
        self._stat_vars["services"].set(str(len(services)))
        self._stat_vars["scan_time"].set(f"{elapsed:.1f}s" if elapsed else "--")
        self._vuln_findings = vulns
        self._stat_vars["vulns_found"].set(str(len(vulns)))
        if vulns:
            self._rebuild_vuln_badges()
            self._populate_vuln_tree(vulns)

    # ── EXPORT ────────────────────────────────────────────────────────────────
    def _export_txt(self):
        p = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text","*.txt"),("All","*.*")])
        if p:
            with open(p,"w") as f: f.write("".join(self._scan_output))
            self._flash("Saved!")

    def _export_csv(self):
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV","*.csv"),("All","*.*")])
        if not p: return
        hosts = parse_nmap_output("".join(self._scan_output))
        with open(p,"w",newline="") as f:
            w = csv.writer(f); w.writerow(["Host","Port","Protocol","State","Service","Version"])
            for h in hosts:
                for port in h["ports"]: w.writerow([h["host"],port["port"],port["proto"],port["state"],port["service"],port["version"]])
        self._flash("CSV saved!")

    def _export_json(self):
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON","*.json"),("All","*.*")])
        if p:
            with open(p,"w") as f: json.dump(parse_nmap_output("".join(self._scan_output)), f, indent=2)
            self._flash("JSON saved!")

    def _export_vulns(self):
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON","*.json"),("All","*.*")])
        if not p: return
        data = [{"host":v.host,"port":v.port,"script":v.script,"severity":v.severity,
                  "cves":v.cves,"cvss":v.cvss,"title":v.title,"description":v.description}
                for v in self._vuln_findings]
        with open(p,"w") as f: json.dump(data, f, indent=2)
        self._flash("Vuln JSON saved!")

    def _flash(self, msg):
        orig = self.title(); self.title(f"nmapui -- {msg}"); self.after(2000, lambda: self.title(orig))
