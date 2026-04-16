"""
gui_network_monitor.py
======================
SOC-Grade Tkinter GUI for Intrusion Detection through Ethical Packet Monitoring.
Run as Administrator:

    python gui_network_monitor.py

Features
--------
* SOC Dashboard strip  — Sent/Received/Connections/Protocol %/Suspicious
* Packet Flow Visualizer — [SEND] → [RECEIVE] → [ACK] animation
* TCP Handshake Panel   — real-time SYN / SYN-ACK / ACK / ESTABLISHED log
* 6-tab interface:
    Tab 1: Dashboard   – stats + flow + handshake
    Tab 2: Live Traffic – scrollable colour-coded packet log (click for details)
    Tab 3: Graphs       – embedded matplotlib PPS + protocol pie charts
    Tab 4: Connections  – active session tracker table
    Tab 5: Intelligence – top IPs, ports, data usage
    Tab 6: Alerts       – categorised suspicious activity log
* Export toolbar: CSV, PDF report (fpdf2), Save Alerts
"""

from __future__ import annotations

import csv
import os
import threading
from collections import deque
from datetime import datetime

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog

from network_monitor import NetworkMonitor

# ---------------------------------------------------------------------------
# Optional imports (graceful fallback if not installed)
# ---------------------------------------------------------------------------
try:
    import matplotlib
    matplotlib.use("TkAgg")
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

try:
    from fpdf import FPDF
    HAS_FPDF = True
except ImportError:
    HAS_FPDF = False

# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------
BG_DARK       = "#0d1117"
BG_PANEL      = "#161b22"
BG_CARD       = "#21262d"
BG_CARD2      = "#2d333b"
ACCENT_BLUE   = "#58a6ff"
ACCENT_GREEN  = "#3fb950"
ACCENT_RED    = "#f85149"
ACCENT_YELLOW = "#d29922"
ACCENT_PURPLE = "#bc8cff"
ACCENT_ORANGE = "#ffa657"
TEXT_PRIMARY  = "#e6edf3"
TEXT_MUTED    = "#8b949e"
FONT_MONO     = ("Courier New", 9)
FONT_MONO_SM  = ("Courier New", 8)
FONT_LABEL    = ("Segoe UI", 10)
FONT_LABEL_SM = ("Segoe UI", 9)
FONT_HEADING  = ("Segoe UI Semibold", 11)
FONT_TITLE    = ("Segoe UI Bold", 14)
FONT_CARD_NUM = ("Segoe UI Bold", 20)
FONT_CARD_LBL = ("Segoe UI", 8)

PROTOCOL_OPTIONS = ["", "TCP", "UDP", "ICMP", "OTHER"]


# ---------------------------------------------------------------------------
# Packet Detail Popup
# ---------------------------------------------------------------------------
class PacketDetailDialog(tk.Toplevel):
    """Show full details of a clicked packet."""

    def __init__(self, parent, info: dict):
        super().__init__(parent)
        self.title("Packet Details Inspector")
        self.configure(bg=BG_DARK)
        self.resizable(False, False)

        tk.Label(self, text="🔬 Packet Inspector", font=FONT_TITLE,
                 bg=BG_DARK, fg=ACCENT_BLUE).pack(pady=(14, 6), padx=20)

        frame = tk.Frame(self, bg=BG_CARD, bd=0)
        frame.pack(padx=14, pady=(0, 14), fill=tk.BOTH)

        fields = [
            ("Timestamp",    info.get("timestamp",    "N/A")),
            ("Source IP",    info.get("src_ip",       "N/A")),
            ("Destination",  info.get("dst_ip",       "N/A")),
            ("Protocol",     info.get("protocol",     "N/A")),
            ("Src Port",     info.get("src_port",     "N/A")),
            ("Dst Port",     info.get("dst_port",     "N/A")),
            ("Size (bytes)", info.get("size",         "N/A")),
            ("TTL",          info.get("ttl",          "N/A")),
            ("Window Size",  info.get("window_size",  "N/A")),
            ("Payload Size", str(info.get("payload_size", "N/A")) + " bytes"),
            ("Src MAC",      info.get("src_mac",      "N/A")),
            ("Dst MAC",      info.get("dst_mac",      "N/A")),
        ]
        # TCP Flags
        flags = info.get("tcp_flags", {})
        if flags:
            active = [f for f, v in flags.items() if v]
            fields.append(("TCP Flags", "  ".join(active) if active else "—"))

        for i, (label, value) in enumerate(fields):
            bg = BG_CARD if i % 2 == 0 else BG_CARD2
            row = tk.Frame(frame, bg=bg)
            row.pack(fill=tk.X)
            tk.Label(row, text=f"  {label:<16}", font=FONT_LABEL_SM,
                     bg=bg, fg=TEXT_MUTED, width=18, anchor=tk.W).pack(side=tk.LEFT)
            tk.Label(row, text=str(value), font=FONT_MONO_SM,
                     bg=bg, fg=TEXT_PRIMARY, anchor=tk.W).pack(side=tk.LEFT, padx=(0, 10))

        tk.Button(self, text="Close", command=self.destroy,
                  font=FONT_LABEL_SM, bg=ACCENT_BLUE, fg="#000000",
                  bd=0, padx=14, pady=4, cursor="hand2").pack(pady=(0, 12))


# ---------------------------------------------------------------------------
# Main Application Window
# ---------------------------------------------------------------------------
class NetworkMonitorApp(tk.Tk):
    """Root window for Intrusion Detection through Ethical Packet Monitoring."""

    def __init__(self):
        super().__init__()
        self.title("🛡  Intrusion Detection through Ethical Packet Monitoring")
        self.geometry("1280x820")
        self.minsize(1040, 680)
        self.configure(bg=BG_DARK)

        # Application state
        self._monitor = NetworkMonitor()
        self._packet_count  = 0
        self._alert_count   = 0
        self._gui_lock      = threading.Lock()

        # Store latest packets for click-to-inspect
        self._packet_rows: list = []           # list of packet_info dicts (last 2000)
        self._max_rows = 2000

        # Build UI
        self._build_title_bar()
        self._build_dashboard_strip()
        self._build_filter_and_controls()
        self._build_tabs()
        self._build_export_toolbar()
        self._build_status_bar()

        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Start periodic dashboard refresh (every 1 s)
        self._refresh_dashboard()

        # Add traces for live filter updates
        self._ip_var.trace_add("write", self._on_filter_change)
        self._proto_var.trace_add("write", self._on_filter_change)
        self._port_var.trace_add("write", self._on_filter_change)

    def _on_filter_change(self, *args):
        """Callback when any filter variable changes."""
        filters_config = {
            "ip":       self._ip_var.get().strip(),
            "protocol": self._proto_var.get().strip(),
            "port":     self._port_var.get().strip(),
        }
        self._monitor.update_filters(filters_config)

    # -----------------------------------------------------------------------
    # UI Construction
    # -----------------------------------------------------------------------

    def _build_title_bar(self):
        bar = tk.Frame(self, bg=BG_PANEL, pady=8)
        bar.pack(fill=tk.X, side=tk.TOP)

        tk.Label(bar, text="🛡", font=("Segoe UI", 22),
                 bg=BG_PANEL, fg=ACCENT_BLUE).pack(side=tk.LEFT, padx=(16, 6))
        tk.Label(bar, text="Intrusion Detection through Ethical Packet Monitoring", font=FONT_TITLE,
                 bg=BG_PANEL, fg=TEXT_PRIMARY).pack(side=tk.LEFT)

    # --- Dashboard stat cards -----------------------------------------------

    def _build_dashboard_strip(self):
        outer = tk.Frame(self, bg=BG_DARK)
        outer.pack(fill=tk.X, padx=12, pady=(8, 0))

        cards_data = [
            ("📤 Packets Sent",      "0",   ACCENT_GREEN,  "_card_sent"),
            ("📥 Packets Received",  "0",   ACCENT_BLUE,   "_card_recv"),
            ("🔗 Active Connections","0",   ACCENT_PURPLE, "_card_conn"),
            ("📊 Protocol Mix",      "—",   ACCENT_ORANGE, "_card_proto"),
            ("⚠ Suspicious",        "0",   ACCENT_RED,    "_card_susp"),
        ]

        for label, initial, color, attr in cards_data:
            card = tk.Frame(outer, bg=BG_CARD, bd=0)
            card.pack(side=tk.LEFT, expand=True, fill=tk.BOTH, padx=4, pady=4)
            tk.Label(card, text=label, font=FONT_CARD_LBL,
                     bg=BG_CARD, fg=TEXT_MUTED).pack(pady=(10, 0))
            val_lbl = tk.Label(card, text=initial, font=FONT_CARD_NUM,
                               bg=BG_CARD, fg=color)
            val_lbl.pack(pady=(2, 10))
            setattr(self, attr, val_lbl)

    # --- Filter + controls --------------------------------------------------

    def _build_filter_and_controls(self):
        outer = tk.Frame(self, bg=BG_DARK)
        outer.pack(fill=tk.X, padx=12, pady=(6, 0))

        # --- Filters ---
        fltr = tk.LabelFrame(outer, text="  Filters  ", bg=BG_PANEL,
                             fg=ACCENT_BLUE, font=FONT_HEADING, bd=1,
                             relief=tk.FLAT, labelanchor="nw")
        fltr.pack(side=tk.LEFT, fill=tk.X, expand=True)

        row = tk.Frame(fltr, bg=BG_PANEL)
        row.pack(fill=tk.X, padx=8, pady=6)

        self._add_label(row, "IP:").grid(row=0, column=0, sticky=tk.W, padx=(0, 4))
        self._ip_var = tk.StringVar()
        self._add_entry(row, self._ip_var, width=16).grid(row=0, column=1, padx=(0, 16))

        self._add_label(row, "Protocol:").grid(row=0, column=2, sticky=tk.W, padx=(0, 4))
        self._proto_var = tk.StringVar(value="")
        proto_combo = ttk.Combobox(row, textvariable=self._proto_var,
                                   values=PROTOCOL_OPTIONS, state="readonly", width=9,
                                   font=FONT_LABEL)
        proto_combo.grid(row=0, column=3, padx=(0, 16))
        self._style_combobox(proto_combo)

        self._add_label(row, "Port:").grid(row=0, column=4, sticky=tk.W, padx=(0, 4))
        self._port_var = tk.StringVar()
        self._add_entry(row, self._port_var, width=7).grid(row=0, column=5, padx=(0, 10))

        tk.Button(row, text="✖ Clear", command=self._clear_filters,
                  font=FONT_LABEL_SM, bg=BG_CARD, fg=TEXT_MUTED,
                  activebackground=BG_DARK, bd=0, padx=8, pady=2,
                  cursor="hand2").grid(row=0, column=6)

        # --- Buttons ---
        btn_frame = tk.Frame(outer, bg=BG_DARK)
        btn_frame.pack(side=tk.LEFT, padx=(10, 0))

        self._start_btn = tk.Button(
            btn_frame, text="▶  Start", command=self._start_monitoring,
            font=("Segoe UI Bold", 11), bg=ACCENT_GREEN, fg="#000000",
            activebackground="#2ea043", bd=0, padx=16, pady=6, cursor="hand2")
        self._start_btn.pack(side=tk.LEFT, padx=(0, 8))

        self._stop_btn = tk.Button(
            btn_frame, text="⏹  Stop", command=self._stop_monitoring,
            state=tk.DISABLED, font=("Segoe UI Bold", 11),
            bg=BG_CARD, fg=TEXT_MUTED, bd=0, padx=16, pady=6, cursor="hand2")
        self._stop_btn.pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(btn_frame, text="🗑 Clear", command=self._clear_display,
                  font=FONT_LABEL_SM, bg=BG_CARD, fg=TEXT_MUTED,
                  bd=0, padx=10, pady=6, cursor="hand2").pack(side=tk.LEFT)

    # --- Flow Visualizer (inside tab 1) ------------------------------------

    def _build_flow_visualizer(self, parent):
        frame = tk.LabelFrame(parent, text="  📡 Packet Flow  ",
                              bg=BG_PANEL, fg=ACCENT_GREEN, font=FONT_HEADING,
                              bd=1, relief=tk.FLAT, labelanchor="nw")
        frame.pack(fill=tk.X, padx=6, pady=(4, 0))

        inner = tk.Frame(frame, bg=BG_PANEL)
        inner.pack(pady=8, padx=12)

        self._flow_send = tk.Label(inner, text="[ SEND ]", font=("Segoe UI Bold", 11),
                                   bg=BG_CARD, fg=TEXT_MUTED, width=10, pady=6)
        self._flow_send.pack(side=tk.LEFT, padx=4)

        tk.Label(inner, text="  →  ", font=("Segoe UI", 14),
                 bg=BG_PANEL, fg=TEXT_MUTED).pack(side=tk.LEFT)

        self._flow_recv = tk.Label(inner, text="[ RECEIVE ]", font=("Segoe UI Bold", 11),
                                   bg=BG_CARD, fg=TEXT_MUTED, width=10, pady=6)
        self._flow_recv.pack(side=tk.LEFT, padx=4)

        tk.Label(inner, text="  →  ", font=("Segoe UI", 14),
                 bg=BG_PANEL, fg=TEXT_MUTED).pack(side=tk.LEFT)

        self._flow_ack = tk.Label(inner, text="[ ACK ]", font=("Segoe UI Bold", 11),
                                  bg=BG_CARD, fg=TEXT_MUTED, width=10, pady=6)
        self._flow_ack.pack(side=tk.LEFT, padx=4)

    # --- TCP Handshake panel (inside tab 1) ---------------------------------

    def _build_handshake_panel(self, parent):
        frame = tk.LabelFrame(parent, text="  🤝 TCP Handshake Monitor  ",
                              bg=BG_PANEL, fg=ACCENT_PURPLE, font=FONT_HEADING,
                              bd=1, relief=tk.FLAT, labelanchor="nw")
        frame.pack(fill=tk.BOTH, expand=True, padx=6, pady=(4, 0))

        hdr = tk.Frame(frame, bg=BG_CARD2)
        hdr.pack(fill=tk.X, padx=4, pady=(4, 0))
        for col, width, anchor in [("Time", 8, tk.W), ("Event", 20, tk.W),
                                    ("Source", 22, tk.W), ("Destination", 22, tk.W)]:
            tk.Label(hdr, text=col, font=FONT_MONO_SM, bg=BG_CARD2,
                     fg=ACCENT_BLUE, width=width, anchor=anchor).pack(side=tk.LEFT, padx=2)

        self._hs_text = scrolledtext.ScrolledText(
            frame, bg=BG_DARK, fg=TEXT_PRIMARY, font=FONT_MONO_SM,
            state=tk.DISABLED, height=7, relief=tk.FLAT, padx=6, pady=4)
        self._hs_text.pack(fill=tk.BOTH, expand=True, padx=4, pady=(0, 4))
        self._hs_text.tag_config("syn",   foreground=ACCENT_YELLOW)
        self._hs_text.tag_config("synack", foreground=ACCENT_ORANGE)
        self._hs_text.tag_config("ack",   foreground=ACCENT_GREEN)
        self._hs_text.tag_config("estab", foreground=ACCENT_GREEN)

    # --- Tabs ---------------------------------------------------------------

    def _build_tabs(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background=BG_DARK, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_CARD, foreground=TEXT_MUTED,
                        font=FONT_LABEL_SM, padding=[12, 5])
        style.map("TNotebook.Tab",
                  background=[("selected", BG_PANEL)],
                  foreground=[("selected", TEXT_PRIMARY)])

        self._notebook = ttk.Notebook(self)
        self._notebook.pack(fill=tk.BOTH, expand=True, padx=12, pady=(6, 0))

        self._tab_dashboard    = tk.Frame(self._notebook, bg=BG_DARK)
        self._tab_traffic      = tk.Frame(self._notebook, bg=BG_DARK)
        self._tab_graphs       = tk.Frame(self._notebook, bg=BG_DARK)
        self._tab_connections  = tk.Frame(self._notebook, bg=BG_DARK)
        self._tab_intelligence = tk.Frame(self._notebook, bg=BG_DARK)
        self._tab_alerts       = tk.Frame(self._notebook, bg=BG_DARK)

        self._notebook.add(self._tab_dashboard,    text="📊 Dashboard")
        self._notebook.add(self._tab_traffic,      text="📡 Live Traffic")
        self._notebook.add(self._tab_graphs,       text="📈 Graphs")
        self._notebook.add(self._tab_connections,  text="🔗 Connections")
        self._notebook.add(self._tab_intelligence, text="🧠 Intelligence")
        self._notebook.add(self._tab_alerts,       text="🔔 Alerts")

        self._build_tab_dashboard()
        self._build_tab_traffic()
        self._build_tab_graphs()
        self._build_tab_connections()
        self._build_tab_intelligence()
        self._build_tab_alerts()

    def _build_tab_dashboard(self):
        self._build_flow_visualizer(self._tab_dashboard)
        self._build_handshake_panel(self._tab_dashboard)

    def _build_tab_traffic(self):
        frame = tk.Frame(self._tab_traffic, bg=BG_DARK)
        frame.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        header = tk.Label(
            frame,
            text=f"{'TIMESTAMP':<22}{'SRC IP':<18}{'DST IP':<18}{'PROTO':<8}"
                 f"{'SRC PRT':<10}{'DST PRT':<10}{'SIZE':>8}  {'TTL':<5}",
            font=FONT_MONO_SM, bg=BG_CARD2, fg=ACCENT_BLUE, anchor=tk.W, padx=8, pady=4)
        header.pack(fill=tk.X, pady=(0, 0))

        self._traffic_text = scrolledtext.ScrolledText(
            frame, bg=BG_DARK, fg=TEXT_PRIMARY, font=FONT_MONO,
            state=tk.DISABLED, wrap=tk.NONE, relief=tk.FLAT, padx=8, pady=4)
        self._traffic_text.pack(fill=tk.BOTH, expand=True)
        self._traffic_text.tag_config("tcp",   foreground=ACCENT_BLUE)
        self._traffic_text.tag_config("udp",   foreground=ACCENT_GREEN)
        self._traffic_text.tag_config("icmp",  foreground=ACCENT_YELLOW)
        self._traffic_text.tag_config("other", foreground=TEXT_MUTED)

        # Click binding for packet detail popup
        self._traffic_text.bind("<ButtonRelease-1>", self._on_traffic_click)

    def _build_tab_graphs(self):
        if not HAS_MATPLOTLIB:
            tk.Label(self._tab_graphs,
                     text="⚠  matplotlib not installed.\nRun:  pip install matplotlib",
                     font=FONT_HEADING, bg=BG_DARK, fg=ACCENT_YELLOW).pack(expand=True)
            return

        self._fig, (self._ax_pps, self._ax_pie) = plt.subplots(
            1, 2, figsize=(12, 4), facecolor=BG_DARK)
        self._fig.subplots_adjust(left=0.08, right=0.97, top=0.88, bottom=0.18,
                                   wspace=0.35)

        for ax in (self._ax_pps, self._ax_pie):
            ax.set_facecolor(BG_PANEL)
            for spine in ax.spines.values():
                spine.set_color(BG_CARD2)

        self._apply_graph_labels()

        self._canvas_graph = FigureCanvasTkAgg(self._fig, master=self._tab_graphs)
        self._canvas_graph.get_tk_widget().pack(fill=tk.BOTH, expand=True,
                                                 padx=8, pady=8)
        
        # Add Matplotlib Toolbar for Zooming/Panning
        from matplotlib.backends.backend_tkagg import NavigationToolbar2Tk
        self._toolbar = NavigationToolbar2Tk(self._canvas_graph, self._tab_graphs)
        self._toolbar.update()
        self._toolbar.config(background=BG_PANEL)
        for child in self._toolbar.winfo_children():
            child.config(background=BG_PANEL)

    def _apply_graph_labels(self):
        """Apply labels and titles to graphs, ensuring they persist after cla()."""
        self._ax_pps.set_title("Packets Per Second (last 60 s)",
                                color=TEXT_PRIMARY, fontsize=10, pad=10)
        self._ax_pps.tick_params(colors=TEXT_MUTED, labelsize=8)
        self._ax_pps.set_xlabel("Second bucket (0–59)", color=TEXT_MUTED, fontsize=8)
        self._ax_pps.set_ylabel("Packets",              color=TEXT_MUTED, fontsize=8)

        self._ax_pie.set_title("Protocol Distribution",
                                color=TEXT_PRIMARY, fontsize=10, pad=10)


    def _build_tab_connections(self):
        frame = tk.Frame(self._tab_connections, bg=BG_DARK)
        frame.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        cols = ("src", "dst", "src_port", "dst_port", "state")
        self._conn_tree = ttk.Treeview(frame, columns=cols, show="headings",
                                        style="Dark.Treeview")
        style = ttk.Style()
        style.configure("Dark.Treeview", background=BG_DARK, foreground=TEXT_PRIMARY,
                        fieldbackground=BG_DARK, rowheight=22, font=FONT_MONO_SM)
        style.configure("Dark.Treeview.Heading", background=BG_CARD2,
                        foreground=ACCENT_BLUE, font=FONT_LABEL_SM)
        style.map("Dark.Treeview", background=[("selected", BG_CARD2)])

        for col, hdr, width in [
            ("src",      "Source IP",   140),
            ("dst",      "Dest IP",     140),
            ("src_port", "Src Port",    80),
            ("dst_port", "Dst Port",    80),
            ("state",    "State",       130),
        ]:
            self._conn_tree.heading(col, text=hdr)
            self._conn_tree.column(col, width=width, minwidth=60, anchor=tk.W)

        vsb = ttk.Scrollbar(frame, orient=tk.VERTICAL,
                             command=self._conn_tree.yview)
        self._conn_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self._conn_tree.pack(fill=tk.BOTH, expand=True)

        self._conn_tree.tag_configure("established", foreground=ACCENT_GREEN)
        self._conn_tree.tag_configure("syn",         foreground=ACCENT_YELLOW)
        self._conn_tree.tag_configure("fin",         foreground=TEXT_MUTED)

    def _build_tab_intelligence(self):
        outer = tk.Frame(self._tab_intelligence, bg=BG_DARK)
        outer.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        # Three-column layout
        col1 = tk.LabelFrame(outer, text="  🌐 Top Source IPs  ",
                              bg=BG_PANEL, fg=ACCENT_BLUE, font=FONT_HEADING,
                              bd=1, relief=tk.FLAT)
        col1.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 4))

        col2 = tk.LabelFrame(outer, text="  🔌 Top Ports  ",
                              bg=BG_PANEL, fg=ACCENT_PURPLE, font=FONT_HEADING,
                              bd=1, relief=tk.FLAT)
        col2.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=4)

        col3 = tk.LabelFrame(outer, text="  💾 Data Usage per IP  ",
                              bg=BG_PANEL, fg=ACCENT_ORANGE, font=FONT_HEADING,
                              bd=1, relief=tk.FLAT)
        col3.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0))

        self._intel_ip_text   = self._build_intel_text(col1)
        self._intel_port_text = self._build_intel_text(col2)
        self._intel_bytes_text = self._build_intel_text(col3)

    def _build_intel_text(self, parent) -> scrolledtext.ScrolledText:
        t = scrolledtext.ScrolledText(parent, bg=BG_DARK, fg=TEXT_PRIMARY,
                                       font=FONT_MONO_SM, state=tk.DISABLED,
                                       relief=tk.FLAT, padx=6, pady=4)
        t.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)
        return t

    def _build_tab_alerts(self):
        frame = tk.Frame(self._tab_alerts, bg=BG_DARK)
        frame.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        legend = tk.Frame(frame, bg=BG_PANEL)
        legend.pack(fill=tk.X, pady=(0, 4))
        for emoji, label, color in [
            ("🔴", "PORT SCAN / BRUTE FORCE", ACCENT_RED),
            ("🟠", "REPEATED CONNECTIONS",    ACCENT_ORANGE),
            ("🟡", "HIGH TRAFFIC",            ACCENT_YELLOW),
            ("🔵", "DATA EXFIL",              ACCENT_BLUE),
            ("⚪", "UNKNOWN IP",              TEXT_MUTED),
        ]:
            tk.Label(legend, text=f"  {emoji} {label}", font=FONT_LABEL_SM,
                     bg=BG_PANEL, fg=color).pack(side=tk.LEFT, padx=4)

        self._alert_text = scrolledtext.ScrolledText(
            frame, bg="#0d0a0a", fg=ACCENT_RED, font=("Segoe UI", 9),
            state=tk.DISABLED, relief=tk.FLAT, padx=8, pady=4)
        self._alert_text.pack(fill=tk.BOTH, expand=True)

    def _build_export_toolbar(self):
        bar = tk.Frame(self, bg=BG_PANEL)
        bar.pack(fill=tk.X, padx=12, pady=(4, 0))

        for text, cmd, color in [
            ("📤 Export CSV",       self._export_csv,     ACCENT_BLUE),
            ("📄 Generate PDF",     self._generate_pdf,   ACCENT_PURPLE),
            ("💾 Save Alerts",      self._save_alerts,    ACCENT_ORANGE),
        ]:
            tk.Button(bar, text=text, command=cmd, font=FONT_LABEL_SM,
                      bg=BG_CARD, fg=color, activebackground=BG_CARD2,
                      activeforeground=color, bd=0, padx=14, pady=5,
                      cursor="hand2").pack(side=tk.LEFT, padx=(0, 6), pady=4)

    def _build_status_bar(self):
        bar = tk.Frame(self, bg=BG_CARD, height=26)
        bar.pack(fill=tk.X, side=tk.BOTTOM)
        bar.pack_propagate(False)

        self._status_indicator = tk.Label(bar, text="●", font=("Segoe UI", 12),
                                           bg=BG_CARD, fg=TEXT_MUTED)
        self._status_indicator.pack(side=tk.LEFT, padx=(10, 4))

        self._status_label = tk.Label(bar, text="Idle — not monitoring",
                                       font=FONT_LABEL_SM, bg=BG_CARD, fg=TEXT_MUTED)
        self._status_label.pack(side=tk.LEFT)

        self._pkt_count_label = tk.Label(bar, text="Packets: 0   |   Alerts: 0",
                                          font=FONT_LABEL_SM, bg=BG_CARD, fg=TEXT_MUTED)
        self._pkt_count_label.pack(side=tk.RIGHT, padx=12)

    # -----------------------------------------------------------------------
    # Periodic Refresh
    # -----------------------------------------------------------------------

    def _refresh_dashboard(self):
        """Scheduled every 1 000 ms to update dashboard cards, graphs, connections."""
        if self._monitor.is_running():
            stats = self._monitor.get_stats()
            self._update_dashboard_cards(stats)
            self._refresh_connections()
            self._refresh_handshake()
            self._refresh_intelligence()
            if HAS_MATPLOTLIB:
                self._refresh_graphs(stats)

        self.after(1000, self._refresh_dashboard)

    def _update_dashboard_cards(self, stats: dict):
        self._card_sent.config(text=str(stats.get("packets_sent", 0)))
        self._card_recv.config(text=str(stats.get("packets_recv", 0)))
        self._card_conn.config(text=str(stats.get("active_connections", 0)))
        self._card_susp.config(text=str(stats.get("suspicious_count", 0)))

        # Protocol mix
        counts = stats.get("proto_counts", {})
        total  = sum(counts.values()) or 1
        parts  = []
        for proto, color in [("TCP", "TCP"), ("UDP", "UDP"), ("ICMP", "ICMP")]:
            pct = int(counts.get(proto, 0) * 100 / total)
            if pct:
                parts.append(f"{proto} {pct}%")
        self._card_proto.config(text=" / ".join(parts) if parts else "—")

    def _refresh_connections(self):
        sessions = self._monitor.connection_tracker.get_active_sessions()
        # Clear and repopulate
        for row in self._conn_tree.get_children():
            self._conn_tree.delete(row)
        for s in sessions:
            state = s.get("state", "")
            if state == "ESTABLISHED":
                tag = "established"
            elif "SYN" in state:
                tag = "syn"
            else:
                tag = "fin"
            self._conn_tree.insert("", tk.END, values=(
                s.get("src_ip", ""), s.get("dst_ip", ""),
                s.get("src_port", ""), s.get("dst_port", ""),
                state,
            ), tags=(tag,))

    def _refresh_handshake(self):
        events = self._monitor.connection_tracker.get_handshake_events(40)
        self._hs_text.config(state=tk.NORMAL)
        self._hs_text.delete("1.0", tk.END)
        for ev in reversed(events):
            ev_type = ev.get("type", "")
            line = (f"{ev.get('time',''):<10}"
                    f"{ev_type:<22}"
                    f"{ev.get('src',''):<24}"
                    f"{ev.get('dst','')}\n")
            if "SYN-ACK" in ev_type:
                tag = "synack"
            elif "SYN" in ev_type:
                tag = "syn"
            elif "ESTABLISHED" in ev_type:
                tag = "estab"
            else:
                tag = "ack"
            self._hs_text.insert(tk.END, line, tag)
        self._hs_text.config(state=tk.DISABLED)

    def _refresh_intelligence(self):
        intel = self._monitor.logger.get_intelligence(top_n=8)

        def fill(widget, rows, fmt):
            widget.config(state=tk.NORMAL)
            widget.delete("1.0", tk.END)
            for item in rows:
                widget.insert(tk.END, fmt(item) + "\n")
            widget.config(state=tk.DISABLED)

        fill(self._intel_ip_text,    intel["top_ips"],
             lambda x: f"{x[0]:<22} {x[1]:>6} pkts")
        fill(self._intel_port_text,  intel["top_ports"],
             lambda x: f":{x[0]:<20} {x[1]:>6} hits")
        fill(self._intel_bytes_text, intel["ip_bytes"],
             lambda x: f"{x[0]:<22} {x[1]//1024:>5} KB")

    def _refresh_graphs(self, stats: dict):
        pps = stats.get("pps_ring", [0] * 60)
        counts = stats.get("proto_counts", {})

        # PPS bar chart
        self._ax_pps.cla()
        self._ax_pps.set_facecolor(BG_PANEL)
        for spine in self._ax_pps.spines.values():
            spine.set_color(BG_CARD2)
        
        self._ax_pps.bar(range(60), pps, color=ACCENT_BLUE, width=0.8)

        # Protocol pie
        self._ax_pie.cla()
        self._ax_pie.set_facecolor(BG_PANEL)
        
        if counts:
            labels = list(counts.keys())
            values = list(counts.values())
            palette = [ACCENT_BLUE, ACCENT_GREEN, ACCENT_YELLOW,
                       ACCENT_ORANGE, ACCENT_PURPLE]
            colors = palette[:len(labels)]
            self._ax_pie.pie(values, labels=labels, colors=colors,
                              textprops={"color": TEXT_PRIMARY, "fontsize": 8},
                              autopct="%1.0f%%", pctdistance=0.75)
        else:
            self._ax_pie.text(0.5, 0.5, "No data", ha="center", va="center",
                                color=TEXT_MUTED, fontsize=10, transform=self._ax_pie.transAxes)

        # Re-apply labels after clearing
        self._apply_graph_labels()
        self._canvas_graph.draw()

    # -----------------------------------------------------------------------
    # Control Handlers
    # -----------------------------------------------------------------------

    def _start_monitoring(self):
        port_str = self._port_var.get().strip()
        if port_str and not self._validate_port(port_str):
            messagebox.showerror("Invalid Port",
                                  "Port must be a number between 1 and 65535.")
            return

        filters_config = {
            "ip":       self._ip_var.get().strip(),
            "protocol": self._proto_var.get().strip(),
            "port":     port_str,
        }

        self._packet_count = 0
        self._alert_count  = 0
        self._packet_rows.clear()

        self._monitor.start_capture(
            filters_config=filters_config,
            packet_callback=self._on_packet,
            alert_callback=self._on_alert,
        )

        self._start_btn.config(state=tk.DISABLED, bg=BG_CARD, fg=TEXT_MUTED)
        self._stop_btn.config(state=tk.NORMAL, bg=ACCENT_RED, fg="#ffffff")
        self._update_status("🔴 Monitoring live…", active=True)

    def _stop_monitoring(self):
        self._monitor.stop_capture()
        self._start_btn.config(state=tk.NORMAL, bg=ACCENT_GREEN, fg="#000000")
        self._stop_btn.config(state=tk.DISABLED, bg=BG_CARD, fg=TEXT_MUTED)
        self._update_status("⏹ Stopped", active=False)

    def _clear_filters(self):
        self._ip_var.set("")
        self._proto_var.set("")
        self._port_var.set("")

    def _clear_display(self):
        self._set_text_widget(self._traffic_text, "")
        with self._gui_lock:
            self._packet_rows.clear()

    # -----------------------------------------------------------------------
    # Callbacks from NetworkMonitor
    # -----------------------------------------------------------------------

    def _on_packet(self, packet_info: dict):
        self.after(0, self._display_packet, packet_info)

    def _on_alert(self, alert_msg: str):
        self.after(0, self._display_alert, alert_msg)

    # -----------------------------------------------------------------------
    # GUI Update Helpers
    # -----------------------------------------------------------------------

    def _display_packet(self, info: dict):
        proto = info.get("protocol", "Other")
        ttl   = info.get("ttl", "")
        line = (
            f"{info.get('timestamp',''):<22}"
            f"{str(info.get('src_ip','')):<18}"
            f"{str(info.get('dst_ip','')):<18}"
            f"{proto:<8}"
            f"{str(info.get('src_port','')):<10}"
            f"{str(info.get('dst_port','')):<10}"
            f"{str(info.get('size',''))!s:>8}  "
            f"{str(ttl):<5}\n"
        )
        tag = proto.lower() if proto.lower() in ("tcp", "udp", "icmp") else "other"

        self._traffic_text.config(state=tk.NORMAL)
        self._traffic_text.insert(tk.END, line, tag)
        self._traffic_text.see(tk.END)
        self._traffic_text.config(state=tk.DISABLED)

        # Store info for click-to-inspect
        with self._gui_lock:
            self._packet_rows.append(info)
            if len(self._packet_rows) > self._max_rows:
                self._packet_rows.pop(0)
                # Keep text widget in sync by removing the oldest line
                self._traffic_text.config(state=tk.NORMAL)
                self._traffic_text.delete("1.0", "2.0")
                self._traffic_text.config(state=tk.DISABLED)

        self._packet_count += 1
        self._refresh_counter()

        # Flow visualizer animation
        src_ip = info.get("src_ip", "")
        flags  = info.get("tcp_flags", {})
        from network_monitor import LOCAL_IP
        if src_ip == LOCAL_IP:
            self._flash(self._flow_send, ACCENT_GREEN)
        else:
            self._flash(self._flow_recv, ACCENT_BLUE)

        if flags.get("ACK") and not flags.get("SYN"):
            self._flash(self._flow_ack, ACCENT_PURPLE)

    def _display_alert(self, alert_msg: str):
        timestamp = datetime.now().strftime("%H:%M:%S")
        line = f"[{timestamp}]  {alert_msg}\n"
        self._alert_text.config(state=tk.NORMAL)
        self._alert_text.insert(tk.END, line)
        self._alert_text.see(tk.END)
        self._alert_text.config(state=tk.DISABLED)

        self._alert_count += 1
        self._refresh_counter()

    def _on_traffic_click(self, event):
        """Open packet detail popup when user clicks on a traffic row."""
        idx = self._traffic_text.index(f"@{event.x},{event.y}")
        line_num = int(idx.split(".")[0]) - 1   # 0-indexed
        with self._gui_lock:
            if 0 <= line_num < len(self._packet_rows):
                info = self._packet_rows[line_num]
                PacketDetailDialog(self, info)

    def _flash(self, widget: tk.Label, color: str):
        """Flash a label with the given highlight color for 300 ms."""
        widget.config(bg=color, fg="#000000")
        self.after(300, lambda: widget.config(bg=BG_CARD, fg=TEXT_MUTED))

    def _update_status(self, message: str, active: bool):
        colour = ACCENT_GREEN if active else TEXT_MUTED
        self._status_indicator.config(fg=colour)
        self._status_label.config(text=message, fg=colour)

    def _refresh_counter(self):
        self._pkt_count_label.config(
            text=f"Packets: {self._packet_count}   |   Alerts: {self._alert_count}"
        )

    # -----------------------------------------------------------------------
    # Export Handlers
    # -----------------------------------------------------------------------

    def _export_csv(self):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"packets_{ts}.csv"
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile=default_name,
            title="Export Packets as CSV",
        )
        if not path:
            return
        try:
            count = self._monitor.logger.export_csv(path)
            messagebox.showinfo("Export CSV",
                                f"✅ Exported {count} packets to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))

    def _generate_pdf(self):
        if not HAS_FPDF:
            messagebox.showwarning(
                "Missing Library",
                "fpdf2 is not installed.\nRun:  pip install fpdf2",
            )
            return
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"network_report_{ts}.pdf"
        path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
            initialfile=default_name,
            title="Save PDF Report",
        )
        if not path:
            return
        try:
            self._build_pdf_report(path)
            messagebox.showinfo("PDF Report", f"✅ Report saved to:\n{path}")
        except Exception as e:
            messagebox.showerror("PDF Error", str(e))

    def _build_pdf_report(self, path: str):
        stats   = self._monitor.get_stats()
        intel   = self._monitor.logger.get_intelligence(top_n=10)
        alerts  = self._monitor.get_alerts()

        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 10, "Intrusion Detection through Ethical Packet Monitoring - Report", ln=True, align="C")
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(0, 7, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                 ln=True, align="C")
        pdf.ln(4)

        # Summary Stats
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Traffic Summary", ln=True)
        pdf.set_font("Helvetica", "", 10)
        rows = [
            ("Packets Sent",         stats.get("packets_sent", 0)),
            ("Packets Received",     stats.get("packets_recv", 0)),
            ("Active Connections",   stats.get("active_connections", 0)),
            ("Suspicious Events",    stats.get("suspicious_count", 0)),
        ]
        for label, val in rows:
            pdf.cell(60, 7, label + ":", border=0)
            pdf.cell(0, 7, str(val), ln=True)

        # Protocol Distribution
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Protocol Distribution", ln=True)
        pdf.set_font("Helvetica", "", 10)
        for proto, cnt in stats.get("proto_counts", {}).items():
            pdf.cell(60, 7, proto + ":", border=0)
            pdf.cell(0, 7, str(cnt) + " packets", ln=True)

        # Top IPs
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Top Source IPs", ln=True)
        pdf.set_font("Helvetica", "", 10)
        for ip, cnt in intel.get("top_ips", []):
            pdf.cell(80, 7, ip, border=0)
            pdf.cell(0, 7, f"{cnt} packets", ln=True)

        # Top Ports
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Top Destination Ports", ln=True)
        pdf.set_font("Helvetica", "", 10)
        for port, cnt in intel.get("top_ports", []):
            pdf.cell(80, 7, f"Port {port}", border=0)
            pdf.cell(0, 7, f"{cnt} hits", ln=True)

        # Alerts
        if alerts:
            pdf.ln(3)
            pdf.set_font("Helvetica", "B", 12)
            pdf.cell(0, 8, f"Alerts ({len(alerts)} total)", ln=True)
            pdf.set_font("Helvetica", "", 8)
            for alert in alerts[-30:]:   # last 30 alerts
                # Strip emoji and high Unicode symbols for PDF compatibility (Latin-1 range only)
                clean = "".join(c for c in alert if ord(c) <= 255)
                pdf.multi_cell(0, 6, clean)

        # Graphs
        if HAS_MATPLOTLIB and hasattr(self, '_fig') and self._fig is not None:
            import tempfile
            try:
                with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
                    self._fig.savefig(tmp.name, bbox_inches="tight", facecolor=self._fig.get_facecolor(), dpi=150)
                
                pdf.add_page()
                pdf.set_font("Helvetica", "B", 16)
                pdf.cell(0, 10, "Traffic Visualizations", ln=True, align="C")
                pdf.ln(5)
                pdf.image(tmp.name, x=10, w=190)
                
                try:
                    os.remove(tmp.name)
                except OSError:
                    pass
            except Exception as e:
                print(f"[PDF Graphs Error] Failed to attach graphs: {e}")

        pdf.output(path)

    def _save_alerts(self):
        alerts = self._monitor.get_alerts()
        if not alerts:
            messagebox.showinfo("Save Alerts", "No alerts to save yet.")
            return
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialfile=f"alerts_{ts}.txt",
            title="Save Alert Log",
        )
        if not path:
            return
        try:
            count = self._monitor.logger.save_alerts(path, alerts)
            messagebox.showinfo("Saved", f"✅ {count} alerts saved to:\n{path}")
        except Exception as e:
            messagebox.showerror("Save Failed", str(e))

    # -----------------------------------------------------------------------
    # Static Helper Builders
    # -----------------------------------------------------------------------

    @staticmethod
    def _add_label(parent, text: str) -> tk.Label:
        return tk.Label(parent, text=text, font=FONT_LABEL_SM,
                        bg=BG_PANEL, fg=TEXT_MUTED)

    @staticmethod
    def _add_entry(parent, var: tk.StringVar, width: int = 14) -> tk.Entry:
        return tk.Entry(parent, textvariable=var, font=FONT_LABEL,
                        bg=BG_CARD, fg=TEXT_PRIMARY, insertbackground=ACCENT_BLUE,
                        relief=tk.FLAT, width=width)

    @staticmethod
    def _style_combobox(combo: ttk.Combobox):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TCombobox", fieldbackground=BG_CARD, background=BG_CARD,
                        foreground=TEXT_PRIMARY, selectbackground=ACCENT_BLUE,
                        selectforeground=TEXT_PRIMARY)

    @staticmethod
    def _set_text_widget(widget: scrolledtext.ScrolledText, text: str):
        widget.config(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, text)
        widget.config(state=tk.DISABLED)

    @staticmethod
    def _validate_port(port_str: str) -> bool:
        try:
            p = int(port_str)
            return 1 <= p <= 65535
        except ValueError:
            return False

    # -----------------------------------------------------------------------
    # Window Close
    # -----------------------------------------------------------------------

    def _on_close(self):
        if self._monitor.is_running():
            self._monitor.stop_capture()
        if HAS_MATPLOTLIB:
            plt.close("all")
        self.destroy()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    app = NetworkMonitorApp()
    app.mainloop()
