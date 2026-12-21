"""
GUI.py - Tkinter user interface for the
         BUSINESS FILE ENCRYPTION FORENSIC INVESTIGATOR

This file contains ONLY the graphical user interface. All investigation work
(metadata, detection rules, ransom notes, backup comparison, hashing and the
report) is done by logic.py.

Run on Ubuntu with:   python3 GUI.py
"""

import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

import logic

# ---------------------------------------------------------------------------
# Appearance (light, calm theme)
# ---------------------------------------------------------------------------

COLORS = {
    "bg": "#f5f6f8",          # window background, tab strip, status bar
    "surface": "#ffffff",     # header, tab pages, cards, tables, text areas
    "border": "#dfe3e8",
    "text": "#1f2933",
    "muted": "#6b7785",
    "accent": "#2f6fa3",
    "selection": "#dbe8f4",
    "hover": "#edf1f5",
    "accent_hover": "#285f8c",
    "disabled_bg": "#eef0f3",
    "disabled_text": "#a3acb6",
    "scroll": "#d3d9df",
    "scroll_active": "#b9c1ca",
}

# Colour of the small dot shown in front of each table row
CLASS_COLORS = {
    logic.NORMAL: "#3f9d5b",
    logic.SUSPICIOUS: "#d39b1f",
    logic.POSSIBLE_ENCRYPTION: "#c94a3f",
    logic.FURTHER_INVESTIGATION: "#7a68c9",
}

CONFIDENCE_COLORS = {"High": "#c94a3f", "Medium": "#d39b1f", "Low": "#9aa5b1"}

STATUS_COLORS = {
    logic.STATUS_UNCHANGED: "#3f9d5b",
    logic.STATUS_SIZE_DIFFERS: "#c94a3f",
    logic.STATUS_HASH_DIFFERS: "#c94a3f",
    logic.STATUS_MISSING_FROM_BACKUP: "#d39b1f",
    logic.STATUS_MISSING_FROM_EVIDENCE: "#d39b1f",
    logic.STATUS_NOT_COMPARED: "#7a68c9",
}

FONT = "DejaVu Sans"
MONO = "DejaVu Sans Mono"

ALL_FILES = "All files"
ALL_STATUSES = "All results"


class ForensicApp(tk.Tk):
    """Main application window."""

    def __init__(self):
        super().__init__()
        self.title(logic.APP_TITLE)
        self.geometry("1280x800")
        self.minsize(1080, 680)
        self.configure(bg=COLORS["bg"])

        # Application state
        self.evidence_var = tk.StringVar()
        self.backup_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready. Select an evidence folder to begin.")
        self.progress_var = tk.StringVar(value="No investigation has been run yet.")
        self.results = None
        self.report_text = ""
        self.busy = False
        self.task_queue = queue.Queue()
        self.action_buttons = []

        self._configure_style()
        self._make_dot_images()
        self._build_header()
        self._build_status_bar()
        self._build_notebook()
        self._update_dashboard()
        self.after(100, self._poll_queue)

    # ------------------------------------------------------------------
    # Styling
    # ------------------------------------------------------------------

    def _configure_style(self):
        c = COLORS
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=c["surface"], foreground=c["text"],
                        fieldbackground=c["surface"], bordercolor=c["border"],
                        lightcolor=c["surface"], darkcolor=c["surface"],
                        troughcolor=c["bg"], focuscolor=c["accent"],
                        selectbackground=c["selection"], selectforeground=c["text"],
                        insertcolor=c["text"], font=(FONT, 10))
        style.configure("Header.TFrame", background=c["surface"])
        style.configure("Header.TLabel", font=(FONT, 15))
        style.configure("Status.TFrame", background=c["bg"])
        style.configure("Status.TLabel", background=c["bg"])
        style.configure("Muted.TLabel", foreground=c["muted"])
        style.configure("Section.TLabel", font=(FONT, 11, "bold"))
        style.configure("CardValue.TLabel", font=(FONT, 22))
        style.configure("CardCaption.TLabel", foreground=c["muted"], font=(FONT, 9))

        style.configure("TNotebook", background=c["bg"], borderwidth=1,
                        tabmargins=(8, 8, 8, 0))
        style.configure("TNotebook.Tab", background=c["bg"], foreground=c["muted"],
                        lightcolor=c["bg"], padding=(14, 6))
        style.map("TNotebook.Tab",
                  background=[("selected", c["surface"]), ("active", c["hover"])],
                  lightcolor=[("selected", c["surface"]), ("active", c["hover"])],
                  foreground=[("selected", c["text"]), ("active", c["text"])])

        style.configure("TButton", padding=(12, 5), focusthickness=0)
        style.map("TButton",
                  background=[("disabled", c["disabled_bg"]), ("pressed", c["selection"]),
                              ("active", c["hover"])],
                  lightcolor=[("disabled", c["disabled_bg"]), ("pressed", c["selection"]),
                              ("active", c["hover"])],
                  darkcolor=[("disabled", c["disabled_bg"]), ("pressed", c["selection"]),
                             ("active", c["hover"])],
                  foreground=[("disabled", c["disabled_text"])])
        style.configure("Accent.TButton", background=c["accent"], foreground="#ffffff",
                        bordercolor=c["accent"], lightcolor=c["accent"],
                        darkcolor=c["accent"], padding=(16, 5))
        style.map("Accent.TButton",
                  background=[("disabled", c["disabled_bg"]),
                              ("active", c["accent_hover"])],
                  lightcolor=[("disabled", c["disabled_bg"]),
                              ("active", c["accent_hover"])],
                  darkcolor=[("disabled", c["disabled_bg"]),
                             ("active", c["accent_hover"])],
                  bordercolor=[("disabled", c["border"])],
                  foreground=[("disabled", c["disabled_text"])])

        style.configure("TEntry", padding=5)
        style.configure("TCombobox", arrowcolor=c["muted"], padding=4)
        style.map("TCombobox", fieldbackground=[("readonly", c["surface"])],
                  background=[("active", c["hover"])],
                  selectbackground=[("readonly", c["surface"])],
                  selectforeground=[("readonly", c["text"])])
        self.option_add("*TCombobox*Listbox.background", c["surface"])
        self.option_add("*TCombobox*Listbox.foreground", c["text"])
        self.option_add("*TCombobox*Listbox.selectBackground", c["selection"])
        self.option_add("*TCombobox*Listbox.selectForeground", c["text"])
        self.option_add("*TCombobox*Listbox.font", (FONT, 10))

        style.configure("TLabelframe", bordercolor=c["border"], lightcolor=c["border"],
                        darkcolor=c["border"])
        style.configure("TLabelframe.Label", font=(FONT, 10, "bold"))

        style.configure("Treeview", rowheight=26, bordercolor=c["border"],
                        lightcolor=c["border"], darkcolor=c["border"])
        style.map("Treeview", background=[("selected", c["selection"])],
                  foreground=[("selected", c["text"])])
        style.configure("Treeview.Heading", background=c["bg"], relief="flat",
                        lightcolor=c["bg"], darkcolor=c["border"], padding=(6, 5))
        style.map("Treeview.Heading", background=[("active", c["hover"])],
                  lightcolor=[("active", c["hover"])])

        style.configure("Horizontal.TProgressbar", background=c["accent"],
                        troughcolor=c["border"], bordercolor=c["border"],
                        lightcolor=c["accent"], darkcolor=c["accent"])
        for orient in ("Vertical", "Horizontal"):
            style.configure(orient + ".TScrollbar", background=c["scroll"],
                            troughcolor=c["bg"], bordercolor=c["bg"],
                            arrowcolor=c["muted"], lightcolor=c["scroll"],
                            darkcolor=c["scroll"], gripcount=0)
            style.map(orient + ".TScrollbar",
                      background=[("active", c["scroll_active"])],
                      lightcolor=[("active", c["scroll_active"])],
                      darkcolor=[("active", c["scroll_active"])])

    def _make_dot_images(self):
        """Create the small coloured dots shown in front of table rows."""
        self.dots = {}
        colours = {**CLASS_COLORS, **CONFIDENCE_COLORS, **STATUS_COLORS}
        for name, colour in colours.items():
            image = tk.PhotoImage(width=10, height=10)
            for y in range(10):
                for x in range(10):
                    if (x - 4.5) ** 2 + (y - 4.5) ** 2 <= 20:
                        image.put(colour, (x, y))
            self.dots[name] = image

    # ------------------------------------------------------------------
    # Reusable widget helpers
    # ------------------------------------------------------------------

    def _make_text(self, parent, height=8, mono=False):
        """Read-only text area with a scrollbar. Returns (frame, text widget)."""
        frame = ttk.Frame(parent)
        text = tk.Text(frame, height=height, wrap="word", relief="flat",
                       bg=COLORS["surface"], fg=COLORS["text"],
                       insertbackground=COLORS["text"],
                       selectbackground=COLORS["selection"],
                       selectforeground=COLORS["text"],
                       inactiveselectbackground=COLORS["selection"],
                       highlightthickness=1, highlightbackground=COLORS["border"],
                       highlightcolor=COLORS["border"], padx=10, pady=8,
                       font=(MONO, 10) if mono else (FONT, 10))
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scrollbar.set, state="disabled")
        text.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return frame, text

    @staticmethod
    def _set_text(widget, content):
        """Replace the content of a read-only text widget."""
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def _make_table(self, parent, columns, dots=False):
        """
        Create a Treeview table with scrollbars.
        columns = list of (id, heading, width, anchor, stretch)
        dots=True adds a narrow first column for the coloured status dot.
        Clicking a heading sorts the table by that column.
        """
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns],
                            show="tree headings" if dots else "headings",
                            selectmode="browse")
        if dots:
            tree.heading("#0", text="")
            tree.column("#0", width=28, minwidth=28, stretch=False)
        for col_id, heading, width, anchor, stretch in columns:
            tree.heading(col_id, text=heading, anchor=anchor,
                         command=lambda c=col_id: self._sort_table(tree, c, False))
            tree.column(col_id, width=width, minwidth=60, anchor=anchor, stretch=stretch)
        y_scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        x_scroll = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return frame, tree

    def _sort_table(self, tree, column, reverse):
        """Sort a table by a column (numbers numerically, text alphabetically)."""
        def sort_key(value):
            cleaned = value.replace(",", "").split(" ")[0]
            try:
                return (0, float(cleaned), "")
            except ValueError:
                return (1, 0.0, value.lower())

        rows = [(tree.set(item, column), item) for item in tree.get_children("")]
        rows.sort(key=lambda row: sort_key(row[0]), reverse=reverse)
        for position, (_, item) in enumerate(rows):
            tree.move(item, "", position)
        tree.heading(column, command=lambda: self._sort_table(tree, column, not reverse))

    @staticmethod
    def _clear_table(tree):
        tree.delete(*tree.get_children(""))

    def _note(self, parent, text):
        """Small muted explanatory text."""
        return ttk.Label(parent, text=text, style="Muted.TLabel", wraplength=1150,
                         justify="left")

    # ------------------------------------------------------------------
    # Window layout
    # ------------------------------------------------------------------

    def _build_header(self):
        header = ttk.Frame(self, style="Header.TFrame", padding=(18, 12))
        header.pack(fill="x")
        ttk.Label(header, text="File Encryption Investigator",
                  style="Header.TLabel").pack(anchor="w")
        tk.Frame(self, height=1, bg=COLORS["border"]).pack(fill="x")

    def _build_status_bar(self):
        bar = ttk.Frame(self, style="Status.TFrame", padding=(14, 5))
        bar.pack(side="bottom", fill="x")
        tk.Frame(self, height=1, bg=COLORS["border"]).pack(side="bottom", fill="x")
        ttk.Label(bar, textvariable=self.status_var, style="Status.TLabel").pack(side="left")

    def _build_notebook(self):
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        self.tabs = {}
        for key, title in [("dashboard", "Dashboard"),
                           ("evidence", "Select Evidence"),
                           ("metadata", "File Metadata"),
                           ("suspicious", "Suspicious Files"),
                           ("ransom", "Ransom Notes"),
                           ("backup", "Backup Comparison"),
                           ("report", "Investigation Report")]:
            frame = ttk.Frame(self.notebook, padding=14)
            self.notebook.add(frame, text=title)
            self.tabs[key] = frame
        self._build_dashboard_tab(self.tabs["dashboard"])
        self._build_evidence_tab(self.tabs["evidence"])
        self._build_metadata_tab(self.tabs["metadata"])
        self._build_suspicious_tab(self.tabs["suspicious"])
        self._build_ransom_tab(self.tabs["ransom"])
        self._build_backup_tab(self.tabs["backup"])
        self._build_report_tab(self.tabs["report"])

    # ------------------------------------------------------------------
    # A. Dashboard
    # ------------------------------------------------------------------

    def _build_dashboard_tab(self, tab):
        self.card_vars = {}
        cards = ttk.Frame(tab)
        cards.pack(fill="x")
        title_height = tkfont.Font(font=(FONT, 10)).metrics("linespace") + 2
        card_list = [
            ("total", "Total files examined"),
            ("suspicious", "Potentially suspicious files"),
            ("extensions", "Files with suspicious extensions"),
            ("ransom", "Ransom-note indicators found"),
            ("status", "Investigation status"),
        ]
        for column, (key, title) in enumerate(card_list):
            card = tk.Frame(cards, bg=COLORS["surface"], pady=12,
                            highlightthickness=1, highlightbackground=COLORS["border"],
                            highlightcolor=COLORS["border"])
            # Cards sit in even columns; odd columns are fixed 8 px gaps so that
            # every card gets exactly the same width.
            card.grid(row=0, column=2 * column, sticky="nsew")
            cards.columnconfigure(2 * column, weight=1, uniform="cards")
            if column:
                cards.columnconfigure(2 * column - 1, minsize=8)
            value_var = tk.StringVar(value="0")
            caption_var = tk.StringVar(value="")
            # Titles get two lines of room so the numbers line up; the small
            # right margin lets "Not started" fit at the minimum window width.
            card.rowconfigure(0, minsize=2 * title_height)
            ttk.Label(card, text=title, style="Muted.TLabel",
                      wraplength=160).grid(row=0, column=0, sticky="nw", padx=(12, 2))
            value = ttk.Label(card, textvariable=value_var, style="CardValue.TLabel")
            value.grid(row=1, column=0, sticky="w", padx=(12, 2), pady=(4, 2))
            ttk.Label(card, textvariable=caption_var, style="CardCaption.TLabel",
                      wraplength=160).grid(row=2, column=0, sticky="w", padx=(12, 2))
            self.card_vars[key] = (value_var, caption_var, value)

        # Classification breakdown
        breakdown = ttk.LabelFrame(tab, text="Classification breakdown", padding=12)
        breakdown.pack(fill="x", pady=(14, 0))
        self.class_vars = {}
        for column, label in enumerate(logic.CLASSIFICATIONS):
            cell = ttk.Frame(breakdown)
            cell.grid(row=0, column=column, sticky="w", padx=(0, 30))
            ttk.Label(cell, image=self.dots[label]).pack(side="left")
            var = tk.StringVar(value="{}: 0".format(label))
            ttk.Label(cell, textvariable=var).pack(side="left", padx=(6, 0))
            self.class_vars[label] = var
        self.backup_summary_var = tk.StringVar(value="Backup comparison: not performed.")
        ttk.Label(breakdown, textvariable=self.backup_summary_var,
                  style="Muted.TLabel").grid(row=1, column=0, columnspan=4,
                                             sticky="w", pady=(10, 0))

        # Explanation panels
        lower = ttk.Frame(tab)
        lower.pack(fill="x", pady=(14, 0))
        lower.columnconfigure(0, weight=1)
        
        explain = ttk.LabelFrame(lower, text="Identification is not decryption", padding=10)
        explain.grid(row=0, column=0, sticky="nsew")
        explain.columnconfigure(0, weight=1)
        short = ttk.Label(explain, text=logic.IDENTIFICATION_VS_DECRYPTION_SHORT,
                          style="Muted.TLabel", justify="left", wraplength=900)
        short.grid(row=0, column=0, sticky="w")
        explain.bind("<Configure>",
                     lambda e: short.configure(wraplength=max(200, e.width - 40)))

    def _update_dashboard(self):
        """Refresh dashboard figures from the latest results."""
        if self.results is None:
            values = {"total": ("0", ""), "suspicious": ("0", ""),
                      "extensions": ("0", ""), "ransom": ("0", ""),
                      "status": ("Running" if self.busy else "Not started",
                                 "Select evidence and start an investigation.")}
            for label in logic.CLASSIFICATIONS:
                self.class_vars[label].set("{}: 0".format(label))
            self.backup_summary_var.set("Backup comparison: not performed.")
        else:
            s = logic.summarise(self.results)
            values = {
                "total": (str(s["total_files"]),
                          "{} could not be examined".format(s["unreadable"])),
                "suspicious": (str(s["potentially_suspicious"]),
                               "{} possible encryption indicator(s)".format(
                                   s["possible_encryption"])),
                "extensions": (str(s["suspicious_extensions"]),
                               "Ransomware-associated or unfamiliar"),
                "ransom": (str(s["ransom_notes"]),
                           "{} with medium/high confidence".format(
                               s["ransom_notes_strong"])),
                "status": ("Running" if self.busy else "Completed",
                           "Finished {}".format(self.results["completed"])),
            }
            for label in logic.CLASSIFICATIONS:
                self.class_vars[label].set("{}: {}".format(
                    label, s["by_classification"][label]))
            backup = s["backup"]
            if backup:
                self.backup_summary_var.set(
                    "Backup comparison: {} unchanged, {} different SHA-256, {} missing "
                    "from evidence, {} missing from backup.".format(
                        backup["unchanged"], backup["different_hash"],
                        backup["missing_from_evidence"], backup["missing_from_backup"]))
            else:
                self.backup_summary_var.set("Backup comparison: not performed.")
        for key, (value, caption) in values.items():
            value_var, caption_var, label = self.card_vars[key]
            value_var.set(value)
            caption_var.set(caption)
        if self.results is not None and not self.busy:
            alert = int(self.card_vars["suspicious"][0].get()) > 0
            self.card_vars["suspicious"][2].configure(
                foreground=CLASS_COLORS[logic.POSSIBLE_ENCRYPTION] if alert else COLORS["text"])

    # ------------------------------------------------------------------
    # B. Select evidence
    # ------------------------------------------------------------------

    def _build_evidence_tab(self, tab):
        tab.columnconfigure(0, weight=1)

        evidence_box = ttk.LabelFrame(tab, text="1. Evidence folder (required)", padding=12)
        evidence_box.grid(row=0, column=0, sticky="ew")
        evidence_box.columnconfigure(1, weight=1)
        ttk.Label(evidence_box, text="Selected evidence path:").grid(row=0, column=0,
                                                                    sticky="w", padx=(0, 10))
        ttk.Entry(evidence_box, textvariable=self.evidence_var,
                  state="readonly").grid(row=0, column=1, sticky="ew")
        button = ttk.Button(evidence_box, text="Browse...", command=self._choose_evidence)
        button.grid(row=0, column=2, padx=(10, 0))
        self.action_buttons.append(button)

        backup_box = ttk.LabelFrame(tab, text="2. Backup folder (optional)", padding=12)
        backup_box.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        backup_box.columnconfigure(1, weight=1)
        ttk.Label(backup_box, text="Selected backup path:").grid(row=0, column=0,
                                                                sticky="w", padx=(0, 10))
        ttk.Entry(backup_box, textvariable=self.backup_var,
                  state="readonly").grid(row=0, column=1, sticky="ew")
        button = ttk.Button(backup_box, text="Browse...", command=self._choose_backup)
        button.grid(row=0, column=2, padx=(10, 0))
        self.action_buttons.append(button)
        button = ttk.Button(backup_box, text="Clear", command=lambda: self.backup_var.set(""))
        button.grid(row=0, column=3, padx=(6, 0))
        self.action_buttons.append(button)

        run_box = ttk.LabelFrame(tab, text="3. Run the investigation", padding=12)
        run_box.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        run_box.columnconfigure(1, weight=1)
        self.start_button = ttk.Button(run_box, text="Start Investigation",
                                       style="Accent.TButton",
                                       command=self._start_investigation)
        self.start_button.grid(row=0, column=0, rowspan=2, padx=(0, 14))
        self.action_buttons.append(self.start_button)
        self.progress_bar = ttk.Progressbar(run_box, mode="determinate", maximum=100)
        self.progress_bar.grid(row=0, column=1, sticky="ew")
        ttk.Label(run_box, textvariable=self.progress_var,
                  style="Muted.TLabel").grid(row=1, column=1, sticky="w", pady=(4, 0))

        self._note(tab, "Only the folders selected above are examined, read-only.").grid(
            row=3, column=0, sticky="w", pady=(10, 0))

        log_box = ttk.LabelFrame(tab, text="Activity log", padding=10)
        log_box.grid(row=4, column=0, sticky="nsew", pady=(12, 0))
        tab.rowconfigure(4, weight=1)
        frame, self.log_text = self._make_text(log_box, height=10, mono=True)
        frame.pack(fill="both", expand=True)

    def _log(self, message):
        """Append a timestamped line to the activity log."""
        line = "[{}] {}\n".format(logic.now_text(), message)
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _choose_evidence(self):
        folder = filedialog.askdirectory(title="Select the evidence folder",
                                         mustexist=True, parent=self)
        if folder:
            self.evidence_var.set(folder)
            self._log("Evidence folder selected: {}".format(folder))
            self.status_var.set("Evidence folder selected. Press 'Start Investigation'.")

    def _choose_backup(self):
        folder = filedialog.askdirectory(title="Select the backup folder",
                                         mustexist=True, parent=self)
        if folder:
            self.backup_var.set(folder)
            self._log("Backup folder selected: {}".format(folder))

    # ------------------------------------------------------------------
    # C. File metadata analysis
    # ------------------------------------------------------------------

    def _build_metadata_tab(self, tab):
        self.metadata_count_var = tk.StringVar(value="No files examined yet.")
        ttk.Label(tab, text="File metadata analysis", style="Section.TLabel").pack(anchor="w")
        self._note(tab, "'Created' may show when the evidence was copied. Click a heading to sort.").pack(anchor="w", pady=(2, 8))
        frame, self.metadata_tree = self._make_table(tab, [
            ("name", "File name", 230, "w", False),
            ("ext", "Extension", 105, "w", False),
            ("size", "Size (bytes)", 115, "e", False),
            ("location", "File location", 320, "w", False),
            ("created", "Created", 170, "w", False),
            ("modified", "Last modified", 170, "w", False),
            ("accessed", "Last accessed", 170, "w", False),
            ("changed", "Metadata changed", 170, "w", False),
            ("sha256", "SHA-256", 560, "w", False),
        ])
        frame.pack(fill="both", expand=True)
        ttk.Label(tab, textvariable=self.metadata_count_var,
                  style="Muted.TLabel").pack(anchor="w", pady=(6, 0))

    def _fill_metadata(self):
        self._clear_table(self.metadata_tree)
        for record in self.results["files"]:
            self.metadata_tree.insert("", "end", values=(
                record["name"],
                record["extension"] or "(none)",
                "{:,}".format(record["size"]) if record["size"] is not None else "?",
                record["location"],
                record["created"],
                record["modified"],
                record["accessed"],
                record["changed"],
                record["sha256"] or "Not available",
            ))
        self.metadata_count_var.set("{} files listed from {}".format(
            len(self.results["files"]), self.results["evidence_folder"]))

    # ------------------------------------------------------------------
    # D. Suspicious file detection
    # ------------------------------------------------------------------

    def _build_suspicious_tab(self, tab):
        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="Suspicious file detection", style="Section.TLabel").pack(
            side="left")
        self.class_filter = ttk.Combobox(top, state="readonly", width=32,
                                         values=[ALL_FILES] + logic.CLASSIFICATIONS)
        self.class_filter.set(ALL_FILES)
        self.class_filter.bind("<<ComboboxSelected>>", lambda e: self._fill_suspicious())
        self.class_filter.pack(side="right")
        ttk.Label(top, text="Show:").pack(side="right", padx=(0, 6))
        self._note(tab, "A suspicious extension alone is not proof of encryption.").pack(
            anchor="w", pady=(2, 8))

        panes = ttk.PanedWindow(tab, orient="vertical")
        panes.pack(fill="both", expand=True)
        frame, self.suspicious_tree = self._make_table(panes, [
            ("file", "File", 280, "w", True),
            ("ext", "Extension", 105, "w", False),
            ("entropy", "Entropy", 85, "e", False),
            ("class", "Classification", 245, "w", False),
            ("indicator", "Main indicator", 520, "w", True),
        ], dots=True)
        self.suspicious_tree.bind("<<TreeviewSelect>>", self._show_file_details)
        panes.add(frame, weight=3)

        lower = ttk.Frame(panes)
        lower.columnconfigure(0, weight=1, uniform="details")
        lower.columnconfigure(1, weight=1, uniform="details")
        lower.rowconfigure(1, weight=1)
        ttk.Label(lower, text="Selected file details").grid(row=0, column=0, sticky="w",
                                                           pady=(8, 4))
        ttk.Label(lower, text="Dataset observations").grid(row=0, column=1, sticky="w",
                                                          padx=(10, 0), pady=(8, 4))
        frame, self.details_text = self._make_text(lower, height=8, mono=True)
        frame.grid(row=1, column=0, sticky="nsew")
        frame, self.observations_text = self._make_text(lower, height=8)
        frame.grid(row=1, column=1, sticky="nsew", padx=(10, 0))
        panes.add(lower, weight=2)

    def _fill_suspicious(self):
        self._clear_table(self.suspicious_tree)
        if self.results is None:
            return
        wanted = self.class_filter.get()
        for index, record in enumerate(self.results["files"]):
            if wanted != ALL_FILES and record["classification"] != wanted:
                continue
            main = record["indicators"][0] if record["indicators"] else "No indicators found"
            entropy = "{:.2f}".format(record["entropy"]) if record["entropy"] is not None else "-"
            self.suspicious_tree.insert("", "end", iid=str(index), values=(
                record["relative_path"], record["extension"] or "(none)", entropy,
                record["classification"], main), image=self.dots.get(record["classification"], ""))

    def _show_file_details(self, _event=None):
        selection = self.suspicious_tree.selection()
        if not selection or self.results is None:
            return
        record = self.results["files"][int(selection[0])]
        lines = [
            "File:            {}".format(record["relative_path"]),
            "Classification:  {}".format(record["classification"]),
            "Size:            {}".format(logic.format_size(record["size"])),
            "Last modified:   {}".format(record["modified"]),
            "Entropy:         {}".format("{:.3f} bits/byte".format(record["entropy"])
                                         if record["entropy"] is not None
                                         else "Not calculated (file too small or unread)"),
            "File header:     {}".format(record["header_hex"] or "-"),
            "SHA-256:         {}".format(record["sha256"] or "Not available"),
            "",
            "Indicators (evidence observed):",
        ]
        lines.extend("  \u2022 " + item for item in record["indicators"]
                     or ["None - no indicator rule was triggered."])
        if record["notes"]:
            lines.append("")
            lines.append("Notes:")
            lines.extend("  \u2022 " + note for note in record["notes"])
        self._set_text(self.details_text, "\n".join(lines))

    def _fill_observations(self):
        observations = [self.results["burst"]["description"]]
        observations.extend(self.results["extension_observations"])
        if not self.results["extension_observations"]:
            observations.append("No unusual extension is shared by multiple files.")
        if self.results["errors"]:
            observations.append("{} file(s) or folder(s) could not be read normally - "
                                "see the report appendix.".format(len(self.results["errors"])))
        observations.append("Reminder: legitimate encryption software, compression and "
                            "file corruption can produce similar indicators.")
        self._set_text(self.observations_text, "\n\n".join(
            "\u2022 " + item for item in observations))

    # ------------------------------------------------------------------
    # E. Ransom-note investigation
    # ------------------------------------------------------------------

    def _build_ransom_tab(self, tab):
        ttk.Label(tab, text="Ransom-note investigation", style="Section.TLabel").pack(
            anchor="w")
        self._note(tab, "Notes are shown as plain, defanged text; no links are opened.").pack(
            anchor="w", pady=(2, 8))
        panes = ttk.PanedWindow(tab, orient="vertical")
        panes.pack(fill="both", expand=True)
        frame, self.ransom_tree = self._make_table(panes, [
            ("name", "File name", 240, "w", False),
            ("location", "File location", 320, "w", True),
            ("confidence", "Confidence", 115, "w", False),
            ("reason", "Why the file was flagged", 480, "w", True),
        ], dots=True)
        self.ransom_tree.bind("<<TreeviewSelect>>", self._show_ransom_preview)
        panes.add(frame, weight=2)
        lower = ttk.Frame(panes)
        ttk.Label(lower, text="Safe text preview (read-only, defanged)").pack(
            anchor="w", pady=(8, 4))
        frame, self.ransom_preview = self._make_text(lower, height=10, mono=True)
        frame.pack(fill="both", expand=True)
        panes.add(lower, weight=3)

    def _fill_ransom_notes(self):
        self._clear_table(self.ransom_tree)
        notes = self.results["ransom_notes"]
        for index, note in enumerate(notes):
            self.ransom_tree.insert("", "end", iid=str(index), values=(
                note["name"], note["location"], note["confidence"],
                "; ".join(note["reasons"])), image=self.dots.get(note["confidence"], ""))
        if notes:
            self._set_text(self.ransom_preview, "Select a file above to see why it was "
                                                "flagged and a safe preview of its text.")
        else:
            self._set_text(self.ransom_preview, "No possible ransom notes were found.")

    def _show_ransom_preview(self, _event=None):
        selection = self.ransom_tree.selection()
        if not selection or self.results is None:
            return
        note = self.results["ransom_notes"][int(selection[0])]
        lines = ["File:        {}".format(note["relative_path"]),
                 "Location:    {}".format(note["location"]),
                 "Confidence:  {}".format(note["confidence"]),
                 "", "Why the file was flagged:"]
        lines.extend("  - " + reason for reason in note["reasons"])
        lines.extend(["", "-" * 70, "SAFE PREVIEW (links defanged, not executed):",
                      "-" * 70, note["preview"]])
        self._set_text(self.ransom_preview, "\n".join(lines))

    # ------------------------------------------------------------------
    # F. Backup comparison
    # ------------------------------------------------------------------

    def _build_backup_tab(self, tab):
        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="Backup comparison", style="Section.TLabel").pack(side="left")
        self.status_filter = ttk.Combobox(top, state="readonly", width=32,
                                          values=[ALL_STATUSES] + logic.BACKUP_STATUSES)
        self.status_filter.set(ALL_STATUSES)
        self.status_filter.bind("<<ComboboxSelected>>", lambda e: self._fill_backup())
        self.status_filter.pack(side="right")
        ttk.Label(top, text="Show:").pack(side="right", padx=(0, 6))
        self._note(tab, "Files are matched by relative path and compared by size and SHA-256 "
                        "hash.").pack(anchor="w", pady=(2, 8))

        controls = ttk.Frame(tab)
        controls.pack(fill="x")
        controls.columnconfigure(1, weight=1)
        ttk.Label(controls, text="Backup folder:").grid(row=0, column=0, padx=(0, 8))
        ttk.Entry(controls, textvariable=self.backup_var,
                  state="readonly").grid(row=0, column=1, sticky="ew")
        button = ttk.Button(controls, text="Browse...", command=self._choose_backup)
        button.grid(row=0, column=2, padx=(8, 0))
        self.action_buttons.append(button)
        self.compare_button = ttk.Button(controls, text="Compare with Backup",
                                         style="Accent.TButton",
                                         command=self._start_backup_comparison)
        self.compare_button.grid(row=0, column=3, padx=(8, 0))
        self.action_buttons.append(self.compare_button)

        self.backup_detail_var = tk.StringVar(value="No comparison has been performed.")
        ttk.Label(tab, textvariable=self.backup_detail_var).pack(anchor="w", pady=(10, 6))

        frame, self.backup_tree = self._make_table(tab, [
            ("path", "Relative path", 290, "w", False),
            ("status", "Result", 250, "w", False),
            ("ev_size", "Evidence size", 125, "e", False),
            ("bk_size", "Backup size", 115, "e", False),
            ("ev_hash", "Evidence SHA-256", 175, "w", False),
            ("bk_hash", "Backup SHA-256", 175, "w", False),
            ("notes", "Notes", 560, "w", True),
        ], dots=True)
        frame.pack(fill="both", expand=True)

    def _fill_backup(self):
        self._clear_table(self.backup_tree)
        backup = self.results.get("backup") if self.results else None
        if not backup:
            self.backup_detail_var.set("No comparison has been performed.")
            return
        s = backup["summary"]
        self.backup_detail_var.set(
            "Missing from backup: {}   Missing from evidence: {}   Different size: {}   "
            "Different SHA-256: {}   Unchanged: {}".format(
                s["missing_from_backup"], s["missing_from_evidence"], s["different_size"],
                s["different_hash"], s["unchanged"]))
        wanted = self.status_filter.get()

        def short(value):
            return value[:16] + "..." if value else "-"

        def size(value):
            return "{:,}".format(value) if value is not None else "-"

        for row in backup["rows"]:
            if wanted != ALL_STATUSES and row["status"] != wanted:
                continue
            self.backup_tree.insert("", "end", values=(
                row["relative_path"], row["status"], size(row["evidence_size"]),
                size(row["backup_size"]), short(row["evidence_sha256"]),
                short(row["backup_sha256"]), row["notes"]), image=self.dots.get(row["status"], ""))

    def _start_backup_comparison(self):
        if self.busy:
            return
        if self.results is None:
            messagebox.showinfo("Backup comparison", "Run the investigation of the "
                                "evidence folder first (Select Evidence tab).", parent=self)
            return
        if not self.backup_var.get():
            self._choose_backup()
            if not self.backup_var.get():
                return
        problems = logic.validate_folders(self.results["evidence_folder"],
                                          self.backup_var.get())
        if problems:
            messagebox.showerror("Cannot compare", "\n".join(problems), parent=self)
            return
        backup_folder = self.backup_var.get()
        self._log("Backup comparison started: {}".format(backup_folder))
        self._set_busy(True, "Comparing evidence with backup (read-only)...")
        files = self.results["files"]
        self._run_in_background(
            lambda progress: logic.compare_with_backup(files, backup_folder, progress),
            self._on_backup_done)

    def _on_backup_done(self, backup_result):
        self.results["backup"] = backup_result
        self.results["backup_folder"] = backup_result["backup_folder"]
        self.results["errors"] = [e for e in self.results["errors"]
                                  if not e.startswith("Backup file")] + backup_result["errors"]
        self._fill_backup()
        self._update_dashboard()
        self.report_text = ""
        self._set_text(self.report_view, "Backup results changed. Press 'Generate Report' "
                                         "to create an updated report.")
        self._log("Backup comparison completed.")
        self.status_var.set("Backup comparison completed.")

    # ------------------------------------------------------------------
    # G. Investigation report
    # ------------------------------------------------------------------

    def _build_report_tab(self, tab):
        controls = ttk.Frame(tab)
        controls.pack(fill="x")
        ttk.Label(controls, text="Investigation report", style="Section.TLabel").pack(
            side="left")
        save = ttk.Button(controls, text="Save Report as .txt", command=self._save_report)
        save.pack(side="right")
        generate = ttk.Button(controls, text="Generate Report", style="Accent.TButton",
                              command=self._generate_report)
        generate.pack(side="right", padx=(0, 8))
        self.action_buttons.extend([save, generate])
        self._note(tab, "The report cannot be saved inside the evidence or backup "
                        "folder.").pack(anchor="w", pady=(2, 8))
        frame, self.report_view = self._make_text(tab, height=20, mono=True)
        self.report_view.configure(wrap="none")
        frame.pack(fill="both", expand=True)
        self._set_text(self.report_view, "Run an investigation, then press "
                                         "'Generate Report'.")

    def _generate_report(self):
        if self.results is None:
            messagebox.showinfo("Report", "Run an investigation first.", parent=self)
            return False
        try:
            self.report_text = logic.generate_report(self.results)
        except Exception as error:      # report a problem instead of crashing
            messagebox.showerror("Report", "The report could not be generated:\n{}".format(
                error), parent=self)
            return False
        self._set_text(self.report_view, self.report_text)
        self._log("Investigation report generated.")
        self.status_var.set("Report generated. Use 'Save Report as .txt' to keep it.")
        return True

    def _save_report(self):
        if not self.report_text and not self._generate_report():
            return
        default_name = "investigation_report_{}.txt".format(time.strftime("%Y%m%d_%H%M%S"))
        path = filedialog.asksaveasfilename(
            title="Save investigation report", parent=self,
            initialdir=os.path.expanduser("~"), initialfile=default_name,
            defaultextension=".txt", filetypes=[("Text files", "*.txt")])
        if not path:
            return
        protected = [self.results["evidence_folder"], self.results.get("backup_folder")]
        try:
            saved = logic.save_report(self.report_text, path, protected)
        except (ValueError, OSError) as error:
            messagebox.showerror("Report not saved", str(error), parent=self)
            return
        self._log("Report saved to {}".format(saved))
        self.status_var.set("Report saved: {}".format(saved))
        messagebox.showinfo("Report saved", "The report was saved to:\n{}".format(saved),
                            parent=self)

    # ------------------------------------------------------------------
    # Running the investigation in a background thread
    # ------------------------------------------------------------------

    def _start_investigation(self):
        if self.busy:
            return
        evidence = self.evidence_var.get()
        backup = self.backup_var.get() or None
        problems = logic.validate_folders(evidence, backup)
        if problems:
            messagebox.showerror("Cannot start investigation", "\n".join(problems),
                                 parent=self)
            return
        self.results = None
        self.report_text = ""
        for tree in (self.metadata_tree, self.suspicious_tree, self.ransom_tree,
                     self.backup_tree):
            self._clear_table(tree)
        self._set_busy(True, "Investigation in progress (read-only)...")
        self._update_dashboard()
        self._run_in_background(
            lambda progress: logic.run_investigation(evidence, backup, progress),
            self._on_investigation_done)

    def _run_in_background(self, task, on_done):
        """
        Run 'task' in a worker thread so the window stays responsive.
        Tkinter widgets must only be updated from the main thread, so the
        worker only puts messages into a queue that _poll_queue() reads.
        """
        def progress(message=None, current=None, total=None):
            self.task_queue.put(("progress", message, current, total))

        def worker():
            try:
                result = task(progress)
                self.task_queue.put(("done", on_done, result))
            except Exception as error:      # shown to the user, never silent
                self.task_queue.put(("error", str(error)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self):
        try:
            while True:
                item = self.task_queue.get_nowait()
                if item[0] == "progress":
                    _, message, current, total = item
                    if message:
                        self._log(message)
                    if total:
                        self.progress_bar.configure(value=100.0 * current / total)
                        self.progress_var.set("Processed {} of {} files".format(
                            current, total))
                elif item[0] == "done":
                    _, on_done, result = item
                    self._set_busy(False)
                    on_done(result)
                elif item[0] == "error":
                    self._set_busy(False, "The task stopped because of an error.")
                    self._log("ERROR: {}".format(item[1]))
                    messagebox.showerror("Error", item[1], parent=self)
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _set_busy(self, busy, message=None):
        self.busy = busy
        for button in self.action_buttons:
            button.state(["disabled"] if busy else ["!disabled"])
        if busy:
            self.progress_bar.configure(value=0)
            self.configure(cursor="watch")
        else:
            self.progress_bar.configure(value=100)
            self.configure(cursor="")
        if message:
            self.status_var.set(message)

    def _on_investigation_done(self, results):
        self.results = results
        self._fill_metadata()
        self._fill_suspicious()
        self._fill_observations()
        self._set_text(self.details_text, "Select a file in the table above.")
        self._fill_ransom_notes()
        self._fill_backup()
        self._update_dashboard()
        self._set_text(self.report_view, "Investigation complete. Press 'Generate Report'.")
        summary = logic.summarise(results)
        self.progress_var.set("Completed: {} files examined.".format(summary["total_files"]))
        self.status_var.set(
            "Investigation completed: {} files, {} potentially suspicious, {} ransom-note "
            "indicator(s).".format(summary["total_files"], summary["potentially_suspicious"],
                                   summary["ransom_notes"]))
        self.notebook.select(self.tabs["dashboard"])


def main():
    app = ForensicApp()
    app.mainloop()


if __name__ == "__main__":
    main()
