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
    "row_hover": "#eef3f8",   # table row under the mouse pointer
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

# Dark navigation sidebar (the only dark part of the window)
SIDEBAR = {
    "bg": "#1e2a3a",
    "hover": "#2a3a4f",
    "active": "#2f6fa3",
    "text": "#dbe3ec",
    "muted": "#8b9bb0",
    "focus": "#8fb8dc",       # keyboard focus ring around a sidebar item
}

# Pages: (key, sidebar icon, label shown in the sidebar and as the page title)
PAGES = [
    ("dashboard", "\u25c9", "Overview"),
    ("evidence", "\u25a3", "Evidence"),
    ("metadata", "\u2630", "Metadata"),
    ("suspicious", "\u26a0", "Suspicious"),
    ("ransom", "\u2709", "Ransom notes"),
    ("backup", "\u21c4", "Backup"),
    ("report", "\u25a4", "Report"),
]

STEPS = ["Evidence", "Investigate", "Review", "Report"]

SHORTCUTS = [("Ctrl+O", "Select evidence"), ("Ctrl+R", "Run"), ("Ctrl+S", "Save report")]

FONT = "DejaVu Sans"
MONO = "DejaVu Sans Mono"

ALL_FILES = "All files"
ALL_STATUSES = "All results"

# Extra Suspicious-page filters opened from the dashboard tiles
ALL_FLAGGED = "All flagged files"
SUSPICIOUS_EXTENSIONS = "Suspicious extensions"


def round_rect(canvas, x1, y1, x2, y2, r, **options):
    """
    Draw a rounded rectangle on a canvas. smooth=True curves each corner point
    over about r / 2 pixels; the points between corners keep the edges straight.
    """
    points = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
              x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return canvas.create_polygon(points, smooth=True, **options)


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
        self.report_saved = False
        self.busy = False
        self.task_queue = queue.Queue()
        self.action_buttons = []
        self.current_page = None
        self.toast = None
        self.toast_job = None
        self.table_rows = {}      # table -> {row id: the record shown in that row}
        self.hovered_rows = {}    # table -> row id highlighted under the pointer
        self.sorted_by = {}       # table -> (column, reverse) chosen by the user

        self._configure_style()
        self._make_dot_images()
        self._make_row_menu()
        self._build_sidebar()
        self._build_main_area()
        self._update_dashboard()
        self.evidence_var.trace_add("write", lambda *_: self._update_steps())
        self._update_steps()
        self._bind_shortcuts()
        self.show_page("dashboard")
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
        style.configure("Main.TFrame", background=c["bg"])
        style.configure("PageTitle.TLabel", background=c["bg"], font=(FONT, 15))
        style.configure("Status.TFrame", background=c["bg"])
        style.configure("Status.TLabel", background=c["bg"])
        style.configure("Muted.TLabel", foreground=c["muted"])
        style.configure("Section.TLabel", font=(FONT, 11, "bold"))

        # The notebook only holds the pages; its tab strip is hidden because
        # pages are chosen from the sidebar.
        style.configure("Hidden.TNotebook", background=c["bg"], borderwidth=1,
                        tabmargins=0)
        style.layout("Hidden.TNotebook.Tab", [])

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
        Clicking a heading sorts the table by that column. The row under the
        mouse pointer is highlighted and right-clicking it opens the row menu.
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
        self.table_rows[tree] = {}
        tree.bind("<Button-3>", lambda e: self._show_row_menu(e, tree))
        tree.tag_configure("hover", background=COLORS["row_hover"])
        tree.bind("<Motion>", lambda e: self._hover_row(tree, tree.identify_row(e.y)))
        # Leaving and scrolling both change what is under the pointer. While the
        # right-click menu is open the highlight stays, to mark the row it is for.
        for sequence in ("<Leave>", "<MouseWheel>", "<Button-4>", "<Button-5>"):
            tree.bind(sequence, lambda e: self.row_menu.winfo_ismapped()
                      or self._hover_row(tree, ""))
        # A selected row keeps the selection colour, not the hover colour
        tree.bind("<<TreeviewSelect>>",
                  lambda e: self._hover_row(tree, self.hovered_rows.get(tree)))
        return frame, tree

    def _hover_row(self, tree, row):
        """Highlight one row (or none) of a table as being under the pointer."""
        old = self.hovered_rows.pop(tree, None)
        if old and tree.exists(old):
            tree.item(old, tags=())
        if row and row not in tree.selection():
            tree.item(row, tags=("hover",))
            self.hovered_rows[tree] = row

    def _add_row(self, tree, record, values, image=""):
        """Add a table row and remember which record it shows."""
        row = tree.insert("", "end", values=values, image=image)
        self.table_rows[tree][row] = record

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
        self.sorted_by[tree] = (column, reverse)

    def _resort(self, tree):
        """Put a refilled table back into the order the user chose."""
        if tree in self.sorted_by:
            self._sort_table(tree, *self.sorted_by[tree])

    def _clear_table(self, tree):
        tree.delete(*tree.get_children(""))
        self.table_rows[tree] = {}
        self.hovered_rows.pop(tree, None)

    def _make_search(self, parent, on_change):
        """
        Search box with a grey placeholder. Returns its StringVar; on_change()
        is called on every change. The placeholder is a label lying over the
        empty entry, so it is never part of the search text.
        """
        var = tk.StringVar()
        entry = ttk.Entry(parent, textvariable=var, width=22)
        entry.pack(side="right")
        hint = tk.Label(entry, text="Search files\u2026", bg=COLORS["surface"],
                        fg=COLORS["muted"], font=(FONT, 10), bd=0, padx=0, pady=0,
                        cursor="xterm")

        def show_hint(focused):
            if focused or var.get():
                hint.place_forget()
            else:
                hint.place(x=7, rely=0.5, anchor="w")

        def changed(*_):
            show_hint(entry.instate(["focus"]))
            on_change()

        hint.bind("<Button-1>", lambda e: entry.focus_set())
        entry.bind("<FocusIn>", lambda e: show_hint(True))
        entry.bind("<FocusOut>", lambda e: show_hint(False))
        var.trace_add("write", changed)
        show_hint(False)
        return var

    @staticmethod
    def _matches_search(record, search_var):
        """Case-insensitive search on the relative path; empty matches all."""
        return search_var.get().casefold() in record["relative_path"].casefold()

    # ------------------------------------------------------------------
    # Right-click menu of the tables
    # ------------------------------------------------------------------

    def _make_row_menu(self):
        """One menu shared by the tables; _show_row_menu() fills in its items."""
        c = COLORS
        self.row_menu = tk.Menu(self, tearoff=0, bg=c["surface"], fg=c["text"],
                                activebackground=c["selection"],
                                activeforeground=c["text"],
                                disabledforeground=c["disabled_text"],
                                relief="solid", bd=1, activeborderwidth=0,
                                font=(FONT, 10))
        self.row_menu.bind("<Unmap>", lambda e: [self._hover_row(tree, "")
                                                 for tree in list(self.hovered_rows)])

    def _show_row_menu(self, event, tree):
        """
        Open the menu for the clicked row, disabling what cannot be done. A
        backup row has two files behind it, so its items name the one they copy.
        """
        row = tree.identify_row(event.y)        # "" on empty space or a heading
        record = self.table_rows[tree].get(row)
        sha256 = path = show = evidence = None
        if record is not None:
            if tree in (self.metadata_tree, self.suspicious_tree):
                evidence = record
            else:           # a ransom note or a backup row: find its evidence file
                evidence = next((f for f in self.results["files"]
                                 if f["relative_path"] == record["relative_path"]), None)
            if evidence is not None:
                sha256, path = evidence["sha256"], evidence["path"]
            else:           # a backup row for a file that is only in the backup
                sha256 = record["backup_sha256"]
                path = os.path.join(self.results["backup"]["backup_folder"],
                                    record["relative_path"])
            if tree in (self.suspicious_tree, self.ransom_tree):
                show = lambda: self._select_row(tree, row)
            elif evidence is not None:
                show = lambda: self._show_in_suspicious(evidence)
        if tree is self.backup_tree:
            backup_only = record is not None and evidence is None
            copies = [("evidence SHA-256", evidence and evidence["sha256"]),
                      ("backup SHA-256", record and record["backup_sha256"]),
                      ("backup path" if backup_only else "evidence path", path)]
            items = [("Copy " + what, value, "Copied " + what) for what, value in copies]
        else:
            items = [("Copy SHA-256", sha256, "Copied"), ("Copy full path", path, "Copied")]
        self.row_menu.delete(0, "end")
        for label, value, message in items:
            self.row_menu.add_command(
                label=label, state="normal" if value else "disabled",
                command=lambda value=value, message=message: self._copy(value, message))
        self.row_menu.add_command(label="Show details", command=show or "",
                                  state="normal" if show else "disabled")
        self._hover_row(tree, row)
        self.row_menu.tk_popup(event.x_root, event.y_root)

    def _copy(self, text, message):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.show_toast(message)

    def _select_row(self, tree, row):
        """Select a row; the table's own handler then shows its details."""
        if tree.exists(row):
            tree.selection_set(row)
            tree.focus(row)
            tree.see(row)

    def _show_in_suspicious(self, record):
        """Show one evidence file, selected, on the Suspicious page."""
        self.open_suspicious(ALL_FILES)
        self.update_idletasks()         # lay the table out before scrolling to it
        for row, shown in self.table_rows[self.suspicious_tree].items():
            if shown is record:
                self._select_row(self.suspicious_tree, row)

    def _note(self, parent, text):
        """Small muted explanatory text."""
        return ttk.Label(parent, text=text, style="Muted.TLabel", wraplength=1150,
                         justify="left")

    # ------------------------------------------------------------------
    # Window layout
    # ------------------------------------------------------------------

    def _build_sidebar(self):
        """Dark navigation sidebar: app name, page links and shortcut hints."""
        sb = SIDEBAR
        sidebar = tk.Frame(self, bg=sb["bg"], width=196)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        tk.Label(sidebar, text="File Encryption Investigator", bg=sb["bg"], fg="#ffffff",
                 font=(FONT, 12, "bold"), wraplength=160, justify="left",
                 anchor="w").pack(fill="x", padx=20, pady=(20, 24))

        self.nav_items = {}
        for key, icon, label in PAGES:
            # Items can be reached with Tab and opened with Enter or space; the
            # focused item gets a light ring (highlight) around it.
            item = tk.Frame(sidebar, bg=sb["bg"], cursor="hand2", takefocus=1,
                            highlightthickness=2, highlightbackground=sb["bg"],
                            highlightcolor=sb["focus"])
            item.pack(fill="x", padx=10, pady=1)
            for sequence in ("<Return>", "<KP_Enter>", "<space>"):
                item.bind(sequence, lambda e, k=key: self.show_page(k))
            icon_label = tk.Label(item, text=icon, width=2, bg=sb["bg"], font=(FONT, 11))
            icon_label.pack(side="left", padx=(6, 6), pady=5)
            text_label = tk.Label(item, text=label, bg=sb["bg"], font=(FONT, 10))
            text_label.pack(side="left")
            for widget in (item, icon_label, text_label):
                widget.bind("<Enter>", lambda e, k=key: self._paint_nav(k, hover=True))
                widget.bind("<Leave>", lambda e, k=key: self._paint_nav(k))
                widget.bind("<Button-1>", lambda e, k=key: self.show_page(k))
            self.nav_items[key] = (item, icon_label, text_label)

        hints = tk.Frame(sidebar, bg=sb["bg"])
        hints.pack(side="bottom", fill="x", padx=14, pady=(0, 18))
        for row, (keys, action) in enumerate(SHORTCUTS):
            tk.Label(hints, text=keys, bg=sb["bg"], fg=sb["muted"],
                     font=(FONT, 9)).grid(row=row, column=0, sticky="w", pady=1)
            tk.Label(hints, text=action, bg=sb["bg"], fg=sb["muted"],
                     font=(FONT, 9)).grid(row=row, column=1, sticky="w", padx=(8, 0))

    def _paint_nav(self, key, hover=False):
        """Colour one sidebar item: active page, hovered, or normal."""
        sb = SIDEBAR
        if key == self.current_page:
            bg, fg, icon_fg = sb["active"], "#ffffff", "#ffffff"
        elif hover:
            bg, fg, icon_fg = sb["hover"], "#ffffff", sb["text"]
        else:
            bg, fg, icon_fg = sb["bg"], sb["text"], sb["muted"]
        item, icon_label, text_label = self.nav_items[key]
        item.configure(bg=bg, highlightbackground=bg)
        icon_label.configure(bg=bg, fg=icon_fg)
        text_label.configure(bg=bg, fg=fg)

    def show_page(self, key):
        """Show one page and highlight it in the sidebar."""
        self.notebook.select(self.tabs[key])
        self.current_page = key
        self.page_title_var.set(dict((k, label) for k, _, label in PAGES)[key])
        for other in self.nav_items:
            self._paint_nav(other)

    def _on_tab_changed(self, _event=None):
        """Keep title and sidebar in sync if the page changes by any other route."""
        selected = self.notebook.select()
        for key, frame in self.tabs.items():
            if str(frame) == selected and key != self.current_page:
                self.show_page(key)

    def _build_main_area(self):
        """Light area right of the sidebar: page title, step bar, pages, status bar."""
        main = ttk.Frame(self, style="Main.TFrame")
        main.pack(side="left", fill="both", expand=True)
        self.main_area = main

        header = ttk.Frame(main, style="Main.TFrame", padding=(20, 16, 18, 10))
        header.pack(fill="x")
        self.page_title_var = tk.StringVar()
        ttk.Label(header, textvariable=self.page_title_var,
                  style="PageTitle.TLabel").pack(side="left")
        self._build_step_bar(header)

        bar = ttk.Frame(main, style="Status.TFrame", padding=(20, 5))
        bar.pack(side="bottom", fill="x")
        tk.Frame(main, height=1, bg=COLORS["border"]).pack(side="bottom", fill="x")
        ttk.Label(bar, textvariable=self.status_var, style="Status.TLabel").pack(side="left")

        # takefocus=False: the hidden tabs must not be switched with the arrow keys
        self.notebook = ttk.Notebook(main, style="Hidden.TNotebook", takefocus=False)
        self.notebook.pack(fill="both", expand=True, padx=(18, 16), pady=(0, 14))
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self.tabs = {}
        for key, _, _ in PAGES:
            frame = ttk.Frame(self.notebook, padding=14)
            self.notebook.add(frame)
            self.tabs[key] = frame
        self._build_dashboard_tab(self.tabs["dashboard"])
        self._build_evidence_tab(self.tabs["evidence"])
        self._build_metadata_tab(self.tabs["metadata"])
        self._build_suspicious_tab(self.tabs["suspicious"])
        self._build_ransom_tab(self.tabs["ransom"])
        self._build_backup_tab(self.tabs["backup"])
        self._build_report_tab(self.tabs["report"])

    # ------------------------------------------------------------------
    # Step bar, keyboard shortcuts and toast messages
    # ------------------------------------------------------------------

    def _build_step_bar(self, parent):
        """Canvas showing the four investigation steps; drawn by _update_steps()."""
        self.step_font = tkfont.Font(family=FONT, size=10)
        self.step_bold = tkfont.Font(family=FONT, size=10, weight="bold")
        widths = [self.step_bold.measure(name) for name in STEPS]
        # circle (24) + gap (8) + label, with 44 px connectors between steps
        width = sum(24 + 8 + w for w in widths) + 44 * (len(STEPS) - 1) + 4
        self.step_canvas = tk.Canvas(parent, width=width, height=28, bg=COLORS["bg"],
                                     highlightthickness=0, bd=0)
        self.step_canvas.pack(side="right")

    def _update_steps(self):
        """Redraw the step bar from the current state of the investigation."""
        if self.busy:
            done, current = 1, 1
        elif self.report_saved:
            done, current = 4, None
        elif self.report_text:
            done, current = 3, 3
        elif self.results is not None:
            done, current = 2, 2
        elif self.evidence_var.get():
            done, current = 1, 1
        else:
            done, current = 0, 0
        c = COLORS
        canvas = self.step_canvas
        canvas.delete("all")
        x, cy, r = 2, 14, 11
        for index, name in enumerate(STEPS):
            if index < done:
                canvas.create_oval(x, cy - r, x + 2 * r, cy + r, fill=c["accent"],
                                   outline=c["accent"])
                canvas.create_text(x + r, cy, text="\u2713", fill="#ffffff",
                                   font=(FONT, 10, "bold"))
                label_colour, font = c["text"], self.step_font
            elif index == current:
                canvas.create_oval(x + 1, cy - r + 1, x + 2 * r - 1, cy + r - 1,
                                   fill=c["surface"], outline=c["accent"], width=2)
                canvas.create_text(x + r, cy, text=str(index + 1), fill=c["accent"],
                                   font=(FONT, 9, "bold"))
                label_colour, font = c["text"], self.step_bold
            else:
                canvas.create_oval(x, cy - r, x + 2 * r, cy + r, fill=c["bg"],
                                   outline=c["scroll_active"])
                canvas.create_text(x + r, cy, text=str(index + 1), fill=c["muted"],
                                   font=(FONT, 9))
                label_colour, font = c["muted"], self.step_font
            x += 2 * r + 8
            canvas.create_text(x, cy, text=name, anchor="w", fill=label_colour, font=font)
            x += self.step_bold.measure(name)
            if index < len(STEPS) - 1:
                line_colour = c["accent"] if index + 1 < done else c["scroll"]
                canvas.create_line(x + 10, cy, x + 34, cy, fill=line_colour, width=2)
                x += 44

    def _bind_shortcuts(self):
        """Ctrl+O, Ctrl+R and Ctrl+S; ignored while a task is running."""
        actions = {"o": self._choose_evidence, "r": self._start_investigation,
                   "s": self._save_report}
        for letter, action in actions.items():
            for key in (letter, letter.upper()):        # also with Caps Lock on
                self.bind("<Control-{}>".format(key),
                          lambda e, a=action: self._run_shortcut(a))

    def _run_shortcut(self, action):
        if not self.busy:
            action()
        return "break"

    def show_toast(self, message):
        """Show a short message bottom-right that disappears after 3 seconds."""
        self._hide_toast()
        font = tkfont.Font(family=FONT, size=10)
        width, height = font.measure(message) + 58, 38
        toast = tk.Canvas(self.main_area, width=width, height=height,
                          bg=COLORS["surface"], highlightthickness=0, bd=0)
        round_rect(toast, 0, 0, width - 1, height - 1, 14, fill=SIDEBAR["bg"])
        toast.create_text(18, height // 2, text="\u2713", anchor="w", fill="#7ccf96",
                          font=(FONT, 10, "bold"))
        toast.create_text(40, height // 2, text=message, anchor="w", fill="#ffffff",
                          font=font)
        toast.place(in_=self.notebook, relx=1.0, rely=1.0, x=-14, y=-14, anchor="se")
        self.toast = toast
        self.toast_job = self.after(3000, self._hide_toast)

    def _hide_toast(self):
        if self.toast_job is not None:
            self.after_cancel(self.toast_job)
            self.toast_job = None
        if self.toast is not None:
            self.toast.destroy()
            self.toast = None

    # ------------------------------------------------------------------
    # A. Dashboard
    # ------------------------------------------------------------------

    def _build_dashboard_tab(self, tab):
        # Five clickable tiles drawn on canvases; see _draw_tiles()
        cards = ttk.Frame(tab)
        cards.pack(fill="x")
        card_list = [
            ("total", "Total files examined"),
            ("suspicious", "Potentially suspicious files"),
            ("extensions", "Files with suspicious extensions"),
            ("ransom", "Ransom-note indicators found"),
            ("status", "Investigation status"),
        ]
        self.tiles = {}
        for column, (key, title) in enumerate(card_list):
            canvas = tk.Canvas(cards, width=100, height=110, bg=COLORS["surface"],
                               highlightthickness=0, bd=0, cursor="hand2")
            # Cards sit in even columns; odd columns are fixed 8 px gaps so that
            # every card gets exactly the same width.
            canvas.grid(row=0, column=2 * column, sticky="nsew")
            cards.columnconfigure(2 * column, weight=1, uniform="cards")
            if column:
                cards.columnconfigure(2 * column - 1, minsize=8)
            canvas.bind("<Configure>", lambda e: self._draw_tiles())
            canvas.bind("<Enter>", lambda e, k=key: self._hover_tile(k, True))
            canvas.bind("<Leave>", lambda e, k=key: self._hover_tile(k, False))
            canvas.bind("<Button-1>", lambda e, k=key: self._open_tile(k))
            self.tiles[key] = {"canvas": canvas, "title": title, "value": "0",
                               "caption": "", "colour": COLORS["text"], "hover": False}

        # Classification breakdown: stacked bar with a legend underneath
        breakdown = ttk.LabelFrame(tab, text="Classification breakdown", padding=12)
        breakdown.pack(fill="x", pady=(14, 0))
        self.class_counts = dict.fromkeys(logic.CLASSIFICATIONS, 0)
        self.hovered_class = None
        self.legend_font = tkfont.Font(family=FONT, size=10)
        self.class_bar = tk.Canvas(breakdown, width=100, height=18, bg=COLORS["surface"],
                                   highlightthickness=0, bd=0)
        self.class_bar.pack(fill="x")
        self.class_bar.bind("<Button-1>", self._click_empty_bar)
        self.class_legend = tk.Canvas(breakdown, width=100, height=20,
                                      bg=COLORS["surface"], highlightthickness=0, bd=0)
        self.class_legend.pack(fill="x", pady=(8, 0))
        for canvas in (self.class_bar, self.class_legend):
            canvas.bind("<Configure>", lambda e: self._draw_breakdown())
        self.backup_summary_var = tk.StringVar(value="Backup comparison: not performed.")
        backup_summary = ttk.Label(breakdown, textvariable=self.backup_summary_var,
                                   style="Muted.TLabel", justify="left")
        backup_summary.pack(anchor="w", pady=(10, 0))
        breakdown.bind("<Configure>", lambda e: backup_summary.configure(
            wraplength=max(200, e.width - 40)))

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
            self.class_counts = dict.fromkeys(logic.CLASSIFICATIONS, 0)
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
                               "Ransomware-linked or unfamiliar"),
                "ransom": (str(s["ransom_notes"]),
                           "{} with medium/high confidence".format(
                               s["ransom_notes_strong"])),
                "status": ("Running" if self.busy else "Completed",
                           "Finished {}".format(self.results["completed"])),
            }
            self.class_counts = s["by_classification"]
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
            self.tiles[key].update(value=value, caption=caption, colour=COLORS["text"])
        if self.results is not None and int(values["suspicious"][0]) > 0:
            self.tiles["suspicious"]["colour"] = CLASS_COLORS[logic.POSSIBLE_ENCRYPTION]
        self._draw_tiles()
        self._draw_breakdown()

    def _draw_tiles(self):
        """Redraw the dashboard tiles to their current width, all the same height."""
        title_font = tkfont.Font(family=FONT, size=9)
        title_height = 2 * title_font.metrics("linespace")
        value_height = tkfont.Font(family=FONT, size=22).metrics("linespace")
        drawn, height = [], 0
        for key, tile in self.tiles.items():
            canvas = tile["canvas"]
            width = canvas.winfo_width()
            if width <= 1:          # not laid out yet; <Configure> will redraw
                continue
            canvas.delete("all")
            title = canvas.create_text(12, 12, text=tile["title"], anchor="nw",
                                       width=width - 20, fill=COLORS["muted"],
                                       font=title_font)
            top = max(12 + title_height, canvas.bbox(title)[3]) + 4
            # The status word uses a smaller font, and any value shrinks further
            # if it would not fit across a narrow tile.
            size = 17 if key == "status" else 22
            while size > 11 and tkfont.Font(family=FONT, size=size).measure(
                    tile["value"]) > width - 18:
                size -= 1
            canvas.create_text(12, top + value_height // 2, text=tile["value"],
                               anchor="w", fill=tile["colour"], font=(FONT, size))
            bottom = top + value_height + 2
            if tile["caption"]:
                caption = canvas.create_text(12, bottom, text=tile["caption"],
                                             anchor="nw", width=width - 20,
                                             fill=COLORS["muted"], font=title_font)
                bottom = canvas.bbox(caption)[3]
            height = max(height, bottom + 12)
            drawn.append((tile, width))
        for tile, width in drawn:
            canvas = tile["canvas"]
            if int(canvas.cget("height")) != height:
                canvas.configure(height=height)
            border = round_rect(canvas, 0, 0, width - 1, height - 1, 20,
                                fill=COLORS["surface"], tags="border",
                                outline=COLORS["accent" if tile["hover"] else "border"])
            canvas.tag_lower(border)

    def _hover_tile(self, key, hover):
        tile = self.tiles[key]
        tile["hover"] = hover
        tile["canvas"].itemconfigure("border",
                                     outline=COLORS["accent" if hover else "border"])

    def _open_tile(self, key):
        """Open the page that lists what a dashboard tile counts."""
        if key == "status":
            self.show_page("evidence" if self.results is None else "report")
        elif self.results is None:
            self._toast_no_results()
        elif key == "total":
            self.show_page("metadata")
        elif key == "suspicious":
            self.open_suspicious(ALL_FLAGGED)
        elif key == "extensions":
            self.open_suspicious(SUSPICIOUS_EXTENSIONS)
        else:
            self.show_page("ransom")

    def _draw_breakdown(self):
        """Redraw the stacked classification bar and its legend."""
        bar = self.class_bar
        width = bar.winfo_width()
        if width <= 1:
            return
        # No <Leave> fires for a segment that is deleted under the pointer
        self.hovered_class = None
        bar.configure(cursor="")
        bar.delete("all")
        total = sum(self.class_counts.values())
        if not total:
            bar.create_rectangle(0, 0, width, 18, fill=COLORS["border"], width=0)
        running = 0
        for index, label in enumerate(logic.CLASSIFICATIONS):
            count = self.class_counts[label]
            if not count:
                continue
            left = round(width * running / total)
            running += count
            tag = "segment{}".format(index)
            bar.create_rectangle(left, 0, round(width * running / total), 18,
                                 fill=CLASS_COLORS[label], width=0, tags=tag)
            bar.tag_bind(tag, "<Enter>", lambda e, c=label: self._hover_segment(c))
            bar.tag_bind(tag, "<Leave>", lambda e: self._hover_segment(None))
            bar.tag_bind(tag, "<Button-1>", lambda e, c=label: self.open_suspicious(c))
        self._draw_legend()

    def _draw_legend(self):
        """
        List every classification with its count, wrapping onto more lines when
        narrow. While a bar segment is hovered, show only that one.
        """
        legend, font = self.class_legend, self.legend_font
        width = legend.winfo_width()
        if width <= 1:
            return
        legend.delete("all")
        line = font.metrics("linespace") + 4
        x, y = 0, line // 2
        for label in logic.CLASSIFICATIONS:
            text = "{}: {}".format(label, self.class_counts[label])
            needed = 16 + font.measure(text)
            if x and x + needed > width:
                x, y = 0, y + line
            if self.hovered_class is None:
                legend.create_image(x, y, image=self.dots[label], anchor="w")
                legend.create_text(x + 16, y, text=text, anchor="w",
                                   fill=COLORS["text"], font=font)
            x += needed + 24
        if self.hovered_class is None:
            legend.configure(height=y + line // 2)
        else:
            # The height is left alone so the page does not jump while hovering
            label = self.hovered_class
            legend.create_image(0, line // 2, image=self.dots[label], anchor="w")
            legend.create_text(16, line // 2, anchor="w", fill=COLORS["text"], font=font,
                               text="{}: {}  -  click to list".format(
                                   label, self.class_counts[label]))

    def _hover_segment(self, label):
        self.hovered_class = label
        self.class_bar.configure(cursor="hand2" if label else "")
        self._draw_legend()

    def _click_empty_bar(self, _event=None):
        if self.results is None:
            self._toast_no_results()

    def _toast_no_results(self):
        self.show_toast("Investigation in progress." if self.busy
                        else "Run an investigation first.")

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
        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="File metadata analysis", style="Section.TLabel").pack(side="left")
        self.metadata_search_var = self._make_search(top, self._fill_metadata)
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
        if self.results is None:
            self.metadata_count_var.set("No files examined yet.")
            return
        for record in self.results["files"]:
            if not self._matches_search(record, self.metadata_search_var):
                continue
            self._add_row(self.metadata_tree, record, (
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
        self._resort(self.metadata_tree)
        count = str(len(self.results["files"]))
        if self.metadata_search_var.get():
            count = "{} of {}".format(len(self.table_rows[self.metadata_tree]), count)
        self.metadata_count_var.set("{} files listed from {}".format(
            count, self.results["evidence_folder"]))

    # ------------------------------------------------------------------
    # D. Suspicious file detection
    # ------------------------------------------------------------------

    def _build_suspicious_tab(self, tab):
        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="Suspicious file detection", style="Section.TLabel").pack(
            side="left")
        self.class_filter = ttk.Combobox(top, state="readonly", width=32,
                                         values=[ALL_FILES, ALL_FLAGGED,
                                                 SUSPICIOUS_EXTENSIONS]
                                         + logic.CLASSIFICATIONS)
        self.class_filter.set(ALL_FILES)
        self.class_filter.bind("<<ComboboxSelected>>", lambda e: self._fill_suspicious())
        self.class_filter.pack(side="right")
        ttk.Label(top, text="Show:").pack(side="right", padx=(16, 6))
        self.suspicious_search_var = self._make_search(top, self._fill_suspicious)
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
        self.suspicious_tree.bind("<<TreeviewSelect>>", self._show_file_details, add="+")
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
        selection = self.suspicious_tree.selection()
        selected = (self.table_rows[self.suspicious_tree][selection[0]]
                    if selection else None)
        self._clear_table(self.suspicious_tree)
        if self.results is not None:
            wanted = self.class_filter.get()
            for record in self.results["files"]:
                if not (self._matches_filter(record, wanted)
                        and self._matches_search(record, self.suspicious_search_var)):
                    continue
                main = record["indicators"][0] if record["indicators"] else "No indicators found"
                entropy = "{:.2f}".format(record["entropy"]) if record["entropy"] is not None else "-"
                self._add_row(self.suspicious_tree, record, (
                    record["relative_path"], record["extension"] or "(none)", entropy,
                    record["classification"], main), self.dots.get(record["classification"], ""))
            self._resort(self.suspicious_tree)
        # The details pane must never describe a file that is no longer selected
        for row, record in self.table_rows[self.suspicious_tree].items():
            if record is selected:
                self._select_row(self.suspicious_tree, row)
                return
        if self.results is not None or selected is not None:
            self._set_text(self.details_text, "Select a file in the table above.")

    @staticmethod
    def _matches_filter(record, wanted):
        """True if a file record belongs in the chosen Suspicious-page filter."""
        if wanted == ALL_FILES:
            return True
        if wanted == ALL_FLAGGED:
            return record["classification"] != logic.NORMAL
        if wanted == SUSPICIOUS_EXTENSIONS:
            flags = record["flags"]
            return bool(flags.get("ransomware_extension")
                        or flags.get("unfamiliar_extension"))
        return record["classification"] == wanted

    def open_suspicious(self, filter_value):
        """Show the Suspicious page with the given filter applied."""
        # A leftover search would hide rows that the dashboard just counted
        self.suspicious_search_var.set("")
        self.class_filter.set(filter_value)
        self._fill_suspicious()
        self.show_page("suspicious")

    def _show_file_details(self, _event=None):
        selection = self.suspicious_tree.selection()
        if not selection:
            return
        record = self.table_rows[self.suspicious_tree][selection[0]]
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
        self.ransom_tree.bind("<<TreeviewSelect>>", self._show_ransom_preview, add="+")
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
        for note in notes:
            self._add_row(self.ransom_tree, note, (
                note["name"], note["location"], note["confidence"],
                "; ".join(note["reasons"])), self.dots.get(note["confidence"], ""))
        self._resort(self.ransom_tree)
        if notes:
            self._set_text(self.ransom_preview, "Select a file above to see why it was "
                                                "flagged and a safe preview of its text.")
        else:
            self._set_text(self.ransom_preview, "No possible ransom notes were found.")

    def _show_ransom_preview(self, _event=None):
        selection = self.ransom_tree.selection()
        if not selection:
            return
        note = self.table_rows[self.ransom_tree][selection[0]]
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
        ttk.Label(top, text="Show:").pack(side="right", padx=(16, 6))
        self.backup_search_var = self._make_search(top, self._fill_backup)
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
            if (wanted != ALL_STATUSES and row["status"] != wanted
                    or not self._matches_search(row, self.backup_search_var)):
                continue
            self._add_row(self.backup_tree, row, (
                row["relative_path"], row["status"], size(row["evidence_size"]),
                size(row["backup_size"]), short(row["evidence_sha256"]),
                short(row["backup_sha256"]), row["notes"]), self.dots.get(row["status"], ""))
        self._resort(self.backup_tree)

    def _start_backup_comparison(self):
        if self.busy:
            return
        if self.results is None:
            messagebox.showinfo("Backup comparison", "Run the investigation of the "
                                "evidence folder first (Evidence page).", parent=self)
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
        self.report_saved = False
        self._update_steps()
        self._set_text(self.report_view, "Backup results changed. Press 'Generate Report' "
                                         "to create an updated report.")
        self._log("Backup comparison completed.")
        self.status_var.set("Backup comparison completed.")
        self.show_toast("Backup comparison complete")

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
        self.report_saved = False
        self._update_steps()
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
        self.report_saved = True
        self._update_steps()
        self._log("Report saved to {}".format(saved))
        self.status_var.set("Report saved: {}".format(saved))
        self.show_toast("Report saved: {}".format(os.path.basename(saved)))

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
        self.report_saved = False
        # A new run starts unfiltered. Clearing a search box also refills its
        # table, which empties it while there are no results.
        self.class_filter.set(ALL_FILES)
        self.status_filter.set(ALL_STATUSES)
        for search_var in (self.metadata_search_var, self.suspicious_search_var,
                           self.backup_search_var):
            search_var.set("")
        self._clear_table(self.ransom_tree)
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
        self._update_steps()

    def _on_investigation_done(self, results):
        self.results = results
        self._fill_metadata()
        self._fill_suspicious()
        self._fill_observations()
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
        self._update_steps()
        self.show_page("dashboard")
        self.show_toast("Investigation complete: {} files examined".format(
            summary["total_files"]))


def main():
    app = ForensicApp()
    app.mainloop()


if __name__ == "__main__":
    main()
