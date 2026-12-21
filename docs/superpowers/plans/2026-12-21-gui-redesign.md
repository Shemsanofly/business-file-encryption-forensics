# GUI Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle the Tkinter interface to a light, calm look and remove scenario labels, without changing any feature or investigation logic.

**Architecture:** All visual changes live in `GUI.py` (`COLORS`, `_configure_style`, the tab builders). `logic.py` only loses the "Scenario 19" wording in its docstring and report heading. Verification is by command-line checks and headless screenshots, because the project must stay at exactly two Python files (no test modules).

**Tech Stack:** Python 3 standard library, Tkinter/ttk ("clam" theme), Xvfb + xwd/convert for screenshots.

**Spec:** `docs/superpowers/specs/2026-12-21-gui-redesign-design.md`

## Global Constraints

- Exactly two Python source files: `GUI.py`, `logic.py`. No new dependencies.
- Window title stays exactly `BUSINESS FILE ENCRYPTION FORENSIC INVESTIGATOR`.
- The words "Scenario 19" must not appear in `GUI.py`, `logic.py` or the generated report.
- Light theme: white / light-grey surfaces, one muted blue accent.
- Identification-vs-decryption explanation stays on the Dashboard (short).
- No feature, button or analysis rule is removed.

## Review Focus

- Selected table row must stay readable (contrast between selection colour and text).
- Disabled buttons during a scan must look clearly disabled on the light theme.
- Combobox drop-down list must use light colours, not leftover dark ones.
- Long paths in tables and entries must not push buttons off-screen at 1080 px minimum width.
- Read-only text areas (log, details, preview, report) must remain selectable for copying.

---

### Task 1: Remove scenario wording and extra panels

**Files:**
- Modify: `GUI.py`, `logic.py`

- [ ] **Step 1: Check the wording is present (fails the target)**

Run: `grep -c "Scenario" GUI.py logic.py`
Expected: non-zero counts.

- [ ] **Step 2: Edit**
  - `logic.py`: module docstring and report heading line become `"  INVESTIGATION REPORT"` (no scenario text).
  - `GUI.py`: delete the header subtitle, the "Mode: READ-ONLY" status label and the "Forensic safety rules applied" panel; replace each tab's `_note(...)` paragraph with at most one short sentence (Suspicious tab keeps: "A suspicious extension alone is not proof of encryption.").

- [ ] **Step 3: Verify**

Run: `grep -c "Scenario" GUI.py logic.py` → `0` for both. Generate a report on lab evidence and `grep -c Scenario report.txt` → `0`.

- [ ] **Step 4: Commit** — `git commit -m "Remove scenario labels and extra explanatory panels"`

### Task 2: Light theme and calmer tables

**Files:**
- Modify: `GUI.py`

- [ ] **Step 1: Restyle**
  - `COLORS`: bg `#f5f6f8`, surface `#ffffff`, border `#dfe3e8`, text `#1f2933`, muted `#6b7785`, accent `#2f6fa3`, selection `#dbe8f4`.
  - Header: sentence-case "File Encryption Investigator", 15 pt regular weight on white, thin bottom border; no accent stripe.
  - Tables: all rows in normal text colour (no row tinting). Treeview cannot colour one cell, so each row gets a small coloured dot as an `image=` in the narrow tree column `#0` (`show="tree headings"`, width 28). Dots are 10×10 `tk.PhotoImage` objects created once in `_make_dot_images()` and keyed by classification / confidence / backup status.
  - Dashboard tiles: white cards with a 1 px border, number 22 pt; status tile uses the same size as other numbers.
  - Combobox list, scrollbars, progress bar, notebook tabs restyled to the light palette.

- [ ] **Step 2: Verify headlessly**

Run the screenshot driver on lab evidence (Xvfb :99). Expected: all seven tabs render with light theme; selected row readable; no dark leftovers.

- [ ] **Step 3: Confirm nothing in the evidence changed**

Run: `sha256sum -c --quiet manifest.sha256` → no output; `stat` atime/mtime/ctime diff → empty.

- [ ] **Step 4: Commit** — `git commit -m "Restyle GUI with a light, calm theme"`, push, send screenshots to the user.
