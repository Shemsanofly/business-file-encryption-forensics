# Business File Encryption Forensic Investigator

**Scenario 19: A business computer contains encrypted files.**

An organisation discovers that an employee's important files have become
inaccessible and appear encrypted. This desktop application helps an
investigator examine the affected files in **read-only** mode. It inspects
metadata, flags encryption-related indicators, reviews ransom notes, compares
the files against a backup and writes an investigation report.

> This is a forensic **identification** tool. It does **not** decrypt files,
> and identifying possible encryption does **not** mean the data can be
> decrypted.

---

## 1. System architecture

```
 Kali Linux VM (attacker simulator)            Ubuntu VM (investigator)
 ----------------------------------            ------------------------------
 lab/kali_simulate_evidence.sh                 GUI.py   (Tkinter interface)
   creates harmless sample files,                 |  calls
   random-byte ".locked" stand-ins,               v
   a fake ransom note and a backup     ---->   logic.py (all investigation logic)
   -> scenario19_evidence.tar.gz      shared     - metadata (lstat, birth time)
                                      folder     - SHA-256 hashing
                                                 - detection rules + classification
                                                 - ransom-note search (defanged preview)
                                                 - backup comparison
                                                 - report generation / saving
```

| File | Purpose |
|------|---------|
| `GUI.py` | The whole graphical interface: tabs, tables, buttons, background thread and progress. It contains no analysis code. |
| `logic.py` | All investigation work. It contains no GUI code and uses only the Python standard library. |
| `lab/kali_simulate_evidence.sh` | Bash script that creates harmless test evidence on the Kali VM. It is test-data tooling, not part of the application. |

There are exactly **two Python source files**.

### How detection works (`logic.py`)

Each file is checked against simple rules that are easy to explain:

| Rule | Indicator |
|------|-----------|
| Extension is on a list of ransomware-associated extensions (`.locked`, `.encrypted`, `.crypt`, `.wncry` and others) | extension indicator |
| Extension is not on the list of known business formats | extension indicator |
| Appended extension, e.g. `budget.csv.locked` | supporting detail |
| Shannon entropy ≥ 7.5 bits/byte where random content is not expected | content indicator |
| File header (magic bytes) does not match the extension, or a `.txt`/`.csv` file is not text | content indicator |
| File cannot be read (permission error, special file, symbolic link) | not examined |
| Five or more files modified within 120 seconds | modification burst |
| File is a possible ransom note (medium or high confidence) | supporting detail |
| Format of legitimate encryption software (`.gpg`, `.kdbx`, `.hc`, ...) | legitimate encryption |

The rules lead to one of four classifications:

| Classification | When |
|---|---|
| **Possible encryption indicator** | Suspicious content **and** a suspicious extension, **or** random-looking content **and** a damaged header |
| **Requires further investigation** | The file could not be examined, the content alone is suspicious, or the file uses a legitimate encryption format |
| **Suspicious** | Only a suspicious extension, a modification burst or a ransom note. **An extension alone is never treated as proof.** |
| **Normal** | No rule triggered |

---

## 2. Installing dependencies on Ubuntu (Step 4)

The application uses only the Python standard library. Ubuntu ships Python 3,
but Tkinter is packaged separately:

```bash
sudo apt update
```

```bash
sudo apt install -y python3 python3-tk
```

Check that Tkinter works (a small window should open):

```bash
python3 -m tkinter
```

You do not need `pip`, a virtual environment or any third-party package.
The application was tested with Python 3.12 (the Ubuntu 24.04 default). It
avoids newer language features so that it also runs on older Python 3 releases.

## 3. Running the application (Step 5)

```bash
cd ~/business-file-encryption-forensics
```

```bash
python3 GUI.py
```

Keep `GUI.py` and `logic.py` in the same folder. Run the application as your
normal user. You do not need root.

---

## 4. Preparing the Kali Linux attacker-simulation VM (Step 6)

**Lab rules:** use an isolated VM network (Host-only or NAT, never bridged to a
production network). Use only disposable sample data. The script below creates
no malware and encrypts nothing.

1. Copy `lab/kali_simulate_evidence.sh` to the Kali VM, or clone this repository there.
2. Run the script:

   ```bash
   bash lab/kali_simulate_evidence.sh ~/scenario19_lab
   ```

The script refuses to run if the lab directory already exists, and it writes
only inside that new directory. It creates:

| Path | What it simulates |
|------|-------------------|
| `backup/` | Clean copies of 11 sample business documents, dated 2026-12-10 |
| `evidence/Finance/budget_2026.csv.locked`, `invoice_1001.txt.locked`, `HR/employee_list.csv.locked`, `Projects/client_contacts.csv.encrypted` | "Encrypted-looking" stand-ins: **random bytes** from `/dev/urandom` with an appended extension. The originals are missing. |
| `evidence/Finance/contract_signed.pdf` | Name unchanged, but the content is random, so the PDF header is broken |
| `evidence/Projects/meeting_notes.txt` | Legitimately edited (size and hash differ) |
| `evidence/Finance/expenses_q4.csv` | One digit silently changed (same size, different SHA-256) |
| `evidence/Projects/stock_export.qz9` | Unfamiliar extension, but normal text |
| `evidence/HR/payroll_archive.gpg` | Legitimate-encryption format (shows that encryption is not always malicious) |
| `evidence/HOW_TO_RESTORE_FILES.txt` | Harmless ransom-note look-alike. Its wallet is fake and its addresses use reserved `.invalid`/`.onion` placeholders. |
| `evidence/README.txt`, `invoice_1002.txt`, `leave_policy.md`, `project_plan.txt` | Unchanged files |
| Timestamps | Affected files are "modified" 3 seconds apart on 2026-12-18 02:13 (burst) |
| `manifest.sha256` | SHA-256 of every evidence/backup file at creation time |
| `scenario19_evidence.tar.gz` (+ `.sha256`) | Package to transfer to Ubuntu |

## 5. Transferring the evidence to the Ubuntu VM (Step 7)

The VMs do not need to talk to each other over a network. Use any of these:

* **VirtualBox shared folder** (simplest). In VirtualBox: *Settings → Shared
  Folders → Add*, choose a host folder, and tick *Auto-mount*. Do this for
  both VMs. Copy the two `scenario19_evidence.tar.gz*` files into it on Kali.
  On Ubuntu, add yourself to the group with
  `sudo usermod -aG vboxsf $USER`, then log out and back in.
* **VMware shared folder**: *VM Settings → Options → Shared Folders*. It
  appears under `/mnt/hgfs/` in the guest.
* **USB drive or copy through the host**: drag the two files out of Kali and
  into Ubuntu.

On Ubuntu, verify the package, then extract it to a working folder.
Always work on this copy, never on the shared folder itself:

```bash
mkdir -p ~/cases/scenario19 && cd ~/cases/scenario19
```

```bash
cp /media/sf_shared/scenario19_evidence.tar.gz* .
```

```bash
sha256sum -c scenario19_evidence.tar.gz.sha256
```

```bash
tar -xzf scenario19_evidence.tar.gz
```

```bash
sha256sum -c manifest.sha256
```

Every line should end in `OK`, which proves the evidence was not altered in
transit. `tar` keeps the original "last modified" times. Creation and
metadata-change times show when the files were extracted on Ubuntu, and the
report states this limitation.

Optional, for extra protection: make the copy read-only before examining it.

```bash
chmod -R a-w ~/cases/scenario19/evidence ~/cases/scenario19/backup
```

---

## 6. Complete investigation workflow (Step 8)

1. **Start** the application with `python3 GUI.py`. The *Dashboard* shows
   *Not started*.
2. **Select Evidence** tab
   * *1. Evidence folder*: **Browse…** and choose `~/cases/scenario19/evidence`.
     The path appears under *Selected evidence path*.
   * *2. Backup folder*: **Browse…** and choose `~/cases/scenario19/backup`.
   * Press **Start Investigation**. The progress bar and the *Activity log*
     show each step. When it finishes, the application switches to the Dashboard.
3. **Dashboard**: 14 files examined, 9 potentially suspicious, 5 with suspicious
   extensions, 2 ransom-note indicators, status *Completed*. Below that are the
   classification breakdown, the backup summary and the explanation that
   identification is not decryption.
4. **File Metadata**: name, extension, size, location, created, last modified,
   last accessed, metadata changed and SHA-256 for every file. Click a heading
   to sort. Sorting by *Last modified* makes the 02:13 burst obvious.
5. **Suspicious Files**: colour-coded classification for each file. Select
   `Finance/budget_2026.csv.locked` to see every indicator: the `.locked`
   extension, the appended `.csv`, entropy 7.96 and the burst. Compare it with
   `stock_export.qz9`, which has an unfamiliar extension but normal text and is
   only *Suspicious*. `payroll_archive.gpg` is *Requires further investigation*
   because legitimate encryption is possible. Use the **Show** filter to list
   one class. The *Dataset observations* pane describes the modification burst
   and the three files that share `.locked`.
6. **Ransom Notes**: `HOW_TO_RESTORE_FILES.txt` is *High* confidence (8 text
   patterns plus a filename keyword). `README.txt` is *Low* (filename only, and
   probably legitimate). Select a note to see why it was flagged and a
   **defanged** preview: `hxxp://…[.]onion` and `recovery-team[at]example[.]invalid`.
   Nothing is opened or executed.
7. **Backup Comparison**: shows 4 unchanged, 3 different SHA-256 (2 with
   different size and 1 with the same size), 4 missing from evidence and 7
   missing from backup. The *Notes* column links each `.locked` file to its
   probable original in the backup. Nothing is restored. You can also choose
   another backup here and press **Compare with Backup**.
8. **Investigation Report**: press **Generate Report** to preview it, then
   **Save Report as .txt** and choose e.g. `~/cases/scenario19/report.txt`.
   Saving inside the evidence or backup folder is refused.
9. *(Optional)* Prove nothing changed:

   ```bash
   cd ~/cases/scenario19 && sha256sum -c manifest.sha256
   ```

The report contains the investigation date and time, the evidence location, the
totals, the suspicious files with their reasons, the possible encryption
indicators, the ransom-note findings with a safe preview, the backup comparison
and a conclusion. The conclusion separates **evidence (observed facts)** from
**interpretation (assessment, not proof)**. Appendices list SHA-256 hashes for
all files, any errors, and the activity log.

*Optional extra demo (unreadable file):* in a copy of the evidence, run
`chmod 000 somefile` as a normal user. The file is then reported as *Requires
further investigation – cannot be read normally*.

---

## 7. How each feature meets Scenario 19 (Step 9)

| Requirement | How it is met |
|---|---|
| Examine affected files | Recursive, read-only listing of the selected folder only. Symbolic links are not followed and special files are not opened. |
| Inspect metadata | `lstat()` before any content is read: name, extension, size, location, birth time (where recorded), mtime, atime and ctime |
| Identify encryption-related evidence | Ransomware extension list, unfamiliar or appended extensions, Shannon entropy, magic-byte header check, text-format check, modification-burst detection, shared-extension observation |
| Avoid false claims | Four cautious classifications. An extension alone gives at most *Suspicious*. Legitimate encryption formats are recognised. Every reason is written in plain English. |
| Review ransom notes | Filename keywords and 9 text patterns, a confidence level, the reasons, and a printable, defanged, truncated preview. Nothing is executed and no links are opened. |
| Compare backups | Files matched by relative path, compared by size and SHA-256, and placed in five categories. Probable encrypted/original pairs are linked. Nothing is overwritten or restored. |
| Integrity | SHA-256 of every file. Read-only opens with `O_NOATIME` where permitted, so even access times stay unchanged. The report cannot be saved into the evidence. Hash manifest for transfer. |
| Report | A `.txt` report that separates facts from interpretation and includes limitations, the hash inventory and the activity log |
| Identification vs decryption | Explained on the Dashboard and in the report. The tool never claims it can decrypt. |
| Two-VM lab | The Kali script creates harmless evidence (random bytes, never real encryption). Ubuntu runs the investigation. Files move by shared folder with hash verification. |
