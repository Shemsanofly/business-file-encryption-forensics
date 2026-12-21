#!/usr/bin/env bash
# =============================================================================
# kali_simulate_evidence.sh - HARMLESS attacker simulator for Scenario 19
#
# Run this on the Kali Linux VM (isolated lab only). It creates a NEW, dedicated
# lab directory containing disposable sample business files and suspicious-
# looking copies, so the Ubuntu investigator VM has realistic test evidence.
#
# What this script does NOT do:
#   * It does not encrypt anything. "Encrypted-looking" files are simply filled
#     with random bytes from /dev/urandom. There is no key and nothing to pay.
#   * It never touches existing files: it refuses to run if the lab directory
#     already exists, and it only writes inside that directory.
#   * It does not delete, spread, persist, or contact any network.
#
# Usage:   bash kali_simulate_evidence.sh [lab_directory]
# Default: ~/scenario19_lab
# =============================================================================
set -euo pipefail

LAB_DIR="${1:-$HOME/scenario19_lab}"
BACKUP="$LAB_DIR/backup"        # clean copy taken BEFORE the incident
EVIDENCE="$LAB_DIR/evidence"    # the employee's folder AFTER the incident

# --- Safety checks -----------------------------------------------------------
if [ -e "$LAB_DIR" ]; then
    echo "[!] '$LAB_DIR' already exists. Choose a new, empty lab directory." >&2
    echo "    This script never overwrites or modifies existing files." >&2
    exit 1
fi
case "$(realpath -m "$LAB_DIR")" in
    /|/home|/root|/etc|/usr|/var|/bin|/boot|"$HOME")
        echo "[!] Refusing to use a system or home directory as the lab directory." >&2
        exit 1 ;;
esac

mkdir -p "$BACKUP/Finance" "$BACKUP/HR" "$BACKUP/Projects"
echo "[+] Lab directory created: $LAB_DIR"

# --- Helper: create a readable sample document with repeated business text -----
make_document() {   # make_document <path> <title> <line> <repeat>
    local path="$1" title="$2" line="$3" repeat="$4"
    {
        echo "$title"
        echo "Company: Example Trading Ltd (fictitious lab data)"
        echo "Classification: Internal"
        echo
        for i in $(seq 1 "$repeat"); do echo "$i. $line"; done
    } > "$path"
}

# --- Step 1: sample business documents (the clean BACKUP) ----------------------
make_document "$BACKUP/Finance/budget_2026.csv"       "Department,Quarter,Amount" \
    "Operations,Q1,12500" 180
make_document "$BACKUP/Finance/invoice_1001.txt"      "INVOICE 1001" \
    "Consulting services - 8 hours at 75.00 per hour" 90
make_document "$BACKUP/Finance/invoice_1002.txt"      "INVOICE 1002" \
    "Office supplies - paper, toner and stationery" 90
make_document "$BACKUP/HR/employee_list.csv"          "EmployeeID,Name,Department" \
    "E100,Sample Employee,Sales" 160
make_document "$BACKUP/HR/leave_policy.md"            "# Leave Policy" \
    "Employees must request annual leave two weeks in advance." 80
make_document "$BACKUP/Projects/project_plan.txt"     "PROJECT PLAN - Warehouse upgrade" \
    "Milestone: review supplier quotations and update the schedule." 120
make_document "$BACKUP/Projects/meeting_notes.txt"    "MEETING NOTES" \
    "Action: team leads to send weekly status reports on Friday." 100
make_document "$BACKUP/Projects/client_contacts.csv"  "Client,Contact,Phone" \
    "Example Client,Jane Example,000-0000" 150
make_document "$BACKUP/README.txt"                    "Shared folder README" \
    "This folder contains working documents for the operations team." 10
make_document "$BACKUP/Finance/expenses_q4.csv"       "Item,Month,Cost" \
    "Travel,October,340" 140
# A small, valid PDF (text only) that will later be "damaged" in the evidence
printf '%%PDF-1.4\n%% Lab sample contract - fictitious\n' > "$BACKUP/Finance/contract_signed.pdf"
for i in $(seq 1 120); do echo "% Clause $i: the supplier shall deliver goods on time." \
    >> "$BACKUP/Finance/contract_signed.pdf"; done
echo "%%EOF" >> "$BACKUP/Finance/contract_signed.pdf"

# Backup files get an older "last modified" time (taken a week before)
find "$BACKUP" -type f -exec touch -d "2026-12-10 17:30:00" {} +
echo "[+] Sample business documents created in backup/"

# --- Step 2: the employee folder after the incident (EVIDENCE) -----------------
mkdir -p "$EVIDENCE/Finance" "$EVIDENCE/HR" "$EVIDENCE/Projects"

# Unaffected files: identical copies (cp -p keeps the original timestamps)
cp -p "$BACKUP/Finance/invoice_1002.txt"   "$EVIDENCE/Finance/"
cp -p "$BACKUP/HR/leave_policy.md"         "$EVIDENCE/HR/"
cp -p "$BACKUP/Projects/project_plan.txt"  "$EVIDENCE/Projects/"
cp -p "$BACKUP/README.txt"                 "$EVIDENCE/"

# "Encrypted-looking" stand-ins: RANDOM BYTES with an appended extension.
# The originals are simply not copied, so they appear "replaced".
random_copy() {     # random_copy <backup file> <evidence file>
    local size
    size=$(stat -c %s "$1")
    head -c $((size + 512)) /dev/urandom > "$2"
}
random_copy "$BACKUP/Finance/budget_2026.csv"      "$EVIDENCE/Finance/budget_2026.csv.locked"
random_copy "$BACKUP/Finance/invoice_1001.txt"     "$EVIDENCE/Finance/invoice_1001.txt.locked"
random_copy "$BACKUP/HR/employee_list.csv"         "$EVIDENCE/HR/employee_list.csv.locked"
random_copy "$BACKUP/Projects/client_contacts.csv" "$EVIDENCE/Projects/client_contacts.csv.encrypted"

# Content replaced but name unchanged: header no longer matches '.pdf'
random_copy "$BACKUP/Finance/contract_signed.pdf"  "$EVIDENCE/Finance/contract_signed.pdf"

# Modified document: one extra line (different size and SHA-256)
cp -p "$BACKUP/Projects/meeting_notes.txt" "$EVIDENCE/Projects/meeting_notes.txt"
echo "Late addition: meeting moved to Thursday." >> "$EVIDENCE/Projects/meeting_notes.txt"

# Silently altered document: one digit changed (same size, different SHA-256)
cp -p "$BACKUP/Finance/expenses_q4.csv" "$EVIDENCE/Finance/expenses_q4.csv"
sed -i '10s/340/940/' "$EVIDENCE/Finance/expenses_q4.csv"
touch -d "2026-12-16 09:45:00" "$EVIDENCE/Finance/expenses_q4.csv"

# A file with an unfamiliar extension but ordinary text content
echo "Temporary export from the stock system (lab sample)." > "$EVIDENCE/Projects/stock_export.qz9"

# A legitimately encrypted file type (GnuPG). Random bytes stand in for it.
head -c 6000 /dev/urandom > "$EVIDENCE/HR/payroll_archive.gpg"

# Harmless ransom-note look-alike (no real address, wallet or link)
cat > "$EVIDENCE/HOW_TO_RESTORE_FILES.txt" <<'NOTE'
*** LAB SIMULATION - HARMLESS TEST FILE FOR A FORENSICS EXERCISE ***
*** Nothing on this computer was encrypted. Do not act on this file. ***

ATTENTION!
All your important files have been encrypted.
To decrypt your files you need the unique private key.
Send 0.05 bitcoin to wallet LAB-TEST-WALLET-0000000000 within 72 hours,
otherwise the price will double and your files will be permanently lost.
Contact: recovery-team@example.invalid
Visit http://labsimulationexample.onion using Tor Browser for instructions.
Do not rename or modify encrypted files.
NOTE

# --- Step 3: simulate a burst of rapid modifications ---------------------------
# Affected files get "last modified" times a few seconds apart (2026-12-18 02:13).
second=5
for f in "$EVIDENCE/Finance/budget_2026.csv.locked" \
         "$EVIDENCE/Finance/invoice_1001.txt.locked" \
         "$EVIDENCE/Finance/contract_signed.pdf" \
         "$EVIDENCE/HR/employee_list.csv.locked" \
         "$EVIDENCE/HR/payroll_archive.gpg" \
         "$EVIDENCE/Projects/client_contacts.csv.encrypted" \
         "$EVIDENCE/Projects/meeting_notes.txt" \
         "$EVIDENCE/Projects/stock_export.qz9" \
         "$EVIDENCE/HOW_TO_RESTORE_FILES.txt"; do
    touch -d "2026-12-18 02:13:$(printf '%02d' "$second")" "$f"
    second=$((second + 3))
done
echo "[+] Simulated evidence created in evidence/"

# --- Step 4: hash manifest and transfer package --------------------------------
( cd "$LAB_DIR" && find evidence backup -type f -print0 | sort -z \
      | xargs -0 sha256sum > manifest.sha256 )
tar -czf "$LAB_DIR/scenario19_evidence.tar.gz" -C "$LAB_DIR" evidence backup manifest.sha256
( cd "$LAB_DIR" && sha256sum scenario19_evidence.tar.gz > scenario19_evidence.tar.gz.sha256 )

echo
echo "[+] Done. Lab directory contents:"
find "$LAB_DIR" -maxdepth 1 | sort | sed 's/^/    /'
echo
echo "Transfer these two files to the Ubuntu investigator VM:"
echo "    $LAB_DIR/scenario19_evidence.tar.gz"
echo "    $LAB_DIR/scenario19_evidence.tar.gz.sha256"
