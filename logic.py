"""
logic.py - Investigation logic for the
           BUSINESS FILE ENCRYPTION FORENSIC INVESTIGATOR

This module contains ALL investigation functionality and NO user-interface
code. GUI.py calls the public functions below:

    validate_folders()     - check the folders chosen by the investigator
    run_investigation()    - full examination (metadata, indicators,
                             ransom notes and optional backup comparison)
    compare_with_backup()  - compare the evidence with a backup folder
    summarise()            - figures shown on the dashboard and in the report
    generate_report()      - plain-text investigation report
    save_report()          - write the report to a .txt file

Forensic principles followed in this module:
  * Evidence is only READ. Nothing is written, renamed, deleted, encrypted,
    decrypted or restored.
  * Files are opened read-only in binary mode and are never executed.
  * Symbolic links are recorded but never followed, so only data inside the
    folder the investigator selected is examined.
  * Special files (pipes, devices, sockets) are never opened.
  * Every finding is an INDICATOR, not proof. Legitimate software can also
    produce encrypted files, and an extension alone proves nothing.
  * This tool identifies possible encryption. It does NOT decrypt anything.

Only the Python standard library is used.
"""

import collections
import datetime
import hashlib
import math
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import textwrap
import time

# ---------------------------------------------------------------------------
# General settings
# ---------------------------------------------------------------------------

APP_TITLE = "BUSINESS FILE ENCRYPTION FORENSIC INVESTIGATOR"
TOOL_VERSION = "1.0"

# Classification labels used for every examined file
NORMAL = "Normal"
SUSPICIOUS = "Suspicious"
POSSIBLE_ENCRYPTION = "Possible encryption indicator"
FURTHER_INVESTIGATION = "Requires further investigation"
CLASSIFICATIONS = [NORMAL, SUSPICIOUS, POSSIBLE_ENCRYPTION, FURTHER_INVESTIGATION]

# Detection thresholds (kept simple so they are easy to explain)
ENTROPY_THRESHOLD = 7.5          # bits per byte; 8.0 is the maximum (random data)
MIN_SIZE_FOR_ENTROPY = 512       # entropy of very small files is unreliable
ENTROPY_SAMPLE_BYTES = 1024 * 1024
TEXT_SAMPLE_BYTES = 64 * 1024
MAX_NOTE_SIZE = 1024 * 1024      # ransom notes are small text files
BURST_WINDOW_SECONDS = 120       # "many files modified within two minutes"
BURST_MIN_FILES = 5
BULK_COPY_RATIO = 0.9            # if ~all files share a burst it may be a copy
HASH_CHUNK_SIZE = 1024 * 1024
PREVIEW_CHARACTERS = 1500

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

IDENTIFICATION_VS_DECRYPTION = (
    "IDENTIFYING ENCRYPTION means detecting indicators that suggest a file may "
    "be encrypted or affected by suspicious encryption activity (for example "
    "random-looking content, a damaged file header, an appended extension or a "
    "ransom note).\n\n"
    "DECRYPTING DATA means restoring encrypted information to readable form "
    "using the correct cryptographic key and algorithm.\n\n"
    "This application is a forensic investigation tool. It only identifies "
    "indicators. It does not decrypt files, and identifying encryption does NOT "
    "mean the investigator is able to decrypt the data. Legitimate software "
    "(for example GnuPG, VeraCrypt or password managers) also produces "
    "encrypted files, so every finding must be interpreted with care."
)

IDENTIFICATION_VS_DECRYPTION_SHORT = (
    "This tool identifies possible encryption. It does not decrypt files. "
    "Identifying encryption means finding indicators that a file may be "
    "encrypted; decrypting means restoring readable data with the correct key "
    "and algorithm. Finding encryption does not mean the data can be decrypted."
)

# ---------------------------------------------------------------------------
# Reference lists used by the detection rules
# ---------------------------------------------------------------------------

# Extensions that ransomware families have commonly appended to files.
# Seeing one of these is an indicator only - it is never treated as proof.
RANSOMWARE_EXTENSIONS = {
    ".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".crypto", ".cry",
    ".crinf", ".locky", ".zepto", ".odin", ".thor", ".aesir", ".cerber",
    ".cerber3", ".wcry", ".wncry", ".wnry", ".wncryt", ".petya", ".ryuk",
    ".ryk", ".conti", ".lockbit", ".djvu", ".kraken", ".pay", ".ransom",
    ".rgnr", ".zzz", ".micro", ".vvv", ".ccc", ".ecc", ".exx", ".ezz",
    ".xtbl", ".crjoker", ".rokku", ".globe", ".dharma", ".wallet", ".arena",
    ".phobos", ".eking", ".makop", ".clop", ".hive", ".babyk", ".lck",
}

# Formats produced by LEGITIMATE encryption software. Encrypted content is
# expected for these, so they are reported for further investigation only.
LEGITIMATE_ENCRYPTED_FORMATS = {
    ".gpg": "GnuPG / OpenPGP",
    ".pgp": "PGP",
    ".kdbx": "KeePass password database",
    ".aes": "AES Crypt",
    ".axx": "AxCrypt",
    ".hc": "VeraCrypt container",
    ".tc": "TrueCrypt container",
    ".age": "age file encryption",
    ".p12": "PKCS#12 certificate store",
    ".pfx": "PKCS#12 certificate store",
}

# Formats whose content is normally compressed, so high entropy is expected
COMPRESSED_FORMATS = {
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst", ".jar",
    ".apk", ".epub", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".mp3", ".mp4",
    ".m4a", ".avi", ".mkv", ".mov", ".ogg", ".flac", ".pdf", ".deb", ".iso",
}

# Plain-text formats: their content should be readable text
TEXT_FORMATS = {
    ".txt", ".csv", ".tsv", ".md", ".log", ".ini", ".cfg", ".conf", ".json",
    ".xml", ".html", ".htm", ".yaml", ".yml", ".sql", ".py", ".sh", ".js",
    ".css", ".bat", ".ps1",
}

# Common, well-known extensions found on a business computer
KNOWN_EXTENSIONS = TEXT_FORMATS | COMPRESSED_FORMATS | {
    ".doc", ".xls", ".ppt", ".rtf", ".odg", ".pages", ".numbers", ".key",
    ".bmp", ".tif", ".tiff", ".svg", ".ico", ".wav", ".wma", ".wmv",
    ".tar", ".db", ".sqlite", ".mdb", ".accdb", ".pst", ".ost", ".eml",
    ".msg", ".ics", ".vcf", ".c", ".h", ".cpp", ".java", ".php", ".rb",
    ".go", ".rs", ".ts", ".exe", ".dll", ".msi", ".so", ".bin", ".dat",
    ".bak", ".tmp", ".lnk", ".desktop", ".pem", ".crt", ".cer", ".asc",
    ".ttf", ".otf", ".woff", ".vsd", ".vsdx", ".one", ".xlsm", ".docm",
    ".pptm", ".dotx", ".xltx", ".odf", ".tex", ".lock",
}

# Expected first bytes ("magic numbers") for common formats
_ZIP_SIGNATURES = [b"PK\x03\x04", b"PK\x05\x06"]
_OLE_SIGNATURE = [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"]
FILE_SIGNATURES = {
    ".pdf": [b"%PDF"],
    ".zip": _ZIP_SIGNATURES, ".docx": _ZIP_SIGNATURES, ".xlsx": _ZIP_SIGNATURES,
    ".pptx": _ZIP_SIGNATURES, ".odt": _ZIP_SIGNATURES, ".ods": _ZIP_SIGNATURES,
    ".odp": _ZIP_SIGNATURES, ".jar": _ZIP_SIGNATURES, ".epub": _ZIP_SIGNATURES,
    ".doc": _OLE_SIGNATURE, ".xls": _OLE_SIGNATURE, ".ppt": _OLE_SIGNATURE,
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF87a", b"GIF89a"],
    ".bmp": [b"BM"],
    ".gz": [b"\x1f\x8b"], ".tgz": [b"\x1f\x8b"],
    ".bz2": [b"BZh"],
    ".xz": [b"\xfd7zXZ\x00"],
    ".7z": [b"7z\xbc\xaf\x27\x1c"],
    ".rar": [b"Rar!\x1a\x07"],
    ".rtf": [b"{\\rtf"],
    ".sqlite": [b"SQLite format 3\x00"],
    ".mp3": [b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"],
}

# Ransom-note investigation: filename keywords and text patterns
RANSOM_NAME_KEYWORDS = [
    "README", "READ_ME", "DECRYPT", "RECOVER", "RESTORE", "HOW_TO",
    "RANSOM", "UNLOCK", "YOUR_FILES", "INSTRUCTION",
]

RANSOM_TEXT_PATTERNS = [
    ("States that files or data have been encrypted",
     r"\b(files?|data|documents?)\b[^.\n]{0,40}\b(been|are|were|got)\s+(encrypted|locked)"),
    ("Mentions decryption or a decryptor",
     r"\bdecrypt(ion|or|ed|ing)?\b"),
    ("Mentions cryptocurrency",
     r"\b(bitcoin|btc|monero|xmr|ethereum|cryptocurrency)\b"),
    ("Mentions a payment or wallet",
     r"\b(wallet|payment|pay)\b"),
    ("Mentions a key needed for recovery",
     r"\b(private|decryption|secret|unique)\s+key\b"),
    ("References Tor or a .onion address",
     r"\btor\s+browser\b|\.onion\b"),
    ("Contains a deadline or threat",
     r"\bdeadline\b|\bwithin\s+\d+\s+(hours?|days?)\b|\bprice\s+will\s+(double|increase)\b"
     r"|\bpermanently\s+(lost|deleted|destroyed)\b"),
    ("Warns the victim not to modify or rename files",
     r"\bdo\s+not\s+(rename|modify|delete|try)\b"),
    ("Offers to restore or recover files",
     r"\b(restore|recover|get\s+back)\s+(your|all)\s+(files|data|documents)\b"),
]

# Backup comparison status labels
STATUS_MISSING_FROM_BACKUP = "Missing from backup"
STATUS_MISSING_FROM_EVIDENCE = "Missing from evidence folder"
STATUS_SIZE_DIFFERS = "Different size (hash differs)"
STATUS_HASH_DIFFERS = "Different SHA-256 (same size)"
STATUS_UNCHANGED = "Unchanged (identical SHA-256)"
STATUS_NOT_COMPARED = "Could not compare"
BACKUP_STATUSES = [
    STATUS_MISSING_FROM_BACKUP, STATUS_MISSING_FROM_EVIDENCE,
    STATUS_SIZE_DIFFERS, STATUS_HASH_DIFFERS, STATUS_UNCHANGED,
    STATUS_NOT_COMPARED,
]


# ---------------------------------------------------------------------------
# Small helper functions
# ---------------------------------------------------------------------------

def now_text():
    """Current local date and time as text."""
    return datetime.datetime.now().strftime(TIME_FORMAT)


def format_timestamp(value):
    """Convert a POSIX timestamp to readable local time."""
    if value is None:
        return "Not available"
    try:
        return datetime.datetime.fromtimestamp(value).strftime(TIME_FORMAT)
    except (OverflowError, OSError, ValueError):
        return "Invalid timestamp"


def format_size(size):
    """Readable file size, e.g. '4,096 bytes (4.0 KB)'."""
    if size is None:
        return "Unknown"
    units = ["bytes", "KB", "MB", "GB", "TB"]
    value = float(size)
    unit = 0
    while value >= 1024 and unit < len(units) - 1:
        value /= 1024
        unit += 1
    if unit == 0:
        return "{:,} bytes".format(size)
    return "{:,} bytes ({:.1f} {})".format(size, value, units[unit])


def _report_progress(progress, message=None, current=None, total=None):
    """Send a progress update to the GUI, if a callback was supplied."""
    if progress is not None:
        progress(message, current, total)


def is_inside(path, folder):
    """True if 'path' is the folder itself or anywhere inside it."""
    path = os.path.realpath(path)
    folder = os.path.realpath(folder)
    try:
        return os.path.commonpath([path, folder]) == folder
    except ValueError:
        return False


def _open_read_only(path):
    """
    Open a file for reading in binary mode without changing it.

    O_NOFOLLOW refuses symbolic links. O_NOATIME asks Linux not to update the
    last-access time; it is only allowed for the file owner (or root), so we
    retry without it when the kernel refuses.
    """
    base_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    try:
        descriptor = os.open(path, base_flags | noatime)
    except PermissionError:
        if not noatime:
            raise
        descriptor = os.open(path, base_flags)
    return os.fdopen(descriptor, "rb")


_STAT_COMMAND = shutil.which("stat") if platform.system() == "Linux" else None


def linux_birth_time(path):
    """
    Creation ("birth") time on Linux.

    Ubuntu and Kali file systems (ext4, btrfs, xfs) record a birth time, but
    Python's os.stat() does not expose it on Linux. GNU 'stat' (coreutils 8.31
    or newer) can read it: '%W' prints the time in seconds, or 0 / '-' when the
    file system does not record it (e.g. some VM shared folders). The path is
    passed as a separate argument, never through a shell, and 'stat' only reads
    metadata, so the evidence is not changed.
    """
    if not _STAT_COMMAND:
        return None
    try:
        completed = subprocess.run([_STAT_COMMAND, "--printf=%W", "--", path],
                                   capture_output=True, text=True, timeout=5,
                                   check=False)
        value = float(completed.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return value if value > 0 else None


def calculate_entropy(byte_counts, total_bytes):
    """Shannon entropy in bits per byte (0 = uniform, 8 = random)."""
    if total_bytes == 0:
        return 0.0
    entropy = 0.0
    for count in byte_counts.values():
        probability = count / total_bytes
        entropy -= probability * math.log2(probability)
    return entropy


def looks_like_text(sample):
    """True if the bytes look like readable (UTF-8 / ASCII) text."""
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    text = sample.decode("utf-8", errors="replace")
    bad = text.count("\ufffd")
    control = sum(1 for ch in text if ord(ch) < 32 and ch not in "\n\r\t\f")
    return (bad + control) / max(len(text), 1) < 0.02


def sha256_of_file(path):
    """SHA-256 hash of a file, read in chunks so large files are fine."""
    digest = hashlib.sha256()
    with _open_read_only(path) as handle:
        for chunk in iter(lambda: handle.read(HASH_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Folder validation
# ---------------------------------------------------------------------------

def validate_folders(evidence_folder, backup_folder=None):
    """
    Check the folders selected by the investigator.
    Returns a list of problems (an empty list means everything is fine).
    """
    problems = []
    if not evidence_folder:
        return ["Please select an evidence folder."]
    if not os.path.isdir(evidence_folder):
        problems.append("The evidence folder does not exist or is not a folder.")
    elif os.path.realpath(evidence_folder) == os.path.realpath(os.sep):
        problems.append("The file-system root cannot be used as an evidence "
                        "folder. Select the specific folder that holds the evidence.")
    elif not os.access(evidence_folder, os.R_OK | os.X_OK):
        problems.append("You do not have permission to read the evidence folder.")

    if backup_folder:
        if not os.path.isdir(backup_folder):
            problems.append("The backup folder does not exist or is not a folder.")
        elif not os.access(backup_folder, os.R_OK | os.X_OK):
            problems.append("You do not have permission to read the backup folder.")
        elif os.path.isdir(evidence_folder):
            if (is_inside(backup_folder, evidence_folder)
                    or is_inside(evidence_folder, backup_folder)):
                problems.append("The evidence folder and backup folder must be "
                                "separate (neither may contain the other).")
    return problems


# ---------------------------------------------------------------------------
# Step 1 - list files and collect metadata
# ---------------------------------------------------------------------------

def list_files(folder, errors):
    """
    List every file below 'folder' without following symbolic links.
    Symbolic links to folders are listed as entries but not entered.
    Problems (e.g. permission denied) are added to 'errors'.
    """
    found = []

    def on_error(error):
        errors.append("Cannot open folder '{}': {}".format(error.filename, error.strerror))

    for root, dirs, files in os.walk(folder, topdown=True, onerror=on_error,
                                     followlinks=False):
        dirs.sort()
        for name in list(dirs):
            full_path = os.path.join(root, name)
            if os.path.islink(full_path):
                found.append(full_path)      # record the link, do not enter it
                dirs.remove(name)
        for name in sorted(files):
            found.append(os.path.join(root, name))
    return found


def collect_metadata(path, root_folder):
    """
    Collect file-system metadata with lstat() BEFORE any content is read,
    so the recorded access time is the original one.
    """
    name = os.path.basename(path)
    extension = os.path.splitext(name)[1].lower()
    record = {
        "path": path,
        "relative_path": os.path.relpath(path, root_folder),
        "name": name,
        "extension": extension,
        "location": os.path.dirname(path),
        "size": None,
        "created": "Not available",
        "modified": "Not available",
        "accessed": "Not available",
        "changed": "Not available",
        "mtime": None,
        "is_symlink": False,
        "is_regular": False,
        "readable": False,
        "read_error": "",
        "sha256": "",
        "entropy": None,
        "header_hex": "",
        "is_text": False,
        "text_sample": None,
        "flags": {},
        "indicators": [],
        "notes": [],
        "classification": NORMAL,
        "ransom_note": None,
    }
    try:
        info = os.lstat(path)
    except OSError as error:
        record["read_error"] = "Metadata unavailable: {}".format(error.strerror)
        return record

    record["size"] = info.st_size
    record["mtime"] = info.st_mtime
    record["modified"] = format_timestamp(info.st_mtime)
    record["accessed"] = format_timestamp(info.st_atime)
    record["changed"] = format_timestamp(info.st_ctime)
    record["is_symlink"] = stat.S_ISLNK(info.st_mode)
    record["is_regular"] = stat.S_ISREG(info.st_mode)

    # Creation ("birth") time: os.stat() provides it on some systems only,
    # so on Linux we ask GNU stat. Not every file system records it.
    birth_time = getattr(info, "st_birthtime", None) or linux_birth_time(path)
    if birth_time:
        record["created"] = format_timestamp(birth_time)
    else:
        record["created"] = "Not recorded"
    return record


# ---------------------------------------------------------------------------
# Step 2 - read content safely (hash, entropy, header, text sample)
# ---------------------------------------------------------------------------

def analyse_content(record):
    """
    Read a regular file once, read-only, and record its SHA-256 hash,
    entropy, header bytes and (for small text files) a text sample.
    Nothing is executed and nothing is written.
    """
    if record["is_symlink"]:
        record["read_error"] = "Symbolic link - target not followed"
        return
    if not record["is_regular"]:
        if not record["read_error"]:
            record["read_error"] = "Not a regular file - content not read"
        return

    digest = hashlib.sha256()
    byte_counts = collections.Counter()
    sampled = 0
    first_bytes = b""
    try:
        with _open_read_only(record["path"]) as handle:
            while True:
                chunk = handle.read(HASH_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                if len(first_bytes) < TEXT_SAMPLE_BYTES:
                    first_bytes += chunk[:TEXT_SAMPLE_BYTES - len(first_bytes)]
                if sampled < ENTROPY_SAMPLE_BYTES:
                    part = chunk[:ENTROPY_SAMPLE_BYTES - sampled]
                    byte_counts.update(part)
                    sampled += len(part)
    except OSError as error:
        record["read_error"] = "Cannot be read normally: {}".format(
            error.strerror or str(error))
        return

    record["readable"] = True
    record["sha256"] = digest.hexdigest()
    record["header_hex"] = first_bytes[:16].hex(" ")
    record["header_bytes"] = first_bytes[:16]
    if sampled >= MIN_SIZE_FOR_ENTROPY:
        record["entropy"] = round(calculate_entropy(byte_counts, sampled), 3)
    record["is_text"] = looks_like_text(first_bytes)
    if record["is_text"] and (record["size"] or 0) <= MAX_NOTE_SIZE:
        record["text_sample"] = first_bytes.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Step 3 - detection rules and classification
# ---------------------------------------------------------------------------

def _signature_matches(extension, header):
    """True/False if the header matches the expected format, None if unknown."""
    expected = FILE_SIGNATURES.get(extension)
    if expected is None:
        return None
    return any(header.startswith(signature) for signature in expected)


def evaluate_indicators(record):
    """
    Apply the per-file detection rules. Each rule that fires sets a flag
    and adds a plain-English reason to record["indicators"].
    """
    flags = record["flags"]
    reasons = record["indicators"]
    extension = record["extension"]

    # Files that could not be examined
    if record["is_symlink"]:
        flags["not_examined"] = True
        reasons.append("Symbolic link: target was NOT followed because it may "
                       "point outside the selected evidence.")
    elif record["read_error"]:
        flags["not_examined"] = True
        flags["unreadable"] = True
        reasons.append("File cannot be read normally ({}). Content could not be "
                       "examined.".format(record["read_error"]))

    # --- Extension rules ---------------------------------------------------
    if extension in RANSOMWARE_EXTENSIONS:
        flags["ransomware_extension"] = True
        reasons.append("Extension '{}' is commonly appended by ransomware. An "
                       "extension alone is NOT proof of encryption.".format(extension))
    elif extension in LEGITIMATE_ENCRYPTED_FORMATS:
        flags["legitimate_encrypted_format"] = True
        reasons.append("Extension '{}' is used by legitimate encryption software "
                       "({}). Encrypted content is expected; confirm whether its "
                       "use was authorised.".format(
                           extension, LEGITIMATE_ENCRYPTED_FORMATS[extension]))
    elif extension and extension not in KNOWN_EXTENSIONS:
        flags["unfamiliar_extension"] = True
        reasons.append("Unfamiliar file extension '{}'.".format(extension))

    if flags.get("ransomware_extension") or flags.get("unfamiliar_extension"):
        inner_extension = os.path.splitext(os.path.splitext(record["name"])[0])[1].lower()
        if inner_extension in KNOWN_EXTENSIONS:
            flags["appended_extension"] = True
            reasons.append("Appended extension: the name suggests an original '{}' "
                           "file was renamed to '{}'.".format(inner_extension, extension))

    # --- Content rules (only for files that were read) ---------------------
    if not record["readable"]:
        return
    if record["size"] == 0:
        record["notes"].append("Empty file (0 bytes).")
        return

    header = record.get("header_bytes", b"")
    signature_ok = _signature_matches(extension, header)
    if signature_ok is False:
        flags["header_mismatch"] = True
        reasons.append("File header ({}) does not match the expected '{}' format "
                       "signature - the file may be damaged or its content "
                       "replaced.".format(record["header_hex"][:23], extension))
    if extension in TEXT_FORMATS and not record["is_text"]:
        flags["header_mismatch"] = True
        reasons.append("Extension '{}' indicates a text file, but the content is "
                       "not readable text.".format(extension))

    entropy = record["entropy"]
    if entropy is not None and entropy >= ENTROPY_THRESHOLD:
        expected_high = (extension in COMPRESSED_FORMATS
                         or extension in LEGITIMATE_ENCRYPTED_FORMATS)
        if not expected_high or flags.get("header_mismatch"):
            flags["high_entropy"] = True
            reasons.append("High byte entropy ({:.2f} of 8.00 bits/byte): content "
                           "looks random, which is typical of encrypted (or "
                           "compressed) data.".format(entropy))
        else:
            record["notes"].append("High entropy ({:.2f}) is normal for the '{}' "
                                   "format.".format(entropy, extension))


def classify(record):
    """
    Turn the indicator flags into one of the four classifications.

    Rules (from strongest to weakest):
      * file could not be examined                 -> Requires further investigation
      * suspicious extension AND suspicious content -> Possible encryption indicator
      * high entropy AND wrong header              -> Possible encryption indicator
      * legitimate encryption format               -> Requires further investigation
      * suspicious content only                    -> Requires further investigation
      * suspicious extension, burst or ransom note -> Suspicious
      * nothing found                              -> Normal
    """
    flags = record["flags"]
    extension_indicator = (flags.get("ransomware_extension")
                           or flags.get("unfamiliar_extension"))
    content_indicator = flags.get("high_entropy") or flags.get("header_mismatch")

    if flags.get("not_examined"):
        return FURTHER_INVESTIGATION
    if extension_indicator and content_indicator:
        return POSSIBLE_ENCRYPTION
    if flags.get("high_entropy") and flags.get("header_mismatch"):
        return POSSIBLE_ENCRYPTION
    if flags.get("legitimate_encrypted_format"):
        return FURTHER_INVESTIGATION
    if content_indicator:
        return FURTHER_INVESTIGATION
    if extension_indicator or flags.get("modification_burst") or flags.get("ransom_note"):
        return SUSPICIOUS
    return NORMAL


def detect_modification_bursts(records):
    """
    Look for many files modified within a short time window - a pattern
    seen when a program rapidly rewrites (e.g. encrypts) many files.

    Returns a dictionary describing the observation. Files inside a burst
    get the 'modification_burst' flag unless almost all files share the
    window, which is also what copying or extracting files looks like.
    """
    items = sorted((r["mtime"], index) for index, r in enumerate(records)
                   if r["mtime"] is not None and not r["is_symlink"])
    in_burst = set()
    start = 0
    for end in range(len(items)):
        while items[end][0] - items[start][0] > BURST_WINDOW_SECONDS:
            start += 1
        if end - start + 1 >= BURST_MIN_FILES:
            in_burst.update(index for _, index in items[start:end + 1])

    result = {"detected": False, "count": 0, "first": "", "last": "",
              "bulk_copy_suspected": False, "description": ""}
    if not in_burst:
        result["description"] = ("No unusual modification pattern: fewer than {} "
                                 "files were modified within any {}-second "
                                 "window.".format(BURST_MIN_FILES, BURST_WINDOW_SECONDS))
        return result

    times = [records[index]["mtime"] for index in in_burst]
    result.update({"detected": True, "count": len(in_burst),
                   "first": format_timestamp(min(times)),
                   "last": format_timestamp(max(times))})

    if len(in_burst) >= BULK_COPY_RATIO * len(items):
        result["bulk_copy_suspected"] = True
        result["description"] = (
            "{} of {} files were last modified in rapid succession ({} to {}). "
            "Because nearly ALL files share this pattern it may simply reflect the "
            "evidence being copied or extracted, OR a mass modification. It is "
            "therefore not used as a per-file indicator; the investigator should "
            "review it manually.".format(len(in_burst), len(items),
                                         result["first"], result["last"]))
        return result

    result["description"] = (
        "{} files were modified in rapid succession (at least {} files within "
        "{} seconds) between {} and {}. Rapid modification of many files is "
        "consistent with automated activity such as mass encryption, but can also "
        "be caused by legitimate software or synchronisation.".format(
            len(in_burst), BURST_MIN_FILES, BURST_WINDOW_SECONDS,
            result["first"], result["last"]))
    for index in in_burst:
        records[index]["flags"]["modification_burst"] = True
        records[index]["indicators"].append(
            "Modified during a burst of rapid file changes ({} to {}).".format(
                result["first"], result["last"]))
    return result


def summarise_extensions(records):
    """Dataset-level check: multiple files sharing unusual extensions."""
    counter = collections.Counter(
        r["extension"] for r in records
        if r["flags"].get("ransomware_extension") or r["flags"].get("unfamiliar_extension"))
    observations = []
    for extension, count in counter.most_common():
        if count >= 2:
            observations.append("{} files share the unusual extension '{}'. Many "
                                "files with the same appended extension is a common "
                                "pattern of mass encryption.".format(count, extension))
    return dict(counter), observations


# ---------------------------------------------------------------------------
# Step 4 - ransom-note investigation
# ---------------------------------------------------------------------------

def defang(text):
    """
    Make links and addresses non-clickable (standard forensic practice):
    http:// -> hxxp://, example.onion -> example[.]onion, a@b -> a[at]b
    """
    text = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", text)
    text = re.sub(r"(?i)\bftp://", "fxp://", text)
    text = re.sub(r"([\w.+-]+)@([\w-]+)", r"\1[at]\2", text)
    text = re.sub(r"(?i)\b([a-z0-9-]+)\.(onion|com|net|org|info|biz|io|ru|cn|top|"
                  r"xyz|to|cc|su|invalid|example)\b", r"\1[.]\2", text)
    return text


def make_safe_preview(text, limit=PREVIEW_CHARACTERS):
    """Printable, defanged and truncated preview of a text file."""
    snippet = text[:limit]
    snippet = "".join(ch if ch in "\n\t" or ch.isprintable() else "?" for ch in snippet)
    snippet = defang(snippet)
    if len(text) > limit:
        snippet += "\n[... preview truncated ...]"
    return snippet


def check_ransom_note(record):
    """Return a ransom-note finding for a file, or None if not flagged."""
    reasons = []
    normalised_name = re.sub(r"[\s.\-]+", "_", record["name"].upper())
    name_hits = [k for k in RANSOM_NAME_KEYWORDS if k in normalised_name]
    if name_hits:
        reasons.append("Filename contains keyword(s): {}".format(", ".join(name_hits)))

    content_hits = []
    if record["text_sample"]:
        for description, pattern in RANSOM_TEXT_PATTERNS:
            if re.search(pattern, record["text_sample"], re.IGNORECASE):
                content_hits.append(description)
        reasons.extend("Text: " + hit for hit in content_hits)

    if len(content_hits) >= 3:
        confidence = "High"
    elif content_hits and (name_hits or len(content_hits) >= 2):
        confidence = "Medium"
    elif name_hits:
        confidence = "Low"
        reasons.append("Filename match only - README and similar files are often "
                       "legitimate.")
    else:
        return None

    if record["text_sample"]:
        preview = make_safe_preview(record["text_sample"])
    elif record["readable"]:
        preview = "[Preview not available: content is not readable text or the " \
                  "file is too large.]"
    else:
        preview = "[Preview not available: {}]".format(record["read_error"])

    return {
        "name": record["name"],
        "location": record["location"],
        "relative_path": record["relative_path"],
        "confidence": confidence,
        "reasons": reasons,
        "preview": preview,
    }


def find_ransom_notes(records):
    """Check every examined file for ransom-note indicators."""
    findings = []
    for record in records:
        finding = check_ransom_note(record)
        if finding is None:
            continue
        findings.append(finding)
        record["ransom_note"] = finding["confidence"]
        if finding["confidence"] in ("High", "Medium"):
            record["flags"]["ransom_note"] = True
            record["indicators"].append("Possible ransom note ({} confidence).".format(
                finding["confidence"]))
    order = {"High": 0, "Medium": 1, "Low": 2}
    findings.sort(key=lambda f: (order[f["confidence"]], f["relative_path"]))
    return findings


# ---------------------------------------------------------------------------
# Step 5 - backup comparison (read-only, nothing is restored)
# ---------------------------------------------------------------------------

def _strip_suspicious_extension(relative_path):
    """'docs/report.docx.locked' -> 'docs/report.docx'"""
    return os.path.splitext(relative_path)[0]


def compare_with_backup(evidence_records, backup_folder, progress=None):
    """
    Compare the already-examined evidence files with a backup folder.
    Files are matched by their relative path. Evidence hashes come from the
    examination, so evidence files are not read again. Nothing is copied,
    overwritten or restored.
    """
    errors = []
    _report_progress(progress, "Listing backup folder: {}".format(backup_folder))
    backup_paths = list_files(backup_folder, errors)
    backup = {}
    total = len(backup_paths)
    for number, path in enumerate(backup_paths, start=1):
        relative = os.path.relpath(path, backup_folder)
        entry = {"size": None, "sha256": "", "error": ""}
        try:
            info = os.lstat(path)
            entry["size"] = info.st_size
            if stat.S_ISREG(info.st_mode):
                entry["sha256"] = sha256_of_file(path)
            else:
                entry["error"] = "not a regular file"
        except OSError as error:
            entry["error"] = error.strerror or str(error)
            errors.append("Backup file '{}' could not be read: {}".format(
                relative, entry["error"]))
        backup[relative] = entry
        _report_progress(progress, None, number, total)

    evidence = {r["relative_path"]: r for r in evidence_records}
    rows = []
    for relative in sorted(set(evidence) | set(backup)):
        ev = evidence.get(relative)
        bk = backup.get(relative)
        row = {
            "relative_path": relative,
            "evidence_size": ev["size"] if ev else None,
            "backup_size": bk["size"] if bk else None,
            "evidence_sha256": ev["sha256"] if ev else "",
            "backup_sha256": bk["sha256"] if bk else "",
            "notes": "",
        }
        if ev and not bk:
            row["status"] = STATUS_MISSING_FROM_BACKUP
        elif bk and not ev:
            row["status"] = STATUS_MISSING_FROM_EVIDENCE
        elif not ev["sha256"] or not bk["sha256"]:
            row["status"] = STATUS_NOT_COMPARED
            row["notes"] = "Hash unavailable ({}).".format(
                ev["read_error"] or bk["error"] or "unknown reason")
        elif ev["size"] != bk["size"]:
            row["status"] = STATUS_SIZE_DIFFERS
        elif ev["sha256"] != bk["sha256"]:
            row["status"] = STATUS_HASH_DIFFERS
        else:
            row["status"] = STATUS_UNCHANGED
        rows.append(row)

    # Link e.g. 'report.docx.locked' (evidence only) to 'report.docx' (backup only)
    by_path = {row["relative_path"]: row for row in rows}
    counterparts = 0
    for row in rows:
        if row["status"] != STATUS_MISSING_FROM_BACKUP:
            continue
        candidate = _strip_suspicious_extension(row["relative_path"])
        match = by_path.get(candidate)
        if candidate != row["relative_path"] and match and \
                match["status"] == STATUS_MISSING_FROM_EVIDENCE:
            counterparts += 1
            row["notes"] = "Possible renamed/encrypted version of backup file " \
                           "'{}'.".format(candidate)
            match["notes"] = "Possible original of evidence file '{}'. A backup " \
                             "copy exists (not restored by this tool).".format(
                                 row["relative_path"])

    counts = collections.Counter(row["status"] for row in rows)
    summary = {
        "missing_from_backup": counts[STATUS_MISSING_FROM_BACKUP],
        "missing_from_evidence": counts[STATUS_MISSING_FROM_EVIDENCE],
        "different_size": counts[STATUS_SIZE_DIFFERS],
        "different_hash": counts[STATUS_SIZE_DIFFERS] + counts[STATUS_HASH_DIFFERS],
        "same_size_different_hash": counts[STATUS_HASH_DIFFERS],
        "unchanged": counts[STATUS_UNCHANGED],
        "not_compared": counts[STATUS_NOT_COMPARED],
        "possible_counterparts": counterparts,
        "backup_files": len(backup),
    }
    return {"backup_folder": os.path.abspath(backup_folder), "rows": rows,
            "summary": summary, "errors": errors, "completed": now_text()}


# ---------------------------------------------------------------------------
# Full investigation
# ---------------------------------------------------------------------------

def run_investigation(evidence_folder, backup_folder=None, progress=None):
    """
    Run the complete, read-only examination of the selected evidence folder.
    'progress' is an optional callback: progress(message, current, total).
    Returns a dictionary with all results (used by the GUI and the report).
    """
    evidence_folder = os.path.abspath(evidence_folder)
    activity = []

    def log(message):
        activity.append("[{}] {}".format(now_text(), message))
        _report_progress(progress, message)

    started = now_text()
    log("Investigation started. Evidence folder: {}".format(evidence_folder))
    log("Mode: read-only. Files are never modified, executed or restored.")

    errors = []
    paths = list_files(evidence_folder, errors)
    log("{} files found in the evidence folder.".format(len(paths)))

    records = []
    for number, path in enumerate(paths, start=1):
        record = collect_metadata(path, evidence_folder)   # metadata first
        analyse_content(record)                            # then content
        if record["read_error"] and not record["is_symlink"]:
            errors.append("{}: {}".format(record["relative_path"], record["read_error"]))
        records.append(record)
        _report_progress(progress, None, number, len(paths))
    log("Metadata collected and SHA-256 hashes calculated.")

    for record in records:
        evaluate_indicators(record)
    burst = detect_modification_bursts(records)
    extension_counts, extension_observations = summarise_extensions(records)
    log("Suspicious-file detection rules applied.")

    ransom_notes = find_ransom_notes(records)
    log("Ransom-note search completed: {} candidate(s).".format(len(ransom_notes)))

    for record in records:
        record["classification"] = classify(record)

    backup_result = None
    if backup_folder:
        log("Comparing with backup folder: {}".format(os.path.abspath(backup_folder)))
        backup_result = compare_with_backup(records, backup_folder, progress)
        errors.extend(backup_result["errors"])
        log("Backup comparison completed.")

    log("Investigation completed.")
    return {
        "evidence_folder": evidence_folder,
        "backup_folder": os.path.abspath(backup_folder) if backup_folder else "",
        "started": started,
        "completed": now_text(),
        "files": records,
        "burst": burst,
        "extension_counts": extension_counts,
        "extension_observations": extension_observations,
        "ransom_notes": ransom_notes,
        "backup": backup_result,
        "errors": errors,
        "activity": activity,
    }


def summarise(results):
    """Key figures for the dashboard and the report."""
    files = results["files"]
    by_class = collections.Counter(r["classification"] for r in files)
    notes = results["ransom_notes"]
    return {
        "total_files": len(files),
        "by_classification": {label: by_class.get(label, 0) for label in CLASSIFICATIONS},
        "potentially_suspicious": len(files) - by_class.get(NORMAL, 0),
        "suspicious_extensions": sum(
            1 for r in files if r["flags"].get("ransomware_extension")
            or r["flags"].get("unfamiliar_extension")),
        "possible_encryption": by_class.get(POSSIBLE_ENCRYPTION, 0),
        "high_entropy": sum(1 for r in files if r["flags"].get("high_entropy")),
        "unreadable": sum(1 for r in files if r["flags"].get("not_examined")),
        "ransom_notes": len(notes),
        "ransom_notes_strong": sum(1 for n in notes if n["confidence"] in ("High", "Medium")),
        "backup": results["backup"]["summary"] if results.get("backup") else None,
    }


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

LINE = "=" * 78
SUBLINE = "-" * 78


def _heading(lines, title):
    lines.extend(["", LINE, title, LINE])


def build_conclusion(results, summary):
    """
    Conclusion that keeps EVIDENCE (what was observed) separate from
    INTERPRETATION (what it may mean).
    """
    evidence = [
        "{} files were examined in read-only mode.".format(summary["total_files"]),
        "{} file(s) were classified as 'Possible encryption indicator'.".format(
            summary["possible_encryption"]),
        "{} file(s) have a ransomware-associated or unfamiliar extension.".format(
            summary["suspicious_extensions"]),
        "{} file(s) have random-looking (high-entropy) content unexpected for "
        "their type.".format(summary["high_entropy"]),
        "{} possible ransom note(s) were found ({} with medium/high "
        "confidence).".format(summary["ransom_notes"], summary["ransom_notes_strong"]),
        "{} file(s) could not be examined.".format(summary["unreadable"]),
    ]
    if results["burst"]["detected"]:
        evidence.append("A burst of rapid file modifications was observed ({} to "
                        "{}).".format(results["burst"]["first"], results["burst"]["last"]))
    backup = summary["backup"]
    if backup:
        evidence.append("Backup comparison: {} unchanged, {} with different SHA-256, "
                        "{} missing from evidence, {} missing from backup.".format(
                            backup["unchanged"], backup["different_hash"],
                            backup["missing_from_evidence"], backup["missing_from_backup"]))

    interpretation = []
    strong = summary["possible_encryption"] > 0 or summary["ransom_notes_strong"] > 0
    if strong:
        interpretation.append(
            "The combination of indicators is CONSISTENT WITH suspicious encryption "
            "activity (for example ransomware) affecting the examined files. This is "
            "an assessment based on indicators, not proof. Confirmation requires "
            "further work such as analysis of system and security logs, running "
            "processes or memory, and identification of the program responsible.")
    elif summary["potentially_suspicious"] > 0:
        interpretation.append(
            "Some suspicious indicators were found, but they are NOT sufficient to "
            "conclude that files were maliciously encrypted. The flagged files "
            "should be reviewed manually.")
    else:
        interpretation.append(
            "No encryption-related indicators were identified in the examined files.")
    if any(r["flags"].get("legitimate_encrypted_format") for r in results["files"]):
        interpretation.append(
            "Some files use formats of legitimate encryption software. Their use "
            "may be authorised and must be confirmed with the organisation.")
    if backup and (backup["unchanged"] or backup["missing_from_evidence"]):
        interpretation.append(
            "The backup folder contains copies of files that are missing or changed "
            "in the evidence folder. These MAY support recovery, but restoration must "
            "be carried out separately under the organisation's procedures. This "
            "tool did not restore or overwrite anything.")
    interpretation.append(
        "No files were decrypted. Identifying possible encryption does NOT mean the "
        "investigator can decrypt the data; decryption needs the correct key and "
        "algorithm.")
    return evidence, interpretation


def generate_report(results):
    """Build the complete plain-text investigation report."""
    summary = summarise(results)
    files = results["files"]
    lines = [
        LINE,
        "  {}".format(APP_TITLE),
        "  INVESTIGATION REPORT",
        LINE,
        "Report generated     : {} ({})".format(now_text(), time.strftime("%Z")),
        "Investigation start  : {}".format(results["started"]),
        "Investigation end    : {}".format(results["completed"]),
        "Examiner workstation : {} ({} {})".format(
            socket.gethostname(), platform.system(), platform.release()),
        "Tool                 : {} v{} (Python {})".format(
            APP_TITLE.title(), TOOL_VERSION, platform.python_version()),
        "Evidence location    : {}".format(results["evidence_folder"]),
        "Backup location      : {}".format(results["backup_folder"] or "Not provided"),
        "Examination mode     : Read-only (no file was modified, executed, "
        "decrypted or restored)",
    ]

    _heading(lines, "1. SUMMARY")
    lines.append("Total files examined                : {}".format(summary["total_files"]))
    for label in CLASSIFICATIONS:
        lines.append("  {:<34}: {}".format(label, summary["by_classification"][label]))
    lines.append("Potentially suspicious files        : {}".format(
        summary["potentially_suspicious"]))
    lines.append("Files with suspicious extensions    : {}".format(
        summary["suspicious_extensions"]))
    lines.append("Ransom-note indicators found        : {}".format(summary["ransom_notes"]))
    lines.append("Files that could not be examined    : {}".format(summary["unreadable"]))

    _heading(lines, "2. IDENTIFICATION VERSUS DECRYPTION")
    lines.extend(_wrap(IDENTIFICATION_VS_DECRYPTION))

    _heading(lines, "3. SUSPICIOUS FILES DISCOVERED")
    flagged = [r for r in files if r["classification"] != NORMAL]
    if not flagged:
        lines.append("No suspicious files were discovered.")
    for record in flagged:
        lines.append("")
        lines.append("* {}".format(record["relative_path"]))
        lines.append("  Classification : {}".format(record["classification"]))
        lines.append("  Size / modified: {} / {}".format(
            format_size(record["size"]), record["modified"]))
        if record["entropy"] is not None:
            lines.append("  Entropy        : {:.3f} bits/byte".format(record["entropy"]))
        lines.append("  SHA-256        : {}".format(record["sha256"] or "Not available"))
        for reason in record["indicators"]:
            lines.extend(_wrap("- " + reason, indent="    ", first_indent="  "))

    _heading(lines, "4. POSSIBLE ENCRYPTION INDICATORS")
    possible = [r for r in files if r["classification"] == POSSIBLE_ENCRYPTION]
    if possible:
        lines.append("Files where the name AND the content are suspicious, or the "
                     "content is random-looking AND the file header is damaged:")
        for record in possible:
            lines.append("  - {}".format(record["relative_path"]))
    else:
        lines.append("No file met the 'Possible encryption indicator' criteria.")
    lines.append("")
    lines.append("Dataset observations:")
    lines.extend(_wrap("- " + results["burst"]["description"], indent="    ",
                       first_indent="  "))
    for observation in results["extension_observations"]:
        lines.extend(_wrap("- " + observation, indent="    ", first_indent="  "))

    _heading(lines, "5. RANSOM-NOTE FINDINGS")
    if not results["ransom_notes"]:
        lines.append("No possible ransom notes were found.")
    for note in results["ransom_notes"]:
        lines.append("")
        lines.append("* {}  [{} confidence]".format(note["relative_path"], note["confidence"]))
        lines.append("  Location: {}".format(note["location"]))
        for reason in note["reasons"]:
            lines.extend(_wrap("- " + reason, indent="    ", first_indent="  "))
        lines.append("  Safe preview (defanged, first lines only):")
        for preview_line in note["preview"].splitlines()[:12]:
            lines.append("    | " + preview_line)
    lines.append("")
    lines.append("Note: ransom notes were only read as text. No links were opened "
                 "and no instructions were followed.")

    _heading(lines, "6. BACKUP COMPARISON RESULTS")
    backup = results.get("backup")
    if not backup:
        lines.append("No backup folder was provided, so no comparison was made.")
    else:
        s = backup["summary"]
        lines.append("Backup folder                    : {}".format(backup["backup_folder"]))
        lines.append("Files missing from backup        : {}".format(s["missing_from_backup"]))
        lines.append("Files missing from evidence      : {}".format(s["missing_from_evidence"]))
        lines.append("Files with different sizes       : {}".format(s["different_size"]))
        lines.append("Files with different SHA-256     : {}".format(s["different_hash"]))
        lines.append("Files that appear unchanged      : {}".format(s["unchanged"]))
        lines.append("Possible renamed/encrypted pairs : {}".format(s["possible_counterparts"]))
        lines.append("")
        for status in BACKUP_STATUSES:
            matching = [row for row in backup["rows"] if row["status"] == status]
            if not matching:
                continue
            lines.append("{} ({}):".format(status, len(matching)))
            for row in matching:
                lines.append("  - {}".format(row["relative_path"]))
                if row["notes"]:
                    lines.extend(_wrap(row["notes"], indent="      ", first_indent="      "))
        lines.append("")
        lines.append("No file was copied, overwritten or restored during the comparison.")

    _heading(lines, "7. INVESTIGATION CONCLUSION")
    evidence, interpretation = build_conclusion(results, summary)
    lines.append("Evidence (observed facts):")
    for item in evidence:
        lines.extend(_wrap("- " + item, indent="    ", first_indent="  "))
    lines.append("")
    lines.append("Interpretation (assessment - not proof):")
    for item in interpretation:
        lines.extend(_wrap("- " + item, indent="    ", first_indent="  "))

    _heading(lines, "8. LIMITATIONS")
    for item in [
        "Indicators are heuristic. Compressed, encrypted-by-design or corrupted "
        "files can produce similar results.",
        "Creation (birth) time is only shown where the file system records it; "
        "copying or extracting evidence gives files a new creation time. ctime is "
        "the metadata-change time, not the creation time.",
        "Timestamps reflect the evidence copy that was examined; copying or "
        "extracting evidence may change access and change times.",
        "Only the folder selected by the investigator was examined. Symbolic links "
        "were not followed.",
    ]:
        lines.extend(_wrap("- " + item, indent="    ", first_indent="  "))

    _heading(lines, "APPENDIX A - FILE INVENTORY (SHA-256)")
    for record in files:
        lines.append("{}  {}".format(record["sha256"] or "-" * 64, record["relative_path"]))

    _heading(lines, "APPENDIX B - ERRORS AND FILES NOT EXAMINED")
    if results["errors"]:
        lines.extend("- " + error for error in results["errors"])
    else:
        lines.append("None.")

    _heading(lines, "APPENDIX C - ACTIVITY LOG")
    lines.extend(results["activity"])
    if backup:
        lines.append("[{}] Backup comparison results recorded.".format(backup["completed"]))
    lines.extend(["", LINE, "END OF REPORT", LINE, ""])
    return "\n".join(lines)


def _wrap(text, width=78, indent="", first_indent=""):
    """Simple word wrap for the plain-text report."""
    output = []
    for paragraph in text.split("\n"):
        if not paragraph.strip():
            output.append("")
            continue
        output.extend(textwrap.wrap(paragraph, width=width, initial_indent=first_indent,
                                    subsequent_indent=indent or first_indent))
    return output


def save_report(report_text, path, protected_folders):
    """
    Save the report as a UTF-8 text file. Refuses to write inside the
    evidence or backup folder so the evidence is never modified.
    """
    for folder in protected_folders:
        if folder and is_inside(path, folder):
            raise ValueError("The report cannot be saved inside the evidence or "
                             "backup folder ({}). Choose another location so the "
                             "evidence is not modified.".format(folder))
    if not path.lower().endswith(".txt"):
        path += ".txt"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(report_text)
    return path
