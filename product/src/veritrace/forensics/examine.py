"""Read-only forensic examination recipe ``veritrace.examine/v1`` (P19, CAP-09-01).

The recipe treats every input as untrusted bytes. It never executes, decompresses, renders or extracts
content, never follows embedded paths and never writes outside its return value. Parsing is bounded:

- signature identification reads at most the first SNIFF_BYTES;
- ZIP inspection reads only the central directory (``zipfile.ZipFile.infolist``) for at most MAX_ARCHIVE_ENTRIES
  entries and never opens a member;
- PDF and PNG timestamp extraction scans at most SCAN_BYTES with fixed patterns;
- statistics are computed over at most STAT_BYTES.

Every observation is a tool observation with the canonical outcome vocabulary. An observation is never an
analyst finding and never a legal or factual adjudication. Embedded and claimed times keep their clock
source and an uncertainty interval; only a definite interval order is ever reported.

Unsupported formats are reported as UNSUPPORTED (never guessed): see SUPPORTED_SIGNATURES.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import math
import re
import zipfile

TOOL_NAME = "veritrace-examine"
TOOL_VERSION = "1.0.0"
RECIPE_ID = "veritrace.examine/v1"
SNIFF_BYTES = 4096
SCAN_BYTES = 1 << 20
STAT_BYTES = 8 << 20
MAX_ARCHIVE_ENTRIES = 1000
DOS_LOCAL_TIME_UNCERTAINTY_MS = 14 * 3600 * 1000  # ZIP/DOS times carry no zone: UTC-12..UTC+14 envelope
RECIPE = {"recipe": RECIPE_ID, "tool": TOOL_NAME, "tool_version": TOOL_VERSION, "sniff_bytes": SNIFF_BYTES,
          "scan_bytes": SCAN_BYTES, "stat_bytes": STAT_BYTES, "max_archive_entries": MAX_ARCHIVE_ENTRIES,
          "zip_time_uncertainty_ms": DOS_LOCAL_TIME_UNCERTAINTY_MS}

# (label, magic, offset, compatible declared media types)
SUPPORTED_SIGNATURES: list[tuple[str, bytes, int, tuple[str, ...]]] = [
    ("PDF", b"%PDF-", 0, ("application/pdf",)),
    ("PNG", b"\x89PNG\r\n\x1a\n", 0, ("image/png",)),
    ("JPEG", b"\xff\xd8\xff", 0, ("image/jpeg",)),
    ("GIF", b"GIF8", 0, ("image/gif",)),
    ("ZIP", b"PK\x03\x04", 0, ("application/zip", "application/x-zip-compressed",
                               "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                               "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                               "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                               "application/java-archive", "application/epub+zip")),
    ("ZIP_EMPTY", b"PK\x05\x06", 0, ("application/zip",)),
    ("GZIP", b"\x1f\x8b", 0, ("application/gzip", "application/x-gzip")),
    ("BZIP2", b"BZh", 0, ("application/x-bzip2",)),
    ("XZ", b"\xfd7zXZ\x00", 0, ("application/x-xz",)),
    ("7Z", b"7z\xbc\xaf\x27\x1c", 0, ("application/x-7z-compressed",)),
    ("ELF", b"\x7fELF", 0, ("application/x-executable", "application/x-elf", "application/x-sharedlib")),
    ("PE_MZ", b"MZ", 0, ("application/x-msdownload", "application/vnd.microsoft.portable-executable",
                         "application/x-dosexec")),
    ("OLE2", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, ("application/msword", "application/vnd.ms-excel",
                                                       "application/vnd.ms-powerpoint", "application/x-ole-storage")),
    ("SQLITE", b"SQLite format 3\x00", 0, ("application/vnd.sqlite3", "application/x-sqlite3")),
    ("PCAP", b"\xd4\xc3\xb2\xa1", 0, ("application/vnd.tcpdump.pcap",)),
    ("PCAP_BE", b"\xa1\xb2\xc3\xd4", 0, ("application/vnd.tcpdump.pcap",)),
    ("PCAPNG", b"\x0a\x0d\x0d\x0a", 0, ("application/x-pcapng",)),
    ("EVTX", b"ElfFile\x00", 0, ("application/x-ms-evtx",)),
]
TEXT_TYPES = ("text/plain", "text/csv", "text/x-log", "application/json", "application/xml", "text/xml",
              "application/x-ndjson", "text/markdown", "application/yaml", "text/yaml")
EXECUTABLE_LABELS = {"ELF", "PE_MZ"}


def identify(data: bytes) -> dict:
    head = data[:SNIFF_BYTES]
    for label, magic, off, _types in SUPPORTED_SIGNATURES:
        if head[off:off + len(magic)] == magic:
            return {"label": label, "basis": "signature", "magic_hex": magic.hex()}
    if not head:
        return {"label": "EMPTY", "basis": "size"}
    try:
        head.decode("utf-8")
        text_ok = True
    except UnicodeDecodeError as e:  # a multi-byte sequence cut at the sniff boundary is still text
        text_ok = e.start >= len(head) - 3 and len(data) > SNIFF_BYTES
    if text_ok and b"\x00" not in head:
        stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
        if stripped[:1] in (b"{", b"["):
            return {"label": "TEXT_JSON_LIKE", "basis": "utf-8 text heuristic"}
        if stripped[:5] == b"<?xml" or stripped[:1] == b"<":
            return {"label": "TEXT_MARKUP_LIKE", "basis": "utf-8 text heuristic"}
        return {"label": "TEXT", "basis": "utf-8 text heuristic"}
    return {"label": "UNKNOWN_BINARY", "basis": "no supported signature"}


def _compatible(label: str, declared: str) -> str:
    declared = (declared or "").lower()
    if declared in ("", "application/octet-stream"):
        return "NOT_APPLICABLE"
    if label in ("UNKNOWN_BINARY",):
        return "INDETERMINATE"
    if label == "EMPTY":
        return "INDETERMINATE"
    if label.startswith("TEXT"):
        return "VALID" if declared in TEXT_TYPES or declared.startswith("text/") else "INVALID"
    for lab, _m, _o, types in SUPPORTED_SIGNATURES:
        if lab == label:
            return "VALID" if declared in types else "INVALID"
    return "INDETERMINATE"


def statistics(data: bytes) -> dict:
    sample = data[:STAT_BYTES]
    counts = [0] * 256
    for b in sample:
        counts[b] += 1
    n = len(sample)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts if c) if n else 0.0
    printable = sum(counts[i] for i in range(32, 127)) + counts[9] + counts[10] + counts[13]
    try:
        data.decode("utf-8")
        utf8 = True
    except UnicodeDecodeError:
        utf8 = False
    return {"bytes_sampled": n, "sampled_fraction_complete": n == len(data),
            "shannon_entropy_bits_per_byte": round(entropy, 4),
            "printable_ratio": round(printable / n, 4) if n else None, "nul_bytes": counts[0],
            "line_feeds": counts[10], "utf8_valid": utf8, "utf8_bom": data[:3] == b"\xef\xbb\xbf"}


def _ms(t: dt.datetime) -> int:
    return int(t.timestamp() * 1000)


def _zip_listing(data: bytes) -> tuple[dict, list[dict]]:
    """Central-directory metadata only; no member is opened or decompressed."""
    times: list[dict] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except (zipfile.BadZipFile, ValueError, OSError, RuntimeError, EOFError, NotImplementedError) as e:
        return {"outcome": "UNSUPPORTED", "error": type(e).__name__}, times
    entries, flags = [], set()
    names = set()
    for i, z in enumerate(infos):
        if i >= MAX_ARCHIVE_ENTRIES:
            flags.add("ENTRY_LIMIT_REACHED")
            break
        name = z.filename
        if name.startswith(("/", "\\")) or ".." in re.split(r"[\\/]", name) or re.match(r"^[A-Za-z]:", name):
            flags.add("PATH_TRAVERSAL_NAME")
        if name in names:
            flags.add("DUPLICATE_ENTRY_NAME")
        names.add(name)
        if z.flag_bits & 0x1:
            flags.add("ENCRYPTED_ENTRY")
        ratio = (z.file_size / z.compress_size) if z.compress_size else (None if z.file_size == 0 else float("inf"))
        if ratio is not None and ratio > 100:
            flags.add("HIGH_COMPRESSION_RATIO")
        entries.append({"name": name[:256], "size": z.file_size, "compressed": z.compress_size,
                        "date_time_local": "%04d-%02d-%02dT%02d:%02d:%02d" % z.date_time,
                        "crc32": "%08x" % z.CRC})
        try:
            local = dt.datetime(*z.date_time, tzinfo=dt.timezone.utc)
            c = _ms(local)
            times.append({"source": "zip-entry-dos-local-time", "label": name[:120],
                          "interval_ms": [c - DOS_LOCAL_TIME_UNCERTAINTY_MS, c + DOS_LOCAL_TIME_UNCERTAINTY_MS]})
        except ValueError:
            flags.add("INVALID_ENTRY_TIME")
    return {"outcome": "OBSERVED", "entries": len(infos), "listed": entries[:50], "flags": sorted(flags),
            "extraction": "NOT_PERFORMED"}, times


_PDF_DATE = re.compile(rb"/(CreationDate|ModDate)\s*\(D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
                       rb"([Zz]|[+\-]\d{2}'?\d{2}'?)?")


def _pdf_times(data: bytes) -> list[dict]:
    out = []
    for m in _PDF_DATE.finditer(data[:SCAN_BYTES]):
        y = int(m.group(2))
        parts = [int(g) if g else d for g, d in zip(m.groups()[2:7], (1, 1, 0, 0, 0))]
        try:
            base = dt.datetime(y, *parts, tzinfo=dt.timezone.utc)
        except ValueError:
            continue
        tz = m.group(8)
        if tz and tz not in (b"Z", b"z"):
            sign = 1 if tz[:1] == b"+" else -1
            hh, mm = int(tz[1:3]), int(tz.replace(b"'", b"")[3:5] or b"0")
            utc = base - sign * dt.timedelta(hours=hh, minutes=mm)
            lo = hi = _ms(utc)
            src = "pdf-info-date-with-offset"
        elif tz:
            lo = hi = _ms(base)
            src = "pdf-info-date-utc"
        else:
            lo, hi = _ms(base) - DOS_LOCAL_TIME_UNCERTAINTY_MS, _ms(base) + DOS_LOCAL_TIME_UNCERTAINTY_MS
            src = "pdf-info-date-no-zone"
        precision = {1: 366 * 86400000, 2: 31 * 86400000, 3: 86400000, 4: 3600000, 5: 60000}
        given = sum(1 for g in m.groups()[1:7] if g)
        hi += precision.get(given, 999)
        out.append({"source": src, "label": m.group(1).decode(), "interval_ms": [lo, hi]})
        if len(out) >= 16:
            break
    return out


def _png_times(data: bytes) -> list[dict]:
    out, pos, end = [], 8, min(len(data), SCAN_BYTES)
    while pos + 8 <= end and len(out) < 4:
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        if length > end or pos + 12 + length > len(data):
            break
        if ctype == b"tIME" and length == 7:
            b = data[pos + 8:pos + 15]
            try:
                t = dt.datetime(int.from_bytes(b[0:2], "big"), b[2], b[3], b[4], b[5], min(b[6], 59),
                                tzinfo=dt.timezone.utc)
                out.append({"source": "png-tIME-utc", "label": "tIME", "interval_ms": [_ms(t), _ms(t) + 999]})
            except ValueError:
                pass
        if ctype == b"IEND":
            break
        pos += 12 + length
    return out


def examine(data: bytes | None, evidence: dict, *, missing_reason: str | None = None) -> list[dict]:
    """Return the ordered observations for one evidence version.

    ``evidence``: expected sha256 (bytes), size_bytes, media_type, received_at, acquired_at (datetimes).
    ``data`` is the exact stored representation as read from the vault, or None when it is unavailable.
    Each observation carries ``deterministic``: whether it depends only on the input bytes and record.
    """
    obs: list[dict] = []

    def add(kind, outcome, value, interval=None, clock=None, deterministic=True):
        obs.append({"kind": kind, "outcome": outcome, "value": value, "interval_ms": interval,
                    "clock_source": clock, "deterministic": deterministic})

    received = evidence["received_at"]
    add("RECEIPT_TIME", "OBSERVED", {"received_at": received.isoformat()}, [_ms(received), _ms(received)],
        "server-utc-intake-clock")
    acquired = evidence.get("acquired_at")
    if acquired is not None:
        rel = "BEFORE_RECEIPT" if acquired <= received else "AFTER_RECEIPT"
        add("CLAIMED_ACQUISITION_TIME", "VALID" if rel == "BEFORE_RECEIPT" else "INVALID",
            {"acquired_at_claimed": acquired.isoformat(), "relation_to_receipt": rel,
             "note": "claimed by the submitter; not independently established"},
            [_ms(acquired), _ms(acquired)], "submitter-declared")
    if data is None and missing_reason == "INTEGRITY_FAILURE":
        # Laboratory-encrypted original whose stored bytes failed authentication (altered at rest).
        add("SHA256_VERIFICATION", "INVALID",
            {"expected_sha256": evidence["sha256"].hex(), "observed_sha256": None,
             "expected_size": evidence["size_bytes"], "observed_size": None,
             "reason": "STORED_OBJECT_FAILED_AUTHENTICATION",
             "method": "AES-256-GCM authentication of the stored object before any byte is released"})
        return obs
    if data is None:
        add("CONTENT_AVAILABILITY", "MISSING" if missing_reason == "MISSING" else "UNAVAILABLE",
            {"reason": missing_reason or "UNAVAILABLE"})
        return obs
    digest = hashlib.sha256(data).digest()
    match = digest == evidence["sha256"] and len(data) == evidence["size_bytes"]
    add("SHA256_VERIFICATION", "VALID" if match else "INVALID",
        {"expected_sha256": evidence["sha256"].hex(), "observed_sha256": digest.hex(),
         "expected_size": evidence["size_bytes"], "observed_size": len(data),
         "method": "independent SHA-256 over the exact stored bytes (FIPS 180-4, hashlib)"})
    ident = identify(data)
    add("FILE_TYPE", "OBSERVED", ident)
    add("DECLARED_TYPE_CONSISTENCY", _compatible(ident["label"], evidence.get("media_type", "")),
        {"declared_media_type": evidence.get("media_type"), "identified": ident["label"]})
    add("CONTENT_STATISTICS", "OBSERVED", statistics(data))
    if ident["label"] in EXECUTABLE_LABELS:
        add("EXECUTABLE_CONTENT", "OBSERVED", {"label": ident["label"],
                                                "handling": "never executed; metadata only"})
    times: list[dict] = []
    if ident["label"] in ("ZIP", "ZIP_EMPTY"):
        listing, times = _zip_listing(data)
        add("ARCHIVE_LISTING", listing.pop("outcome"), listing)
    elif ident["label"] == "PDF":
        times = _pdf_times(data)
    elif ident["label"] == "PNG":
        times = _png_times(data)
    elif ident["label"] in ("GZIP", "BZIP2", "XZ", "7Z", "OLE2", "SQLITE", "PCAP", "PCAP_BE", "PCAPNG", "EVTX",
                            "JPEG", "GIF", "ELF", "PE_MZ"):
        add("CONTENT_PARSING", "UNSUPPORTED", {"label": ident["label"],
                                               "note": "format identified; deeper parsing is not supported by "
                                                       f"{RECIPE_ID}"})
    for tm in times:
        later = tm["interval_ms"][0] > _ms(received)
        add("EMBEDDED_TIMESTAMP", "INVALID" if later else "OBSERVED",
            {"label": tm["label"], "relation_to_receipt": "DEFINITELY_AFTER_RECEIPT" if later else
             "NOT_AFTER_RECEIPT", "note": "embedded metadata is untrusted and editable"},
            tm["interval_ms"], tm["source"])
    return obs


def output_digest(observations: list[dict]) -> bytes:
    from veritrace_math import jcs
    det = [{k: v for k, v in o.items() if k != "deterministic"} for o in observations if o["deterministic"]]
    return hashlib.sha256(jcs.canonicalize_value({"recipe": RECIPE, "observations": det})).digest()


def recipe_digest() -> bytes:
    from veritrace_math import jcs
    return hashlib.sha256(jcs.canonicalize_value(RECIPE)).digest()
