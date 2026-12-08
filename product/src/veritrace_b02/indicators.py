"""Deterministic, validated indicator and reference extraction.

Rule set ``veritrace.b02.indicators`` (version below). Every candidate is found by a bounded regular
expression over the *original* text and then validated by a typed parser (``ipaddress``, IDNA, TLD set,
length/format rules). Defanged forms are recognised and refanged only in the normalized value; the
original surface form and its exact offsets are preserved.

Nothing here resolves, visits or contacts any extracted value. Validation is syntactic: a VALID indicator
is well-formed, not malicious, and a CVE/CWE reference is a textual reference, not a verified record.
"""
from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .intervals import CoverageIndex

RULESET_ID = "veritrace.b02.indicators"
RULESET_VERSION = "1.0.0"

DEFAULT_MAX_CVE_YEAR = 2027  # frozen prototype bound (decision B02-PD-07); not derived from the clock

_DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[\s\.\s\])"
_COLON_SLASHES = r"(?:://|\[://\]|\[:\]//|\(:\)//|\[:/\]/)"
_AT = r"(?:@|\[@\]|\(@\)|\[at\]|\(at\)|\s\[at\]\s|\s\(at\)\s)"
_LABEL = r"[a-z0-9¡-￿-]{1,63}"
_TLD = r"(?:xn--[a-z0-9-]{1,59}|[a-z¡-￿]{2,63})"
_DOMAIN_BODY = rf"(?:{_LABEL}{_DOT}){{1,12}}{_TLD}"

RE_URL = re.compile(rf"(?i)(?<![\w])(?:h[tx]{{2}}ps?|f[tx]ps?|sftp){_COLON_SLASHES}[^\s<>\"'“”‘’`]{{1,4096}}")
RE_EMAIL = re.compile(rf"(?i)(?<![\w.+%-])[a-z0-9._%+-]{{1,64}}{_AT}{_DOMAIN_BODY}(?![\w-])")
RE_IPV4 = re.compile(rf"(?<![\w.])(?:\d{{1,3}}{_DOT}){{3}}\d{{1,3}}(?![\w]|\.\d|\[\.\]\d)")
RE_IPV6 = re.compile(r"(?i)(?<![\w:.])(?:[0-9a-f]{0,4}(?::|\[:\])){2,7}(?:[0-9a-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:])")
RE_DOMAIN = re.compile(rf"(?i)(?<![\w@.\-/\[\]\\]){_DOMAIN_BODY}(?![\w-]|{_DOT}[a-z0-9])")
RE_HEX = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{32,128}(?![0-9A-Za-z])")
RE_CVE = re.compile(r"(?i)(?<![\w-])CVE[\s_\-‐-—]?(\d{4})[_\-‐-—](\d{4,7})(?![\w])")
RE_CWE = re.compile(r"(?i)(?<![\w-])CWE[\s_\-‐-—]?(\d{1,4})(?![\w])")
RE_TECHNIQUE = re.compile(r"(?<![\w.])(T\d{4})(?:\.(\d{3}))?(?![\w]|\.\d)")
RE_TACTIC = re.compile(r"(?<![\w.])(TA\d{4})(?![\w])")

HASH_TYPES = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}
# Common file extensions that are also delegated TLDs: "invoice.zip", "setup.py", "libx.so".
FILENAME_TLD_COLLISIONS = {"zip", "mov", "py", "sh", "pl", "rs", "md", "ps", "cc", "so", "ai", "bz", "gz",
                           "tc", "cs", "ms", "mp", "js", "ts", "php", "jar", "bat", "doc", "exe", "dll",
                           "pdf", "rar", "top", "cpl", "lnk", "pm", "rb", "sys", "tar", "tv", "xls", "ini"}
REVERSE_DNS_PREFIXES = {"com", "org", "net", "io", "android", "de", "cn", "ru", "uk", "fr", "it", "jp",
                        "kr", "br", "in", "es", "pl", "nl", "edu", "gov"}
VERSION_CUES = re.compile(r"(?i)(?:\bv(?:er(?:sion)?)?\.?\s*|\bbuild\s+|\brelease\s+)$")


@dataclass
class Indicator:
    type: str
    start: int
    end: int
    surface: str
    normalized: str | None
    state: str  # VALID | AMBIGUOUS | REJECTED
    reasons: list[str] = field(default_factory=list)
    defanged: bool = False
    attributes: dict = field(default_factory=dict)

    @property
    def confidence(self) -> float:
        return {"VALID": 0.99, "AMBIGUOUS": 0.5, "REJECTED": 0.0}[self.state]


@lru_cache(maxsize=1)
def icann_tlds() -> frozenset[str]:
    data = json.loads((Path(__file__).parent / "resources" / "icann_tlds.json").read_text())
    return frozenset(data["tlds"])


def refang(s: str) -> str:
    out = re.sub(r"(?i)\[\s\.\s\]|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", s)
    out = re.sub(r"(?i)\[://\]|\[:\]//|\(:\)//|\[:/\]/", "://", out)
    out = re.sub(r"(?i)\s?\[at\]\s?|\s?\(at\)\s?|\[@\]|\(@\)", "@", out)
    out = re.sub(r"\[:\]", ":", out)
    out = re.sub(r"(?i)^h[tx]{2}p", lambda m: "http", out)
    out = re.sub(r"(?i)^f[tx]p", "ftp", out)
    return out


def _is_defanged(surface: str) -> bool:
    return refang(surface) != surface


def _scripts(label: str) -> set[str]:
    s = set()
    for c in label:
        if c.isalpha():
            try:
                s.add(unicodedata.name(c).split()[0])
            except ValueError:
                s.add("UNKNOWN")
    return s


def validate_domain(value: str) -> tuple[str, str | None, list[str], dict]:
    """Validate a refanged domain name. Returns (state, normalized, reasons, attributes)."""
    reasons: list[str] = []
    attrs: dict = {}
    d = value.rstrip(".")
    labels = d.split(".")
    if len(labels) < 2 or any(not lbl for lbl in labels):
        return "REJECTED", None, ["EMPTY_OR_SINGLE_LABEL"], attrs
    if len(d) > 253:
        return "REJECTED", None, ["DOMAIN_TOO_LONG"], attrs
    ascii_labels = []
    for lbl in labels:
        if lbl.startswith("-") or lbl.endswith("-"):
            return "REJECTED", None, ["LABEL_HYPHEN_BOUNDARY"], attrs
        if lbl.isascii():
            ascii_labels.append(lbl.lower())
            continue
        if len(_scripts(lbl)) > 1:
            reasons.append("MIXED_SCRIPT_LABEL_HOMOGLYPH_RISK")
        try:
            ascii_labels.append(lbl.encode("idna").decode("ascii"))
        except UnicodeError:
            return "REJECTED", None, ["INVALID_IDNA_LABEL"], attrs
        attrs["internationalized"] = True
    if any(len(lbl) > 63 for lbl in ascii_labels):
        return "REJECTED", None, ["LABEL_TOO_LONG"], attrs
    tld = ascii_labels[-1]
    if tld not in icann_tlds():
        return "REJECTED", None, ["TLD_NOT_IN_PINNED_ICANN_LIST"], attrs
    if all(lbl.isdigit() for lbl in ascii_labels[:-1]):
        reasons.append("NUMERIC_LABELS")
    if tld in FILENAME_TLD_COLLISIONS:
        reasons.append("FILENAME_EXTENSION_COLLISION")
    if len(ascii_labels) >= 3 and ascii_labels[0] in REVERSE_DNS_PREFIXES:
        reasons.append("REVERSE_DNS_IDENTIFIER_PATTERN")
    normalized = ".".join(ascii_labels)
    state = "AMBIGUOUS" if reasons else "VALID"
    return state, normalized, reasons, attrs


def _ip_class(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    for attr in ("is_unspecified", "is_loopback", "is_private", "is_link_local", "is_multicast", "is_reserved"):
        if getattr(ip, attr):
            return attr[3:].upper()
    return "GLOBAL"


def _strip_url_tail(s: str) -> str:
    while s:
        if s[-1] in ".,;:!?'\"":
            s = s[:-1]
            continue
        pairs = {")": "(", "]": "[", "}": "{", ">": "<"}
        if s[-1] in pairs and s.count(s[-1]) > s.count(pairs[s[-1]]):
            s = s[:-1]
            continue
        break
    return s


def _validate_url(surface: str) -> tuple[str, str | None, list[str], dict]:
    v = refang(surface)
    m = re.match(r"(?i)^([a-z]+)://([^/?#]*)(.*)$", v)
    if not m:
        return "REJECTED", None, ["URL_UNPARSEABLE"], {}
    scheme, authority, rest = m.group(1).lower(), m.group(2), m.group(3)
    if "@" in authority:
        userinfo, authority = authority.rsplit("@", 1)
        attrs = {"userinfo_present": True}
    else:
        attrs = {}
    host, port = authority, None
    if host.startswith("["):
        hm = re.match(r"^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$", host)
        if not hm:
            return "REJECTED", None, ["URL_INVALID_IPV6_HOST"], attrs
        host, port = hm.group(1), hm.group(2)
    elif host.count(":") == 1:
        host, port = host.split(":")
        if not port.isdigit():
            return "REJECTED", None, ["URL_INVALID_PORT"], attrs
    if port is not None and not (port.isdigit() and 0 < int(port) < 65536):
        return "REJECTED", None, ["URL_INVALID_PORT"], attrs
    reasons: list[str] = []
    try:
        ip = ipaddress.ip_address(host)
        host_norm = str(ip) if ip.version == 4 else f"[{ip.compressed}]"
        attrs["host_type"] = f"IPV{ip.version}"
        attrs["address_class"] = _ip_class(ip)
    except ValueError:
        state, host_norm, reasons, dattrs = validate_domain(host)
        attrs.update(dattrs)
        if state == "REJECTED":
            return "REJECTED", None, ["URL_HOST_" + r for r in reasons], attrs
        attrs["host_type"] = "DOMAIN"
        reasons = [r for r in reasons if r != "FILENAME_EXTENSION_COLLISION"]
    attrs["host"] = host_norm
    attrs["scheme"] = scheme
    norm = f"{scheme}://{host_norm}{':' + port if port else ''}{rest}"
    return ("AMBIGUOUS" if reasons else "VALID"), norm, reasons, attrs


def _cve(m: re.Match, max_year: int) -> Indicator:
    year, seq = m.group(1), m.group(2)
    reasons, state = [], "VALID"
    if not 1999 <= int(year) <= max_year:
        state, reasons = "REJECTED", ["CVE_YEAR_OUT_OF_RANGE"]
    elif len(seq) > 4 and seq[0] == "0":
        state, reasons = "REJECTED", ["CVE_SEQUENCE_LEADING_ZERO"]
    surface = m.group(0)
    if state == "VALID" and not re.fullmatch(r"CVE-\d{4}-\d+", surface):
        reasons.append("NONCANONICAL_SEPARATOR_OR_CASE")
    norm = f"CVE-{year}-{seq}" if state != "REJECTED" else None
    return Indicator("CVE", m.start(), m.end(), surface, norm, state, reasons,
                     attributes={"record_verification": "TEXTUAL_REFERENCE_ONLY"})


def extract_indicators(text: str, *, max_cve_year: int = DEFAULT_MAX_CVE_YEAR,
                       attack_index: dict | None = None) -> tuple[list[Indicator], list[Indicator]]:
    """Return (accepted, rejected). Accepted are VALID or AMBIGUOUS and non-overlapping."""
    cands: list[Indicator] = []

    for m in RE_URL.finditer(text):
        surface = _strip_url_tail(m.group(0))
        state, norm, reasons, attrs = _validate_url(surface)
        cands.append(Indicator("URL", m.start(), m.start() + len(surface), surface, norm, state, reasons,
                               _is_defanged(surface), attrs))

    for m in RE_EMAIL.finditer(text):
        surface = m.group(0)
        v = refang(surface)
        local, _, dom = v.rpartition("@")
        state, dnorm, reasons, attrs = validate_domain(dom)
        if local.startswith(".") or local.endswith(".") or ".." in local:
            state, reasons = "REJECTED", ["EMAIL_LOCAL_PART_INVALID"]
        reasons = [r for r in reasons if r not in ("FILENAME_EXTENSION_COLLISION",)]
        if state == "AMBIGUOUS" and not reasons:
            state = "VALID"
        cands.append(Indicator("EMAIL", m.start(), m.end(), surface,
                               f"{local}@{dnorm}" if dnorm else None, state, reasons,
                               _is_defanged(surface), attrs))

    for m in RE_IPV4.finditer(text):
        surface = m.group(0)
        v = refang(surface)
        octets = v.split(".")
        reasons: list[str] = []
        state = "VALID"
        if any(len(o) > 1 and o.startswith("0") for o in octets):
            state, reasons = "REJECTED", ["IPV4_LEADING_ZERO_AMBIGUOUS"]
        elif any(int(o) > 255 for o in octets):
            state, reasons = "REJECTED", ["IPV4_OCTET_OUT_OF_RANGE"]
        attrs: dict = {}
        norm = None
        if state == "VALID":
            ip = ipaddress.IPv4Address(v)
            norm = str(ip)
            attrs["address_class"] = _ip_class(ip)
            if VERSION_CUES.search(text[max(0, m.start() - 12):m.start()]):
                state, reasons = "AMBIGUOUS", ["VERSION_NUMBER_CONTEXT"]
        cands.append(Indicator("IPV4", m.start(), m.end(), surface, norm, state, reasons,
                               _is_defanged(surface), attrs))

    for m in RE_IPV6.finditer(text):
        surface = m.group(0)
        if surface.count(":") + surface.count("[:]") < 2 or not any(c in "0123456789abcdefABCDEF" for c in surface):
            continue  # bare "::" is excluded as too ambiguous in prose (decision B02-PD-08)
        v = refang(surface)
        try:
            ip = ipaddress.IPv6Address(v)
        except ValueError:
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", v) or re.fullmatch(r"\d{1,2}:\d{2}(?::\d{2})?", v):
                continue  # MAC address or clock time: not an IPv6 candidate
            cands.append(Indicator("IPV6", m.start(), m.end(), surface, None, "REJECTED",
                                   ["IPV6_INVALID"], _is_defanged(surface)))
            continue
        cands.append(Indicator("IPV6", m.start(), m.end(), surface, ip.compressed, "VALID", [],
                               _is_defanged(surface), {"address_class": _ip_class(ip)}))

    for m in RE_DOMAIN.finditer(text):
        surface = m.group(0)
        state, norm, reasons, attrs = validate_domain(refang(surface))
        if state == "REJECTED" and reasons == ["TLD_NOT_IN_PINNED_ICANN_LIST"] and "." in surface and not _is_defanged(surface):
            continue  # ordinary dotted tokens such as file.exe or os.path are not recorded as rejections
        if re.fullmatch(r"[\d.\[\]()]+", surface):
            continue
        cands.append(Indicator("DOMAIN", m.start(), m.end(), surface, norm, state, reasons,
                               _is_defanged(surface), attrs))

    for m in RE_HEX.finditer(text):
        surface = m.group(0)
        t = HASH_TYPES.get(len(surface))
        if t is None:
            cands.append(Indicator("HASH", m.start(), m.end(), surface, None, "REJECTED",
                                   ["HEX_LENGTH_NOT_A_SUPPORTED_DIGEST"]))
            continue
        reasons, state = [], "VALID"
        if len(set(surface.lower())) <= 2:
            state, reasons = "REJECTED", ["DEGENERATE_HEX_STRING"]
        elif surface.isdigit():
            state, reasons = "AMBIGUOUS", ["ALL_DECIMAL_DIGITS"]
        elif surface.isalpha():
            state, reasons = "AMBIGUOUS", ["NO_DECIMAL_DIGITS"]
        if t == "SHA1" and state == "VALID":
            reasons.append("HEX40_MAY_BE_NON_SHA1_IDENTIFIER")
        cands.append(Indicator(t, m.start(), m.end(), surface, surface.lower() if state != "REJECTED" else None,
                               state, reasons, attributes={"role": "CTI_OBSERVABLE_NOT_INTEGRITY_PROOF"}))

    for m in RE_CVE.finditer(text):
        cands.append(_cve(m, max_cve_year))

    for m in RE_CWE.finditer(text):
        n = int(m.group(1))
        cands.append(Indicator("CWE", m.start(), m.end(), m.group(0), f"CWE-{n}", "VALID",
                               [] if m.group(0).upper() == f"CWE-{m.group(1)}" else ["NONCANONICAL_FORM"],
                               attributes={"record_verification": "TEXTUAL_REFERENCE_ONLY"}))

    for rx, typ in ((RE_TECHNIQUE, "ATTACK_TECHNIQUE"), (RE_TACTIC, "ATTACK_TACTIC")):
        for m in rx.finditer(text):
            ext = m.group(1) + (f".{m.group(2)}" if typ == "ATTACK_TECHNIQUE" and m.group(2) else "")
            if attack_index is None:
                state, reasons, ver = "AMBIGUOUS", ["KNOWLEDGE_BASE_UNAVAILABLE"], "UNVERIFIED"
            else:
                e = attack_index.get(ext)
                if e is None or e["type"] != typ:
                    state, reasons, ver = "AMBIGUOUS", ["NOT_IN_PINNED_ATTACK_RELEASE"], "NOT_FOUND"
                elif e["status"] != "ACTIVE":
                    state, reasons, ver = "VALID", [f"ATTACK_OBJECT_{e['status']}"], e["status"]
                else:
                    state, reasons, ver = "VALID", [], "ACTIVE_IN_PINNED_RELEASE"
            cands.append(Indicator(typ, m.start(), m.end(), m.group(0), ext, state, reasons,
                                   attributes={"knowledge_base_status": ver}))

    return resolve_overlaps(cands)


_PRIORITY = {"URL": 0, "EMAIL": 1, "IPV6": 2, "IPV4": 3, "CVE": 4, "CWE": 4, "SHA512": 5, "SHA256": 5,
             "SHA1": 5, "MD5": 5, "ATTACK_TECHNIQUE": 6, "ATTACK_TACTIC": 6, "DOMAIN": 7, "HASH": 8}


def resolve_overlaps(cands: list[Indicator]) -> tuple[list[Indicator], list[Indicator]]:
    """Longest valid span wins; ties by type priority. Contained candidates are dropped (not duplicated)."""
    rejected = [c for c in cands if c.state == "REJECTED"]
    live = [c for c in cands if c.state != "REJECTED"]
    live.sort(key=lambda c: (-(c.end - c.start), _PRIORITY.get(c.type, 9), c.start))
    taken: list[Indicator] = []
    # Equivalent to testing c against every span in ``taken`` with the half-open overlap predicate
    # (see intervals.CoverageIndex); O(length of c) instead of O(len(taken)).
    index = CoverageIndex(max((c.end for c in live), default=0))
    for c in live:
        if index.overlaps(c.start, c.end):
            continue
        taken.append(c)
        index.add(c.start, c.end)
    taken.sort(key=lambda c: (c.start, c.end))
    rejected.sort(key=lambda c: (c.start, c.end))
    return taken, rejected
