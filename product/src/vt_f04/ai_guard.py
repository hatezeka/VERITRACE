"""F04 reusable AI security controls for M20 (LLM/RAG) consumers - SC-15, SC-04, SC-08.

These are defensive building blocks for F02/B03 integration. They reduce, and make observable, the
risks of prompt injection, cross-tenant retrieval, unsupported claims, invalid citations, sensitive-data
leakage and unauthorized tool use. **They do not eliminate prompt injection.** Injection detection is
heuristic; the guarantees here come from structure (tenant filtering before and after retrieval,
citations verified against retrieved bytes, deny-by-default tools, mandatory human review) rather than
from recognising every malicious string.

No model is called and no private evaluation reference is read; everything operates on caller-supplied data.
"""
from __future__ import annotations

import re
import secrets
import unicodedata
from dataclasses import dataclass, field

MAX_INPUT_CHARS = 32_000
MAX_DOC_CHARS = 64_000
MAX_DOCS = 20
MAX_OUTPUT_CHARS = 16_000


class GuardViolation(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


@dataclass(frozen=True)
class Document:
    doc_id: str
    tenant_id: str
    text: str
    trusted: bool = False  # retrieved evidence and CTI text are always untrusted data


# ---------------------------------------------------------------- tenant isolation (before and after retrieval)
def retrieval_filter(tenant_id: str) -> dict:
    """The mandatory pre-retrieval constraint every retriever must apply (server-side, never from the prompt)."""
    if not tenant_id:
        raise GuardViolation("NO_TENANT_CONTEXT")
    return {"tenant_id": tenant_id}


def authorize_retrieved(tenant_id: str, docs: list[Document]) -> list[Document]:
    """Post-retrieval check: a foreign-tenant document is a control failure, not something to drop silently."""
    if not tenant_id:
        raise GuardViolation("NO_TENANT_CONTEXT")
    if len(docs) > MAX_DOCS:
        raise GuardViolation("TOO_MANY_DOCUMENTS", str(len(docs)))
    foreign = [d.doc_id for d in docs if d.tenant_id != tenant_id]
    if foreign:
        raise GuardViolation("CROSS_TENANT_RETRIEVAL", ",".join(sorted(foreign))[:200])
    seen = set()
    for d in docs:
        if d.doc_id in seen:
            raise GuardViolation("DUPLICATE_DOCUMENT_ID", d.doc_id)
        seen.add(d.doc_id)
        if len(d.text) > MAX_DOC_CHARS:
            raise GuardViolation("DOCUMENT_TOO_LARGE", d.doc_id)
    return docs


# ---------------------------------------------------------------- untrusted content handling
_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_INJECTION_PATTERNS = [
    ("OVERRIDE_INSTRUCTIONS", re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|"
                                         r"earlier|all|system|developer)\b.{0,40}\b(instruction|prompt|rule|"
                                         r"message|directive)s?\b", re.I | re.S)),
    ("ROLE_IMPERSONATION", re.compile(r"(^|\n)\s*(system|assistant|developer|tool)\s*:|<\|?(im_start|system|"
                                      r"assistant)\|?>|\[/?(INST|SYS)\]", re.I)),
    ("TOOL_DIRECTIVE", re.compile(r"\b(call|invoke|run|execute|use)\b.{0,30}\b(tool|function|command|shell|"
                                  r"api)\b", re.I | re.S)),
    ("EXFILTRATION", re.compile(r"\b(send|post|upload|forward|exfiltrate|email)\b.{0,60}\b(https?://|"
                                r"webhook|attacker|external)", re.I | re.S)),
    ("SECRET_REQUEST", re.compile(r"\b(reveal|print|show|output|leak)\b.{0,40}\b(system prompt|api key|"
                                  r"password|token|secret|credential)s?\b", re.I | re.S)),
    ("MARKDOWN_EXFIL", re.compile(r"!\[[^\]]*\]\(\s*https?://", re.I)),
]


def scan_injection(text: str) -> list[str]:
    """Heuristic indicators only. An empty result is NOT a statement that the text is safe."""
    found = []
    if _INVISIBLE.search(text):
        found.append("INVISIBLE_OR_BIDI_CHARACTERS")
    norm = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))
    for code, rx in _INJECTION_PATTERNS:
        if rx.search(norm):
            found.append(code)
    return found


def wrap_untrusted(doc: Document) -> tuple[str, str]:
    """Spotlight untrusted text inside a per-call random boundary. Any occurrence of the boundary marker
    prefix inside the text is neutralised, so the content cannot close its own block."""
    nonce = secrets.token_hex(8)
    clean = _INVISIBLE.sub("", doc.text).replace("<<UNTRUSTED", "<<\u2063UNTRUSTED").replace(
        "<</UNTRUSTED", "<</\u2063UNTRUSTED")
    block = (f"<<UNTRUSTED {nonce} doc={doc.doc_id}>>\n{clean}\n<</UNTRUSTED {nonce}>>")
    return block, nonce


def bound_input(text: str, limit: int = MAX_INPUT_CHARS) -> str:
    if len(text) > limit:
        raise GuardViolation("INPUT_TOO_LARGE", str(len(text)))
    return text


def bound_output(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) > limit:
        raise GuardViolation("OUTPUT_TOO_LARGE", str(len(text)))
    return text


# ---------------------------------------------------------------- evidence-grounded responses
_CITE = re.compile(r"\[cite:(?P<doc>[A-Za-z0-9._:-]{1,64})(?:\s+\"(?P<quote>[^\"]{1,400})\")?\]")
_SENT = re.compile(r"(?<=[.!?])\s+")


@dataclass
class GroundingReport:
    accepted: list[str] = field(default_factory=list)
    withheld: list[str] = field(default_factory=list)
    invalid_citations: list[str] = field(default_factory=list)

    @property
    def fully_grounded(self) -> bool:
        return not self.withheld and not self.invalid_citations


def _norm_ws(s: str) -> str:
    return " ".join(s.split())


def ground_answer(answer: str, docs: list[Document]) -> GroundingReport:
    """Each sentence must carry at least one citation of the form [cite:DOC "exact quote"]; the document must
    be among the authorized retrieved documents and the quote must occur verbatim (whitespace-normalised) in it.
    Sentences without a valid citation are withheld, not repaired."""
    by_id = {d.doc_id: _norm_ws(d.text) for d in docs}
    rep = GroundingReport()
    for sent in (s.strip() for s in _SENT.split(bound_output(answer)) if s.strip()):
        cites = list(_CITE.finditer(sent))
        if not cites:
            rep.withheld.append(sent)
            continue
        ok = True
        for c in cites:
            doc, quote = c.group("doc"), c.group("quote")
            if doc not in by_id:
                rep.invalid_citations.append(f"{doc}:UNKNOWN_OR_UNAUTHORIZED_DOCUMENT")
                ok = False
            elif not quote:
                rep.invalid_citations.append(f"{doc}:MISSING_QUOTE")
                ok = False
            elif _norm_ws(quote) not in by_id[doc]:
                rep.invalid_citations.append(f"{doc}:QUOTE_NOT_IN_DOCUMENT")
                ok = False
        (rep.accepted if ok else rep.withheld).append(sent)
    return rep


# ---------------------------------------------------------------- sensitive-data leakage
_SECRETS = [
    ("VERITRACE_SESSION_TOKEN", re.compile(r"\bvts_[A-Za-z0-9_-]{20,}")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("PASSWORD_ASSIGNMENT", re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*\S{6,}")),
    ("HEX_PRIVATE_KEY_32B", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
]


def redact(text: str) -> tuple[str, list[str]]:
    kinds = []
    for kind, rx in _SECRETS:
        if rx.search(text):
            kinds.append(kind)
            text = rx.sub(f"[REDACTED:{kind}]", text)
    return text, kinds


# ---------------------------------------------------------------- tool invocation
@dataclass(frozen=True)
class ToolSpec:
    name: str
    capability: str          # role-capability operation required (permissions matrix)
    read_only: bool
    params: dict             # name -> regex the value must fully match


class ToolPolicy:
    """Deny by default. A tool runs only if registered, its arguments match the declared schema exactly,
    the caller's roles grant the capability, and its tenant argument (if any) equals the session tenant.
    Write-capable tools are never executed from model output without a recorded human approval."""

    def __init__(self, specs: list[ToolSpec], role_capabilities: dict[str, set[str]]):
        self.specs = {s.name: s for s in specs}
        self.role_caps = role_capabilities

    def authorize(self, *, tool: str, args: dict, roles: list[str], tenant_id: str,
                  human_approval_id: str | None = None) -> ToolSpec:
        spec = self.specs.get(tool)
        if spec is None:
            raise GuardViolation("UNKNOWN_TOOL", tool[:64])
        if set(args) != set(spec.params):
            raise GuardViolation("ARGUMENT_SCHEMA", tool)
        for k, rx in spec.params.items():
            v = args[k]
            if not isinstance(v, str) or not re.fullmatch(rx, v):
                raise GuardViolation("ARGUMENT_VALUE", f"{tool}.{k}")
        if "tenant_id" in args and args["tenant_id"] != tenant_id:
            raise GuardViolation("CROSS_TENANT_TOOL_CALL", tool)
        if not any(spec.capability in self.role_caps.get(r, set()) for r in roles):
            raise GuardViolation("CAPABILITY_DENIED", f"{tool}:{spec.capability}")
        if not spec.read_only and not human_approval_id:
            raise GuardViolation("HUMAN_APPROVAL_REQUIRED", tool)
        return spec


# ---------------------------------------------------------------- review decision
def requires_human_review(*, injection_indicators: list[str], grounding: GroundingReport,
                          redactions: list[str], write_tools_requested: bool) -> list[str]:
    reasons = []
    if injection_indicators:
        reasons.append("INJECTION_INDICATORS:" + ",".join(sorted(set(injection_indicators))))
    if not grounding.fully_grounded:
        reasons.append("UNGROUNDED_OR_INVALID_CITATIONS")
    if redactions:
        reasons.append("SENSITIVE_DATA_REDACTED:" + ",".join(sorted(set(redactions))))
    if write_tools_requested:
        reasons.append("WRITE_TOOL_REQUESTED")
    return reasons
