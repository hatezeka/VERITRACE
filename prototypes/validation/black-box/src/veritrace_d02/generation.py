"""Reproducible synthetic case generation.

Every scenario receives a ``Gen`` whose stream is derived from (evaluator seed, generator version,
scenario id). A development seed is public; an evaluator-private seed is never written to the
repository (see holdout.py). Identifiers are random opaque values and never encode an expected
answer or a case category.
"""
from __future__ import annotations

import hashlib
import hmac
import random
import unicodedata

GENERATOR_VERSION = "d02-gen-1"

# Harmless, documentation-reserved values only (RFC 5737, RFC 3849, RFC 2606/6761).
RESERVED_IPV4_NETS = ("192.0.2", "198.51.100", "203.0.113")
RESERVED_IPV6_PREFIX = "2001:db8"
EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")
EXAMPLE_TLDS = ("example", "test", "invalid")


class Gen:
    def __init__(self, seed: str, scenario_id: str):
        self._key = hashlib.sha256(f"{GENERATOR_VERSION}|{seed}".encode()).digest()
        material = hmac.new(self._key, scenario_id.encode(), hashlib.sha256).digest()
        self.rng = random.Random(int.from_bytes(material, "big"))
        self.scenario_id = scenario_id
        self._n = 0

    # identities ---------------------------------------------------------------------------------
    def token(self) -> str:
        """Opaque case token from a keyed hash: no category or index information."""
        self._n += 1
        return hmac.new(self._key, f"{self.scenario_id}|case|{self._n}".encode(), hashlib.sha256).hexdigest()[:24]

    def ident(self, prefix: str) -> str:
        return f"{prefix}-{self.rng.getrandbits(64):016x}"

    def tenant(self) -> str:
        return self.ident("tnt")

    # bytes and text -----------------------------------------------------------------------------
    def blob(self, n: int) -> bytes:
        return self.rng.randbytes(n)

    def word(self, lo: int = 3, hi: int = 9) -> str:
        return "".join(self.rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(self.rng.randint(lo, hi)))

    def sentence(self, words: int = 8) -> str:
        return " ".join(self.word() for _ in range(words))

    def unicode_text(self, n: int = 12) -> str:
        pools = ["é", "ß", "Ω", "中", "文", "😀", "𝔘", "ﬁ", "́", "ñ", "Å", "a", "Z", "0", " "]
        s = "".join(self.rng.choice(pools) for _ in range(n))
        return unicodedata.normalize("NFC", s) if self.rng.random() < 0.5 else s

    def choice(self, seq):
        return self.rng.choice(list(seq))

    def shuffle(self, seq) -> list:
        out = list(seq)
        self.rng.shuffle(out)
        return out

    def randint(self, a: int, b: int) -> int:
        return self.rng.randint(a, b)

    def timestamp(self, base: int = 1_800_000_000, spread: int = 10_000_000) -> str:
        import datetime as _dt  # noqa: PLC0415

        t = base + self.rng.randint(0, spread)
        return _dt.datetime.fromtimestamp(t, _dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    # CTI ----------------------------------------------------------------------------------------
    def reserved_ipv4(self) -> str:
        return f"{self.choice(RESERVED_IPV4_NETS)}.{self.randint(1, 254)}"

    def reserved_ipv6(self) -> str:
        return f"{RESERVED_IPV6_PREFIX}:{self.randint(1, 0xffff):x}::{self.randint(1, 0xffff):x}"

    def example_domain(self) -> str:
        if self.rng.random() < 0.5:
            return f"{self.word()}.{self.choice(EXAMPLE_DOMAINS)}"
        return f"{self.word()}.{self.choice(EXAMPLE_TLDS)}"


def text_encodings(text: str) -> dict[str, bytes]:
    out = {"utf-8": text.encode("utf-8"), "utf-8-bom": b"\xef\xbb\xbf" + text.encode("utf-8"),
           "utf-16-le": text.encode("utf-16-le"), "utf-16-be": text.encode("utf-16-be")}
    try:
        out["latin-1"] = text.encode("latin-1")
    except UnicodeEncodeError:
        pass
    return out
