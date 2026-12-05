"""VERITRACE standalone mathematical and cryptographic reference engines.

CLAUDE.C01 PROTOTYPE. Preliminary engineering evidence only: it does not satisfy
any phase gate (P16, P17, P24, ...), experiment (EXP-01..12) or black-box
scenario (BB-01..18), and defines no backend API, database schema or
authentication contract.
"""

from . import digest, hashchain, jcs, merkle, outcomes, raw, registry, signature

__all__ = ["digest", "hashchain", "jcs", "merkle", "outcomes", "raw", "registry", "signature"]
__version__ = "0.1.0.dev0+claude.c01"
