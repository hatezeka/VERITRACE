"""Shared F02 test helpers (separate module name so the product's ``tests/conftest.py`` is never shadowed)."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
FIXTURES = Path(__file__).parent / "fixtures"

from veritrace.identity import Principal  # noqa: E402

from veritrace_ai.authz import AIRequestContext  # noqa: E402


def principal(pid: str, tenant: str, *roles: str) -> Principal:
    return Principal(principal_id=pid, tenant_id=tenant, tenant_slug=tenant, username=pid, display_name=pid,
                     roles=tuple(roles), session_id=f"s-{pid}",
                     expires_at=dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc))


def ctx(pid: str, tenant: str, *roles: str, case: str = "case-1", grants=None, classes=None) -> AIRequestContext:
    return AIRequestContext.from_principal(principal(pid, tenant, *roles), purpose="INVESTIGATION", case_id=case,
                                           granted_evidence_ids=grants, allowed_classifications=classes)
