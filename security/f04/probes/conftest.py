"""F04 fixtures: reuse the product's real-PostgreSQL and TEST DOUBLE fixtures without copying them.

The product conftest is loaded under a private module name so F04 never shadows or edits it.
VT_PRODUCT_ROOT selects the product tree under test (baseline or the isolated patched candidate).
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

F04 = Path(__file__).resolve().parents[1]
PRODUCT = Path(os.environ.get("VT_PRODUCT_ROOT", F04.parents[1] / "product")).resolve()
sys.path.insert(0, os.environ.get("VT_F04_SRC", str(F04 / "src")))  # mutation runs override

_spec = importlib.util.spec_from_file_location("vt_product_conftest", PRODUCT / "tests" / "conftest.py")
_pc = importlib.util.module_from_spec(_spec)
sys.modules["vt_product_conftest"] = _pc
_spec.loader.exec_module(_pc)  # inserts PRODUCT/src and PRODUCT/lab on sys.path

lab_env, double, services, http_app = _pc.lab_env, _pc.double, _pc.services, _pc.http_app
make_settings, trust_doc, drain, TEST_DB = _pc.make_settings, _pc.trust_doc, _pc.drain, _pc.TEST_DB
PRODUCT_ROOT = PRODUCT
