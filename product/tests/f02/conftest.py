"""F02 test fixtures. No database, network or external model is required; every test uses real
implementations (B01/B02/B03 reference code, scikit-learn, the F02 services). Engine I tests need
``VERITRACE_ENGINE_I_SRC`` (see F02_MASTER_ENGINEERING_HANDOFF.md) and skip with that reason otherwise.
Property-style tests use seeded ``random``/NumPy generators because ``hypothesis`` is not installed.
"""

from __future__ import annotations

import socket

import pytest

from .f02_helpers import ctx


@pytest.fixture
def analyst_a():
    return ctx("analyst-a", "tenant-alpha", "ACT-ANALYST")


@pytest.fixture
def analyst_b():
    return ctx("analyst-b", "tenant-beta", "ACT-ANALYST")
@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    """F02 components must not open network connections (B02/B03 invariant; SC-15 containment)."""
    def deny(*a, **k):
        raise AssertionError("network access attempted by an F02 component")
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


@pytest.fixture(scope="session")
def ml_candidates(tmp_path_factory):
    from veritrace_ai.ml import synthetic as S
    from veritrace_ai.ml.train import train_candidates
    g = S.generate(2400, seed=99)
    out = tmp_path_factory.mktemp("ml")
    cands, split = train_candidates(g["units"], g["labels"], profile=S.PROFILE, out_dir=out,
                                    dataset_ref={"class": "SYNTHETIC", "generator": g["generator"], "seed": 99},
                                    params={"RANDOM_FOREST": {"n_estimators": 40, "max_depth": 10, "min_samples_leaf": 3,
                                                              "class_weight": "balanced_subsample"},
                                            "ISOLATION_FOREST": {"n_estimators": 50, "max_samples": 256,
                                                                 "max_features": 1.0}})
    return {"cands": cands, "split": split, "data": g}
