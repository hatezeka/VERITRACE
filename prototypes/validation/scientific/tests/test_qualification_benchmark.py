import pytest

from veritrace_d01 import benchmark, qualification
from veritrace_d01.adapters import Limits

from .conftest import needs_git


@needs_git
def test_published_packages_qualify_as_historical_only():
    rows = qualification.qualify_published()
    assert {r["package"].split()[0] for r in rows} == {"A", "B01", "B02", "B03/B03.01", "C"}
    for r in rows:
        assert r["status"] == "PASS" and r["tipMatches"] and r["evidenceLevel"] == "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE"
        assert all(len(d["sha256"]) == 64 for d in r["documents"]) and r["documents"]


def test_missing_document_is_not_verified(monkeypatch):
    monkeypatch.setattr(qualification, "PUBLISHED", [dict(qualification.PUBLISHED[0], documents=["no/such/file.json"])])
    rows = qualification.qualify_published()
    assert rows[0]["status"] == "NOT_VERIFIED" and "error" in rows[0]["documents"][0]


def test_datasets_not_formally_qualified():
    rows = qualification.qualify_datasets()
    assert len(rows) == 9 and all(r["formalUse"] == "NOT_QUALIFIED" for r in rows)
    assert next(r for r in rows if r["id"] == "DS09")["state"] == "PROPOSED"


def test_benchmark_modes_and_limits():
    lim = Limits(timeout_s=30, memory_mb=512, cpu_s=30)
    w = benchmark.benchmark("veritrace_d01.workloads:sha256_buffer", {"kib": 8}, warmup=2, repetitions=5, limits=lim)
    assert w["callMs"]["n"] == 5 and w["failures"] == 0 and w["environment"]["python"]
    c = benchmark.benchmark("veritrace_d01.workloads:merkle_root", {"leaves": 16}, warmup=1, repetitions=2,
                            limits=lim, mode="cold")
    assert c["callMs"]["n"] == 2 and c["processWallSeconds"]["n"] == 2
    h = benchmark.benchmark("veritrace_d01.workloads:hang", {}, warmup=0, repetitions=2,
                            limits=Limits(timeout_s=1, memory_mb=256, cpu_s=10), mode="cold")
    assert h["failures"] == 2 and h["timeouts"] == 2 and h["callMs"] is None
    with pytest.raises(ValueError):
        benchmark.benchmark("x:y", {}, warmup=0, repetitions=0, limits=lim)
    with pytest.raises(ValueError):
        benchmark.benchmark("x:y", {}, warmup=0, repetitions=1, limits=lim, mode="hot")
