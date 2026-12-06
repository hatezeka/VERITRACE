import copy

import pytest

from veritrace_d01 import config
from veritrace_d01.canonical import EXPERIMENT_IDS

from .conftest import ALL


def base(exp="EXP-01"):
    return config.default_config(exp)


@pytest.mark.parametrize("exp_id", ALL)
def test_default_config_valid_and_runnable(exp_id):
    v = config.validate(base(exp_id))
    assert v.runnable and v.experiment_id == exp_id and v.seed == 20261206


@pytest.mark.parametrize("mutate,needle", [
    (lambda c: c.update(extra=1), "unknown keys"),
    (lambda c: c.update(schemaVersion=2), "schemaVersion"),
    (lambda c: c.update(experimentId="EXP-13"), "canonical identifier"),
    (lambda c: c.update(experimentId="exp-01"), "canonical identifier"),
    (lambda c: c.update(purpose="DEMO"), "purpose"),
    (lambda c: c.pop("seed"), "seed"),
    (lambda c: c.update(seed=True), "seed"),
    (lambda c: c.update(seed=-1), "seed"),
    (lambda c: c.update(seed=1.5), "seed"),
    (lambda c: c.update(dataset="DS09"), "dataset"),
    (lambda c: c["limits"].pop("timeoutS"), "timeoutS"),
    (lambda c: c["limits"].update(timeoutS=0), "timeoutS"),
    (lambda c: c["limits"].update(memoryMb=10**6), "memoryMb"),
    (lambda c: c["limits"].update(cpuS=True), "cpuS"),
    (lambda c: c["limits"].update(gpu=1), "unknown limits"),
    (lambda c: c.update(limits=[]), "limits"),
    (lambda c: c.update(targets=[]), "targets"),
    (lambda c: c.update(targets=["registry"]), "targets"),
    (lambda c: c.update(acceptanceThresholds={"recall": 0.9}), "approvedSource"),
    (lambda c: c.update(parameters={"nope": 1}), "unknown parameter"),
    (lambda c: c.update(parameters={"originals": "6"}), "must be int"),
    (lambda c: c.update(parameters={"originals": 1}), "outside"),
    (lambda c: c.update(parameters={"originals": 10**6}), "outside"),
    (lambda c: c.update(parameters=[1]), "parameters must be an object"),
])
def test_invalid_configs_rejected(mutate, needle):
    c = base()
    mutate(c)
    with pytest.raises(config.ConfigError) as ei:
        config.validate(c)
    assert needle in str(ei.value)


def test_non_object_rejected():
    with pytest.raises(config.ConfigError):
        config.validate([1, 2])


def test_dataset_must_be_registered_for_experiment():
    c = base("EXP-01")
    c["dataset"] = {"id": "DS01", "kind": "SYNTHETIC_PROJECT_GENERATED"}
    with pytest.raises(config.ConfigError, match="not registered for EXP-01"):
        config.validate(c)
    c["dataset"] = {"id": "DS99"}
    with pytest.raises(config.ConfigError, match="not in DATASET_REGISTER"):
        config.validate(c)


def test_harness_validation_requires_synthetic_kind():
    c = base("EXP-10")
    c["dataset"] = {"id": "DS01", "kind": "EXTERNAL"}
    with pytest.raises(config.ConfigError, match="synthetic"):
        config.validate(c)


def test_formal_request_is_blocked_not_run():
    c = base("EXP-05")
    c.update(purpose="FORMAL_EXPERIMENT", dataset={"id": "DS04"})
    v = config.validate(c)
    assert not v.runnable
    assert any("integrated product" in r for r in v.blocked_reasons)
    assert any("PENDING" in r for r in v.blocked_reasons)
    assert any("thresholds" in r for r in v.blocked_reasons)


def test_formal_with_cited_thresholds_still_blocked():
    c = base("EXP-05")
    c.update(purpose="FORMAL_EXPERIMENT", dataset={"id": "DS09"}, acceptanceThresholds={"approvedSource": "X"})
    v = config.validate(c)
    assert not v.runnable and not any("thresholds" in r for r in v.blocked_reasons)


def test_float_parameter_types():
    from veritrace_d01.experiments.base import ParamSpec

    class Fake:
        params = {"x": ParamSpec(float, 0.5, 0.0, 1.0), "b": ParamSpec(bool, False)}
    c = base()
    c["parameters"] = {"x": True}
    with pytest.raises(config.ConfigError):
        config.validate(c, Fake())
    c["parameters"] = {"x": 0.25, "b": 1}
    with pytest.raises(config.ConfigError, match="bool"):
        config.validate(c, Fake())
    c["parameters"] = {"x": 0.25, "b": True}
    assert config.validate(c, Fake()).parameters == {"x": 0.25, "b": True}


def test_default_config_is_not_mutated_by_validation():
    c = base()
    snapshot = copy.deepcopy(c)
    config.validate(c)
    assert c == snapshot
    assert len(EXPERIMENT_IDS) == 12
