from __future__ import annotations

from hypothesis import HealthCheck, settings

# Deterministic property-based testing: fixed derivation, no example database (same profile as C01).
settings.register_profile(
    "deterministic",
    derandomize=True,
    database=None,
    max_examples=300,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
settings.load_profile("deterministic")
