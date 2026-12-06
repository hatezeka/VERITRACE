"""Controlled synthetic targets (systems under test for harness validation only).

Each module provides ``Correct`` (intended to satisfy the D02 fixture contract) and deliberately
incorrect classes. Targets never import evaluator modules (oracles, scenarios, sealing, runner).
None of them is VERITRACE product code; results against them are CONTROLLED_FIXTURE_VALIDATION.
"""
