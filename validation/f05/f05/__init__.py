"""VERITRACE F05 independent integration, scientific, performance and black-box evaluation harness.

Evaluator-side code only. It never imports the evaluated product in-process for a black-box verdict:
the product is driven over its HTTP API and its separately executed verifier CLI. Product library calls
are used only for two-implementation comparisons (EXP-02, EXP-04), and those results are labelled
LAB_FIXTURE_LIBRARY_COMPARISON.
"""

HARNESS_VERSION = "f05-1"
