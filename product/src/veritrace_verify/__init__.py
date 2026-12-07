"""VERITRACE independent verifier (separately executable; never imports the producer application).

Inputs: an exported package, an independently obtained trust configuration, and optional
read-only chain/Registry access named in that configuration. Outputs: deterministic
per-check outcomes (VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE,
NOT_APPLICABLE) and an overall disposition VERIFIED / FAILED / INCONCLUSIVE.
CLI invocation and exit codes are laboratory choices pending P24.
"""

__version__ = "0.3.0.dev0+mec03"
