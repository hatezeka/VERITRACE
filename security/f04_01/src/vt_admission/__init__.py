"""VERITRACE F04.01 shared resource admission (PostgreSQL-coordinated; reusable; not activated in the product).

Version 0.1.0 is an integration candidate. The database side is
docs/security/F04.01/F04.01_SCHEMA_REQUIREMENTS.sql; this package is the thin, fail-closed client and the
reference same-host supervisor.
"""
from .client import (AdmissionStore, AdmissionUnavailable, CompletionResult, Lease, SubmitOutcome,
                     http_status_for)
from .supervisor import Supervisor, process_start_ticks, termination_verdict

__version__ = "0.1.0"
__all__ = ["AdmissionStore", "AdmissionUnavailable", "CompletionResult", "Lease", "SubmitOutcome", "Supervisor",
           "http_status_for", "process_start_ticks", "termination_verdict", "__version__"]
