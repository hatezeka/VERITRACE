"""VERITRACE F04.02 deployment-security components (P35 corrective subphase; not a principal roadmap phase).

Reusable, product-external components that wrap the published product without changing it:

* ``tls_policy``   - TLS server context with a fixed protocol floor, AEAD-only suites and key-file checks.
* ``preflight``    - fail-closed startup checks (identity, file modes, secrets, PostgreSQL minimum version).
* ``privdrop``     - root-to-service-user drop with no_new_privs and resource limits.
* ``deploy_audit`` - append-only, hash-chained deployment audit log (start, refusal, stop).
* ``launcher``     - runs ``veritrace.api:create_app`` under the above, with bounded graceful shutdown.
* ``backup``       - PostgreSQL + vault backup with a SHA-256 manifest and isolated restore verification.
* ``keyprovider``  - key-state mechanism for the encryption-at-rest candidate (no policy values; PD-04 open).

Nothing here is imported by the product. Activation is an integration decision (see the F04.02 handoff).
"""

__version__ = "1.0.0"
