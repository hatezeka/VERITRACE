"""VERITRACE F02 artificial-intelligence components (M18 ML, M19 NLP, M20 LLM/RAG, M21 boundary).

F02 candidate ``veritrace-f02-ai/0.1.0``. This package is an isolated, independently testable layer
that reuses the Package B reference implementations (``veritrace_b01``, ``veritrace_b02``,
``veritrace_b03``, carried unmodified; see ``REFERENCE_PROVENANCE.json``) and adds:

* the IN-06 evidence-grounded result envelope ``veritrace.f02.ai_result.v1`` and an independent
  validator (``contracts``);
* tenant- and capability-scoped service boundaries derived from the canonical role-capability
  matrix (``authz``), the SM-12 analysis-job state machine (``jobs``) and an audit sink (``audit``);
* ML, NLP and LLM/RAG services (``ml``, ``nlp``, ``rag``);
* a typed AI-to-trust boundary for Engine I ``ModelAssessment`` inputs (``trust_boundary``).

Nothing here is connected to a product HTTP route, migration or worker. AI output is advisory: it
never overrides a deterministic verification outcome, grants authorization, establishes signer
trust or converts a textual assertion into a confirmed fact.
"""

F02_VERSION = "veritrace-f02-ai/0.1.0"
