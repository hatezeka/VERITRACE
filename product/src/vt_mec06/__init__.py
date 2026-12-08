"""VERITRACE MEC06 collectors, asset context, evidence admission and vault components.

Independently transferable components for P14 (Secure Collectors, M05), P15 (Evidence Ingestion, M06) and
P18 (Evidence Vault, M08), with supporting asset context (M04) on the M02 tenant boundary.

Nothing in this package modifies the product tree. Database-backed services require the candidate schema
``sql/MEC06_C01_collectors_vault.sql`` to be applied after product migrations 0001-0006. The component does
not register itself in the product migration ledger: Master Engineering assigns the migration number at
integration (see docs/handoff/MEC06_MASTER_ENGINEERING_HANDOFF.md).

Laboratory scope only: synthetic sources, synthetic keys, no host agents, no credential collection.
"""

__version__ = "1.0.0"
COMPONENT_ID = "MEC06.COLLECTORS-VAULT.01"
