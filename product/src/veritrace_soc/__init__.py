"""VERITRACE SOC-CTI.01: operational security intelligence, incident management and CTI (P25-P28).

Reusable domain core for Master Architecture V3.0 modules M13 (SOC/SIEM), M14 (Detection, including the
Engine H missing-evidence boundary), M15 (Incident Management), M16 (Cyber Threat Intelligence) and M17
(BCBCTI, read-only adapter only).

Boundaries (see docs/cloud/soc-cti/SOC_CTI_01_ENGINEERING_REPORT.md):

* Persistence and HTTP routes belong to Master Engineering. This package ships a repository port with a
  thread-safe in-memory reference implementation; the canonical schema and route contracts are
  requirements (docs/cloud/soc-cti/), not migrations or live routes.
* Event, detection, alert, intelligence match and incident are separate entities and never collapse.
* No external write path exists. The BCBCTI adapter is read-only by construction; submission intents end
  in BLOCKED (GENUINE_WRITE_NOT_AUTHORIZED).
"""

__version__ = "0.1.0"
CONTRACT = "veritrace.soc-cti/v1-lab"
