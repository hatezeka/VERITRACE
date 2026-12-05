# Enterprise and open monitoring market

| Product | Documented strength | Research and integration boundary |
|---|---|---|
| Splunk Enterprise Security | Entity risk scoring and alert prioritization | Confirm CIM mapping, retention, export permissions, deployable edition/AI and cost; preserve risk evidence and retrieve original source payload where authorized. |
| Microsoft Sentinel | Data connectors, ASIM normalization, analytics rules and incidents | Use approved exporter; confirm audit and retention policy, access and region. Official pricing documents consumption and commitment modes; calculate deployed ingest/retention cost separately. |
| QRadar SIEM 7.5 | Event/flow data, rules and offenses | Installed-edition comparator; confirm maintained availability, API entitlement, retention and audit. Avoid SaaS generalization. |
| Elastic Security | Ingestion, rules, anomaly detection and Cases | Cloud and self-managed features can differ. Confirm tier, machine learning capacity and signed export contract. |
| Wazuh | FIM with checksums/change alerts | Agent/manager/indexer deployment introduces collection overhead. Assess raw evidence retention and export safety. FIM signals changes to files, with no inference that it proves historical exported incident evidence. |
| Security Onion 2.4 | Network monitoring, log tooling and case workflow | Consider sensor/storage sizing and component terms. Use alert output or sanitized PCAP references only after authorized export tests. |

Incumbents provide normalization, detection and casework. Proposed VERITRACE wedge is an optional proof workflow on selected artifacts, sized by evidence count, verification effort and reviewer use. Pilot compares against existing SIEM evidence export plus approvals. Neither default integrity, audit coverage nor independently verifiable history is inferred for undocumented editions. Reuse Wazuh or Security Onion as complementary telemetry if safe and licensed. Record deployment mode, retention, ingestion cost, detection lag and egress policy during discovery. [Evidence register](FEATURE_EVIDENCE_REGISTER.json)
P06.01 documents edition-specific retention policies, audit settings, export formats and two scoped open-monitoring sizing profiles. Use those documented configurations for pilot planning, with actual tenant settings and workload measurements as prerequisites. [Targeted comparison](STRATEGIC_COMPARISON_EVIDENCE.md#enterprise-siem-retention-audit-and-export)
