# Strategic comparison evidence

## Frozen scope

P06.01 fixed the comparison subset on 3 December 2026 CET before reviewing new sources. Its denominator is the Cartesian product of the 17 product IDs and 18 feature IDs below, or **306 external cells**. It excludes VERITRACE's design-only cells. The complete matrix stays at 720 external cells and 30 VERITRACE design cells. Research is targeted within the fixed subset. Unknowns remain in the denominator. Product tier, source access, deployment and independent operational limits remain visible.

- Products: CP01, CP02, CP03, CP04, CP05, CP06, CP08, CP10, CP12, CP13, CP15, CP16, CP17, CP18, CP19, CP20, CP21. These cover installed SIEM comparators (CP01–04), monitoring and collection (CP05–06), existing custody/examination handoffs (CP08, CP10), intelligence exchange (CP12–13), proof alternatives (CP15–18), and current analyst assistants (CP19–21).
- Priority feature IDs: F06, F08, F09, F10, F11, F12, F13, F14, F15, F16, F17, F20, F21, F25, F26, F28, F29, F30. These are the existing feature definitions for preservation, signatures, hash chains, Merkle proofs, external and independently checked commitments, history, provenance, custody, observable gaps, replay handling, CTI provenance and quality, grounded AI and uncertainty, independent verification, adaptive batching, and reproducible reports.
- The licensing and edition checks serve the five historical acceptance gaps. Retention, audit, export, resource and entitlement comparisons use source-backed notes where the 30-feature schema does not have a dedicated dimension. These notes do not expand the measurement denominator.
- Compellio dependencies retain their P02 source and P03 runtime boundaries. No new upstream contract or runtime claim is introduced. Documentary support is scoped to the cited statement and product context. No unsupported rating is inferred from silence.

[Baseline method](COMPETITOR_RESEARCH_METHODOLOGY.md) · [Feature matrix](COMPETITOR_FEATURE_MATRIX.csv) · [Evidence register](FEATURE_EVIDENCE_REGISTER.json)
## Enterprise SIEM retention, audit and export

The four incumbents use different policy targets and export objects. Review a tenant's configured retention, role grants, sample export and handling policy before measuring incumbent handoff. The documentary comparison supports the adoption baseline. It leaves bundle authenticity and independent historical proof open.

| Comparator and scope | Retention | Audit | Export and transfer boundary | Evidence |
| --- | --- | --- | --- | --- |
| CP01 Splunk ES 8.8 on compatible Splunk Enterprise 10.2.x | Index age and size participate in bucket freezing. Frozen data can be archived with configured settings. The indexed event span and size cap affect practical retention. | The platform exposes searchable audit events such as user authentication in its audit index. | CSV, JSON and XML for searches. Raw export is limited to raw event results and PDF to saved searches in Splunk Web. Scope depends on the search and permissions. | [MS38 compatibility](https://help.splunk.com/en/splunk-enterprise/release-notes-and-updates/compatibility-matrix/splunk-products-version-compatibility/splunk-products-version-compatibility-matrix) · [MS39 retention](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/configuration-file-reference/10.2.0-configuration-file-reference/indexes.conf) · [MS40 audit](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.2/audit-activity-in-splunk-enterprise/search-the-audit-log) · [MS41 export](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.2/export-search-results/export-search-results) |
| CP02 Microsoft Sentinel in a Log Analytics workspace | Retention is configurable by table and data tier. Workspace roles and table eligibility govern changes. | SentinelAudit and SentinelHealth depend on enabled diagnostics and selected resources. Playbook action details use the applicable Logic Apps diagnostic data. | Log Analytics supports CSV export of the results. The query, tenant permissions and retention limit which evidence can be delivered. | [MS35 retention](https://learn.microsoft.com/en-us/azure/sentinel/manage-data-overview) · [MS36 audit](https://learn.microsoft.com/en-us/azure/sentinel/enable-monitoring) · [MS57 export](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-analytics-overview) |
| CP03 IBM QRadar SIEM on premises 7.5 | Event and flow buckets govern age handling. Changes to filters apply to incoming data and changes to the bucket policy affect all records in it. | The SIM Audit-2 source uses event bucket retention subject to security profile visibility. Console audit files rotate on a separate size basis. | Completed Log Activity event queries support CSV for visible columns or all event parameters. Streaming and partial-result views disable this export. | [MS70 retention](https://www.ibm.com/docs/en/qsip/7.5.0?topic=retention-configuring-buckets) · [MS42 audit](https://www.ibm.com/support/pages/node/7282130) · [MS67 export](https://www.ibm.com/docs/en/qsip/7.5.0?topic=overview-log-activity-tab-toolbar) · [MS03 user guide § Exporting events](https://www.ibm.com/docs/en/SS42VS_7.5/pdf/b_qradar_users_guide.pdf#page=92) |
| CP04 Elastic Security with Kibana Cases and supported Elasticsearch/Kibana audit deployments | Elasticsearch ILM applies per policy with rollover and deletion. Elasticsearch Serverless uses a separate data stream lifecycle option. | Elasticsearch and Kibana audit logging can be configured independently on eligible subscription levels. Orchestrated deployments require forwarding for user access. | Cases export as NDJSON with user actions, text comments and specified saved objects. The documented use is transfer between spaces or upgrading. | [MS43 retention](https://www.elastic.co/docs/manage-data/lifecycle/index-lifecycle-management) · [MS44 audit](https://www.elastic.co/docs/deploy-manage/monitor/stack-audit-logging/enabling-audit-logs) · [MS45 export](https://www.elastic.co/docs/explore-analyze/cases/manage-cases#export-and-import-cases) |

IBM's versioned 7.5 retention and export topics were inspected through indexed publisher text because direct retrieval did not open. IBM's audit support note was inspected directly and identifies applicable versions, including 7.5. The source register records both access paths. [Source register](MARKET_SOURCE_REGISTER.json)

## Open monitoring resource and distribution boundaries

| Comparator | Documented mode and sizing | Distribution scope and strategic implication | Evidence |
| --- | --- | --- | --- |
| CP05 Wazuh | Current Quickstart places server, indexer and dashboard on one host. For 90 days of indexed alerts, the recommended bands are 1–25 agents at 4 vCPU, 8 GiB RAM and 50 GB, 26–50 agents at 8 vCPU, 8 GiB and 100 GB, and 51–100 agents at 8 vCPU, 8 GiB and 200 GB. | Quickstart identifies GPLv2 and Apache-2.0 components. The Wazuh core repository license is reviewed alongside Apache-2.0 indexer and dashboard repositories. FIM observes file changes and hash values for configured paths. Observability of omitted sequence evidence requires a separate source contract. | [MS46 Quickstart](https://documentation.wazuh.com/current/quickstart.html#hardware) · [MS30 Wazuh repository](https://github.com/wazuh/wazuh) · [MS48 indexer](https://github.com/wazuh/wazuh-indexer) · [MS49 dashboard](https://github.com/wazuh/wazuh-dashboard) · [MS05 FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html) |
| CP06 Security Onion 2.4 | Standalone, with manager and sensor together, lists a minimum of 4 CPU cores, 24 GB RAM, 200 GB storage and two NICs. Eval and Import have different roles and sizing. | The bundle documentation identifies ELv2 for Elastic and Security Onion components. Some other software has its own terms. Traffic and storage demands require independent measurement for a pilot. | [MS47 hardware](https://docs.securityonion.net/en/2.4/hardware.html#standalone-deployments) · [MS31 distribution license](https://docs.securityonion.net/en/2.4/license.html) · [MS65 ELv2](https://www.elastic.co/licensing/elastic-license) |

The recommendations are for different workloads, scopes and retention objects. A numerical performance or cost ranking cannot be derived from the two sizing tables. Exact redistribution and hosted-service review follow the actual package and intended customer access. [Licensing risks](COMMERCIAL_RISK_REGISTER.md)

## Forensic handoff and proof boundaries

- **CP08 Autopsy 4.19.1.** The documented local integrity module verifies a reference supplied by the examiner or embedded in an E01 image and displays the compared digests. The configured file exporter supplies selected files and a per-source output list. These support a disk-image check and review of artifacts. The workflow still needs a trusted reference, identity and custody evidence to verify an incident package. [MS52 data source integrity](https://sleuthkit.org/autopsy/docs/user-docs/4.19.1/data_source_integrity_page.html) · [MS53 file export](https://sleuthkit.org/autopsy/docs/user-docs/4.19.1/file_export_page.html)
- **CP10 Axon Evidence cloud.** Axon documents original-format retention, a stored digest accessible to authorized audit readers, ZIP/ISO bulk download with optional audit trails, and downloadable PDF activity logs with evidence identifiers. The September 2026 DEMS notes document evidence and parent checksums in the audit header. It is reasonable to test byte comparison given matching originals and trusted reference digests. The available material leaves a verified external recipient procedure and authenticated historical issuer/custody binding unresolved. CP10-F28 remains NOT_VERIFIED for the toolkit feature. [MS50 audit trail](https://www.axon.com/help/axon-evidence/software/axon-evidence/audit-trail/audit-trail.htm) · [MS51 bulk actions](https://www.axon.com/help/axon-evidence/software/axon-evidence/evidence/manage-evidence/bulk-actions.htm) · [MS68 release note](https://www.axon.com/help/release-notes/dems/2026/09-2026.htm) · [MS69 original and digest handling](https://www.axon.com/legal/cloud-services-privacy-policy)
- **CP15–CP18 proof substrates.** Cosign verifies a signed blob and transparency inclusion given expected identity and issuer. immudb provides transaction and read verification in the database trust context. OpenTimestamps can check a completed timestamp with Bitcoin Core and can submit several files together. Trillian signs append-only log checkpoints and provides inclusion and consistency paths. Their proof objects are documented. Recipient authorization, case custody, exact incident version and deadline-sensitive batching in the proposed workflow require separate evidence. [MS55 Cosign](https://docs.sigstore.dev/quickstart/quickstart-cosign/) · [MS56 immudb](https://immudb.io/docs/develop/reading/) · [MS66 OpenTimestamps](https://github.com/opentimestamps/opentimestamps-client) · [MS18 Trillian](https://github.com/google/trillian)

## CTI, observable omissions and AI

- **F20/F21.** MISP's published format uses Orgc for the originating organization. Its exchange manifest describes optional integrity fields within that protocol. OpenCTI has attributed authors, source reliability and configurable information confidence. This supplies strong existing overlap for CTI attribution and quality assessment. Authenticated original incident and custody claims require separate proofs. [MS54 MISP core format](https://www.misp-standard.org/rfc/misp-standard-core.html) · [MS28 OpenCTI reliability](https://docs.opencti.io/latest/usage/reliability-confidence/)
- **F16/F17.** Sentinel documented connector health signals address layer-specific availability for supported connectors. Wazuh FIM provides monitored file changes. Validating an absent expected record requires defined event expectations, scope and a loss/late/duplicate oracle. No F17 implementation or general detection limitation is inferred. [MS59 Sentinel connector health](https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health) · [MS05 Wazuh FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)

| Assistant and scope | Published entitlement and control evidence | Verified overlap and unresolved comparison | Evidence |
| --- | --- | --- | --- |
| CP19 Security Copilot | Eligible Microsoft 365 E5/E7 tenants have a documented inclusion path and shared SCUs. Other tenants can use the existing capacity model. Product roles and configured identities apply to access and plugins. The application card documents human oversight and safeguards. | Customer context and recommendations support F25 in part. Specialist agent availability and permissions remain tenant-specific. Independent provenance of each AI claim remains unverified. | [MS60 inclusion](https://learn.microsoft.com/en-us/copilot/security/security-copilot-inclusion) · [MS61 application card](https://learn.microsoft.com/en-us/copilot/security/security-copilot-application-card) · [MS37 data privacy](https://learn.microsoft.com/en-us/copilot/security/privacy-data-security) |
| CP20 Charlotte AI on Falcon | The publisher distinguishes the module access SKU and selected feature and SOAR paths. It documents monthly credits and role/feature controls. The data sheet describes bounded automation, configurable sources and role-based access. | Detection-context triage explanations and inspectable decision detail support F25 in part. Seat or instance terms, cap and rollout need account confirmation. The FAQ mixes historical and current credit-cap language, so no hard cap or price is asserted. | [MS62 licensing FAQ](https://www.crowdstrike.com/en-us/legal/crowdstrike-licensing/) · [MS63 product data sheet](https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/documents/pdfs/data-sheets/crowdstrike-charlotte-ai-datasheet.pdf#page=5) |
| CP21 Gemini in Google SecOps Chat | The package table includes Gemini in Enterprise and Enterprise+ and excludes it from Standard. SecOps Chat documents instance-specific Agentic Chat availability, RBAC/IAM and read-only foundations for the documented tools. | Links and citations to documentation, supported search grounding and authorized incident context support F25 in part. Package inclusion leaves individual instance rollout, complete guardrail behavior and cryptographic binding unverified. | [MS64 package table](https://docs.cloud.google.com/chronicle/docs/secops/secops-packages) · [MS21 SecOps Chat](https://docs.cloud.google.com/chronicle/docs/secops/gemini-docs) |

F26 explicit uncertainty about an evidence claim is still unverified for the three assistant comparators. Terms about model error, a triage rationale and a citation can guide users while leaving structured unknown, conflict or proof outcomes as separate questions. Tenant-specific spend and behavior require customer and usage evidence.

## Coverage and changed cells

| External classification | Full before | Full after | Priority before | Priority after |
| --- | ---: | ---: | ---: | ---: |
| Assessed cells | 720 | 720 | 306 | 306 |
| Document-supported total | 58 | 65 | 18 | 25 |
| VERIFIED_SUPPORTED | 30 | 31 | 6 | 7 |
| VERIFIED_PARTIAL | 28 | 34 | 12 | 18 |
| VERIFIED_UNSUPPORTED | 0 | 0 | 0 | 0 |
| NOT_DOCUMENTED | 34 | 34 | 26 | 26 |
| NOT_VERIFIED | 628 | 621 | 262 | 255 |
| NOT_APPLICABLE | 0 | 0 | 0 | 0 |

All 750 rows include 30 unchanged VERITRACE design assessments, 6 PLANNED and 24 SPECIFIED. Document-supported is the sum of the two supported statuses. Overall documentary support moved from 8.06% to 9.03%. Priority support moved from 5.88% to 8.17%. These percentages describe coverage in the frozen research scope. Each changed cell stays within that scope. Eight status changes account for seven new supported cells and one partial-to-supported upgrade. Thirteen cells received precision updates with their previous classification. The evidence register records sections and operational limitations for all 21 changes.

| Cell | P06.00 | P06.01 | Source IDs |
| --- | --- | --- | --- |
| CP02-F16 | NOT_VERIFIED | VERIFIED_PARTIAL | MS36, MS59 |
| CP08-F28 | NOT_VERIFIED | VERIFIED_PARTIAL | MS52 |
| CP08-F30 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS08, MS53 |
| CP10-F06 | VERIFIED_PARTIAL | VERIFIED_SUPPORTED | MS51, MS69 |
| CP10-F14 | NOT_VERIFIED | VERIFIED_PARTIAL | MS50, MS51, MS68 |
| CP10-F15 | VERIFIED_SUPPORTED | VERIFIED_SUPPORTED | MS10, MS50, MS51 |
| CP10-F30 | NOT_VERIFIED | VERIFIED_PARTIAL | MS50, MS51, MS68 |
| CP12-F20 | NOT_VERIFIED | VERIFIED_PARTIAL | MS12, MS54 |
| CP13-F20 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS13, MS28 |
| CP13-F21 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS28 |
| CP15-F08 | VERIFIED_SUPPORTED | VERIFIED_SUPPORTED | MS15, MS55 |
| CP15-F10 | VERIFIED_SUPPORTED | VERIFIED_SUPPORTED | MS26, MS55 |
| CP15-F28 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS15, MS55 |
| CP16-F13 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS16, MS56 |
| CP16-F28 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS16, MS56 |
| CP17-F12 | VERIFIED_SUPPORTED | VERIFIED_SUPPORTED | MS17, MS66 |
| CP17-F28 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS17, MS66 |
| CP18-F08 | NOT_VERIFIED | VERIFIED_PARTIAL | MS18 |
| CP19-F25 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS19, MS61 |
| CP20-F25 | NOT_VERIFIED | VERIFIED_PARTIAL | MS20, MS63 |
| CP21-F25 | VERIFIED_PARTIAL | VERIFIED_PARTIAL | MS21, MS64 |

Competition-facing claims should use the scoped similarities and differences above, or explicitly label the proposed contribution as a hypothesis. No direct comparator deploy, proof execution, price test or finding of worldwide novelty was established. [Evidence register](FEATURE_EVIDENCE_REGISTER.json) · [Six mechanisms](INNOVATION_DIFFERENTIATION.md) · [Gate decisions](../governance/P06.01_MARKET_EVIDENCE_RECONCILIATION.md)
