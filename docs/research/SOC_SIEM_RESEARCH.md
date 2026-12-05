# SOC/SIEM detection and evidence

Syslog fields [O04], Sigma rule structure [O03], ATT&CK taxonomy [O02] and NIST incident response [O01] serve different purposes: normalize inputs, express detections, contextualize behaviors and support response. Preserve raw payload, parse issue, original/source/receipt time, tenant, stream, source identity, actor, asset, action, result, observed sequence and rule revision. Unknown fields stay null with state. Correlate by stable entity IDs and time intervals to reduce accidental joins across tenants and time zones [O05].

| Detection family | Categories and proposed baseline |
|---|---|
| Event signature | Authentication failures, privilege and configuration changes. Exact mapped fields with rules and missing-field state. |
| Behavior | Unusual access and abnormal event volume. Per source/season cohort robust rates and thresholds predeclared from training. |
| Evidence trust | Hash mismatch, invalid signature, sequence gaps/conflicts and missing heartbeats. Check using proof outcome and stream contracts. |
| Context | Indicator matches and cross-source inconsistencies. Require validity interval, matched evidence, source confidence and provenance. |

Measure alert volume, false positives per source-hour, recall, p95 detection latency and analyst escalation. Evaluate rules before hybrid statistical/ML combination with labeled incidents and negative windows. Deduplicate alert instances while retaining distinct evidence. Separate unavailable telemetry from negatives. VERITRACE adds trust evidence and provenance to SOC workflows. Its evaluation does not establish comprehensive enterprise SIEM coverage.