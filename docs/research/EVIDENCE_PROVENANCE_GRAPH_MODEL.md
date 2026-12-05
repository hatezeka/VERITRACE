# Typed temporal provenance graph

Use G=(V,E) with immutable tenant-qualified IDs. Nodes include evidence revisions, sources, assets, users/agents, security events, incidents, custody actions, verification results and external commitments. Edge tuple (source, type, target, event time interval, receipt time, evidence ID, asserting actor, confidence basis) is typed and versioned. PROV-DM entities, activities and agents inform typing [F03].

| Edge | Direction | Policy |
|---|---|---|
| derived_from | derived revision → earlier input revision | DAG invariant; reject a new path back to source |
| custody_successor | new custody action → prior action | No cycle, preserve disputed parallel claims |
| generated_by / performed_by | evidence → activity / activity → actor | Typed joins; check interval consistency when known |
| reports / correlates_with | assertion or event → related node | May cycle; traversals use visited IDs and limits |
| verified_by / anchored_to | evidence version → result or commitment | Match immutable version and verification policy |

PostgreSQL adjacency tables scoped by tenant, composite foreign keys and indexed (tenant, source, type) and reverse keys preserve baseline. Check edge constraints atomically and prevent concurrent cycles for DAG types. Recursive CTE reachability in a bounded reachable subgraph has graph work O(V_r+E_r) with additional database index and dedup costs. Limit path length/fan-out separately and label truncated results. Missing edges can mean unobserved data. Incompatible timelines or attribution create a conflict record, preserving both provenance paths. Test recovery of hand-labeled paths and concurrent cycle prevention against a simple event ledger. Never infer a precise total timeline from overlapping clock intervals [O05].