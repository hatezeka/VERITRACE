import sys, json, xml.etree.ElementTree as ET
r = ET.parse(sys.argv[1]).getroot()
cases = {tc.get('name'): not any(ch.tag in ('failure', 'error', 'skipped') for ch in tc) for tc in r.iter('testcase')}
P = lambda pre: [n for n in cases if n.startswith(pre)]
neg = {
 'N01': ['test_contradictory_or_failed_evidence_is_invalid[receipt_reverted-TRANSACTION_REVERTED]', 'test_verifier_rejects_reverted_receipt_even_if_gateway_were_fooled'],
 'N02': ['test_unavailable_or_contradictory_chain_evidence_never_times_out_into_success[receipt_missing-RECEIPT_UNAVAILABLE]'],
 'N03': ['test_contradictory_or_failed_evidence_is_invalid[receipt_wrong_tx-WRONG_TRANSACTION]'],
 'N04': ['test_contradictory_or_failed_evidence_is_invalid[receipt_wrong_contract-WRONG_TRANSACTION]'],
 'N05': ['test_unavailable_or_contradictory_chain_evidence_never_times_out_into_success[receipt_block_mismatch-REORGANIZED_OR_CONTRADICTORY]'],
 'N06': ['test_contradictory_or_failed_evidence_is_invalid[event_wrong_topic-WRONG_EVENT]'],
 'N07': ['test_missing_commitment_event_is_never_verified[event_wrong_checksum]'],
 'N08': ['test_contradictory_or_failed_evidence_is_invalid[event_wrong_index-WRONG_VERSION]'],
 'N09': ['test_missing_commitment_event_is_never_verified[ack_without_commit]'],
 'N10': ['test_repeated_checksum_is_ambiguous'],
 'N11': ['test_unavailable_or_contradictory_chain_evidence_never_times_out_into_success[noncanonical_block-REORGANIZED_OR_CONTRADICTORY]'],
 'N12': ['test_wrong_chain_id_from_rpc'],
 'N13': P('test_trusted_network_identity[over0') + P('test_verifier_network_identity_and_confirmation[net_over0'),
 'N14': P('test_trusted_network_identity[over3') + P('test_verifier_network_identity_and_confirmation[net_over3') + ['test_assurance_unpinned_genesis_is_missing_not_valid'],
 'N15': P('test_trusted_network_identity[over1') + P('test_verifier_network_identity_and_confirmation[net_over1'),
 'N16': ['test_contradictory_or_failed_evidence_is_invalid[creation_checksum_mismatch-WRONG_TRANSACTION]'] + P('test_trusted_network_identity[over2') + P('test_verifier_network_identity_and_confirmation[net_over2'),
 'N17': ['test_contradictory_or_failed_evidence_is_invalid[wrong_owner-WRONG_TRANSACTION]'],
 'N18': ['test_insufficient_confirmations_then_confirmed'] + P('test_verifier_network_identity_and_confirmation[net_over4'),
 'N19': ['test_lab_confirmation_policy_only_on_lab_chain'] + P('test_verifier_network_identity_and_confirmation[net_over5') + P('test_verifier_network_identity_and_confirmation[net_over6'),
 'N20': ['test_contradictory_or_failed_evidence_is_invalid[receipt_route_missing-REGISTRY_MISMATCH]'],
 'N21': ['test_contradictory_or_failed_evidence_is_invalid[receipt_route_contradiction-REGISTRY_MISMATCH]', 'test_contradictory_or_failed_evidence_is_invalid[wrong_registry_version-REGISTRY_MISMATCH]'],
 'N22': ['test_missing_registry_reference_withholds_success', 'test_verifier_requires_registry_crosscheck'],
 'N23': ['test_verifier_does_not_trust_package_supplied_references'],
}
out = {k: {"tests": v, "all_passed": bool(v) and all(cases.get(n) is True for n in v)} for k, v in neg.items()}
print(json.dumps({"cases": len(out), "all_passed": all(x["all_passed"] for x in out.values()),
                  "unique_tests": len(set(sum(neg.values(), []))), "mapping": out}, indent=1))
