from veritrace_b02.entities import GazetteerNER, RuleNER


def spans(ms):
    return [(m.type, m.surface, [c["id"] for c in m.kb_candidates], m.method) for m in ms]


def test_dictionary_longest_match_and_aliases(synth_gazetteer):
    t = "Paper Heron (aka HERON-9) deployed QuillLoader and netscan9 during Operation Sandglass."
    got = spans(synth_gazetteer.find(t))
    assert got == [("THREAT_ACTOR", "Paper Heron", ["G9001"], "DICTIONARY"),
                   ("THREAT_ACTOR", "HERON-9", ["G9001"], "DICTIONARY"),
                   ("MALWARE", "QuillLoader", ["S9001"], "DICTIONARY"),
                   ("TOOL", "netscan9", ["S9002"], "DICTIONARY"),
                   ("CAMPAIGN", "Operation Sandglass", ["C9001"], "DICTIONARY")]
    for m in synth_gazetteer.find(t):
        assert t[m.start:m.end] == m.surface


def test_common_word_alias_requires_exact_case_and_is_flagged(synth_gazetteer):
    assert synth_gazetteer.find("we met at noon") == []
    ms = synth_gazetteer.find("lowercase paper heron here")
    assert ms and "CASE_INSENSITIVE_MATCH" in ms[0].reasons and ms[0].confidence < 0.9


def test_ambiguous_alias_keeps_all_candidates(synth_gazetteer):
    m = synth_gazetteer.find("Twinpeak was seen")[0]
    assert m.type == "UNTYPED_NAMED_ENTITY" and sorted(c["id"] for c in m.kb_candidates) == ["S9004", "S9005"]
    assert "MULTIPLE_KB_CANDIDATES" in m.reasons


def test_inactive_object_flagged_and_single_word_technique_skipped(synth_gazetteer):
    m = synth_gazetteer.find("Oldbug returned")[0]
    assert "KB_OBJECT_NOT_ACTIVE" in m.reasons
    assert synth_gazetteer.find("PowerShell was used") == []  # single-token technique names are not matched
    ms = synth_gazetteer.find("via Command and Scripting Interpreter")
    assert [c["id"] for c in ms[0].kb_candidates] == ["T1059"]


def test_exclusion_simulates_unseen_entities():
    from tests.conftest import SYNTH_ENTRIES
    g = GazetteerNER(SYNTH_ENTRIES, exclude_ids={"S9001"})
    assert g.find("Quillbot ran") == []


def test_rules_unfamiliar_names_are_heuristic():
    t = ("The threat actor Velvet Kestrel deployed the Nightjar backdoor and a stealer called Mothwing. "
         "APT77 and UNC4421 were seen. The new ransomware was found.")
    got = [(m.type, m.surface) for m in RuleNER().find(t)]
    assert ("THREAT_ACTOR", "Velvet Kestrel") in got and ("MALWARE", "Nightjar") in got
    assert ("MALWARE", "Mothwing") in got and ("THREAT_ACTOR", "APT77") in got and ("THREAT_ACTOR", "UNC4421") in got
    assert not any(s in ("The", "new", "The new") for _, s in got)
    assert all(m.method == "RULE" and "HEURISTIC_PATTERN" in m.reasons for m in RuleNER().find(t))
