from veritrace_b02.relations import extract_relations


def mk(text, items):
    out = []
    for surf, typ in items:
        s = text.index(surf)
        out.append({"type": typ, "start": s, "end": s + len(surf)})
    return sorted(out, key=lambda m: m["start"])


def rels(text, items):
    ms = mk(text, items)
    return [(text[ms[r.subject]["start"]:ms[r.subject]["end"]], r.predicate,
             text[ms[r.object]["start"]:ms[r.object]["end"]], r.basis) for r in extract_relations(text, (0, len(text)), ms)]


def test_active_with_coordination():
    t = "Paper Heron used Quillbot, netscan9 and Mothwing in 2024."
    got = rels(t, [("Paper Heron", "THREAT_ACTOR"), ("Quillbot", "MALWARE"), ("netscan9", "TOOL"), ("Mothwing", "MALWARE")])
    assert got == [("Paper Heron", "uses", "Quillbot", "EXPLICIT_PREDICATE"), ("Paper Heron", "uses", "netscan9", "EXPLICIT_PREDICATE"),
                   ("Paper Heron", "uses", "Mothwing", "EXPLICIT_PREDICATE")]


def test_passive_direction():
    t = "Quillbot was deployed by Paper Heron."
    assert rels(t, [("Quillbot", "MALWARE"), ("Paper Heron", "THREAT_ACTOR")]) == [
        ("Paper Heron", "uses", "Quillbot", "EXPLICIT_PREDICATE")]


def test_cooccurrence_only_yields_nothing():
    t = "Paper Heron and Quillbot were both mentioned in the same report."
    assert rels(t, [("Paper Heron", "THREAT_ACTOR"), ("Quillbot", "MALWARE")]) == []


def test_type_signature_enforced():
    t = "203.0.113.5 used Quillbot."
    assert rels(t, [("203.0.113.5", "IPV4"), ("Quillbot", "MALWARE")]) == []


def test_comms_exploits_and_association():
    t = "Quillbot connects to 203.0.113.5 and exploits CVE-2021-44228."
    assert rels(t, [("Quillbot", "MALWARE"), ("203.0.113.5", "IPV4"), ("CVE-2021-44228", "CVE")]) == [
        ("Quillbot", "exploits", "CVE-2021-44228", "EXPLICIT_PREDICATE"),
        ("Quillbot", "communicates-with", "203.0.113.5", "EXPLICIT_PREDICATE")]
    t2 = "Quillbot is linked to Paper Heron."
    assert rels(t2, [("Quillbot", "MALWARE"), ("Paper Heron", "THREAT_ACTOR")]) == [
        ("Quillbot", "related-to", "Paper Heron", "ASSOCIATION_PHRASE")]


def test_clause_break_blocks_relation():
    t = "Paper Heron was active; analysts used Quillbot samples."
    assert rels(t, [("Paper Heron", "THREAT_ACTOR"), ("Quillbot", "MALWARE")]) == []


def test_during_campaign_frame():
    t = "During Operation Sandglass, threat actors used netscan9 for discovery."
    assert rels(t, [("Operation Sandglass", "CAMPAIGN"), ("netscan9", "TOOL")]) == [
        ("Operation Sandglass", "uses", "netscan9", "EXPLICIT_PREDICATE")]


def test_cue_inside_entity_name_ignored():
    t = "Usedcar Loader drops nothing."
    assert rels(t, [("Usedcar Loader", "MALWARE")]) == []


def test_passive_during_campaign_and_frames():
    t = "Quillbot was used for persistence during Operation Sandglass."
    assert rels(t, [("Quillbot", "MALWARE"), ("Operation Sandglass", "CAMPAIGN")]) == [
        ("Operation Sandglass", "uses", "Quillbot", "EXPLICIT_PREDICATE")]
    t2 = "During Operation Sandglass, Quillbot was used to collect data."
    assert rels(t2, [("Operation Sandglass", "CAMPAIGN"), ("Quillbot", "MALWARE")]) == [
        ("Operation Sandglass", "uses", "Quillbot", "EXPLICIT_PREDICATE")]
    t3 = "For Operation Sandglass, Paper Heron used Quillbot as a backdoor."
    got = rels(t3, [("Operation Sandglass", "CAMPAIGN"), ("Paper Heron", "THREAT_ACTOR"), ("Quillbot", "MALWARE")])
    assert ("Paper Heron", "uses", "Quillbot", "EXPLICIT_PREDICATE") in got
    assert ("Operation Sandglass", "uses", "Quillbot", "EXPLICIT_PREDICATE") in got
    t4 = "Quillbot was used by Paper Heron."  # passive with agent: not the during-rule
    assert rels(t4, [("Quillbot", "MALWARE"), ("Paper Heron", "THREAT_ACTOR")]) == [
        ("Paper Heron", "uses", "Quillbot", "EXPLICIT_PREDICATE")]


def test_base_form_verbs_after_negation_and_modals():
    # regression: found by SYNTHETIC-DEV run 1
    for t, st in (("Quillbot does not communicate with 203.0.113.5.", None), ("Quillbot may communicate with 203.0.113.5.", None),
                  ("Quillbot is suspected to contact 203.0.113.5.", None)):
        assert rels(t, [("Quillbot", "MALWARE"), ("203.0.113.5", "IPV4")]) == [
            ("Quillbot", "communicates-with", "203.0.113.5", "EXPLICIT_PREDICATE")]


def test_clause_break_on_object_side_blocks_relation():
    # added after mutation survivor M15
    t = "Paper Heron used several tools; Quillbot was found later by analysts."
    assert rels(t, [("Paper Heron", "THREAT_ACTOR"), ("Quillbot", "MALWARE")]) == []
