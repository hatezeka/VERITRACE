"""Provisional adapters from M19 output to M20 input (B03-PD-06; designed in Package B, first implemented in F02).

``b02_to_b03_assertions`` turns NLP relation findings of one evidence version into B03 ``assertions[]``
records (subject, attribute, value, start, end) used by B03 only for deterministic conflict surfacing.
Semantics preserved:
  * only relations whose effective assertion is AFFIRMED and not HYPOTHETICAL are converted; negated and
    hypothetical relations are reported as skipped (a negated claim is not a conflicting value);
  * the value is the exact object surface and its span (B03 requires ``text[start:end] == value``);
  * the attribute names the predicate and keeps the B02 lifecycle visible
    (``<predicate>|PROPOSED_INFERENCE_UNADJUDICATED``) so the assertion is never read as verified;
  * the subject is the normalised subject value.
"""

from __future__ import annotations

from typing import Mapping

ADAPTER_VERSION = "f02-b02-to-b03-assertions/0.1.0"


def b02_to_b03_assertions(nlp_result: Mapping, text: str) -> tuple[list[dict], list[dict]]:
    mentions = {}
    for f in nlp_result["findings"]:
        if f.get("entityType") and f["findingClass"] == "TEXTUAL_ASSERTION":
            mentions[f["findingId"].split(":", 1)[1]] = f
    out, skipped = [], []
    for f in nlp_result["findings"]:
        if "predicate" not in f:
            continue
        a = f["assertion"]
        if f["findingClass"] != "MODEL_INTERPRETATION" or a.get("polarity") != "AFFIRMED" or \
                a.get("certainty") == "HYPOTHETICAL":
            skipped.append({"findingId": f["findingId"], "reason": "NOT_AFFIRMED_OR_WITHHELD"})
            continue
        subj, obj = mentions.get(f["subjectMentionId"]), mentions.get(f["objectMentionId"])
        if subj is None or obj is None:
            skipped.append({"findingId": f["findingId"], "reason": "PARTICIPANT_NOT_AVAILABLE"})
            continue
        sp = obj["supports"][0]
        value = text[sp["start"]:sp["end"]]
        if value != obj["surface"]:
            skipped.append({"findingId": f["findingId"], "reason": "OBJECT_SPAN_MISMATCH"})
            continue
        out.append({"subject": str(subj.get("normalizedValue") or subj["surface"])[:128],
                    "attribute": f"{f['predicate']}|PROPOSED_INFERENCE_UNADJUDICATED"[:64],
                    "value": value, "start": sp["start"], "end": sp["end"]})
    return out, skipped
