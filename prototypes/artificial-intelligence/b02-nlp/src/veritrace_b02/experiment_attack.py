"""Real-text relation and entity evaluation on ATT&CK Enterprise 20.1 procedure descriptions.

Gold: MITRE-curated ``uses`` relationship (intrusion set/campaign -> malware/tool) whose description links
both endpoints. Settings:
* KNOWN_ENTITY — gazetteer contains every ATT&CK entity (closed-world; measures relation extraction given a
  matching dictionary; NOT an NER generalization estimate because gold names are in the dictionary);
* HELD_OUT_SOFTWARE — gazetteer excludes every software object that is a gold target in the evaluated
  partition (names must be found by rules, the statistical model or propagation).
Partition: group-level by source entity (DEV for rule development, TEST sealed).

Usage: python -m veritrace_b02.experiment_attack {dev,freeze,test} [--reproduction]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

from .corpora import build_attack_relation_corpus
from .entities import GazetteerNER
from .perceptron import Perceptron
from .pipeline import NLPPipeline, PipelineConfig
from .sealing import freeze, open_sealed

SEED = 20261206
SW = {"MALWARE", "TOOL"}


def _pipe(data_dir, setting, items, model, model_sha):
    exclude = {it["goldRelation"][2] for it in items} if setting == "HELD_OUT_SOFTWARE" else set()
    gz = GazetteerNER.from_file(data_dir / "derived" / "attack_gazetteer.json", exclude_ids=exclude)
    return NLPPipeline(PipelineConfig(use_statistical=model is not None), gz, model, model_sha), len(exclude)


def evaluate(items, pipe) -> dict:
    per_item = []
    ner = defaultdict(Counter)
    status = Counter()
    for it in items:
        r = pipe.process(it["text"], it["itemId"])
        sid, _, tid = it["goldRelation"]
        gspan = {(s["start"], s["end"]): s for s in it["goldSpans"]}
        src_spans = {k for k, s in gspan.items() if s["id"] == sid}
        tgt_spans = {k for k, s in gspan.items() if s["id"] == tid}
        mentions = {m["mentionId"]: m for m in r["mentions"]}
        for k, s in gspan.items():
            gt = "SOFTWARE" if s["type"] in SW else s["type"]
            hit = [m for m in r["mentions"] if (m["start"], m["end"]) == k]
            ner[gt]["gold"] += 1
            ner[gt]["exactSpan"] += bool(hit)
            ner[gt]["exactSpanAndType"] += any(("SOFTWARE" if m["type"] in SW else m["type"]) == gt for m in hit)
            ner[gt]["kbIdCorrect"] += any(m.get("normalizedValue") == s["id"] for m in hit)
        tp = direction_err = uses_between_gold = 0
        preds = []
        for rel in r["relations"]:
            s, o = mentions[rel["subjectMentionId"]], mentions[rel["objectMentionId"]]
            sk, ok = (s["start"], s["end"]), (o["start"], o["end"])
            preds.append(rel["predicate"])
            if rel["predicate"] == "uses" and sk in gspan and ok in gspan:
                uses_between_gold += 1
                if sk in src_spans and ok in tgt_spans:
                    tp += 1
                    status[rel["assertion"]["status"]] += 1
                elif sk in tgt_spans and ok in src_spans:
                    direction_err += 1
        found = tp > 0
        per_item.append({"itemId": it["itemId"], "source": sid, "found": found, "tp": min(tp, 1),
                         "predicted": len(preds), "predicates": preds, "directionErrors": direction_err,
                         "usesBetweenGold": uses_between_gold,
                         "relatedToBetweenGold": sum(1 for rel in r["relations"] if rel["predicate"] == "related-to"),
                         "status": r["status"]})
    return {"items": per_item, "ner": {k: dict(v) for k, v in ner.items()}, "tpAssertionStatus": dict(status)}


def summarize(ev: dict, reps: int = 1000) -> dict:
    items = ev["items"]

    def stats(sample):
        n = len(sample)
        tp = sum(i["tp"] for i in sample)
        pred = sum(i["predicted"] for i in sample)
        ub = sum(i["usesBetweenGold"] for i in sample)
        rec = tp / n if n else 0.0
        p_strict = tp / pred if pred else 0.0
        p_gold = tp / ub if ub else 0.0
        f = 2 * p_strict * rec / (p_strict + rec) if p_strict + rec else 0.0
        return {"recall": rec, "precisionStrictLowerBound": p_strict, "precisionAmongGoldEndpointUses": p_gold,
                "f1StrictLowerBound": f}
    point = stats(items)
    groups = defaultdict(list)
    for i in items:
        groups[i["source"]].append(i)
    keys = sorted(groups)
    rng = random.Random(SEED)
    boots = defaultdict(list)
    for _ in range(reps):
        sample = [x for _ in keys for x in groups[keys[rng.randrange(len(keys))]]]
        for k, v in stats(sample).items():
            boots[k].append(v)
    ci = {k: [sorted(v)[int(0.025 * reps)], sorted(v)[int(0.975 * reps) - 1]] for k, v in boots.items()}
    ner = {t: {**v, "recallExactSpan": v["exactSpan"] / v["gold"], "recallExactSpanAndType": v["exactSpanAndType"] / v["gold"],
               "kbIdAccuracy": v["kbIdCorrect"] / v["gold"]} for t, v in ev["ner"].items()}
    return {"n": len(items), "sourceGroups": len(keys), **point,
            "ci95ClusterBootstrapBySourceEntity": ci,
            "directionErrors": sum(i["directionErrors"] for i in items),
            "itemsWithAnyRelatedTo": sum(1 for i in items if i["relatedToBetweenGold"]),
            "itemsWithNoPrediction": sum(1 for i in items if i["predicted"] == 0),
            "predicateCounts": dict(Counter(p for i in items for p in i["predicates"])),
            "tpAssertionStatus": ev["tpAssertionStatus"], "nerRecallOnGoldLinks": ner}


def _load_model(runs: Path, artifacts: Path):
    man = runs / "cyner" / "model_manifest.json"
    if not man.exists():
        return None, None
    sha = json.loads(man.read_text())["sha256"]
    return Perceptron.load(artifacts / "perceptron_ner.json", sha), sha


def run(data_dir: Path, runs: Path, artifacts: Path, phase: str, reproduction: bool) -> dict:
    out = runs / "attack"
    out.mkdir(parents=True, exist_ok=True)
    items, meta = build_attack_relation_corpus(data_dir)
    model, msha = _load_model(runs, artifacts)
    if phase == "freeze":
        payload = {"settings": ["KNOWN_ENTITY", "HELD_OUT_SOFTWARE"], "modelSha256": msha,
                   "corpus": meta, "scoring": "span-exact endpoints, uses predicate, direction-sensitive; "
                   "cluster bootstrap by source entity 1000 reps seed 20261206",
                   "testItemIdsSha256": hashlib.sha256("\n".join(i["itemId"] for i in items if i["split"] == "TEST").encode()).hexdigest()}
        return freeze(out, "ATTACK_TEST", payload)
    if phase == "test":
        rec = open_sealed(out, "ATTACK_TEST", reproduction)
        if rec["payload"]["modelSha256"] != msha:
            raise RuntimeError("model differs from frozen model")
    part = [i for i in items if i["split"] == ("DEV" if phase == "dev" else "TEST")]
    res = {"phase": phase, "corpus": meta, "modelSha256": msha, "settings": {}}
    for setting in ("KNOWN_ENTITY", "HELD_OUT_SOFTWARE"):
        pipe, nx = _pipe(data_dir, setting, part, model, msha)
        ev = evaluate(part, pipe)
        res["settings"][setting] = {"excludedSoftwareIds": nx, **summarize(ev)}
        (out / f"{phase}_{setting}_items.json").write_text(json.dumps(ev["items"], indent=0))
    name = f"{phase}_results{'_reproduction' if reproduction else ''}.json"
    (out / name).write_text(json.dumps(res, indent=1, sort_keys=True))
    return res


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["dev", "freeze", "test"])
    ap.add_argument("--data-dir", type=Path, default=Path("data"))
    ap.add_argument("--runs", type=Path, default=Path("runs"))
    ap.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    ap.add_argument("--reproduction", action="store_true")
    a = ap.parse_args(argv)
    res = run(a.data_dir, a.runs, a.artifacts, a.phase, a.reproduction)
    if "settings" in res:
        for k, v in res["settings"].items():
            print(k, json.dumps({x: v[x] for x in ("n", "recall", "precisionStrictLowerBound",
                                                   "precisionAmongGoldEndpointUses", "directionErrors")}))
            print("  NER", json.dumps({t: round(x["recallExactSpanAndType"], 3) for t, x in v["nerRecallOnGoldLinks"].items()}))
    else:
        print(json.dumps(res, indent=1)[:800])
    return 0


if __name__ == "__main__":
    sys.exit(main())
