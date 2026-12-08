"""CyNER NER experiment: train, select, calibrate, freeze, then open the sealed test once.

Usage:
  python -m veritrace_b02.experiment_cyner develop --data-dir data --runs runs
  python -m veritrace_b02.experiment_cyner test    --data-dir data --runs runs [--reproduction]

Development uses only train (fitting) and valid (model selection and calibration). The upstream test split
is scored only after the freeze record exists. All results are written incrementally under runs/cyner/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import resource
import sys
import time
from collections import Counter
from pathlib import Path

from .corpora import Sentence, load_cyner
from .entities import GazetteerNER, RuleNER
from .indicators import extract_indicators
from .metrics import aggregate, bootstrap, expected_calibration_error, match_counts
from .perceptron import Perceptron, bio_to_spans, token_features
from .pipeline import NLPPipeline, PipelineConfig
from .sealing import freeze, open_sealed

LABELS = ["Indicator", "Malware", "Organization", "System", "Vulnerability"]
TAGS = ["O"] + [f"{p}-{l}" for l in LABELS for p in "BI"]
GRID = [{"epochs": e, "gazetteerFeature": g} for g in (False, True) for e in (4, 8, 12)]
SEED = 20261206
DICT_MAP = {"MALWARE": "Malware", "TOOL": "Malware"}
IND_MAP = {**{t: "Indicator" for t in ("IPV4", "IPV6", "DOMAIN", "URL", "EMAIL", "MD5", "SHA1", "SHA256", "SHA512")},
           "CVE": "Vulnerability"}
PIPE_MAP = {"MALWARE": "Malware", "TOOL": "Malware", "SOFTWARE_SYSTEM": "System", "ORGANIZATION": "Organization",
            "INDICATOR_UNTYPED": "Indicator", "VULNERABILITY_NAME": "Vulnerability", **IND_MAP}


def gaz_tags(gz: GazetteerNER | None, s: Sentence) -> list[str] | None:
    if gz is None:
        return None
    tags = [""] * len(s.tokens)
    for m in gz.find(s.text):
        first = True
        for k, (a, b) in enumerate(s.offsets):
            if a >= m.start and b <= m.end:
                tags[k] = ("B-" if first else "I-") + m.type
                first = False
    return tags


def featurize(sents, gz):
    return [([token_features(s.tokens, i, gaz_tags(gz, s)) for i in range(len(s.tokens))], s.tags) for s in sents]


def stat_predict(model: Perceptron, sents, gz):
    out = []
    for s in sents:
        g = gaz_tags(gz, s) if model.use_gazetteer else None
        feats = [token_features(s.tokens, i, g) for i in range(len(s.tokens))]
        tags, margins = model.viterbi(feats)
        out.append([(s.offsets[a][0], s.offsets[b - 1][1], t, min(margins[a:b])) for a, b, t in bio_to_spans(tags)])
    return out


def score(sents, preds, types, mode="exact"):
    units = [match_counts(s.gold_spans(), [p[:3] for p in ps], mode) for s, ps in zip(sents, preds)]
    res = aggregate(units, types)
    res["bootstrap95"] = bootstrap(units, types)
    res["bootstrap95"]["unit"] = "sentence"
    return res


def restrict_gold(sents, types):
    """Sentences with gold restricted to scored types (for components that cover a label subset)."""
    out = []
    for s in sents:
        t = Sentence(s.sid, s.tokens, [x if x == "O" or x[2:] in types else "O" for x in s.tags], s.text, s.offsets)
        out.append(t)
    return out


def deterministic_systems(sents, gz):
    rules = RuleNER()
    ind, dic, rul, unscored = [], [], [], Counter()
    for s in sents:
        acc, _ = extract_indicators(s.text, attack_index=gz.kb_index() if gz else None)
        ind.append([(i.start, i.end, IND_MAP[i.type]) for i in acc if i.type in IND_MAP])
        unscored.update(i.type for i in acc if i.type not in IND_MAP)
        dm = gz.find(s.text) if gz else []
        dic.append([(m.start, m.end, DICT_MAP[m.type]) for m in dm if m.type in DICT_MAP])
        unscored.update("DICT:" + m.type for m in dm if m.type not in DICT_MAP)
        rm = rules.find(s.text)
        rul.append([(m.start, m.end, "Malware") for m in rm if m.type == "MALWARE"])
        unscored.update("RULE:" + m.type for m in rm if m.type != "MALWARE")
    return {"INDICATOR_RULES": (ind, ["Indicator", "Vulnerability"]), "DICTIONARY_ATTACK": (dic, ["Malware"]),
            "HEURISTIC_RULES": (rul, ["Malware"])}, dict(unscored)


def pipeline_predict(pipe: NLPPipeline, sents):
    out = []
    for s in sents:
        r = pipe.process(s.text, s.sid)
        out.append([(m["start"], m["end"], PIPE_MAP[m["type"]]) for m in r["mentions"] if m["type"] in PIPE_MAP])
    return out


def seen_unseen(train, test, preds):
    seen_keys = {(t, s.text[a:b].lower()) for s in train for a, b, t in s.gold_spans()}
    c = {"SEEN": Counter(), "UNSEEN": Counter()}
    for s, ps in zip(test, preds):
        pset = {p[:3] for p in ps}
        for a, b, t in s.gold_spans():
            k = "SEEN" if (t, s.text[a:b].lower()) in seen_keys else "UNSEEN"
            c[k]["gold"] += 1
            c[k]["found"] += (a, b, t) in pset
    return {k: {"gold": v["gold"], "recall": v["found"] / v["gold"] if v["gold"] else None} for k, v in c.items()}


def calibrate(model, sents, preds, nbins=5):
    pairs = []
    for s, ps in zip(sents, preds):
        g = set(s.gold_spans())
        pairs += [(p[3], p[:3] in g) for p in ps]
    pairs.sort()
    n = len(pairs)
    bins = []
    for i in range(nbins):
        chunk = pairs[i * n // nbins:(i + 1) * n // nbins]
        if not chunk:
            continue
        lo = chunk[0][0] if i else float("-inf")
        bins.append({"lo": lo, "hi": float("inf"), "n": len(chunk), "precision": sum(c for _, c in chunk) / len(chunk)})
    for a, b in zip(bins, bins[1:]):
        a["hi"] = b["lo"]
    for b in bins:  # JSON-safe
        b["lo"] = -1e18 if b["lo"] == float("-inf") else b["lo"]
        b["hi"] = 1e18 if b["hi"] == float("inf") else b["hi"]
    model.calibration = bins
    return bins


def write(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=True, default=str))


def develop(data_dir: Path, runs: Path, artifacts: Path) -> None:
    out = runs / "cyner"
    train, mtr = load_cyner(data_dir, "train")
    valid, mva = load_cyner(data_dir, "valid")
    test_meta = load_cyner(data_dir, "test")[1]  # counts and digest only; no test labels are used here
    tr_text = {s.text for s in train}
    leakage = {"validSentencesDuplicatedInTrain": sum(s.text in tr_text for s in valid),
               "trainInternalDuplicates": len(train) - len(tr_text),
               "documentBoundaries": "NOT_AVAILABLE_IN_UPSTREAM_CONLL; split is upstream sentence-file split",
               "featureFitting": "train only", "modelSelection": "valid only", "calibration": "valid only",
               "gazetteer": "ATT&CK Enterprise 20.1 (external knowledge base, not derived from CyNER labels)"}
    write(out / "data_summary.json", {"train": mtr, "valid": mva, "test": test_meta, "leakage": leakage})
    gz = GazetteerNER.from_file(data_dir / "derived" / "attack_gazetteer.json")
    candidates = []
    for cfg in GRID:
        t0 = time.perf_counter()
        g = gz if cfg["gazetteerFeature"] else None
        model = Perceptron(TAGS, use_gazetteer=cfg["gazetteerFeature"])
        log = []
        model.train(featurize(train, g), cfg["epochs"], seed=SEED, log=log.append)
        fit_s = time.perf_counter() - t0
        res = score(valid, stat_predict(model, valid, g), LABELS)
        rec = {"config": cfg, "trainSeconds": round(fit_s, 2), "trainLog": log,
               "valid": {"microF1": res["micro"]["f1"], "macroF1": res["macroF1"],
                         "perType": {t: v["f1"] for t, v in res["perType"].items()}}}
        candidates.append(rec)
        write(out / "model_selection.json", candidates)
        print(json.dumps({k: rec[k] for k in ("config", "trainSeconds")} | {"validMicroF1": rec["valid"]["microF1"]}))
    best = max(candidates, key=lambda r: (r["valid"]["microF1"], -r["config"]["epochs"]))
    cfg = best["config"]
    g = gz if cfg["gazetteerFeature"] else None
    model = Perceptron(TAGS, use_gazetteer=cfg["gazetteerFeature"])
    t0 = time.perf_counter()
    model.train(featurize(train, g), cfg["epochs"], seed=SEED)
    fit_s = time.perf_counter() - t0
    vpred = stat_predict(model, valid, g)
    bins = calibrate(model, valid, vpred)
    prov = {"trainingData": "CyNER dataset/mitre train.txt", "trainingSha256": mtr["sha256"],
            "selectionData": "valid.txt", "calibrationData": "valid.txt", "config": cfg, "seed": SEED,
            "gazetteerSha256": gz.source_sha256 if cfg["gazetteerFeature"] else None,
            "algorithm": "averaged structured perceptron, first-order Viterbi, BIO-constrained"}
    blob = model.to_json(prov)
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "perceptron_ner.json").write_bytes(blob)
    digest = hashlib.sha256(blob).hexdigest()
    manifest = {"artifact": "perceptron_ner.json", "sha256": digest, "bytes": len(blob), "provenance": prov,
                "finalTrainSeconds": round(fit_s, 2), "features": len(model.w), "calibrationBins": bins,
                "peakRssKiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    write(out / "model_manifest.json", manifest)
    vdet, _ = deterministic_systems(valid, gz)
    dev_det = {k: score(restrict_gold(valid, types), preds, types) for k, (preds, types) in vdet.items()}
    write(out / "valid_deterministic.json", dev_det)
    freeze(out, "CYNER_TEST", {"selected": cfg, "modelSha256": digest, "labels": LABELS, "tags": TAGS,
                               "labelMaps": {"dictionary": DICT_MAP, "indicator": IND_MAP, "pipeline": PIPE_MAP},
                               "metrics": "exact (start,end,type) and partial same-type overlap; micro/macro; "
                                          "sentence bootstrap 1000 reps seed 20261206",
                               "testSha256": test_meta["sha256"]})
    print(json.dumps({"selected": cfg, "modelSha256": digest, "bytes": len(blob)}))


def test(data_dir: Path, runs: Path, artifacts: Path, reproduction: bool) -> None:
    out = runs / "cyner"
    rec = open_sealed(out, "CYNER_TEST", reproduction)
    p = rec["payload"]
    train, _ = load_cyner(data_dir, "train")
    test_s, _ = load_cyner(data_dir, "test")
    gz = GazetteerNER.from_file(data_dir / "derived" / "attack_gazetteer.json")
    model = Perceptron.load(artifacts / "perceptron_ner.json", p["modelSha256"])
    g = gz if model.use_gazetteer else None
    tr_text = {s.text for s in train}
    dedup = [s for s in test_s if s.text not in tr_text]
    results = {"frozen": p, "openedAs": "REPRODUCTION" if reproduction else "PRIMARY",
               "testSentences": len(test_s), "dedupTestSentences": len(dedup)}
    t0 = time.perf_counter()
    spred = stat_predict(model, test_s, g)
    results["statisticalInferenceSeconds"] = round(time.perf_counter() - t0, 3)
    results["STATISTICAL_PERCEPTRON"] = {"exact": score(test_s, spred, LABELS),
                                         "partial": score(test_s, spred, LABELS, "partial"),
                                         "seenUnseenRecall": seen_unseen(train, test_s, spred)}
    idx = [i for i, s in enumerate(test_s) if s.text not in tr_text]
    results["STATISTICAL_PERCEPTRON"]["exactDedup"] = score(dedup, [spred[i] for i in idx], LABELS)
    conf, corr = [], []
    for s, ps in zip(test_s, spred):
        gs = set(s.gold_spans())
        for pr in ps:
            conf.append(model.calibrate_prob(pr[3]))
            corr.append(pr[:3] in gs)
    results["STATISTICAL_PERCEPTRON"]["calibration"] = expected_calibration_error(conf, corr)
    det, unscored = deterministic_systems(test_s, gz)
    for k, (preds, types) in det.items():
        rg = restrict_gold(test_s, types)
        results[k] = {"scoredLabels": types, "exact": score(rg, preds, types),
                      "partial": score(rg, preds, types, "partial")}
    results["unscoredPredictionCounts"] = unscored
    pipe = NLPPipeline(PipelineConfig(), gz, model, p["modelSha256"])
    ppred = pipeline_predict(pipe, test_s)
    results["COMBINED_PIPELINE"] = {"exact": score(test_s, ppred, LABELS),
                                    "partial": score(test_s, ppred, LABELS, "partial")}
    write(out / ("test_results_reproduction.json" if reproduction else "test_results.json"), results)
    print(json.dumps({k: v["exact"]["micro"] for k, v in results.items() if isinstance(v, dict) and "exact" in v}, indent=1))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["develop", "test"])
    ap.add_argument("--data-dir", type=Path, default=Path("data"))
    ap.add_argument("--runs", type=Path, default=Path("runs"))
    ap.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    ap.add_argument("--reproduction", action="store_true")
    a = ap.parse_args(argv)
    if a.phase == "develop":
        develop(a.data_dir, a.runs, a.artifacts)
    else:
        test(a.data_dir, a.runs, a.artifacts, a.reproduction)
    return 0


if __name__ == "__main__":
    sys.exit(main())
