"""Trained statistical sequence labeller: averaged structured perceptron with first-order Viterbi decoding.

Method ``STATISTICAL``. This is a genuinely trained model (weights learned from annotated BIO data), not a
rule set and not a pretrained network. It is pure Python with a JSON artifact: loading never deserializes
executable content, and the artifact digest is verified *before* parsing.

Scores are perceptron margins, not probabilities. Optional histogram-binning calibration maps an entity's
minimum token margin to an empirical precision measured on a held-out (validation) split.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
from collections import defaultdict
from pathlib import Path

MODEL_ID = "veritrace.b02.perceptron_ner"
MODEL_SCHEMA = "veritrace.b02.perceptron_ner.v1"
NEG = float("-inf")


def shape(w: str) -> str:
    s = re.sub(r"[A-Z]", "X", w)
    s = re.sub(r"[a-z]", "x", s)
    s = re.sub(r"\d", "d", s)
    return re.sub(r"(.)\1{2,}", r"\1\1", s)[:12]


def token_features(toks: list[str], i: int, gaz: list[str] | None = None) -> list[str]:
    w = toks[i]
    lw = w.lower()
    f = ["b", "w=" + lw, "sh=" + shape(w), "p2=" + lw[:2], "p3=" + lw[:3], "s2=" + lw[-2:], "s3=" + lw[-3:],
         "s4=" + lw[-4:], "len=" + str(min(len(w), 12))]
    if w[:1].isupper():
        f.append("title")
    if w.isupper() and len(w) > 1:
        f.append("upper")
    if any(c.isdigit() for c in w):
        f.append("digit")
    if "-" in w:
        f.append("hyph")
    if "." in w:
        f.append("dot")
    if not w.isascii():
        f.append("nonascii")
    for k, name in ((-1, "w-1"), (1, "w+1"), (-2, "w-2"), (2, "w+2")):
        j = i + k
        if 0 <= j < len(toks):
            f.append(f"{name}={toks[j].lower()}")
            if abs(k) == 1:
                f.append(f"{name}sh={shape(toks[j])}")
        else:
            f.append(f"{name}=<pad>")
    if i > 0:
        f.append(f"bg-={toks[i-1].lower()}|{lw}")
    if i + 1 < len(toks):
        f.append(f"bg+={lw}|{toks[i+1].lower()}")
    if gaz is not None and gaz[i]:
        f.append("gaz=" + gaz[i])
        if i > 0 and gaz[i - 1]:
            f.append("gaz-1=" + gaz[i - 1])
    return f


def _allowed(prev: str, cur: str) -> bool:
    if cur.startswith("I-"):
        return prev in ("B-" + cur[2:], cur)
    return True


class Perceptron:
    def __init__(self, labels: list[str], use_gazetteer: bool = False):
        self.labels = labels
        self.use_gazetteer = use_gazetteer
        self.w: dict[str, dict[str, float]] = defaultdict(dict)
        self.t: dict[tuple[str, str], float] = defaultdict(float)
        self.calibration: list[dict] | None = None
        self._tot = defaultdict(float)
        self._ts = defaultdict(int)
        self._ttot = defaultdict(float)
        self._tts = defaultdict(int)
        self._step = 0

    # -- decoding --
    def _emissions(self, feats: list[list[str]]) -> list[dict[str, float]]:
        em = []
        for fs in feats:
            sc = dict.fromkeys(self.labels, 0.0)
            for f in fs:
                wl = self.w.get(f)
                if wl:
                    for lab, v in wl.items():
                        sc[lab] += v
            em.append(sc)
        return em

    def viterbi(self, feats: list[list[str]]) -> tuple[list[str], list[float]]:
        if not feats:
            return [], []
        em = self._emissions(feats)
        L = self.labels
        delta = [{y: (em[0][y] + self.t.get(("<s>", y), 0.0)) if _allowed("O", y) else NEG for y in L}]
        back = []
        for i in range(1, len(feats)):
            d, b = {}, {}
            for y in L:
                best, arg = NEG, None
                for yp in L:
                    if delta[-1][yp] == NEG or not _allowed(yp, y):
                        continue
                    s = delta[-1][yp] + self.t.get((yp, y), 0.0)
                    if s > best:
                        best, arg = s, yp
                d[y] = best + em[i][y] if arg is not None else NEG
                b[y] = arg
            delta.append(d)
            back.append(b)
        last = max(L, key=lambda y: delta[-1][y])
        path = [last]
        for b in reversed(back):
            path.append(b[path[-1]])
        path.reverse()
        margins = []
        for i, y in enumerate(path):
            prev = path[i - 1] if i else "<s>"
            def local(lab):
                if prev != "<s>" and not _allowed(prev, lab) or prev == "<s>" and not _allowed("O", lab):
                    return NEG
                return em[i][lab] + self.t.get((prev, lab), 0.0)
            chosen = local(y)
            alt = max((local(lab) for lab in L if lab != y), default=NEG)
            margins.append(chosen - alt if alt != NEG else 1e9)
        return path, margins

    # -- training --
    def _upd_w(self, f: str, lab: str, v: float):
        key = (f, lab)
        cur = self.w[f].get(lab, 0.0)
        self._tot[key] += (self._step - self._ts[key]) * cur
        self._ts[key] = self._step
        self.w[f][lab] = cur + v

    def _upd_t(self, key: tuple[str, str], v: float):
        cur = self.t[key]
        self._ttot[key] += (self._step - self._tts[key]) * cur
        self._tts[key] = self._step
        self.t[key] = cur + v

    def train(self, data: list[tuple[list[list[str]], list[str]]], epochs: int, seed: int = 0,
              log=None) -> None:
        rng = random.Random(seed)
        order = list(range(len(data)))
        for ep in range(epochs):
            rng.shuffle(order)
            errors = 0
            for idx in order:
                feats, gold = data[idx]
                self._step += 1
                pred, _ = self.viterbi(feats)
                if pred == gold:
                    continue
                errors += 1
                for i, (g, p) in enumerate(zip(gold, pred)):
                    if g != p:
                        for f in feats[i]:
                            self._upd_w(f, g, 1.0)
                            self._upd_w(f, p, -1.0)
                    gp, pp = (gold[i - 1] if i else "<s>"), (pred[i - 1] if i else "<s>")
                    if g != p or gp != pp:
                        self._upd_t((gp, g), 1.0)
                        self._upd_t((pp, p), -1.0)
            if log:
                log({"epoch": ep + 1, "sentenceErrors": errors, "sentences": len(data)})
        self._average()

    def _average(self):
        T = max(self._step, 1)
        for f, labs in self.w.items():
            for lab, cur in list(labs.items()):
                key = (f, lab)
                tot = self._tot[key] + (self._step - self._ts[key]) * cur
                v = round(tot / T, 6)
                if v:
                    labs[lab] = v
                else:
                    del labs[lab]
        for key, cur in list(self.t.items()):
            tot = self._ttot[key] + (self._step - self._tts[key]) * cur
            self.t[key] = round(tot / T, 6)
        self.w = defaultdict(dict, {f: d for f, d in self.w.items() if d})
        self._tot.clear(); self._ts.clear(); self._ttot.clear(); self._tts.clear()

    # -- calibration (histogram binning on held-out data) --
    def calibrate_prob(self, margin: float) -> float | None:
        if not self.calibration:
            return None
        for b in self.calibration:
            if b["lo"] <= margin < b["hi"]:
                return b["precision"]
        return self.calibration[-1]["precision"]

    # -- serialization --
    def to_json(self, provenance: dict) -> bytes:
        doc = {"schema": MODEL_SCHEMA, "modelId": MODEL_ID, "labels": self.labels,
               "useGazetteer": self.use_gazetteer, "provenance": provenance,
               "transitions": sorted([[a, b, v] for (a, b), v in self.t.items() if v]),
               "weights": {f: dict(sorted(d.items())) for f, d in sorted(self.w.items())},
               "calibration": self.calibration}
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def load(cls, path: Path, expected_sha256: str, max_bytes: int = 256 * 1024**2) -> "Perceptron":
        """Verify the artifact digest before parsing; parse JSON only; validate structure."""
        path = Path(path)
        if path.stat().st_size > max_bytes:
            raise ValueError("model artifact exceeds size bound")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != expected_sha256:
            raise ValueError(f"model digest mismatch: {digest} != {expected_sha256}")
        doc = json.loads(raw)
        if doc.get("schema") != MODEL_SCHEMA or not isinstance(doc.get("weights"), dict):
            raise ValueError("unsupported model schema")
        labels = doc["labels"]
        if not (isinstance(labels, list) and all(isinstance(x, str) and re.fullmatch(r"O|[BI]-\w+", x) for x in labels)):
            raise ValueError("invalid label set")
        m = cls(labels, bool(doc.get("useGazetteer")))
        for f, d in doc["weights"].items():
            if not isinstance(d, dict) or not all(k in labels and isinstance(v, (int, float)) for k, v in d.items()):
                raise ValueError("invalid weight table")
            m.w[f] = {k: float(v) for k, v in d.items()}
        for a, b, v in doc["transitions"]:
            m.t[(a, b)] = float(v)
        m.calibration = doc.get("calibration")
        m.provenance = doc.get("provenance", {})
        return m


def bio_to_spans(tags: list[str]) -> list[tuple[int, int, str]]:
    """Token-index spans [s, e) from BIO tags. An orphan I-X starts a new entity (conlleval convention)."""
    spans, s, typ = [], None, None
    for i, t in enumerate(tags + ["O"]):
        if t == "O" or t.startswith("B-") or (t.startswith("I-") and t[2:] != typ):
            if s is not None:
                spans.append((s, i, typ))
                s, typ = None, None
            if t != "O":
                s, typ = i, t[2:]
    return spans
