"""Selective-classification metrics over engine states.

Every rate states its denominator explicitly. End-to-end rates use ALL units of the class, so abstained
or unsupported anomalies count as not detected; they are never removed from the denominator.

Definitions (positive = anomaly):
  decided            states NORMAL or ANOMALOUS
  coverage           decided / all units
  abstention rate    UNCERTAIN / all units ; unsupported rate UNSUPPORTED / all units
  class-conditional abstention   (UNCERTAIN or UNSUPPORTED) within class / class size
  selective risk     (FP + FN among decided) / decided
  decided precision  TP / (TP + FP) among decided ; decided recall TP / (TP + FN) among decided
  end-to-end recall  TP / all anomalies ; end-to-end FPR  FP / all normals
  end-to-end FNR     1 - end-to-end recall (missed as NORMAL + abstained + unsupported)
"""

from __future__ import annotations

import numpy as np

DECIDED = ("NORMAL", "ANOMALOUS")
NOT_DECIDED = ("UNCERTAIN", "UNSUPPORTED", "INVALID", "MODEL_UNAVAILABLE")


def _div(a, b):
    return None if b == 0 else a / b


def selective_report(y, states) -> dict:
    y = np.asarray(y).astype(int)
    s = np.asarray(states, dtype=object)
    if y.shape != s.shape:
        raise ValueError("shape mismatch")
    bad = set(s.tolist()) - set(DECIDED) - set(NOT_DECIDED)
    if bad:
        raise ValueError(f"unknown states {bad}")
    n, P, N = y.size, int((y == 1).sum()), int((y == 0).sum())
    dec = np.isin(s, DECIDED)
    pred = s == "ANOMALOUS"
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    fn_dec = int(((s == "NORMAL") & (y == 1)).sum())
    tn = int(((s == "NORMAL") & (y == 0)).sum())
    unc, uns = s == "UNCERTAIN", s == "UNSUPPORTED"
    nd = ~dec
    return {
        "units": n, "anomalies": P, "normals": N,
        "counts": {k: int((s == k).sum()) for k in DECIDED + NOT_DECIDED},
        "coverage": _div(int(dec.sum()), n),
        "abstentionRate": _div(int(unc.sum()), n),
        "unsupportedRate": _div(int(uns.sum()), n),
        "classConditionalNotDecided": {"anomaly": _div(int((nd & (y == 1)).sum()), P), "normal": _div(int((nd & (y == 0)).sum()), N)},
        "classConditionalAbstention": {"anomaly": _div(int((unc & (y == 1)).sum()), P), "normal": _div(int((unc & (y == 0)).sum()), N)},
        "classConditionalUnsupported": {"anomaly": _div(int((uns & (y == 1)).sum()), P), "normal": _div(int((uns & (y == 0)).sum()), N)},
        "decidedConfusion": {"tp": tp, "fp": fp, "fn": fn_dec, "tn": tn},
        "selectiveRisk": _div(fp + fn_dec, int(dec.sum())),
        "decidedPrecision": _div(tp, tp + fp),
        "decidedRecall": _div(tp, tp + fn_dec),
        "endToEndRecall": _div(tp, P),
        "endToEndFpr": _div(fp, N),
        "endToEndFnr": None if P == 0 else 1 - tp / P,
        "anomaliesMissedAsNormal": fn_dec,
        "anomaliesNotDecided": int((nd & (y == 1)).sum()),
    }
