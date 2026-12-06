"""Independent reference oracles written separately from the package code."""


def conll_chunks(tags):
    """conlleval-style chunk extraction written independently: a chunk starts at B-X, at I-X after O,
    or at I-X after a different type; it ends before O, B-*, or a type change."""
    chunks, cur = set(), None
    for i, t in enumerate(list(tags) + ["O"]):
        typ = t[2:] if t != "O" else None
        starts = t.startswith("B-") or (t.startswith("I-") and (cur is None or cur[1] != typ))
        ends = t == "O" or starts
        if cur is not None and ends:
            chunks.add((cur[0], i, cur[1]))
            cur = None
        if starts:
            cur = (i, typ)
    return chunks


def chunk_prf(gold_seqs, pred_seqs):
    tp = fp = fn = 0
    for g, p in zip(gold_seqs, pred_seqs):
        G, P = conll_chunks(g), conll_chunks(p)
        tp += len(G & P)
        fp += len(P - G)
        fn += len(G - P)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return tp, fp, fn, (2 * prec * rec / (prec + rec) if prec + rec else 0.0)
