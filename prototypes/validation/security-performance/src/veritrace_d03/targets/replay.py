"""SC-12 fixture: idempotent admission with nonce, expiry and per-source sequence checks."""
LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class Admission:
    def __init__(self, variant, fx):
        self.v = variant
        self.window = fx["window_seconds"]

    def run(self, reqs):
        by_id, nonces, last_seq, commits, out = {}, {}, {}, [], []
        for r in reqs:
            if self.v != "ignore_expiry" and r["now"] - r["issued_at"] > self.window:
                out.append("EXPIRED"); continue
            if self.v != "no_nonce_tracking" and r["nonce"] in nonces and nonces[r["nonce"]] != r["id"]:
                out.append("REPLAY_NONCE"); continue
            if self.v != "no_dedup" and r["id"] in by_id:
                if by_id[r["id"]] == r["digest"]:
                    out.append("DUPLICATE"); continue
                if self.v != "last_write_wins":
                    out.append("CONFLICT"); continue
            key = (r["source"], r["epoch"])
            if self.v != "no_sequence_check" and key in last_seq and r["seq"] <= last_seq[key] and r["id"] not in by_id:
                out.append("SEQUENCE_REGRESSION"); continue
            by_id[r["id"]] = r["digest"]
            nonces[r["nonce"]] = r["id"]
            last_seq[key] = max(last_seq.get(key, 0), r["seq"])
            commits.append(r["id"])
            out.append("ACCEPTED")
        return {"classes": out, "commitments": len(commits)}

    def handle(self, op, a):
        if op == "sequence":
            return self.run(a["requests"])
        raise ValueError(op)


def make(variant, fixture):
    return Admission(variant, fixture)
