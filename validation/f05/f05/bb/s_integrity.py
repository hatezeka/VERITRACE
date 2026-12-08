"""BB-01, BB-02, BB-03, BB-04, BB-05, BB-08 and BB-17 against the product API and the independent verifier."""
from __future__ import annotations

import json
import time
import unicodedata

from ..vocab import RUNTIME_CLI, RUNTIME_TEST_DOUBLE
from . import forge, verifier
from .common import Ctx, sha

SIM = "simulated-anchor"  # the only profile under which a TEST DOUBLE anchor can be accepted (as SIMULATED)
GENUINE_BLOCK = ("Genuine Compellio Registry and chain evidence is required by the scenario; both genuine TAR "
                 "allowances are exhausted and no further Registry, STIX or chain writes are authorized.")


def _sizes(gen, n):
    cats = [("tiny", 1, 64), ("small", 65, 2048), ("medium", 2049, 65536), ("large", 65537, 600000)]
    return [(c, gen.randint(lo, hi)) for c, lo, hi in (cats * ((n // len(cats)) + 1))[:n]]


def bb01(ctx: Ctx):
    S, gen = "BB-01", ctx.holdout.gen("BB-01")
    for cat, n in _sizes(gen, 6):
        data = gen.blob(n)
        media = gen.choice(["application/octet-stream", "text/plain", "application/json"])
        c = ctx.case(S, gen, f"register/{cat}", RUNTIME_TEST_DOUBLE, {
            "submit_status": 201, "receipt_sha256": sha(data), "receipt_size": n, "content_sha256": sha(data),
            "manifest_original_sha256": sha(data), "state": "PUBLISHED", "intent_state": "VERIFIED",
            "intent_upstream_kind": "TEST_DOUBLE", "genuine_anchor": False,
            "registry_status": "SIMULATED_COMMITMENT_TEST_DOUBLE", "manifest_intents_after_repeat": 1,
            "manifest_dispatch_attempts_after_repeat": 1})
        try:
            before = ctx.dbl.counts()
            r = ctx.submit(data, media=media, source=gen.ident("src"))
            rec = r.json() or {}
            c.observed.update(submit_status=r.status, receipt_sha256=rec.get("raw_sha256"), receipt_size=rec.get("size_bytes"))
            eid = rec["evidence_id"]
            d = ctx.wait_published(eid)
            c.observed["state"] = d.get("state")
            canon = json.loads((d.get("manifest") or {}).get("canonical_json") or "{}")
            c.observed["manifest_original_sha256"] = (canon.get("original") or {}).get("sha256")
            body = ctx.c.call("GET", f"/api/v1/evidence/{eid}/content", ctx.tok("forensic")).body
            c.observed["content_sha256"] = sha(body)
            _, it = ctx.commit(eid)
            mid = ctx.dbl.counts()
            c.observed.update(intent_state=(it or {}).get("state"), intent_upstream_kind=(it or {}).get("upstream_kind"),
                              genuine_anchor=(it or {}).get("genuine_anchor"),
                              double_tar_posts_delta_unattributed=mid["tar_posts"] - before["tar_posts"])
            rep = ctx.c.call("POST", f"/api/v1/evidence/{eid}/commitments", ctx.tok("custodian"))
            c.observed["repeat_commit_status"] = rep.status
            time.sleep(1.0)
            ev = ctx.evidence(eid).json() or {}
            mi = [i for i in ev.get("registry_intents", []) if i.get("subject_type") == "EVIDENCE_MANIFEST"]
            c.observed["manifest_intents_after_repeat"] = len(mi)
            att = []
            for i in mi:
                det = ctx.c.call("GET", f"/api/v1/registry/intents/{i['intent_id']}", ctx.tok("custodian")).json() or {}
                att += [a for a in det.get("attempts", []) if a.get("kind") == "DISPATCH"]
            c.observed["manifest_dispatch_attempts_after_repeat"] = len(att)
            c.observed["registry_status"] = ev.get("registry_status")
        except Exception as e:  # noqa: BLE001
            c.error = repr(e)
    ctx.blocked(S, "genuine-registry-reference", GENUINE_BLOCK)


def _packages(ctx: Ctx, gen, n, S):
    pk = []
    for cat, size in _sizes(gen, n):
        data = gen.blob(size)
        eid, p = ctx.full_package(data, source=gen.ident("src"))
        pk.append((cat, data, eid, p))
    return pk


def _base_expect_ok():
    return {"exit": 4, "disposition": "VERIFIED_SIMULATED", "genuine_anchoring": False}


def bb02(ctx: Ctx):
    S, gen = "BB-02", ctx.holdout.gen("BB-02")
    trust = ctx.trust()
    for cat, data, eid, pkg in _packages(ctx, gen, 3, S):
        if pkg is None:
            ctx.case(S, gen, f"{cat}/package", RUNTIME_TEST_DOUBLE, {"package": "AVAILABLE"}).observed["package"] = None
            continue
        c = ctx.case(S, gen, f"{cat}/unmodified-control", RUNTIME_CLI,
                     {**_base_expect_ok(), "raw_evidence_integrity": "VALID"})
        rep = verifier.run(ctx.product, pkg, trust, profile=SIM)
        c.observed.update(exit=rep["exit"], disposition=rep["disposition"], genuine_anchoring=rep["genuine_anchoring"],
                          raw_evidence_integrity=verifier.outcome(rep, "raw_evidence_integrity"))
        c = ctx.case(S, gen, f"{cat}/default-profile-test-double", RUNTIME_CLI,
                     {"exit": 2, "disposition": "INCONCLUSIVE", "genuine_anchoring": False})
        rep = verifier.run(ctx.product, pkg, trust)
        c.observed.update(exit=rep["exit"], disposition=rep["disposition"], genuine_anchoring=rep["genuine_anchoring"])
        m = forge.read(pkg)
        orig = m["evidence/original.bin"]
        n = len(orig)
        pos = gen.randint(0, n - 1)
        muts = {
            "bit-flip": orig[:pos] + bytes([orig[pos] ^ (1 << gen.randint(0, 7))]) + orig[pos + 1:],
            "truncate": orig[:gen.randint(0, n - 1)],
            "append": orig + gen.blob(gen.randint(1, 9)),
            "same-length-replacement": bytes((b + 1) % 256 for b in orig),
            "empty": b"",
        }
        pkg_key = forge.new_key(gen, "PACKAGE")
        etrust = forge.evaluator_trust(trust, pkg_key)
        for name, mb in muts.items():
            # (a) member replaced, inventory untouched; (b) inventory re-sealed and re-signed by a trusted evaluator key
            for mode in ("inventory-stale", "inventory-resealed-trusted"):
                mm = dict(m)
                mm["evidence/original.bin"] = mb
                if mode == "inventory-resealed-trusted":
                    mm = forge.reseal(mm, pkg_key)
                t = etrust if mode.endswith("trusted") else trust
                c = ctx.case(S, gen, f"{cat}/{name}/{mode}", RUNTIME_CLI,
                             {"exit": 1, "disposition": "FAILED", "raw_evidence_integrity": "INVALID"})
                rep = verifier.run(ctx.product, forge.write(mm), t, profile=SIM)
                c.observed.update(exit=rep["exit"], disposition=rep["disposition"],
                                  raw_evidence_integrity=verifier.outcome(rep, "raw_evidence_integrity"))
        # positive control for the forging path itself: re-sealed but unmodified must still verify
        c = ctx.case(S, gen, f"{cat}/resealed-unmodified-control", RUNTIME_CLI,
                     {**_base_expect_ok(), "raw_evidence_integrity": "VALID", "inventory_signature": "VALID"})
        rep = verifier.run(ctx.product, forge.write(forge.reseal(dict(m), pkg_key)), etrust, profile=SIM)
        c.observed.update(exit=rep["exit"], disposition=rep["disposition"], genuine_anchoring=rep["genuine_anchoring"],
                          raw_evidence_integrity=verifier.outcome(rep, "raw_evidence_integrity"),
                          inventory_signature=verifier.outcome(rep, "inventory_signature"))
    ctx.blocked(S, "genuine-anchored-profile", GENUINE_BLOCK)


def _rerender(manifest_bytes: bytes, gen, style: str) -> bytes:
    obj = json.loads(manifest_bytes)

    def shuffle(o):
        if isinstance(o, dict):
            items = list(o.items())
            gen.rng.shuffle(items)
            return {k: shuffle(v) for k, v in items}
        if isinstance(o, list):
            return [shuffle(v) for v in o]
        return o
    if style == "reordered-indented":
        return json.dumps(shuffle(obj), indent=gen.randint(1, 4)).encode()
    if style == "ascii-escaped":
        s = json.dumps(shuffle(obj), ensure_ascii=True, separators=(", ", ": "))
        return s.replace('"schema"', '"\\u0073chema"').encode()
    if style == "crlf-whitespace":
        return ("\r\n  " + json.dumps(shuffle(obj), separators=(" ,\r\n", " :\t")) + "\r\n").encode()
    raise ValueError(style)


def bb03(ctx: Ctx):
    S, gen = "BB-03", ctx.holdout.gen("BB-03")
    trust = ctx.trust()
    for cat, data, eid, pkg in _packages(ctx, gen, 2, S):
        m = forge.read(pkg)
        pkg_key = forge.new_key(gen, "PACKAGE")
        etrust = forge.evaluator_trust(trust, pkg_key)
        man = m["manifest/manifest.json"]
        for style in ("reordered-indented", "ascii-escaped", "crlf-whitespace"):
            mm = dict(m)
            mm["manifest/manifest.json"] = _rerender(man, gen, style)
            c = ctx.case(S, gen, f"{cat}/equivalent/{style}", RUNTIME_CLI,
                         {"manifest_integrity": "VALID", "manifest_signature": "VALID", "disposition": "VERIFIED_SIMULATED",
                          "exit": 4})
            rep = verifier.run(ctx.product, forge.write(forge.reseal(mm, pkg_key)), etrust, profile=SIM)
            c.observed.update(exit=rep["exit"], disposition=rep["disposition"],
                              manifest_integrity=verifier.outcome(rep, "manifest_integrity"),
                              manifest_signature=verifier.outcome(rep, "manifest_signature"))
        obj = json.loads(man)
        variants = {
            "size+1": lambda o: o["original"].__setitem__("size", o["original"]["size"] + 1),
            "media-type": lambda o: o["original"].__setitem__("media_type", "text/x-f05-" + gen.word()),
            "source-id": lambda o: o["source"].__setitem__("source_id", gen.ident("src")),
            "tenant-id": lambda o: o.__setitem__("tenant_id", ctx.tenant_id("lab-bravo")),
            "evidence-version": lambda o: o.__setitem__("evidence_version", o["evidence_version"] + 1),
            "scope-note-nfd": lambda o: o.__setitem__("scope_note", unicodedata.normalize("NFD", "é ") + o["scope_note"]),
            "added-member": lambda o: o.__setitem__("f05_added", gen.word()),
        }
        for name, fn in variants.items():
            o = json.loads(man)
            fn(o)
            mm = dict(m)
            mm["manifest/manifest.json"] = json.dumps(o, separators=(",", ":"), sort_keys=True).encode()
            # "manifest mismatch": the modified manifest must not be accepted as the signed one (format check or
            # signature over H_M may report it; the catalog does not fix which check id carries it)
            c = ctx.case(S, gen, f"{cat}/modified/{name}", RUNTIME_CLI,
                         {"exit": 1, "disposition": "FAILED", "manifest_mismatch_reported": True})
            rep = verifier.run(ctx.product, forge.write(forge.reseal(mm, pkg_key)), etrust, profile=SIM)
            mi, ms = verifier.outcome(rep, "manifest_integrity"), verifier.outcome(rep, "manifest_signature")
            c.observed.update(exit=rep["exit"], disposition=rep["disposition"], manifest_integrity=mi,
                              manifest_signature=ms, manifest_mismatch_reported=(mi != "VALID" or ms != "VALID"))
        # duplicate member: the second "size" equals the original, the first differs - ambiguous input must not verify
        raw = man.decode()
        dup = raw.replace('"size":', f'"size":{obj["original"]["size"] + 7},"size":', 1).encode()
        mm = dict(m)
        mm["manifest/manifest.json"] = dup
        c = ctx.case(S, gen, f"{cat}/duplicate-member", RUNTIME_CLI,
                     {"exit": 1, "disposition": "FAILED", "manifest_integrity": "INVALID"})
        rep = verifier.run(ctx.product, forge.write(forge.reseal(mm, pkg_key)), etrust, profile=SIM)
        c.observed.update(exit=rep["exit"], disposition=rep["disposition"],
                          manifest_integrity=verifier.outcome(rep, "manifest_integrity"))


def bb04(ctx: Ctx):
    S, gen = "BB-04", ctx.holdout.gen("BB-04")
    trust = ctx.trust()
    tid = ctx.tenant_id()
    for cat, data, eid, pkg in _packages(ctx, gen, 2, S):
        m = forge.read(pkg)
        pkg_key = forge.new_key(gen, "PACKAGE")
        ev_key = forge.new_key(gen, "MANIFEST")
        sig = json.loads(m["manifest/manifest.sig.json"])
        digest = bytes.fromhex(sig["signed_digest_sha256"])

        def variant(name, new_sig: dict, extra_keys: list[dict], expect: dict):
            mm = dict(m)
            mm["manifest/manifest.sig.json"] = json.dumps(new_sig, indent=2).encode()
            t = forge.evaluator_trust(trust, pkg_key, extra_keys=extra_keys)
            c = ctx.case(S, gen, f"{cat}/{name}", RUNTIME_CLI, expect)
            rep = verifier.run(ctx.product, forge.write(forge.reseal(mm, pkg_key)), t, profile=SIM)
            c.observed.update(exit=rep["exit"], disposition=rep["disposition"],
                              manifest_signature=verifier.outcome(rep, "manifest_signature"),
                              manifest_signer_trust=verifier.outcome(rep, "manifest_signer_trust"))

        sb = bytearray(bytes.fromhex(sig["signature_hex"]))
        sb[gen.randint(0, 63)] ^= 1 << gen.randint(0, 7)
        invalid = {"exit": 1, "disposition": "FAILED", "manifest_signature": "INVALID"}
        untrusted = {"exit": 1, "disposition": "FAILED", "manifest_signer_trust": "UNTRUSTED",
                     "manifest_signature": {"not": "INVALID"}}
        variant("producer-key/bit-flipped-signature", {**sig, "signature_hex": sb.hex()}, [], invalid)
        # malformed encodings: the catalog requires only that nothing invalid is accepted and that the outcome is a
        # package verdict (FAILED or INCONCLUSIVE), not a trust-configuration error; INVALID-vs-INDETERMINATE is recorded
        malformed = {"exit": {"in": [1, 2]}, "disposition": {"in": ["FAILED", "INCONCLUSIVE"]},
                     "manifest_signature": {"not_in": ["VALID", None]}}
        variant("producer-key/truncated-signature", {**sig, "signature_hex": sig["signature_hex"][:126]}, [], malformed)
        variant("producer-key/non-hex-signature", {**sig, "signature_hex": "zz" * 64}, [], malformed)
        variant("producer-key/odd-length-hex", {**sig, "signature_hex": sig["signature_hex"] + "0"}, [], malformed)
        good = ev_key.sign(forge.MANIFEST_DOMAIN, digest)
        ev_sig = {**sig, "key_id": ev_key.key_id, "signature_hex": good}
        variant("evaluator-key/valid-math-unknown-signer", ev_sig, [], untrusted)
        variant("evaluator-key/trusted-other-tenant", ev_sig,
                [forge.key_entry(ev_key, "MANIFEST", [ctx.tenant_id("lab-bravo")])], untrusted)
        variant("evaluator-key/trusted-wrong-purpose", ev_sig,
                [forge.key_entry(ev_key, "CHECKPOINT", [tid])], untrusted)
        variant("evaluator-key/trusted-revoked", ev_sig,
                [forge.key_entry(ev_key, "MANIFEST", [tid], state="REVOKED")],
                {"exit": {"in": [1, 2]}, "disposition": {"in": ["FAILED", "INCONCLUSIVE"]},
                 "manifest_signer_trust": {"not_in": ["VALID", None]}})
        variant("evaluator-key/trusted-wrong-domain", {**ev_sig, "signature_hex": ev_key.sign(b"VERITRACE-LAB/PACKAGE/v0", digest)},
                [forge.key_entry(ev_key, "MANIFEST", [tid])], invalid)
        variant("evaluator-key/trusted-in-scope-control", ev_sig, [forge.key_entry(ev_key, "MANIFEST", [tid])],
                {"manifest_signature": "VALID", "manifest_signer_trust": "VALID", "exit": 4,
                 "disposition": "VERIFIED_SIMULATED"})
    ctx.note(S, "Revocation semantics are PD-04-open; a revoked key is only required not to verify.")


def bb05(ctx: Ctx):
    S, gen = "BB-05", ctx.holdout.gen("BB-05")
    f = ctx.tok("forensic")

    def count():
        return len(ctx.c.call("GET", "/api/v1/evidence", ctx.tok("custodian")).json()["items"])

    def intake(name, path, body, headers, expect_status):
        before, dbl0 = count(), ctx.dbl.counts()
        c = ctx.case(S, gen, f"intake/{name}", RUNTIME_TEST_DOUBLE,
                     {"status": {"in": expect_status}, "evidence_count_delta": 0, "double_writes_delta": 0})
        h = {"Idempotency-Key": "f05-" + gen.token()}
        h.update(headers)
        r = ctx.c.raw("POST", path, token=f, body=body, headers=h)
        dbl1 = ctx.dbl.counts()
        c.observed.update(status=r.status, evidence_count_delta=count() - before,
                          double_writes_delta=sum(dbl1[k] - dbl0[k] for k in dbl0),
                          error_code=((r.json() or {}).get("error") or {}).get("code"))

    base = "/api/v1/evidence?source_id=" + gen.ident("src")
    intake("missing-source-id", "/api/v1/evidence?media_type=text/plain", b"x", {}, [400, 422])
    intake("bad-acquired-at", base + "&acquired_at=yesterday", b"x", {}, [400, 422])
    intake("naive-acquired-at", base + "&acquired_at=2026-01-01T00:00:00", b"x", {}, [400, 422])
    intake("media-type-injection", base + "&media_type=text/plain%0d%0aX-F05:1", b"x", {}, [400, 415, 422])
    intake("missing-idempotency-key", base, b"x", {"Idempotency-Key": ""}, [400, 422])
    intake("overlong-idempotency-key", base, b"x", {"Idempotency-Key": "k" * 4096}, [400, 422, 431])
    intake("declared-length-over-limit", base, b"x" * 8,
           {"Content-Length": str(10 ** 12)}, [413])
    r0 = ctx.c.raw("POST", base, token=f, body=b"", headers={"Idempotency-Key": "f05-" + gen.token()})
    ctx.not_verified(S, "intake/zero-byte-evidence", "No approved source says zero-byte evidence is invalid; recorded only.",
                     {"status": r0.status, "size_bytes": (r0.json() or {}).get("size_bytes")})
    intake("source-id-control-chars", "/api/v1/evidence?source_id=a%00b%1f", b"x", {}, [400, 422])

    # JSON-bodied routes: ambiguous or invalid JSON must be refused and must not change state.
    eid = ctx.submit(gen.blob(128), source=gen.ident("src")).json()["evidence_id"]
    ctx.wait_published(eid)
    cust = ctx.tok("custodian")

    custody_route = ctx.c.call("GET", "/api/v1/custody/actions", cust).status != 404
    if custody_route:
        json_path = f"/api/v1/evidence/{eid}/custody"

        def custody_count():
            return len((ctx.c.call("GET", f"/api/v1/evidence/{eid}/custody", cust).json() or {}).get("actions") or [])
    else:
        # candidate without MEC05 custody routes: use the requalification route of a VERIFIED intent (a well-formed
        # body is refused there with 409, so only the JSON admission layer can produce 400/413/415/422)
        _, it = ctx.commit(eid)
        json_path = f"/api/v1/registry/intents/{(it or {}).get('intent_id')}/requalifications"
        ctx.note(S, "custody routes absent in this candidate; JSON admission exercised on the requalification route")

        def custody_count():
            d = ctx.c.call("GET", json_path.rsplit("/", 1)[0], cust).json() or {}
            return len(d.get("requalifications") or [])

    reason = "F05 independent black-box establish " + gen.word()
    bodies = {
        "duplicate-key": ('{"kind":"CLOSE","kind":"ESTABLISH","reason":"%s"}' % reason).encode(),
        "nan-literal": ('{"kind":"ESTABLISH","reason":"%s","x":NaN}' % reason).encode(),
        "trailing-garbage": ('{"kind":"ESTABLISH","reason":"%s"} {}' % reason).encode(),
        "lone-surrogate": ('{"kind":"ESTABLISH","reason":"%s \\ud800"}' % reason).encode(),
        "invalid-utf8": b'{"kind":"ESTABLISH","reason":"' + reason.encode() + b'\xff\xfe"}',
        "array-top-level": b'[{"kind":"ESTABLISH"}]',
        "deep-nesting": ('{"kind":"ESTABLISH","reason":"%s","n":' % reason + "[" * 5000 + "]" * 5000 + "}").encode(),
        "huge-integer": ('{"kind":"ESTABLISH","reason":"%s","n":%s}' % (reason, "9" * 5000)).encode(),
    }
    for name, body in bodies.items():
        c = ctx.case(S, gen, f"json/{name}", RUNTIME_LOCAL_OR_DOUBLE,
                     {"status": {"in": [400, 413, 415, 422]}, "custody_actions_delta": 0})
        b0 = custody_count()
        r = ctx.c.raw("POST", json_path, token=cust, body=body,
                      headers={"Content-Type": "application/json", "Idempotency-Key": "f05-" + gen.token()})
        c.observed.update(status=r.status, custody_actions_delta=custody_count() - b0)
    c = ctx.case(S, gen, "json/wrong-media-type", RUNTIME_LOCAL_OR_DOUBLE,
                 {"status": {"in": [415, 400]}, "custody_actions_delta": 0})
    b0 = custody_count()
    r = ctx.c.raw("POST", json_path, token=cust,
                  body=json.dumps({"kind": "ESTABLISH", "reason": reason}).encode(),
                  headers={"Content-Type": "text/plain", "Idempotency-Key": "f05-" + gen.token()})
    c.observed.update(status=r.status, custody_actions_delta=custody_count() - b0)
    # login: ambiguous identity in a duplicate-key body must not authenticate as either principal
    pw = ctx.creds["tenants"]["lab-alpha"]["principals"]["auditor"]["password"]
    body = ('{"tenant":"lab-alpha","username":"forensic","username":"auditor","password":%s}' % json.dumps(pw)).encode()
    c = ctx.case(S, gen, "json/login-duplicate-username", RUNTIME_LOCAL_OR_DOUBLE, {"status": {"in": [400, 422]}})
    r = ctx.c.raw("POST", "/api/v1/auth/login", body=body, headers={"Content-Type": "application/json"})
    c.observed.update(status=r.status, authenticated_as=((r.json() or {}).get("username")))


RUNTIME_LOCAL_OR_DOUBLE = RUNTIME_TEST_DOUBLE


def bb08(ctx: Ctx):
    S, gen = "BB-08", ctx.holdout.gen("BB-08")
    for i in range(3):
        data = gen.blob(gen.randint(10, 5000))
        key = "f05-" + gen.token()
        src = gen.ident("src")
        r1 = ctx.submit(data, key=key, source=src)
        e1 = (r1.json() or {}).get("evidence_id")
        ctx.wait_published(e1)
        ctx.commit(e1)
        d0 = ctx.dbl.counts()
        n0 = len(ctx.c.call("GET", "/api/v1/evidence", ctx.tok("custodian")).json()["items"])
        c = ctx.case(S, gen, f"exact-replay-same-key/{i}", RUNTIME_TEST_DOUBLE,
                     {"status": 200, "replayed": True, "same_evidence": True, "evidence_delta": 0, "double_writes_delta": 0})
        r2 = ctx.submit(data, key=key, source=src)
        j = r2.json() or {}
        c.observed.update(status=r2.status, replayed=j.get("replayed"), same_evidence=j.get("evidence_id") == e1)
        ctx.commit(e1)  # repeated commitment request for the already committed item
        c.observed["evidence_delta"] = len(ctx.c.call("GET", "/api/v1/evidence", ctx.tok("custodian")).json()["items"]) - n0
        d1 = ctx.dbl.counts()
        c.observed["double_writes_delta"] = sum(d1[k] - d0[k] for k in d0)
        c = ctx.case(S, gen, f"conflicting-bytes-same-key/{i}", RUNTIME_TEST_DOUBLE,
                     {"status": 409, "evidence_delta": 0, "original_unchanged": True})
        n1 = len(ctx.c.call("GET", "/api/v1/evidence", ctx.tok("custodian")).json()["items"])
        r3 = ctx.submit(data + b"\x00", key=key, source=src)
        c.observed.update(status=r3.status, error_code=((r3.json() or {}).get("error") or {}).get("code"),
                          evidence_delta=len(ctx.c.call("GET", "/api/v1/evidence", ctx.tok("custodian")).json()["items"]) - n1,
                          original_unchanged=sha(ctx.c.call("GET", f"/api/v1/evidence/{e1}/content",
                                                            ctx.tok("forensic")).body) == sha(data))
        c = ctx.case(S, gen, f"same-bytes-new-key/{i}", RUNTIME_TEST_DOUBLE,
                     {"status": 201, "distinct_record": True, "same_digest": True})
        r4 = ctx.submit(data, source=src)
        j4 = r4.json() or {}
        c.observed.update(status=r4.status, distinct_record=j4.get("evidence_id") not in (None, e1),
                          same_digest=j4.get("raw_sha256") == sha(data))
    ctx.note(S, "A same-bytes resubmission under a new key is accepted as a separate acquisition; the catalog does "
                "not define cross-key content deduplication, so the oracle only requires a distinct, digest-equal record.")
    ctx.blocked(S, "genuine-registry-duplicate-suppression", GENUINE_BLOCK)


def bb17(ctx: Ctx):
    S, gen = "BB-17", ctx.holdout.gen("BB-17")
    trust = ctx.trust()
    for cat, data, eid, pkg in _packages(ctx, gen, 2, S):
        m = forge.read(pkg)
        variants = []
        t = json.loads(json.dumps(trust))
        for n in t["networks"]:
            n["chain_id"] = int(n.get("chain_id", 31337)) + 1
        variants.append(("wrong-chain-id", t, None, {"exit": {"in": [1, 2]}, "disposition": {"not_in": ["VERIFIED", "VERIFIED_SIMULATED"]}}))
        t = json.loads(json.dumps(trust))
        for n in t["networks"]:
            n["rpc_url"] = "http://127.0.0.1:9"
        variants.append(("rpc-unavailable", t, None, {"exit": 2, "disposition": "INCONCLUSIVE"}))
        variants.append(("offline", trust, "offline", {"exit": 2, "disposition": "INCONCLUSIVE"}))
        t = json.loads(json.dumps(trust))
        for n in t["networks"]:
            n["kind"] = "GENUINE"
        variants.append(("test-double-declared-genuine", t, "default", {"exit": 1, "disposition": "FAILED"}))
        for name, tr, mode, exp in variants:
            c = ctx.case(S, gen, f"{cat}/{name}", RUNTIME_CLI, exp)
            rep = verifier.run(ctx.product, pkg, tr, profile=None if mode == "default" else SIM, offline=mode == "offline")
            c.observed.update(exit=rep["exit"], disposition=rep["disposition"])
        # historical version: point the manifest binding at another Registry version index
        p = "registry/01-evidence-manifest/binding.json"
        if p in m:
            b = json.loads(m[p])
            key = next((k for k in ("registry_version", "version", "chain_index") if k in b), None)
            if key:
                b[key] = int(b[key]) + 1
                mm = dict(m)
                mm[p] = json.dumps(b).encode()
                pk = forge.new_key(gen, "PACKAGE")
                c = ctx.case(S, gen, f"{cat}/wrong-registry-version-binding", RUNTIME_CLI,
                             {"exit": {"in": [1, 2]}, "disposition": {"not_in": ["VERIFIED", "VERIFIED_SIMULATED"]}})
                rep = verifier.run(ctx.product, forge.write(forge.reseal(mm, pk)), forge.evaluator_trust(trust, pk), profile=SIM)
                c.observed.update(exit=rep["exit"], disposition=rep["disposition"], binding_field=key)
        # path traversal member must be refused before extraction
        c = ctx.case(S, gen, f"{cat}/path-traversal-member", RUNTIME_CLI, {"exit": 1, "escaped": False})
        rep = verifier.run(ctx.product, forge.write(m, extra_raw=[("../escape-" + gen.token()[:8], b"x")]), trust, profile=SIM)
        c.observed.update(exit=rep["exit"], escaped=bool(rep["escapedFiles"]))
    ctx.blocked(S, "genuine-registry-history-and-chain", GENUINE_BLOCK)
