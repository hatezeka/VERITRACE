# MEC04.02 addendum to the MEC04 verification contract

This addendum amends [MEC04_VERIFICATION_CONTRACT.md](MEC04_VERIFICATION_CONTRACT.md). That file is kept
unchanged as history. Where the two differ, this addendum governs. It applies to both the producer gateway
and the independent verifier.

## A1. Registry raw-route representation

The rule covers the two raw routes:

- `GET /api/v1/TAR/version/raw/{tarId}:{version}`
- `GET /api/v1/TAR/receipt/raw/{receiptID}`

1. **Request.** Each request carries exactly `Accept: text/plain`. A JSON-first or wildcard header is
   non-conforming.
2. **Representation accepted.** Only one response shape is accepted:
   - status 200;
   - media type `text/plain` (case-insensitive);
   - `charset` absent, `utf-8` or `utf8`;
   - body at most 1 MiB;
   - body valid UTF-8 under strict decoding.

   UTF-8 decoding validates the body only. The comparison always uses the raw bytes.
3. **Comparison.** The response body must equal the exact submitted payload bytes. Nothing is changed before
   comparing:
   - no JSON-string decoding or quote stripping;
   - no Unicode normalization;
   - no re-serialization;
   - no trimming of whitespace, CR/LF or a BOM.

   This holds because admitted payloads carry no outer whitespace (P04.03L), so the root raw text the
   Registry returns is the payload itself.
4. **Unsupported representation.** A 200 response that fails A1.2 is `REGISTRY_REPRESENTATION_UNSUPPORTED`.
   Examples are `application/json`, `text/html`, another charset, a missing Content-Type, invalid UTF-8 or an
   oversized body.
   - It is retryable.
   - It is never INVALID and never VERIFIED.
   - The verifier reports it as UNAVAILABLE, so the result is INCONCLUSIVE.
5. **Mismatch.** A conforming representation whose bytes differ from the payload is `REGISTRY_MISMATCH`
   (INVALID). This includes quoted bytes mislabelled as `text/plain` and a trailing newline.
6. **Missing.** A 404 on `receipt/raw` is a mismatch. A transport failure is UNAVAILABLE.
7. **Structured routes keep JSON negotiation.** The structured receipt route
   `GET /api/v1/TAR/receipt/{id}` is unchanged.
8. **Distinct representations.** Five representations are kept distinct and never substituted for one
   another:
   - raw evidence bytes;
   - the RFC 8785 canonical payload;
   - the Registry lexical (root raw text) representation;
   - the HTTP representation (content negotiation);
   - the on-chain SHA-256 checksum.

## A2. Read-only requalification of a terminal INVALID commitment

1. **Scope.** Only an intent in state INVALID can be requalified. It must have a TAR identifier, the exact
   payload and a retained acknowledged write response (DISPATCH 200/201 or RECONCILE 200).
2. **Authority.**
   - Requalifying needs `registry.requalify` (CAP-12-01 `request`, the custodian). The HTTP route is
     `POST /api/v1/registry/intents/{id}/requalifications`.
   - Reading needs `registry.read` (custodian or auditor). An auditor can therefore read requalifications but
     cannot create one.
   - Denial is a resource-scoped 404, and other tenants also get 404.
   - The operator must give a reason of 10 to 2000 characters.
3. **Record.** Each requalification creates a new row in `vt.reg_requalification`.
   - The row links to the intent and copies the original state, reason and attempt.
   - It records the references: TAR, version, payload SHA-256, receipt, transaction and genesis.
   - It records the dispatch count before and after, the classification, the full observation, the requester,
     the correlation identifier and timestamps.
   - The audit chain records PENDING and then SUCCESS or FAILED.
   - Completed rows are immutable: a trigger refuses UPDATE and DELETE. The runtime role cannot update
     reference columns.
   - Tenant isolation is enforced with FORCE RLS.
   - A unique partial index allows at most one RUNNING requalification per intent.
4. **No redispatch.**
   - The observation runs inside `transport.read_only()`: any non-GET Registry request is refused before it is
     sent, and RPC is limited to the read-method allow-list.
   - The dispatch path is not called.
   - The DISPATCH count is checked before and after. A change forces `UNRESOLVED`.
5. **Outcome.** The full MEC04 observation is re-run independently, including the Registry raw routes,
   receipt, event, bytecode, genesis and confirmation.
   - `REQUALIFIED_BOUND` requires all of the following:
     - classification `VERIFIED_INTEGRITY`;
     - observed upstream kind `GENUINE_LAB`;
     - observed upstream kind equal to the original intent's;
     - no conflict with the retained TAR, version, transaction, genesis or Registry receipt.
   - On a TEST DOUBLE the outcome is `REQUALIFIED_SIMULATED`.
   - A contradiction gives `REFERENCE_CONFLICT`.
   - An INVALID class gives `STILL_INVALID`.
   - Anything else gives `UNRESOLVED`.
6. **Original verdict.** The intent's state, reason, attempts, bindings and work items are never changed. The
   product reports the combination as `product_disposition`:
   - `REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED`; or
   - `REQUALIFIED_SIMULATED_ORIGINAL_INVALID_RETAINED`.

   Changing the canonical terminal disposition itself needs a separate approved decision.
7. **Independent confirmation.** `veritrace registry export-commitment` writes the exact payload, the
   retained write response and the intent identity (read-only). `veritrace_verify verify-commitment` then
   re-derives every external check without trusting the gateway. A requalification is not evidence of
   genuine verification until this independent check also returns `VERIFIED` (exit 0) under the `anchored`
   profile against the genuine network.
