# F04 component integration contracts

These components are **not activated** in any product module (`grep vt_f04 product/` finds 0 imports). Each consumer integrates under its own package's authority. Pin the version and verify the file SHA-256 in `security/f04/COMPONENTS.json`.

| Component | Version | File | Tests |
|---|---|---|---|
| `vt_f04.ai_guard` | 1.0.0 | `security/f04/src/vt_f04/ai_guard.py` | `tests/test_f04_ai_guard.py` (8) |
| `vt_f04.vault_guard` | 1.0.0 | `security/f04/src/vt_f04/vault_guard.py` | `tests/test_f04_vault_archive.py` (11, 5 of which exercise the product `ObjectStore`) |
| `vt_f04.inventory` | 1.0.0 | `security/f04/src/vt_f04/inventory.py` | Byte-reproducible output from `tools/build_inventory.py` |

Licence: `LicenseRef-VERITRACE-Private` (project-authored). The only runtime dependencies are the Python standard library and `cryptography` (vault_guard's `EnvelopeCipher` only).

## 1. F02 Artificial Intelligence and M20 LLM/RAG: `ai_guard` 1.0.0

**Guarantees.** All of these are structural and deterministic, and each is tested with a synthetic adversarial corpus:

- `retrieval_filter(tenant_id)` returns the mandatory server-side retrieval constraint. An empty tenant raises `NO_TENANT_CONTEXT`.
- `authorize_retrieved(tenant_id, docs)` is the post-retrieval check:
  - a foreign-tenant document raises `CROSS_TENANT_RETRIEVAL` (it is never silently dropped);
  - duplicate document IDs, more than 20 documents, or a document over 64,000 characters are refused.
- `wrap_untrusted(doc)` encloses document text in a per-call random boundary. Boundary markers inside the content are neutralised and invisible or bidirectional characters are removed.
- `ground_answer(answer, docs)`:
  - accepts a sentence only if every citation is `[cite:DOC "quote"]`;
  - DOC must be an authorized retrieved document;
  - the quote must occur verbatim (whitespace-normalised) in that document;
  - anything else is **withheld**, never repaired.
- `redact(text)` covers VERITRACE session tokens, PEM private keys, JWTs, AWS access keys, password assignments and 32-byte hex keys.
- `ToolPolicy.authorize(...)` denies by default. It requires an exact argument schema, regex-validated values, the tenant argument to equal the session tenant, and a role capability from the matrix. Write-capable tools require a `human_approval_id`.
- `requires_human_review(...)` returns the reasons a response must go to a human.
- Bounds: 32,000 input characters, 16,000 output characters.

**Not guaranteed:**

- `scan_injection` is **heuristic**. An empty result does not mean the text is safe.
- Prompt injection is **not eliminated**.

**The consumer must:**

1. Apply `retrieval_filter` inside the retriever's query, server-side. It must never be taken from the prompt.
2. Call `authorize_retrieved` on every result set **before** the model sees it, and treat a violation as a security event.
3. Pass all evidence and CTI text through `wrap_untrusted`.
4. Run `ground_answer` and return only `accepted` sentences, with the `withheld` count shown to the user.
5. Run `redact` on model output before display or logging.
6. Route all tool calls through `ToolPolicy.authorize`, using capabilities from `ROLE_CAPABILITY_MATRIX.csv`.
7. Enforce `requires_human_review`.

**Constraints:**

- Frozen B01, B02 and B03 evaluation candidates and private holdouts must **not** be modified or tuned against.
- Integration produces a new runtime identity, evaluated separately.

**Open dependency item (F02/B03):** diskcache CVE-2025-69872 (F04-DEP-05). Confirm at runtime that the `llama_cpp.server` cache is disabled, or that its directory is private to the service user.

## 2. MEC06 Evidence Vault and Master Engineering: `vault_guard` 1.0.0

**Guarantees:**

- `safe_display_name(name)` neutralises control, bidirectional, invisible and path characters and reserved device names, and limits the name to 255 characters. Use it for display and `Content-Disposition` only, **never** for storage paths (storage stays content-addressed).
- `inspect_zip(path, ...)` is a decision made before any member is decompressed. It checks:
  - entry count;
  - safe relative names, rejecting `..` and absolute paths;
  - duplicates, plus case-folded and NFC-normalised name collisions;
  - symlink entries and encryption flags;
  - per-entry and total declared size;
  - per-entry compression ratio.

  Nothing is extracted to disk and nothing is executed.
- `read_member_bounded(zf, info)` reads at most the declared size + 1 and refuses a size mismatch.

**`EnvelopeCipher` is an encryption-at-rest CANDIDATE only.**

- **Status:** BLOCKED on PD-04. It must not be wired into the product or described as implemented protection.
- **What it does:** AES-256-GCM with a fresh per-object data key, wrapped under a caller-supplied 32-byte KEK. The associated data binds the domain, tenant and object SHA-256, and the plaintext digest is checked again on open.
- **What it lacks:** key generation policy, custody, rotation, revocation, escrow, re-encryption and backup interaction. PD-04 must decide these first.

**The consumer must:**

1. Keep the patch's `_open_regular` (`O_NOFOLLOW`, `O_NONBLOCK`, `S_ISREG`) for every vault read.
2. Use `inspect_zip` before reading any untrusted archive.
3. Never execute uploaded evidence.
4. Integrate `EnvelopeCipher` only after PD-04 approval, with migration of existing plaintext objects designed and tested separately.

## 3. Master Engineering

- **Product patch.** `F04-INT-01_product_hardening.patch` (see `F04_MASTER_ENGINEERING_HANDOFF.md`). It is the only F04 change to product code.
- **Throttle and verification bounds are per process.** `_Throttle` belongs to each `IdentityService` instance, and `_HASH_SLOTS` is a module-level semaphore. With N worker processes or replicas:
  - failed-login allowance becomes up to N × `login_max_failures` per window;
  - concurrent verifications become up to N × 4.

  No distributed rate-limiting guarantee is claimed. A shared limiter (for example, in PostgreSQL or at the proxy) is required before running more than one process.
- **Dependency inventory.** Re-run `tools/build_inventory.py` after any lock change and compare the SBOM.
