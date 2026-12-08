# Provenance of reused and adapted components

| Component | Source (exact revision) | Licence | In product | Adaptation |
|---|---|---|---|---|
| Package C engines A–F (`veritrace_math`) | `research/veritrace-mathematics` @ `abc5b7a4b4e5594502e04742524b4d075ae79ffb`, `prototypes/mathematical-engines/src/veritrace_math` | LicenseRef-VERITRACE-Private | `src/veritrace_math/` | `jcs.py` only: `import rfc8785` falls back to `_jcs_serializer` when the pinned package is absent, and exports `JCS_BACKEND`. All other files are byte-identical (see the hashes below). |
| JCS serializer substitute | Written in MEC03 | VERITRACE | `src/veritrace_math/_jcs_serializer.py` | New. Differentially tested in `tests/engines/test_jcs_serializer.py`. |
| Third-party vectors (Cyberphone JCS, Wycheproof Ed25519, transparency-dev Merkle) | Same Package C revision, `vectors/` | Per-directory `LICENSE` files kept | `tests/engines/vectors/` | Unchanged, including `PROVENANCE.json`. |
| Independent Node JCS oracle | Same Package C revision, `tests/oracles/jcs_oracle.mjs` | LicenseRef-VERITRACE-Private | `tests/engines/oracles/` | Unchanged. |
| Keccak-256 | `infrastructure/compellio/linux-lab/keccak.py` @ `c5cab7541f6cc69d30c99e5fc181e682c8c94d53` (sha256 `82a52d20…6c7d6`) | VERITRACE | `src/veritrace/registry/keccak.py`, `src/veritrace_verify/keccak.py` | One provenance comment line added. Self-tests run on import. |
| Registry commitment rules | `infrastructure/compellio/linux-lab/registry_commitment.py` @ `c5cab754` (sha256 `8c3eeffd…44e41`) | VERITRACE | `src/veritrace/registry/commitment.py` | `verify_version` is unchanged. `admit` is narrowed to object roots with no outer whitespace, adds a byte bound, and adds TAR-ID parsing and a `WRONG_CONTRACT` outcome. |
| Role-capability matrix | `docs/product/ROLE_CAPABILITY_MATRIX.csv` (sha256 `42fa308a…931e9a`) | VERITRACE | `src/veritrace/data/ROLE_CAPABILITY_MATRIX.csv` | Byte-identical snapshot, checked by `tests/test_security_db.py`. |
| Dashboard section IDs and names | `feature/veritrace-frontend` @ `25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4`, `prototypes/frontend/src/app/sections.ts` | UNLICENSED (project) | `web/app.js` (`SECTIONS`) | IDs, names, groups and modules only. |

## Upstream engine file hashes (before adaptation)

```
93190e96b1c38aabd4fee7febb2eb9b9295ead2342fae9308aceee56b249e183  __init__.py
cfccdaf6353d9a05b1da5e8bc3d735939c7e724e8fb73c269e14fee55135820a  demo.py
04dc97ed90646de05c8e0a9d7d954bdb2ff36f7f35a2d5c1de1cff4f5aee3a94  digest.py
f4c0d5cc4082b1796561cabe80ce247b4319c5eea48598075f352bb472e89257  hashchain.py
d99095f3273d35958dbb7f11bb4beac0febd7a51382704d8c84cccc829240304  jcs.py   (adapted)
978f7ac2a789885b1e8bd955631ada3cbdb34093b88fbb536f6fd3b46f78b2be  merkle.py
e8ba0f114ef9f1ba97a45fb26073b7a2969a728ae2b515df7388e3d3497a996d  outcomes.py
325c7026fb48ffbf4ded945c5480844e40368ffc861113978ff8cce26a22b8c2  raw.py
e5bdbbfcad56cc05c12eb11bb5dbb20654ee1497e9188220754124be7fac12b9  registry.py
38768f5dbab903791037ac91880b965b014887e64bf1063b2b597e542febde0e  signature.py
```

## Runtime dependencies (as installed; no network installs were possible)

The historical MEC03 run used Python 3.13.18, starlette 1.7.0, uvicorn 0.54.0, pydantic 2.13.5, cryptography 50.0.1, pytest 9.1.1, PostgreSQL 16 server binaries, Node 22.23.5 for the oracle and UI, and Playwright 1.63.0 with Chrome. The current product lock records the hash-pinned F04.02 candidate qualified on CPython 3.12 Linux.
