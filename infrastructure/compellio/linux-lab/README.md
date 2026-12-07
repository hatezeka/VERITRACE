# P04.03L Linux laboratory

An isolated Linux cloud laboratory for the pinned Compellio Registry, the unpatched BCBCTI and a source-built Foundry Anvil. It does not touch or replace the Windows-native laboratory, and it does not repair Windows Docker storage. All services bind to `127.0.0.1`. Only synthetic fixtures and Anvil's deterministic development accounts are used. The signer key is read at runtime from Anvil's `--config-out` file and is never written to evidence.

Pinned inputs and deviations are listed in [linux-toolchain.json](linux-toolchain.json). The evidence is in [docs/evidence/P04.03L](../../../docs/evidence/P04.03L), and the findings are in the [P04.03L report](../../../docs/reports/P04.03L_ENGINEERING_REPORT.md).

## Files

| File | Purpose |
|---|---|
| `keccak.py` | Dependency-free Keccak-256, self-tested against published vectors and cross-checked against selectors embedded in the Registry bytecode |
| `lablib.py` | Process control, raw-byte HTTP capture, independent JSON-RPC chain reads |
| `p0403l.py` | Experiments E0–E7; each verdict is computed from captured bytes and chain reads |
| `registry_commitment.py` | Commitment admission rules and the version classifier, following the independent verifier contract's outcome names |
| `test_registry_commitment.py` | 14 tests, including mutation rejection and replay of the recorded E3 runs |
| `ilcmp/` | Token-resolved IL comparator used for the source-to-image check |

## Reproduce

Run from an Ubuntu 24.04 host that has Docker, Rust and Python 3.12+. `W` is any scratch directory outside the repository.

```bash
apt-get install -y dotnet-sdk-8.0 dotnet-sdk-10.0
```

```bash
git clone https://github.com/compellio/DCAP.Web $W/registry && git -C $W/registry checkout 341ddd7a9b171c89b0411ce63199cb0b41623379
```

```bash
git clone https://github.com/compellio/bcbcti $W/bcbcti && git -C $W/bcbcti checkout 0670c345a2ebb01cdeb5ce041bb587f8a0d63871
```

```bash
git clone --depth 1 --branch v1.5.1 https://github.com/foundry-rs/foundry $W/foundry
```

```bash
(cd $W/foundry && SVM_RELEASES_LIST_JSON=$W/solc-bin/linux-amd64/list.json cargo build --release --locked -p anvil)
```

```bash
(cd $W/registry && dotnet restore --use-lock-file -r linux-x64 && dotnet publish -c Release -r linux-x64 --self-contained false --no-restore -o $W/build/registry)
```

```bash
(cd $W/bcbcti && dotnet restore --use-lock-file -r linux-x64 && dotnet publish -c Release -r linux-x64 --self-contained false --no-restore -o $W/build/bcbcti)
```

```bash
python3 p0403l.py --work $W/lab --anvil $W/foundry/target/release/anvil --registry $W/build/registry/Compellio.DCAP.Web.dll --bcbcti $W/build/bcbcti/BCBCTI.dll --registry-src $W/registry --bcbcti-src $W/bcbcti --out $W/evidence
```

To run the same experiments against the locked Registry image, add `--registry-image ghcr.io/compellio/dcap-web@sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7`. That requires a running Docker daemon and the developer's standalone-lab authorization.

```bash
python3 -m unittest -v test_registry_commitment
```

E5 measures a race, so its counts vary between runs; its qualitative outcome does not. Every other experiment summary is expected to reproduce exactly.
