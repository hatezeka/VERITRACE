# Historical notice for MEC03 evidence (added under MEC03.PUBLICATION)

All Registry and chain outcomes in this directory came from the TEST DOUBLE `product/lab/registry_double.py`. None of them is a genuine Compellio or blockchain commitment.

This evidence was produced at code `94571ee`, before finding **PUB-01** was corrected. At that code:
- the verifier reported `VERIFIED` (exit 0) and the evidence record reported `CONFIRMED_COMMITMENT` for test-double commitments;
- trust networks did not declare a kind;
- package observations stated `INDEPENDENTLY_VERIFIED_ON_CHAIN`.

These files are kept byte-for-byte as the historical record and are not rewritten. Under the corrected code, the same run yields:
- `SIMULATED_COMMITMENT_TEST_DOUBLE`;
- verifier `INCONCLUSIVE` (exit 2) under the default `anchored` profile;
- `VERIFIED_SIMULATED` (exit 4) under `--profile simulated-anchor`.

See `docs/evidence/MEC03_PUBLICATION/` and `docs/reports/MEC03_PUBLICATION_REPORT.md`.
