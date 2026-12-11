# Cards follow-up: limits and end card match VIDEO_SCRIPT.md (12 December 2026)

**Problem (reproduced).** On `4082910` the cards disagreed with VIDEO_SCRIPT.md at `8aa70ab`:

- shot 7 in the script: Card: "Laboratory build · local chain · laboratory keys · custody records unsigned · BCBCTI submission tested on a test double". Next: managed keys, genuine BCBCTI, an MSSP pilot
- `07_limits.png` on `4082910`: no "BCBCTI submission tested on a test double" line, and "Next" read
  "BCBCTI and Explorer in the daily workflow" instead of "genuine BCBCTI" (`before_07_limits.png`).
- shot 8 in the script: VERITRACE (github.com/hatezeka/VERITRACE), tag `veritrace-challenge3-submission-v2`, `[OWNER: contact]`
- `08_end.png` on `4082910` named tag `veritrace-challenge3-submission-v3`, which does not exist yet.

**Change.** `cards.py`: the limits card prints the three limit lines and the three next steps of shot 7; a run's
line changes only with `--testnet-recorded` or `--bcbcti-recorded`. The end card's tag is `--tag`, defaulting to
the existing `veritrace-challenge3-submission-v2`.

**After.** `after_07_limits.png` and `after_08_end.png`, regenerated with the defaults.
