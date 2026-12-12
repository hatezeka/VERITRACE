# Video scene 4: every genuine record (12 December 2026)

**Problem (reproduced).** On `c862971`, scene 4 ran against the evidence tree of `f06cf3f`, the integration head
after runs B and C (`before_scene4.txt`). It showed one record only, `COMPETITION_GENUINE_PROFILE`. Three records
were skipped:
- the AUTH-02 run of 10 December (`COMPETITION_GENUINE`), which VIDEO_SCRIPT shots 4 and 5 need;
- the BCBCTI submission, whose output is `summary.json`, not `RECORD.json`;
- the Shadownet run, which stopped before its record, so only `run-context/RUN_CONTEXT.json` exists.

**Change.** `scripts/video_demo.py`:
- scene 4 walks the four kinds of genuine run, oldest first;
- for each kind it shows the later complete run (`*_V4`) when it exists, and otherwise the earlier one;
- it reads all three record formats, labels a partial run `· PARTIAL`, and checks both `SHA256SUMS` files;
- `--records` selects directories.

New test `test_scene4_shows_every_genuine_record_format_and_prefers_the_later_run`.

**After.**

| | Before | After |
|---|---|---|
| Records shown (`*_scene4.txt`) | 1 | 4: AUTH-02, AUTH-03, Shadownet `PARTIAL`, BCBCTI `PARTIAL` |
| `tests/test_video_demo.py` (`*_pytest.txt`) | 1 failed, 6 passed | 7 passed |

Every checksum in the output is OK.
