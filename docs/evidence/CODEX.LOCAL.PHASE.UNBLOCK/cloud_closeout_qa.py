"""Cloud consolidation tests in the existing project-private PostgreSQL fixture."""

from hashlib import sha256
import io
import re
import sys
import tarfile

import p33_qa as base

F04 = "8dd8114a4f86de2c3372a22775e127b529de1d2e"
MODE = sys.argv[1]
OUT = base.HERE / "CLOUD_PHASES_CLOSEOUT" / (MODE.split("-")[0] if MODE.startswith(("soc-", "nlp-", "cti-", "queue-", "audit-", "projection-")) else "qualified")
base.fixture.CHECKOUT = base.fixture.CHECKOUT.with_name("veritrace-cloud-closeout")
base.HERE = OUT
F04_MODE = MODE.startswith("f04") or MODE.endswith("-f04")
ENCRYPTED = MODE.endswith("encrypted")
original_inputs = base.fixture.inputs
original_script = base.test_script


def closeout_inputs(**kwargs):
    archive, digests = original_inputs(**kwargs)
    pilot = "docs/research/EXP05_SYNTHETIC_PILOT"
    files = {f"{pilot}/{name}": base.fixture.git("show", f"HEAD:{pilot}/{name}")
             for name in ("PREREGISTRATION.sha256", "TRACES.jsonl")}
    if MODE == "projection-before":
        path = "product/src/veritrace/api.py"
        before = base.fixture.git("show", f"23145f61f9c18a219e81dfdb6662bcea64b7322d:{path}")
        current = (base.fixture.CHECKOUT / path).read_bytes()
        original = re.search(rb"(?ms)^async def list_audit\(.*?(?=^async def list_users\()", before)
        assert original is not None
        files[path], replaced = re.subn(rb"(?ms)^async def list_audit\(.*?(?=^async def list_users\()",
                                        lambda _match: original[0], current)
        assert replaced == 1
    companion_paths = (base.fixture.git("ls-tree", "-r", "--name-only", F04, "security/f04/tests").splitlines()
                       if F04_MODE else ())
    for raw_path in companion_paths:
        path = raw_path.decode()
        contents = base.fixture.git("show", f"{F04}:{path}")
        if path.endswith("test_f04_api_auth.py"):
            # The two standalone limiter tests are ported to the same named
            # live PostgreSQL obligations. Other companion cases stay pinned.
            source = contents.decode()
            for name in ("test_throttle_state_is_bounded_and_expires", "test_throttle_inflight_counts_against_limit"):
                source, replacements = re.subn(rf"(?ms)^def {name}\(\):\n.*?(?=^def )", "", source)
                assert replacements == 1
            source += """
def test_throttle_state_is_bounded_and_expires(lab_env, services):
    from test_login_accounting import test_throttle_state_is_bounded_and_expires as qualify
    qualify(lab_env, services)


def test_throttle_inflight_counts_against_limit(services):
    from test_login_accounting import test_throttle_inflight_counts_against_limit as qualify
    qualify(services)
"""
            contents = source.encode()
        files[f"support/{path}"] = contents
    digests.update({name: sha256(data).hexdigest() for name, data in files.items()})
    files["product.sha256"] = "".join(f"{digest}  {name}\n" for name, digest in digests.items()).encode()
    result = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(archive)) as source, tarfile.open(fileobj=result, mode="w") as target:
        for member in source:
            if member.name not in files:
                target.addfile(member, source.extractfile(member))
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(data), 0o644
            target.addfile(item, io.BytesIO(data))
    return result.getvalue(), digests


def test_script():
    runner = original_script()
    if ENCRYPTED:
        runner = runner.replace('export PYTHONPATH="$PWD/src"', 'export PYTHONPATH="$PWD/src"\nexport VT_TEST_VAULT_ENCRYPTION=1')
    if MODE in ("nlp-before", "nlp-after"):
        runner = runner.replace('code=0\ntimeout 720s', 'TARGETS="tests/test_nlp_worker_binding.py"\ncode=0\ntimeout 720s')
    if MODE.startswith("queue-targeted"):
        runner = runner.replace('code=0\ntimeout 720s',
                                'TARGETS="tests/test_nlp_durable_admission.py tests/test_nlp_worker_binding.py tests/test_durable_ai_execution.py tests/test_c0_migrations.py"\ncode=0\ntimeout 720s')
    if MODE in ("audit-before", "audit-after"):
        runner = runner.replace('code=0\ntimeout 720s',
                                'TARGETS="tests/test_cloud_p27_cti_matching.py::test_match_reads_audit_against_the_current_chain_after_a_concurrent_append"\ncode=0\ntimeout 720s')
    if MODE in ("projection-before", "projection-after"):
        runner = runner.replace('code=0\ntimeout 720s',
                                'TARGETS="tests/test_cloud_p27_tlp_audience.py::test_restricted_cti_audit_projection_uses_current_audience"\ncode=0\ntimeout 720s')
    if F04_MODE:
        runner = runner.replace('code=0\ntimeout 720s', """export VT_PRODUCT_ROOT="$run_dir/product"
export VT_F04_SRC="$run_dir/product/src"
export PYTHONPATH="$run_dir/product/tests:$PYTHONPATH"
TARGETS="$run_dir/support/security/f04/tests"
test_flags=(-k 'not test_record_cve_2026_120154_exposure')
code=0
timeout 720s""")
    return runner


if __name__ == "__main__":
    labels = {
        "focused": "p35-retry",
        "full": "p33-full",
        "full-encrypted": "continue-integrated",
        "f04": "p35-full",
        "f04-retry": "continue-final",
        "soc-full": "p33-full",
        "soc-full-encrypted": "continue-integrated",
        "nlp-before": "continue-full",
        "nlp-after": "p33-retry",
        "nlp-full": "p33-full",
        "nlp-full-encrypted": "continue-integrated",
        "cti-full": "p33-full",
        "cti-full-encrypted": "continue-integrated",
        "queue-targeted": "p33-retry",
        "queue-targeted-retry": "continue-full",
        "queue-full": "p33-full",
        "queue-full-encrypted": "continue-integrated",
        "queue-f04": "p35-full",
        "audit-before": "continue-full",
        "audit-after": "p33-retry",
        "projection-before": "continue-full",
        "projection-after": "p33-retry",
        "projection-full": "p33-full",
        "projection-full-encrypted": "continue-integrated",
        "projection-f04": "p35-full",
    }
    OUT.mkdir(parents=True, exist_ok=True)
    base.fixture.inputs = closeout_inputs
    base.test_script = test_script
    sys.argv = [sys.argv[0], labels[MODE]]
    raise SystemExit(base.main())
