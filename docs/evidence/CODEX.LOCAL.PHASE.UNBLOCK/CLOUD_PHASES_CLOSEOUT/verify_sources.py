from collections import Counter
from hashlib import sha256, shake_256
from io import BytesIO
import json
from importlib import import_module
from pathlib import Path
import re
import subprocess
import sys
from types import ModuleType
from zipfile import ZipFile


OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[5]
PRODUCT = ROOT / ".cache/veritrace-cloud-closeout"
PART1 = ROOT / ".cache/veritrace-part1-checkpoint-a/checkpoint-e72b501"
BASE = "807cd4a1d1b17bf7e47435aa7905becbf0952134"
CLOUD = "d214332f70de1ad4b9dad7fccd93751987b24ae1"
F01 = "619639d2c917ad60a0a00ad931cb6da6cef1c8df"


def git(*args):
    return subprocess.check_output(["git", "-c", f"safe.directory={PRODUCT.as_posix()}", "-C", str(PRODUCT), *args],
                                   timeout=45)


def checksum(data):
    return sha256(data).hexdigest()


def verify_checksums(read, path):
    checks = {}
    for entry in read(path).decode().splitlines():
        claimed, name = re.split(r"\s+", entry, maxsplit=1)
        target = str(Path(path).parent / name.lstrip("*")).replace("\\", "/")
        actual = checksum(read(target))
        assert actual == claimed, target
        checks[target] = actual
    return checks


inventory = json.loads((PRODUCT / "docs/handoff/CLOUD_PHASES_INTEGRATION_INVENTORY.json").read_bytes())
assert inventory["integration_base"] == BASE
git("merge-base", "--is-ancestor", BASE, CLOUD)
manifest = {}
for entry in inventory["files"]:
    name = entry["path"]
    actual = checksum(git("show", f"{inventory['head']}:{name}"))
    assert actual == entry["sha256"], name
    manifest[name] = actual
changed = set(git("diff", "--name-only", BASE, inventory["head"]).decode().splitlines())
assert changed == set(manifest), sorted(changed ^ set(manifest))

route_pattern = re.compile(r'Route\("(/api/v1[^"]+)",\s*\w+(?:,\s*methods=\["(\w+)"\])?\)')


def routes(revision):
    source = "\n".join(git("show", f"{revision}:product/src/veritrace/{name}.py").decode()
                       for name in ("api_soc", "api_cti", "api_bcbcti"))
    return {f"{method or 'GET'} {route}" for route, method in route_pattern.findall(source)}


assert routes(inventory["head"]) - routes(BASE) == set(inventory["routes_added"])
assert routes(BASE) - routes(inventory["head"]) == set(inventory["routes_removed"])
assert not git("diff", "--name-only", BASE, CLOUD, "--", "product/src/veritrace/migrations")
official = ["docs/governance/SOURCE_REGISTER.md", "docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json",
            "docs/architecture/MASTER_ARCHITECTURE_V3.0.md", "docs/architecture/ENGINEERING_ROADMAP.json",
            "docs/security/SECURITY_CONTROL_CATALOG.json", "docs/testing/BLACK_BOX_SCENARIO_CATALOG.json",
            "docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json"]
for name in official:
    assert git("show", f"{BASE}:{name}") == git("show", f"{CLOUD}:{name}"), name


def incoming(name):
    return git("show", f"{CLOUD}:{name}")


paths = git("ls-tree", "-r", "--name-only", CLOUD, "docs/evidence/CLOUD_PHASES",
            "docs/evidence/F05_INTEGRATED_RUN/E-cloud-5cb6b0d", "docs/research/EXP05_SYNTHETIC_PILOT",
            "docs/research/EXP05_SENSITIVITY").decode().splitlines()
sealed = {}
for name in (path for path in paths if path.endswith("/SHA256SUMS")):
    sealed.update(verify_checksums(incoming, name))
part1 = verify_checksums(lambda path: (PART1 / path).read_bytes(), "SHA256SUMS")

math_package = ModuleType("veritrace_math")
math_package.__path__ = [str(PRODUCT / "product/src/veritrace_math")]
sys.modules[math_package.__name__] = math_package
jcs = import_module("veritrace_math.jcs")

name = "product/src/veritrace_math/jcs.py"
baseline = ModuleType("veritrace_math.baseline_jcs")
baseline.__package__ = "veritrace_math"
exec(compile(incoming(name), name, "exec"), baseline.__dict__)
numeric = {}
for token in (b"9007199254740993.0", b"9007199254740993e0"):
    before = baseline.canonicalize(token)
    try:
        jcs.canonicalize(token)
    except jcs.UnsupportedValue as refusal:
        numeric[token.decode()] = {"before": before.decode(), "after": str(refusal),
                                   "explicitLegacy": jcs.canonicalize(token, admission=jcs.ADMISSION_C01_LEGACY).decode()}
    else:
        raise AssertionError(token)

retained = ROOT / "docs/evidence/CODEX.LOCAL.GENUINE.04.EXECUTE/GENUINE_WORKFLOW_PACKAGE.zip"
package = retained.read_bytes()
package_digest = checksum(package)
assert package_digest == "ec26fb329b7f6cb0bd660662282d48c721d8ea32f8071a81b34f0c4b8ff47ed3"
assert len(package) == 7350
historical = {}
with ZipFile(BytesIO(package)) as archive:
    for entry in archive.infolist():
        if entry.filename.endswith(".json"):
            content = archive.read(entry)
            before = baseline.canonicalize(content)
            after = jcs.canonicalize(content)
            assert before == after, entry.filename
            historical[entry.filename] = checksum(after)
assert historical

math_files = {}
for module in ("merkle.py", "signature.py"):
    pinned = git("show", f"{F01}:prototypes/mathematical-engines/src/veritrace_math/{module}")
    assert (PRODUCT / "product/src/veritrace_math" / module).read_bytes() == pinned
    math_files[module] = checksum(pinned)


def load_primitive(name, contents):
    module = ModuleType(name)
    exec(compile(contents, name, "exec"), module.__dict__)
    return module.keccak256


reference_path = "prototypes/mathematical-engines/f01/src/veritrace_f01/keccak_ref.py"
pinned_keccak = git("show", f"{F01}:{reference_path}")
reference_keccak = load_primitive("f01_reference_keccak", pinned_keccak)
keccak_paths = ("product/src/veritrace_verify/keccak.py", "product/src/veritrace/registry/keccak.py")
inputs = [shake_256(str(size).encode()).digest(size) for size in (*range(301), 4096, 8193)]
reference_results = [reference_keccak(value) for value in inputs]
for path in keccak_paths:
    primitive = load_primitive(path, (PRODUCT / path).read_bytes())
    assert [primitive(value) for value in inputs] == reference_results, path

case_file = "docs/evidence/F05_INTEGRATED_RUN/E-cloud-5cb6b0d/cases.jsonl"
cases = [json.loads(line) for line in incoming(case_file).splitlines()]
assert len({case["case"] for case in cases}) == len(cases)
output = {
    "base": BASE, "incoming": CLOUD,
    "incomingProductTree": git("rev-parse", f"{CLOUD}:product").decode().strip(),
    "incomingCommitsAfterBase": int(git("rev-list", "--count", f"{BASE}..{CLOUD}")),
    "incomingChangedFiles": len(git("diff", "--name-only", BASE, CLOUD).splitlines()),
    "inventoryHead": inventory["head"], "inventoryFiles": len(manifest), "inventoryFileHashesVerified": manifest,
    "addedRoutes": sorted(inventory["routes_added"]), "migrationsAddedByCloud": [],
    "sealedHashesVerified": sealed, "part1HashesVerified": part1,
    "officialSourceHashes": {name: checksum(incoming(name)) for name in official},
    "f05HistoricalCases": Counter(case["status"] for case in cases),
    "f01Source": F01, "f01NumericObservations": numeric,
    "f01AlreadyIntegratedBlobHashes": math_files,
    "f01KeccakDifferential": {"referenceSha256": checksum(pinned_keccak), "inputCount": len(inputs),
                              "matchedImplementations": list(keccak_paths)},
    "historicalPackageSha256": package_digest, "historicalCanonicalJsonSha256": historical,
    "historicalCompatibilityScope": "Offline comparison of old and new JCS on every JSON package member",
}
(OUT / "SOURCE_OBSERVATION.json").write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({name: output[name] for name in ("incomingCommitsAfterBase", "incomingChangedFiles",
                                                 "inventoryFiles", "f05HistoricalCases", "f01NumericObservations")}))
