"""Read the two named F05 reports and retain the report identities and obligation titles."""

from base64 import b64decode
from hashlib import sha1, sha256
import json
import re
import subprocess

from run_fixture import EVIDENCE


COMMIT = "bf7d8aba0e9f7cf1eaad974a4439aae75a9018de"
REPORTS = ("F05_RELEASE_CANDIDATE_ASSESSMENT.md", "F05_UNRESOLVED_DEFECT_REGISTER.json")


def main():
    evidence = {}
    for name in REPORTS:
        path = f"validation/f05/reports/{name}"
        result = subprocess.run(
            ["gh", "api", "--method", "GET", f"repos/hatezeka/VERITRACE/contents/{path}", "-f", f"ref={COMMIT}"],
            check=True, capture_output=True, timeout=30,
        )
        response = json.loads(result.stdout)
        payload = b64decode(response["content"])
        assert sha1(f"blob {len(payload)}\0".encode() + payload).hexdigest() == response["sha"], path
        assert response["path"] == path
        row = {"path": path, "gitBlob": response["sha"], "sha256": sha256(payload).hexdigest()}
        text = payload.decode("utf-8")
        if path.endswith(".md"):
            ids = sorted(set(re.findall(r"\bCR-\d\d\b", text)))
            assert ids == [f"CR-{i:02}" for i in range(1, 13)]
            row["obligations"] = {
                match.group(1): match.group(2).strip() for match in re.finditer(
                    r"(?m)^\|\s*\**(CR-\d\d)\**\s*\|\s*([^|\n]+)\|", text
                )
            }
            row["obligationIds"] = ids
        else:
            row["defectIds"] = sorted(set(re.findall(r"\bDEF-F05-\d\d\b", text)))
        evidence[name] = row
    result = {"commit": COMMIT, "reports": evidence, "scope": "Named publication reports and obligation identities"}
    (EVIDENCE / "F05_OBLIGATION_INTAKE.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                                      encoding="utf-8", newline="\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
