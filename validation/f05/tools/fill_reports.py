"""Splice generated tables into the F05 reports.

    python3 tools/fill_reports.py runs/<run> reports/*.md

A report marks each insertion point with ``<!-- TABLE:name -->`` ... ``<!-- /TABLE:name -->``; everything between
the two markers is replaced by the fragment of the same name from tools/build_tables.py.
"""
import re
import subprocess
import sys
from pathlib import Path

run, reports = sys.argv[1], sys.argv[2:]
gen = subprocess.run([sys.executable, str(Path(__file__).with_name("build_tables.py")), run], capture_output=True,
                     text=True, check=True).stdout
frags = {}
for part in re.split(r"\n<!-- TABLE:", gen)[1:]:
    name, body = part.split(" -->\n", 1)
    frags[name.strip()] = body.strip("\n")
for rp in reports:
    p = Path(rp)
    s = p.read_text()
    for name, body in frags.items():
        s = re.sub(rf"<!-- TABLE:{re.escape(name)} -->.*?<!-- /TABLE:{re.escape(name)} -->",
                   lambda m, n=name, b=body: f"<!-- TABLE:{n} -->\n{b}\n<!-- /TABLE:{n} -->", s, flags=re.S)
    p.write_text(s)
print("filled", len(frags), "fragments into", len(reports), "reports")
