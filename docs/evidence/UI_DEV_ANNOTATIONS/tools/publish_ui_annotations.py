"""Copy the UI_DEV_ANNOTATIONS records into docs/evidence/UI_DEV_ANNOTATIONS of the worktree.

    py -3.14 -X utf8 publish_ui_annotations.py <worktree>

Text files: the host home directory is replaced by <HOST_HOME> (every spelling: C:\\Users\\<user>, C:/Users/<user>,
/c/Users/<user>, /mnt/c/Users/<user>, JSON-escaped backslashes). Nothing else is changed. PNG files are copied byte
for byte. SANITIZATION.json lists each changed file with its raw and published SHA-256 and the replacement count.
Refuses to overwrite a file that already exists in the target.
"""
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

RUNS = Path(__file__).resolve().parent
LOCAL = RUNS / 'evidence' / 'UI_DEV_ANNOTATIONS_LOCAL'
GATES = RUNS / 'evidence' / 'UI_DEV_ANNOTATIONS'
SEP = r'(?:\\\\|\\|/)'
HOME = re.compile(r'(?i)(?:/mnt/c|/c|c:)' + SEP + 'Users' + SEP + re.escape(Path.home().name))
BINARY = {'.png'}

# (source, destination relative to the evidence directory)
COPIES = [
    (LOCAL / 'screenshots-before', 'screenshots/before'),
    (LOCAL / 'screenshots-after', 'screenshots/after'),
    (LOCAL / 'marker-scan-before.txt', 'marker-scan-before.txt'),
    (LOCAL / 'marker-scan-after.txt', 'marker-scan-after.txt'),
    (LOCAL / 'lab', 'lab'),
    (LOCAL / 'live-suite-before', 'live-suite/before-r1'),
    (LOCAL / 'live-suite-before-r2', 'live-suite/before-r2'),
    (LOCAL / 'live-suite-after', 'live-suite/after'),
    (LOCAL / 'veritrace-lab-before.txt', 'veritrace-lab/before.txt'),
    (LOCAL / 'veritrace-lab-stop.txt', 'veritrace-lab/stop.txt'),
    (LOCAL / 'ports-free.txt', 'veritrace-lab/ports-free.txt'),
    (GATES / 'BEFORE_FRONTEND', 'frontend-gates/before'),
    (GATES / 'AFTER_FRONTEND', 'frontend-gates/after'),
    (RUNS / 'ui_lab.py', 'tools/ui_lab.py'),
    (RUNS / 'ui_shots.cjs', 'tools/ui_shots.cjs'),
    (RUNS / 'scan_markers.py', 'tools/scan_markers.py'),
    (RUNS / 'cmp_live.py', 'tools/cmp_live.py'),
    (RUNS / 'frontend_run.sh', 'tools/frontend_run.sh'),
    (RUNS / 'publish_ui_annotations.py', 'tools/publish_ui_annotations.py'),
    (RUNS / 'harness' / 'vscode_run.py', 'tools/harness/vscode_run.py'),
]
EXTRA = {  # files of the worktree (relative to it), copied under another name
    'tools/playwright.live.local.config.ts.txt': 'product/frontend/playwright.live.local.config.ts',
}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def files(src: Path):
    if src.is_file():
        yield src, Path()
    else:
        for p in sorted(src.rglob('*')):
            if p.is_file() and '__pycache__' not in p.parts:
                yield p, p.relative_to(src)


def main() -> None:
    out = Path(sys.argv[1]) / 'docs' / 'evidence' / 'UI_DEV_ANNOTATIONS'
    plan = []
    for src, dest in COPIES:
        if not src.exists():
            sys.exit(f'missing source: {src}')
        for p, rel in files(src):
            plan.append((p, out / dest / rel if rel != Path() else out / dest))
    for dest, src in EXTRA.items():
        plan.append((Path(sys.argv[1]) / src, out / dest))
    for _, d in plan:
        if d.exists():
            sys.exit(f'refusing to overwrite: {d}')
    sanitized = {}
    for src, dst in plan:
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = src.read_bytes()
        if src.suffix.lower() in BINARY:
            shutil.copyfile(src, dst)
            continue
        text = raw.decode('utf-8')
        new, n = HOME.subn('<HOST_HOME>', text)
        data = new.encode('utf-8')
        dst.write_bytes(data)
        if n:
            sanitized[dst.relative_to(out).as_posix()] = {'rawSha256': sha(raw), 'publishedSha256': sha(data),
                                                          'replacements': n}
    (out / 'SANITIZATION.json').write_text(json.dumps({'replacement': '<HOST_HOME>',
                                                       'pattern': 'publish_ui_annotations.HOME (the host home directory)',
                                                       'files': sanitized}, indent=2) + '\n',
                                           encoding='utf-8', newline='\n')
    print(f'copied {len(plan)} file(s); sanitized {len(sanitized)}')


if __name__ == '__main__':
    main()
