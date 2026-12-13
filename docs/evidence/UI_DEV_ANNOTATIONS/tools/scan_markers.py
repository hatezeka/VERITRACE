"""Count development-annotation markers in the visible text (innerText .txt files) captured by ui_shots.cjs.

    py -3.14 -X utf8 scan_markers.py <screenshots-dir>

Main views are every page except the "About this version" captures (*about-this-version*, *about-technical-details*),
which are reported separately: collapsed (about-this-version) and with Technical details expanded.
Each remaining marker line in the main views is printed with the pages it appears on.
"""
import sys
from pathlib import Path

MARKERS = ['PARTIAL', 'DASH-', 'CAP-', 'MEC0', 'PD-0', 'P33', 'F03.01', 'Master Architecture', 'ACT-',
           'Live product API', 'Integration:', 'AD-F03', 'BR-F03', 'Engine G', 'Engine I', 'NOT CONNECTED',
           'Not connected', 'known limitation', 'mec05.v1', 'SOC-CTI', 'controlled-fixture', 'qualified product']


def pages(root: Path):
    for role in sorted(p for p in root.iterdir() if p.is_dir()):
        for txt in sorted(role.glob('*.txt')):
            yield f'{role.name}:{txt.stem}', txt.read_text(encoding='utf-8')


def main() -> None:
    root = Path(sys.argv[1])
    main_pages, about_collapsed, about_expanded = {}, {}, {}
    for key, text in pages(root):
        if 'about-technical-details' in key:
            about_expanded[key] = text
        elif 'about-this-version' in key:
            about_collapsed[key] = text
        else:
            main_pages[key] = text
    roles = sorted({k.split(':')[0] for k in main_pages})
    print(f'directory: {root.name}')
    print(f'main views scanned: {len(main_pages)} page(s), roles {roles}; About this version captures excluded')
    for m in MARKERS:
        print(f'  {m!r}: {sum(1 for t in main_pages.values() if m in t)} page(s)')
    lines: dict[tuple[str, str], list[str]] = {}
    for key, text in main_pages.items():
        for line in text.splitlines():
            for m in MARKERS:
                if m in line:
                    lines.setdefault((m, line.strip()), []).append(key)
    print(f'distinct marker lines in main views: {len(lines)}')
    if len(lines) <= 40:
        for (m, line), keys in sorted(lines.items()):
            print(f'  [{m}] {line[:220]}  <<{len(keys)} page(s): {keys}')
    for label, group in (('About collapsed', about_collapsed), ('About with Technical details expanded', about_expanded)):
        if group:
            counts = {m: sum(t.count(m) for t in group.values()) for m in MARKERS}
            print(f'{label}: {len(group)} capture(s); marker occurrences {dict((k, v) for k, v in counts.items() if v)}')


if __name__ == '__main__':
    main()
