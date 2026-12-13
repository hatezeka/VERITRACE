"""Fill the official BlockJump PoC Report Template v1.2 with the VERITRACE report.

    python3 build.py TEMPLATE.docx OUT.docx [KEY=VALUE ...]

TEMPLATE.docx must be the official file (SHA-256 E822DE6B…1B54, docs/governance/SOURCE_REGISTER.md). Text comes
from content.py. [[KEY]] placeholders are filled from KEY=VALUE arguments; any left unfilled stay highlighted in
yellow so they cannot be exported by accident. Render and count pages before submitting (limit: 4).
"""
import hashlib
import re
import sys
import tempfile
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).parent))
import content as C  # noqa: E402

TEMPLATE_SHA256 = "e822de6b834626a8777ce4c2f1080bab5431a6f5772603f1f161e90708b21b54"
template, target = Path(sys.argv[1]), Path(sys.argv[2])
if hashlib.sha256(template.read_bytes()).hexdigest() != TEMPLATE_SHA256:
    sys.exit("not the registered official template v1.2")
OUT = Path(tempfile.mkdtemp())
zipfile.ZipFile(template).extractall(OUT)
doc_path = OUT / "word" / "document.xml"
s = doc_path.read_text(encoding="utf-8")
subs = dict(a.split("=", 1) for a in sys.argv[3:])


def runs(text: str, size=None, base_color=None) -> str:
    out = []
    for tok in re.split(r"(\*\*.+?\*\*|\[\[.+?\]\])", text):
        if not tok:
            continue
        rpr = []
        if tok.startswith("**"):
            tok = tok[2:-2]
            rpr += ["<w:b/><w:bCs/>", '<w:color w:val="0F0F10"/>']
        elif tok.startswith("[["):
            key = tok[2:-2]
            if key in subs:
                tok = subs[key]
            else:
                tok = "[" + key + "]"
                rpr += ['<w:highlight w:val="yellow"/>']
        if base_color and not any("color" in r for r in rpr):
            rpr.append(f'<w:color w:val="{base_color}"/>')
        if size:
            rpr.append(f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>')
        # schema order inside rPr: b, bCs, color, sz, szCs, highlight
        order = ["<w:b/>", "<w:color", "<w:sz", "<w:highlight"]
        rpr.sort(key=lambda r: next(i for i, o in enumerate(order) if r.startswith(o)))
        rp = "<w:rPr>" + "".join(rpr) + "</w:rPr>" if rpr else ""
        out.append(f'<w:r>{rp}<w:t xml:space="preserve">{escape(tok)}</w:t></w:r>')
    return "".join(out)


def para(kind: str, text: str) -> str:
    if kind == "h":
        return f'<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr>{runs(text)}</w:p>'
    if kind == "b":
        return ('<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr>'
                '<w:spacing w:after="60" w:before="0" w:line="264" w:lineRule="auto"/>'
                f'<w:ind w:left="340" w:hanging="220"/></w:pPr>{runs(text)}</w:p>')
    return ('<w:p><w:pPr><w:spacing w:after="100" w:before="0" w:line="264" w:lineRule="auto"/></w:pPr>'
            f"{runs(text)}</w:p>")


def section(items) -> str:
    return "".join(para(k, t) for k, t in items)


def replace_block_containing(text_marker: str, tag: str, new: str) -> None:
    """Replace the top-level <w:p> or <w:tbl> whose text contains text_marker."""
    global s
    idx = s.index(text_marker)
    start = s.rfind(f"<{tag}>", 0, idx)
    start2 = s.rfind(f"<{tag} ", 0, idx)
    start = max(start, start2)
    end = s.index(f"</{tag}>", idx) + len(f"</{tag}>")
    s = s[:start] + new + s[end:]


# 1. title
s = s.replace(">[Project name]<", ">" + escape(C.PROJECT) + "<", 1)
# 2. instruction box (a table) and the spacer paragraph after it
replace_block_containing("How to use this template.", "w:tbl", "")
s = s.replace('<w:p><w:pPr><w:spacing w:after="140" w:before="0"/></w:pPr></w:p>', "", 1)
# 3. identity table: replace each grey italic value cell
GREY_VALUE = re.compile(r'<w:r><w:rPr><w:rFonts [^>]*/><w:i/><w:iCs/><w:color w:val="8A8F93"/>'
                        r'<w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr><w:t xml:space="preserve">[^<]*</w:t></w:r>')
for label, value in C.IDENTITY.items():
    li = s.index(f">{label}</w:t>")
    m = GREY_VALUE.search(s, li)
    assert m, label
    s = s[:m.start()] + runs(value, size=18, base_color="0F0F10") + s[m.end():]
# 4. section prompts -> content
replace_block_containing("What problem does your PoC address", "w:p", section(C.S1))
replace_block_containing("Who would use it, and who would pay", "w:p", section(C.S2))
replace_block_containing("What is new compared with how this is done today", "w:p", section(C.S3))
# 5. author checklist (heading + five items)
for marker in ("Before you submit", "The report is 4 pages", "The repository link works", "The video is 2 minutes",
               "The PoC uses the Compellio", "The box above and the grey text"):
    replace_block_containing(marker, "w:p", "")

doc_path.write_text(s, encoding="utf-8")
# 5b. footer: drop the template's author reminder; the page number stays
footer = OUT / "word" / "footer1.xml"
ft = footer.read_text(encoding="utf-8")
reminder = '<w:t xml:space="preserve">Maximum 4 pages. Export to PDF before you submit.</w:t>'
assert ft.count(reminder) == 1, "footer reminder not found exactly once"
footer.write_text(ft.replace(reminder, '<w:t xml:space="preserve"></w:t>'), encoding="utf-8")
# 5c. document properties: the template's own title and author must not appear in the exported PDF
core = OUT / "docProps" / "core.xml"
cx = core.read_text(encoding="utf-8")
for old, new in (("<dc:title>PoC report template - BlockJump Open Innovation Challenges</dc:title>",
                  "<dc:title>VERITRACE - PoC report (BlockJump Challenge 3)</dc:title>"),
                 ("<dc:creator>Compellio</dc:creator>", "<dc:creator>Hata Zeka</dc:creator>"),
                 ("<cp:lastModifiedBy>Un-named</cp:lastModifiedBy>", "<cp:lastModifiedBy>Hata Zeka</cp:lastModifiedBy>")):
    assert cx.count(old) == 1, f"core.xml: {old} not found exactly once"
    cx = cx.replace(old, new)
core.write_text(cx, encoding="utf-8")
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(OUT.rglob("*")):
        if f.is_file():
            z.write(f, f.relative_to(OUT).as_posix())
# 6. workflow figure (figure.py): inserted after the "What VERITRACE does." paragraph when the image is present
FIGURE = Path(__file__).with_name("veritrace_workflow.png")
if FIGURE.exists():
    import figure  # noqa: E402

    figure.insert(target, FIGURE, target)
    print("workflow figure inserted:", FIGURE.name)
left = re.findall(r"\[\[(.+?)\]\]", " ".join(t for _, t in C.S1 + C.S2 + C.S3) + " ".join(C.IDENTITY.values()))
print("written", target, "| unfilled placeholders:", [k for k in left if k not in subs])
