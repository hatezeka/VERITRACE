"""Workflow figure for the PoC report: draw it, and insert it into a built report.

    python3 figure.py draw OUT.png
    python3 figure.py insert REPORT.docx FIGURE.png [OUT.docx]

``insert`` places the figure as its own centred paragraph right after the paragraph that starts with
"What VERITRACE does." (section 1). It adds the media part, its relationship and the PNG content type. It refuses
a document that already holds the figure, so it is idempotent across rebuilds. Width is 16 cm; height follows the
image's aspect ratio.
"""

from __future__ import annotations

import re
import shutil
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

MARKER = "What VERITRACE does."
MEDIA_NAME = "veritrace_workflow.png"
WIDTH_EMU = 16 * 360000  # 16 cm


def draw(out: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

    ink, muted, accent, fill, gfill = "#1f2328", "#57606a", "#0b5cad", "#eef3f9", "#f2f2f2"
    fig, ax = plt.subplots(figsize=(10, 3.5), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 36)
    ax.axis("off")

    def box(x, y, w, h, title, body, face=fill, edge=accent):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.25,rounding_size=1.2",
                                    linewidth=1.2, edgecolor=edge, facecolor=face))
        ax.text(x + w / 2, y + h - 2.4, title, ha="center", va="top", fontsize=9.5, weight="bold", color=ink)
        ax.text(x + w / 2, y + h - 6.2, body, ha="center", va="top", fontsize=7.6, color=muted, linespacing=1.3)

    def arrow(p, q, text="", dashed=False, offset=(0, 1.3)):
        ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=11, linewidth=1.2, color=ink,
                                     linestyle=(0, (4, 3)) if dashed else "-"))
        if text:
            ax.text((p[0] + q[0]) / 2 + offset[0], (p[1] + q[1]) / 2 + offset[1], text, ha="center",
                    va="bottom", fontsize=7.2, color=ink)

    box(0.5, 20, 16, 15, "Producer", "SOC / MSSP /\nIR team\nsubmits evidence", face=gfill, edge=muted)
    box(21, 20, 22, 15, "VERITRACE", "exact bytes, SHA-256\nsigned RFC 8785 manifest\ncustody + 2-person approval")
    box(48, 20, 17, 15, "Package", "evidence + manifest\n+ chain evidence\n(released after approval)")
    box(70, 20, 29, 15, "Recipient's verifier", "veritrace_verify, standalone\ntrusts nothing from the producer\nre-derives every check")
    box(21, 0.5, 22, 14, "Compellio Registry", "TAR per manifest version\nchecksum anchored on chain\n(read back as exact bytes)",
        face="#fff8e6", edge="#b7791f")
    box(70, 0.5, 29, 14, "Outcome", "VERIFIED  only if every check holds\nFAILED  one changed byte\nINCONCLUSIVE  input unavailable",
        face=gfill, edge=muted)

    arrow((16.9, 27.5), (20.6, 27.5))
    arrow((43.4, 27.5), (47.6, 27.5))
    arrow((65.4, 27.5), (69.6, 27.5))
    arrow((32, 19.6), (32, 14.9), "commit", offset=(4.6, -1.0))
    arrow((70.0, 22.0), (43.6, 8.0), dashed=True)
    ax.text(57.5, 4.0, "re-reads the Registry\nand the chain itself", ha="center", va="center", fontsize=7.2,
            color=ink, linespacing=1.25)
    arrow((84.5, 19.6), (84.5, 14.9))
    fig.savefig(out, bbox_inches="tight", pad_inches=0.05, facecolor="white")


def _png_size(data: bytes) -> tuple[int, int]:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit("not a PNG")
    return struct.unpack(">II", data[16:24])


def _drawing(rid: str, cx: int, cy: int) -> str:
    return (
        '<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="40" w:after="120"/></w:pPr><w:r><w:drawing>'
        f'<wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/>'
        '<wp:docPr id="9001" name="VERITRACE workflow" descr="VERITRACE workflow: producer, sealing and signing, '
        'Compellio Registry commitment, approved package, recipient verifier re-reading the Registry and chain, '
        'and the three outcomes VERIFIED, FAILED and INCONCLUSIVE"/>'
        '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<pic:nvPicPr><pic:cNvPr id="9001" name="{MEDIA_NAME}"/><pic:cNvPicPr/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic>'
        '</wp:inline></w:drawing></w:r></w:p>')


def insert(docx: Path, png: Path, out: Path) -> None:
    data = png.read_bytes()
    w, h = _png_size(data)
    cx, cy = WIDTH_EMU, round(WIDTH_EMU * h / w)
    tmp = Path(tempfile.mkdtemp())
    with zipfile.ZipFile(docx) as z:
        names = z.namelist()
        z.extractall(tmp)
    if f"word/media/{MEDIA_NAME}" in names:
        raise SystemExit("the report already contains the workflow figure")
    doc = (tmp / "word/document.xml").read_text(encoding="utf-8")
    idx = doc.find(MARKER)
    if idx < 0:
        raise SystemExit(f"marker paragraph not found: {MARKER!r}")
    end = doc.index("</w:p>", idx) + len("</w:p>")
    for ns, uri in (("wp", "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"),
                    ("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships")):
        if f"xmlns:{ns}=" not in doc[:doc.index(">", doc.index("<w:document")) + 1]:
            doc = doc.replace("<w:document ", f'<w:document xmlns:{ns}="{uri}" ', 1)
            end += len(f' xmlns:{ns}="{uri}"')
    rels_p = tmp / "word/_rels/document.xml.rels"
    rels = rels_p.read_text(encoding="utf-8")
    used = {int(n) for n in re.findall(r'Id="rId(\d+)"', rels)}
    rid = f"rId{max(used | {0}) + 1}"
    rels = rels.replace("</Relationships>", f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/'
                        f'officeDocument/2006/relationships/image" Target="media/{MEDIA_NAME}"/></Relationships>')
    rels_p.write_text(rels, encoding="utf-8")
    ct_p = tmp / "[Content_Types].xml"
    ct = ct_p.read_text(encoding="utf-8")
    if 'Extension="png"' not in ct:
        ct = ct.replace("<Types ", "<Types ", 1).replace(
            "</Types>", '<Default Extension="png" ContentType="image/png"/></Types>')
        ct_p.write_text(ct, encoding="utf-8")
    (tmp / "word/media").mkdir(exist_ok=True)
    (tmp / f"word/media/{MEDIA_NAME}").write_bytes(data)
    doc = doc[:end] + _drawing(rid, cx, cy) + doc[end:]
    (tmp / "word/document.xml").write_text(doc, encoding="utf-8")
    part = out.with_suffix(".tmp")
    with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(tmp.rglob("*")):
            if f.is_file():
                z.write(f, f.relative_to(tmp).as_posix())
    part.replace(out)
    shutil.rmtree(tmp)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "draw":
        draw(Path(sys.argv[2]))
    elif len(sys.argv) in (4, 5) and sys.argv[1] == "insert":
        src = Path(sys.argv[2])
        insert(src, Path(sys.argv[3]), Path(sys.argv[4]) if len(sys.argv) == 5 else src)
    else:
        sys.exit(__doc__)
