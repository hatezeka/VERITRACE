#!/usr/bin/env python3
"""Draw the still cards and lower-third labels for the demo video (VIDEO_SCRIPT.md), 1920x1080 PNG.

    python3 docs/competition/video/cards.py --out docs/competition/video/cards [--contact name@example.org] [--tag <existing tag>]
        [--testnet-recorded] [--bcbcti-recorded]     # only once runs C and B are committed

Cards carry only text from VIDEO_SCRIPT.md. Labels are transparent overlays to lay over the matching shot for its whole
length (recording rule 1). No logo, brand mark or image of a third party is drawn.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1920, 1080
INK, MUTED, BG, ACCENT, WARN = (20, 24, 31), (92, 99, 112), (246, 247, 249), (21, 94, 117), (180, 83, 9)
FONTS = ("/usr/share/fonts/opentype/inter/Inter-{w}.otf", "/usr/share/fonts/truetype/dejavu/DejaVuSans{d}.ttf")

LABELS = {
    "label_laboratory_test_double": "LABORATORY · TEST DOUBLE",
    "label_recorded_genuine_local_chain": "RECORDED EVIDENCE · 11 DEC 2026 · GENUINE COMPELLIO REGISTRY · "
                                          "LOCAL LAB CHAIN",
    "label_recorded_genuine_testnet": "RECORDED EVIDENCE · GENUINE COMPELLIO REGISTRY · ETHERLINK SHADOWNET "
                                      "TESTNET",
    "label_recorded_bcbcti": "RECORDED EVIDENCE · BCBCTI SUBMISSION · PINNED BCBCTI IMAGE",
    "label_laboratory": "LABORATORY",
}


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    for path in (FONTS[0].format(w="Bold" if bold else "Regular"), FONTS[1].format(d="-Bold" if bold else "")):
        if Path(path).is_file():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default(size)


def centred(d: ImageDraw.ImageDraw, y: int, text: str, f, fill=INK) -> None:
    w = d.textlength(text, font=f)
    d.text(((W - w) / 2, y), text, font=f, fill=fill)


def box(d, x, y, w, h, title, sub):
    d.rounded_rectangle((x, y, x + w, y + h), radius=22, outline=ACCENT, width=5, fill=(255, 255, 255))
    t, s = font(44, True), font(30)
    d.text((x + (w - d.textlength(title, font=t)) / 2, y + 48), title, font=t, fill=INK)
    d.text((x + (w - d.textlength(sub, font=s)) / 2, y + 116), sub, font=s, fill=MUTED)


def arrow(d, x0, x1, y):
    d.line((x0, y, x1 - 26, y), fill=ACCENT, width=8)
    d.polygon([(x1, y), (x1 - 34, y - 20), (x1 - 34, y + 20)], fill=ACCENT)


def title_card() -> Image.Image:
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    centred(d, 150, "VERITRACE", font(110, True))
    centred(d, 290, "Evidence another organisation can check for itself", font(46), MUTED)
    y, bw, bh = 520, 440, 200
    xs = (150, 740, 1330)
    box(d, xs[0], y, bw, bh, "Producer", "security team")
    box(d, xs[1], y, bw, bh, "Evidence package", "signed, sealed, anchored")
    box(d, xs[2], y, bw, bh, "Recipient", "verifies independently")
    arrow(d, xs[0] + bw + 10, xs[1] - 10, y + bh // 2)
    arrow(d, xs[1] + bw + 10, xs[2] - 10, y + bh // 2)
    centred(d, 820, "Challenge 3 · Cybersecurity · Compellio Registry", font(36), MUTED)
    return im


def limits_card(testnet: bool, bcbcti: bool) -> Image.Image:
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    centred(d, 200, "Laboratory build", font(80, True))
    # Text of VIDEO_SCRIPT.md shot 7. A run's line changes only once that run is committed (the flags).
    lines = ("local chain and public testnet only, no mainnet" if testnet else "local laboratory chain only, no mainnet",
             "laboratory keys \u00b7 custody records unsigned",
             "BCBCTI submission on the pinned BCBCTI image" if bcbcti else "BCBCTI submission tested on a test double")
    for i, ln in enumerate(lines):
        centred(d, 320 + i * 64, ln, font(44), MUTED)
    centred(d, 600, "Next", font(56, True), ACCENT)
    nxt = ("managed keys", "BCBCTI and Explorer in the daily workflow" if bcbcti else "genuine BCBCTI",
           "a pilot with an MSSP")
    for i, ln in enumerate(nxt):
        centred(d, 690 + i * 64, ln, font(44))
    return im


def end_card(contact: str, tag: str) -> Image.Image:
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    centred(d, 330, "VERITRACE", font(100, True))
    centred(d, 500, "github.com/hatezeka/VERITRACE", font(54), ACCENT)
    centred(d, 590, f"tag  {tag}", font(40), MUTED)
    centred(d, 690, contact, font(44), WARN if contact.startswith("[") else INK)
    return im


def label(text: str) -> Image.Image:
    im = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    f = font(34, True)
    w = d.textlength(text, font=f)
    x, y = 60, H - 140
    d.rounded_rectangle((x, y, x + w + 60, y + 76), radius=14, fill=(15, 18, 24, 225))
    d.rectangle((x, y, x + 10, y + 76), fill=WARN if "TEST DOUBLE" in text or text == "LABORATORY" else ACCENT)
    d.text((x + 34, y + 18), text, font=f, fill=(255, 255, 255, 255))
    return im


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--contact", default="hata.zeka@umib.net", help="owner contact, given 12 Dec 2026")
    ap.add_argument("--tag", default="veritrace-challenge3-submission-v2", help="an existing tag; v3 once it is pushed")
    ap.add_argument("--testnet-recorded", action="store_true", help="run C (Shadownet) is recorded in the repository")
    ap.add_argument("--bcbcti-recorded", action="store_true", help="run B (BCBCTI submission) is recorded")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    title_card().save(a.out / "01_title.png")
    limits_card(a.testnet_recorded, a.bcbcti_recorded).save(a.out / "07_limits.png")
    end_card(a.contact, a.tag).save(a.out / "08_end.png")
    for name, text in LABELS.items():
        label(text).save(a.out / f"{name}.png")
    print("\n".join(sorted(p.name for p in a.out.glob("*.png"))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
