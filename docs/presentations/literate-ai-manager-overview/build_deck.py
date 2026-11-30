#!/usr/bin/env python3
"""Build the Literate-AI manager/engineering overview deck with python-pptx.

Codex-independent replacement for build_deck.mjs, which depended on the
proprietary @oai/artifact-tool runtime bundled only inside Codex's
"presentations" plugin. See source-notes.md's rebuild entry for why that
path was retired: the plugin's own artifact-tool dependency no longer
resolves at all in this environment, independent of the (still separately
live) organizational Codex spend cap.

Deterministic, no LLM calls. Mirrors build_deck.mjs's primitive shape
vocabulary and per-slide layout so the deck stays byte-for-semantics
equivalent for slides 1-18 and 23-26, while adding the four release-
engineering slides (19-22) that deck-specification.md already calls for
but build_deck.mjs never implemented.

Usage:
    python3 build_deck.py
Environment overrides (matching build_deck.mjs):
    LITERATE_AI_DECK_SOURCE, LITERATE_AI_REPO, LITERATE_AI_DECK_OUTPUT
"""

from __future__ import annotations

import json
import os
from io import BytesIO
from pathlib import Path

from lxml import etree
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, MSO_AUTO_SIZE, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Pt

HERE = Path(__file__).resolve().parent
SOURCE = Path(os.environ.get("LITERATE_AI_DECK_SOURCE", str(HERE)))
REPO = Path(os.environ.get("LITERATE_AI_REPO", str(SOURCE.parents[2])))
ASSETS = SOURCE / "assets"


def _obj_dir() -> Path:
    return Path(os.environ.get("OBJ_DIR") or (REPO / "_build"))


OUT = Path(
    os.environ.get("LITERATE_AI_DECK_OUTPUT")
    or (
        REPO
        / "docs"
        / "presentations"
        / "literate-ai-manager-overview"
        / "literate-ai-manager-and-engineering-overview.pptx"
    )
)

W, H, TOTAL = 1280, 720, 26
PX = 9525  # EMU per px at 96dpi; matches scripts/verify_document_pair.py's EMU_PER_PX.

C = {
    "ink": "#101317",
    "panel": "#23282F",
    "steel": "#65707C",
    "fog": "#EEF1F3",
    "white": "#FFFFFF",
    "orange": "#FF6B35",
    "orange2": "#FF9B66",
    "blue": "#72B7D6",
    "green": "#76B900",
    "green2": "#7BC6A4",
    "red": "#F47C7C",
    "line": "#D8DEE3",
    "muted": "#AAB3BC",
    "code": "#1A1F26",
    "codeline": "#333B45",
}
FONT = "Helvetica Neue"
MONO = "Courier New"

_GEOMETRY = {
    "rect": MSO_SHAPE.RECTANGLE,
    "roundRect": MSO_SHAPE.ROUNDED_RECTANGLE,
    "ellipse": MSO_SHAPE.OVAL,
    "chevron": MSO_SHAPE.CHEVRON,
}
_RADIUS = {"rounded-xl": 0.14, "rounded-lg": 0.09, "rounded-full": 0.5}
_ALIGN = {"left": PP_ALIGN.LEFT, "center": PP_ALIGN.CENTER, "right": PP_ALIGN.RIGHT}


def _rgb(hex_color: str) -> RGBColor:
    return RGBColor.from_string(hex_color.lstrip("#"))


def _px(v: float) -> Emu:
    return Emu(round(v * PX))


def _font(size_px: float) -> Pt:
    """Type sizes are authored in canvas px (96dpi), like every coordinate."""
    return Pt(size_px * 72 / 96)


def _set_alpha(fill, opacity: float) -> None:
    solid_fill = fill.fore_color._xFill
    srgb = solid_fill.find(qn("a:srgbClr"))
    if srgb is None:
        return
    for existing in srgb.findall(qn("a:alpha")):
        srgb.remove(existing)
    alpha = solid_fill.makeelement(qn("a:alpha"), {"val": str(round(opacity * 100000))})
    srgb.append(alpha)


def shape(slide, geometry, x, y, w, h, fill, **opts):
    sp = slide.shapes.add_shape(_GEOMETRY[geometry], _px(x), _px(y), _px(w), _px(h))
    sp.shadow.inherit = False
    if fill == "none":
        sp.fill.background()
    else:
        sp.fill.solid()
        sp.fill.fore_color.rgb = _rgb(fill)
        opacity = opts.get("opacity")
        if opacity is not None:
            _set_alpha(sp.fill, opacity)
    stroke = opts.get("stroke", "none")
    if stroke in (None, "none"):
        sp.line.fill.background()
    else:
        sp.line.color.rgb = _rgb(stroke)
        sp.line.width = Pt(opts.get("strokeWidth") or 1)
    radius_key = opts.get("radius")
    if radius_key and geometry == "roundRect":
        sp.adjustments[0] = _RADIUS.get(radius_key, 0.05)
    return sp


def text(slide, value, x, y, w, h, size=28, color=C["ink"], bold=False, **opts):
    box = slide.shapes.add_textbox(_px(x), _px(y), _px(w), _px(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = Emu(0)
    tf.text = value
    align = _ALIGN.get(opts.get("align"))
    font_name = opts.get("font", FONT)
    italic = opts.get("italic", False)
    for para in tf.paragraphs:
        if align is not None:
            para.alignment = align
        for run in para.runs:
            run.font.name = font_name
            run.font.size = _font(size)
            run.font.bold = bold
            run.font.italic = italic
            run.font.color.rgb = _rgb(color)
    if opts.get("fit"):
        tf.auto_size = MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
    return box


def mono(slide, value, x, y, w, h, size=12, color=C["fog"], bold=False):
    return text(slide, value, x, y, w, h, size, color, bold, font=MONO)


def line(slide, x, y, w, h=4, color=C["orange"]):
    return shape(slide, "rect", x, y, w, h, color)


def dot(slide, x, y, d, color, stroke="none"):
    return shape(
        slide, "ellipse", x, y, d, d, color,
        stroke=stroke, strokeWidth=0 if stroke == "none" else 2,
    )


def pill(slide, label, x, y, w, fill=C["orange"], color=C["white"], size=13):
    shape(slide, "roundRect", x, y, w, 32, fill, radius="rounded-full")
    text(slide, label, x + 10, y + 6, w - 20, 20, size, color, True, align="center", fit=True)


def chip(slide, label, x, y, w, fill=C["panel"], color=C["fog"], size=13):
    shape(slide, "roundRect", x, y, w, 34, fill, radius="rounded-lg")
    text(slide, label, x + 12, y + 7, w - 24, 20, size, color, True, fit=True)


def labeled_card(slide, x, y, w, h, fill, heading, body, heading_color, body_color, heading_size=20, body_size=15, **opts):
    """A rounded cell whose copy lives in the shape text frame, so Google cannot overflow it."""
    sp = shape(slide, "roundRect", x, y, w, h, fill, radius="rounded-xl", **opts)
    tf = sp.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = _px(18)
    tf.margin_top = tf.margin_bottom = _px(18)
    lines = [heading, *body.split("\n")]
    for i, line in enumerate(lines):
        para = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        para.alignment = PP_ALIGN.CENTER
        para.text = line
        if i == 0:
            para.space_after = _font(10)
        for run in para.runs:
            run.font.name = FONT
            run.font.size = _font(heading_size if i == 0 else body_size)
            run.font.bold = True
            run.font.color.rgb = _rgb(heading_color if i == 0 else body_color)
    tf.auto_size = MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
    return sp


def caption_bar(slide, value, y=648, fill="#FFF0E8", color=C["ink"], dark=False):
    shape(slide, "roundRect", 70, y, 1140, 36, fill, radius="rounded-full")
    text(slide, value, 90, y + 8, 1100, 22, 13, color, True, align="center", fit=True)


def add_image_cover(slide, key, x=0, y=0, w=W, h=H):
    """Embed a cover-fitted JPEG at slide resolution.

    Authoring assets stay high-resolution PNG. The PPTX must stay under the
    project's per-file documentation byte limit (16 MiB), so the builder
    never ships the raw asset bytes.
    """
    path = ASSETS / f"{key}.png"
    target_w, target_h = int(w), int(h)
    with Image.open(path) as im:
        im = im.convert("RGB")
        iw, ih = im.size
        img_ratio, box_ratio = iw / ih, target_w / target_h
        if img_ratio > box_ratio:
            new_w = int(ih * box_ratio)
            left = (iw - new_w) // 2
            im = im.crop((left, 0, left + new_w, ih))
        elif img_ratio < box_ratio:
            new_h = int(iw / box_ratio)
            top = (ih - new_h) // 2
            im = im.crop((0, top, iw, top + new_h))
        im = im.resize((target_w, target_h), Image.Resampling.LANCZOS)
        buf = BytesIO()
        im.save(buf, format="JPEG", quality=85, optimize=True)
        buf.seek(0)
    return slide.shapes.add_picture(buf, _px(x), _px(y), _px(w), _px(h))


# NOTE: unlike the retired @oai/artifact-tool build (whose shape `opacity` option
# was silently ignored, rendering an OPAQUE ink panel per build_deck.mjs's own
# comment), python-pptx's a:alpha element gives real translucency here. Kept the
# same call sites and default opacity as the original for visual parity; only the
# rendered result is now actually translucent rather than opaque.
def wash(slide, x=0, y=0, w=W, h=H, opacity=0.35):
    return shape(slide, "rect", x, y, w, h, C["ink"], opacity=opacity)


def title(slide, value, sub, dark, n, tag=None):
    # Reserved header band (y=28–252). Title boxes are taller than the type they
    # hold so Google's Arial substitution cannot paint into the subtitle.
    ink = C["white"] if dark else C["ink"]
    muted = C["muted"] if dark else C["steel"]
    pill(slide, "LITERATE-AI", 70, 28, 132, C["white"] if dark else C["ink"], C["ink"] if dark else C["white"])
    if tag:
        tag_w = max(188, 32 + len(tag) * 9)
        pill(slide, tag, 214, 28, tag_w, C["orange"], C["ink"], 12)
    text(slide, str(n).zfill(2), 1170, 32, 40, 22, 13, ink, True, align="right")
    long = len(value) > 46
    t_size = 32 if long else 38
    text(slide, value, 70, 78, 1140, 84, t_size, ink, True, fit=True)
    if sub:
        text(slide, sub, 72, 168, 1100, 68, 17, muted, False, fit=True)
    line(slide, 70, 248, 88, 6, C["orange"])


def footer(slide, n, dark=False):
    # Footer lives below y=696 so bottom captions ending at y=684 cannot collide.
    text(slide, "LITERATE-AI", 70, 698, 150, 16, 11, C["muted"] if dark else C["steel"], True)
    line(slide, 1080, 704, 120, 3, C["panel"] if dark else C["line"])
    line(slide, 1080, 704, max(8, 120 * n / TOTAL), 3, C["orange"])


def arrow(slide, x1, y, x2, color=C["orange"]):
    line(slide, x1, y, max(4, x2 - x1 - 13), 4, color)
    shape(slide, "chevron", x2 - 19, y - 8, 19, 20, color)


def notes(slide, lines):
    slide.notes_slide.notes_text_frame.text = "\n".join(lines)


def build() -> Path:
    p = Presentation()
    p.slide_width = _px(W)
    p.slide_height = _px(H)
    blank = p.slide_layouts[6]

    def add_slide(bg=C["white"]):
        s = p.slides.add_slide(blank)
        shape(s, "rect", 0, 0, W, H, bg)
        return s

    # 01 - cover
    s = add_slide(C["ink"])
    add_image_cover(s, "cover-hero")
    # Cover copy stays in the left third so it cannot paint into the hero graphic.
    wash(s, 0, 0, 480, H, 0.55)
    pill(s, "LITERATE-AI", 70, 55, 132, C["white"], C["ink"])
    text(s, "Software that can\nrebuild itself\nfrom intent", 70, 130, 380, 210, 36, C["white"], True)
    text(s, "A path from isolated code generation to governed creation of complete applications and software portfolios.", 74, 360, 370, 110, 18, C["fog"])
    line(s, 74, 490, 112, 7, C["orange"])
    text(s, "THE APPLICATION FOUNDRY VISION", 74, 512, 370, 28, 15, C["orange2"], True)
    # Current-status label: this edition must never read as a completed release.
    shape(s, "roundRect", 74, 566, 370, 74, C["code"], radius="rounded-lg", stroke=C["orange"], strokeWidth=2)
    text(s, "STATUS AS OF 2026-11-29", 92, 578, 334, 20, 13, C["orange"], True)
    text(s, "1.4.0 release in progress, not complete. See slide 24.", 92, 602, 334, 32, 13, C["white"], True, fit=True)
    text(s, "2026", 1160, 668, 50, 18, 12, C["muted"], True, align="right")
    notes(s, [
        "Opening frame. This deck argues for a focused application-layer investment; it is not a product-completion announcement.",
        "Current status (2026-11-29): this is a current-status edition of the 1.4.0 candidate. The 1.4.0 release is in progress and not complete; slide 24 lists what is still open. Nothing in this deck claims that 1.4.0 is released, qualified or published.",
        "Slides 7 through 11 are the technical sequence and slides 19 through 22 are the release-engineering sequence; point engineering reviewers there, a decision audience can move past them.",
        "Every quantified figure in this deck traces to source-notes.md. Nothing here is a modeled ROI or productivity estimate.",
    ])

    # 02 - the problem
    s = add_slide(C["fog"])
    title(s, "We still scale software by copying its implementation.", "Each product, platform, and repository inherits another version of the same knowledge—and another place for it to drift.", False, 2)
    text(s, "ONE PRODUCT", 75, 330, 210, 28, 16, C["steel"], True)
    line(s, 124, 398, 870, 5, C["ink"])
    xs = [95, 305, 515, 725, 935]
    labels2 = ["original", "copy", "fork", "patch", "coordinate"]
    for i, x in enumerate(xs):
        fill = C["orange"] if i == 0 else C["white"]
        stroke = C["orange"] if i == 0 else (C["red"] if i >= 3 else C["line"])
        dot(s, x, 369, 58, fill, stroke)
        text(s, str(i + 1), x + 19, 386, 20, 20, 17, C["white"] if i == 0 else C["ink"], True, align="center")
        if i > 0:
            line(s, x - 150, 398, 150, 3, C["orange"] if i < 3 else C["red"])
        text(s, labels2[i], x - 24, 440, 106, 22, 15, C["steel"], True, align="center")
    text(s, "The implementation multiplies. The intent does not.", 75, 548, 760, 46, 28, C["ink"], True)
    footer(s, 2)
    notes(s, [
        "The problem statement is qualitative and deliberately carries no figures. Do not attach a drift or duplication statistic to it.",
        "The claim is structural: knowledge is re-expressed per copy, so every copy becomes an independent place for it to diverge.",
    ])

    # 03 - the inversion
    s = add_slide(C["ink"])
    title(s, "Make intent the product. Make implementation renewable.", "Literate-AI keeps observable behavior readable and durable, then treats source as a candidate that must earn acceptance.", True, 3)
    card_w, card_h, gap = 340, 188, 40
    xs3 = [70, 70 + card_w + gap, 70 + 2 * (card_w + gap)]
    arrow(s, xs3[0] + card_w, 392, xs3[1])
    arrow(s, xs3[1] + card_w, 392, xs3[2])
    labeled_card(s, xs3[0], 300, card_w, card_h, C["orange"], "INTENT", "Readable behavior\n+ constraints", C["ink"], C["ink"], 22, 16)
    labeled_card(s, xs3[1], 300, card_w, card_h, C["panel"], "REGENERATE", "Exact plan\n+ bounded execution", C["white"], C["muted"], 22, 16, stroke="#3A424B", strokeWidth=1)
    labeled_card(s, xs3[2], 300, card_w, card_h, C["green2"], "PROOF", "Build + test\n+ independent acceptance", C["ink"], C["ink"], 22, 16)
    text(s, "Durable", xs3[0], 504, card_w, 28, 18, C["orange2"], True, align="center")
    text(s, "Replaceable", xs3[1], 504, card_w, 28, 18, C["blue"], True, align="center")
    text(s, "Promotable", xs3[2], 504, card_w, 28, 18, C["green2"], True, align="center")
    footer(s, 3, True)
    notes(s, [
        "This is the thesis slide. The three mechanisms behind it are shown on slides 7, 8 and 9 respectively — do not treat this diagram as the explanation.",
        "\"Candidate\" is precise: generated source holds no build, acceptance, cache-membership, or publication authority until the current gates pass.",
    ])

    # 04 - implementation velocity
    s = add_slide(C["white"])
    title(s, "The implementation is moving unusually fast.", "One authority model now spans language, build, operating-system, and packaging choices while preserving exact target constraints.", False, 4)
    facts = [("9", "languages"), ("6", "build systems"), ("3", "OS families"), ("9", "package providers")]
    for i, (num, label) in enumerate(facts):
        x = 72 + i * 296
        text(s, num, x, 338, 240, 70, 48, C["orange"] if i == 3 else C["ink"], True, align="center")
        line(s, x + 30, 423, 180, 4, C["orange"] if i == 3 else C["line"])
        text(s, label, x, 448, 240, 30, 18, C["steel"], True, align="center")
    stages4 = ["plan", "generate", "build", "test", "run", "accept", "receipt"]
    for i, label in enumerate(stages4):
        x = 70 + i * 168
        shape(s, "chevron", x, 528, 156, 44, C["orange"] if i == 0 else C["panel"])
        text(
            s, label, x + 6, 540, 128, 22, 13,
            C["ink"] if i == 0 else C["white"], True, align="center",
        )
    caption_bar(s, "Surface area, not maturity. Slides 7–11 show the control model.")
    footer(s, 4)
    notes(s, [
        "Current matrix: Python 3.11+, C++17, Rust 2021, JavaScript/Node 20+, TypeScript, Swift, Go, Zig, and Elixir/OTP 27+; Bazel, GNU Make, CMake, Cargo, Mix, and repo-man; macOS, Linux, and Windows Flavors. Mix (build-mix) is new in 1.2.",
        "Packaging Flavors are pip, Conan, apt, Homebrew, WinGet, Chocolatey, Cargo, npm, and ZIP. Hex is not a package provider: build-mix carries a Hex toolchain constraint, and Hex packages are checksum-pinned dependency inputs. Multi-provider planning is implemented; native construction and independent verification are live for pip wheels, Conan cache archives, and local Debian packages on compatible Linux hosts.",
        "The separate host installer selects one strict CycloneDX prerequisite SBOM by OS, CPU, and accelerator coordinate, then delegates missing native packages to APT, Homebrew, or WinGet only after consent.",
        "The private user-owned inventory currently has six workers spanning macOS ARM64, Windows 11 CPU/GPU, Ubuntu 24.04 CPU/GPU, and Ubuntu 26.04 CPU. The deck does not disclose endpoints or claim the full Cartesian matrix is qualified.",
    ])

    # 05 - real sample applications
    s = add_slide(C["ink"])
    title(s, "The samples now prove complete application boundaries.", "Readable Components generate, build, run, and pass independent acceptance across package, deployment-unit, durable-service, and host-platform contracts.", True, 5)
    apps = [
        ("PACKAGE PROOF", "Verified wheel +\nConan bytes", C["orange"]),
        ("MULTI-ENTRYPOINT", "One build + every\ndeployment unit", C["blue"]),
        ("DURABLE SPLIT", "Frontend · API\ncollector · cache", C["green2"]),
        ("HOST PORTABILITY", "Tuple SBOM +\nconfig migration", C["orange2"]),
    ]
    for i, (label, desc, color) in enumerate(apps):
        x = 70 + i * 286
        shape(s, "roundRect", x, 326, 262, 178, C["panel"], radius="rounded-xl", stroke=color, strokeWidth=2)
        text(s, label, x + 18, 348, 226, 38, 16, color, True, align="center")
        line(s, x + 76, 405, 110, 4, color)
        text(s, desc, x + 24, 430, 214, 52, 15, C["fog"], False, align="center")
    arrow(s, 215, 548, 402)
    arrow(s, 505, 548, 692)
    arrow(s, 795, 548, 982)
    text(s, "SPEC", 88, 535, 120, 28, 17, C["white"], True, align="center")
    text(s, "SOURCE", 405, 535, 120, 28, 17, C["white"], True, align="center")
    text(s, "BINARY", 695, 535, 120, 28, 17, C["white"], True, align="center")
    text(s, "ACCEPTANCE", 985, 535, 170, 28, 17, C["green2"], True, align="center")
    footer(s, 5, True)
    notes(s, [
        "These are repository contracts and samples, not product mockups. The harness catalogs 26 behavior applications, including three explicit OS pins.",
        "The multi-entrypoint lifecycle carries every deployment unit through build, TEST, EXECUTE, package dispatch, independent acceptance, receipts, and SBOM evidence. The durable split portfolio keeps frontend, API, collector, and SQLite cache as separate generated authority boundaries.",
        "The opt-in sample package target constructs and independently verifies pip wheels and Conan cache archives. Host installation is a separate SBOM-driven prerequisite contract and does not claim native application-package construction for APT, Homebrew, or WinGet.",
    ])

    # 06 - the destination
    s = add_slide(C["ink"])
    add_image_cover(s, "application-foundry")
    wash(s, 0, 0, 610, H, 0.36)
    pill(s, "THE NEXT STEP", 70, 50, 150, C["white"], C["ink"])
    text(s, "The goal is not better\ncode generation.", 70, 126, 490, 105, 38, C["white"], True)
    text(s, "It is the governed creation of complete applications: interfaces, services, resources, tests, packages, releases, and runtime projections.", 72, 278, 440, 126, 21, C["fog"])
    text(s, "An application foundry.", 72, 486, 400, 38, 28, C["orange2"], True)
    footer(s, 6, True)
    notes(s, [
        "Aspirational framing, explicitly labeled as the next step rather than current behavior.",
        "This slide closes the argument section. The next five slides answer \"how does it actually work\" before the deck returns to consequences.",
    ])

    # 07 - HOW IT WORKS 1/5 - the durable authority, shown
    s = add_slide(C["white"])
    title(s, "This is the durable authority.", "A Component specification is a readable file. Requirements, scenarios, and the public capability contract are the product; the source tree is what gets regenerated from them.", False, 7, "HOW IT WORKS · 1/5")
    shape(s, "roundRect", 70, 272, 556, 350, C["code"], radius="rounded-lg")
    text(s, "components/money-calculation/component.md", 88, 286, 520, 18, 11, C["orange2"], True)
    mono(s, "### Requirement: Exact integer discount calculation\n\nThe portable run entrypoint SHALL accept a\nnon-negative integer subtotal in cents and a\ndiscount in basis points from 0 through 10000,\ncompute discount as\nfloor((subtotal_cents * discount_basis_points\n      + 5000) / 10000)\n\n#### Scenario: Half-up discount rounding\n- WHEN a 999-cent subtotal receives a\n  1250-basis-point discount\n- THEN the discount is 125 cents and the\n  total is 874 cents", 88, 314, 520, 290, 12, C["fog"])
    shape(s, "roundRect", 654, 272, 556, 350, C["panel"], radius="rounded-lg")
    text(s, "interfaces/money-calculation.md  —  the public capability contract", 672, 286, 520, 18, 11, C["blue"], True)
    mono(s, "This contract is language-neutral. The realized\nprovider artifact SHALL expose its portable `run`\nentrypoint through the environment variable\nLITAI_CAPABILITY_MONEY_CALCULATION.\n\nConsumers SHALL use this public process contract\nand SHALL NOT import, copy, or depend on private\nprovider source layout.", 672, 314, 520, 200, 12, C["fog"])
    line(s, 672, 530, 520, 1, C["codeline"])
    mono(s, "flavor_slots:  build.system · language-ecosystem · platform.os", 672, 546, 520, 20, 11, C["muted"])
    caption_bar(s, "Language, build, OS, and the source tree sit below this line. They are Flavor choices and regeneration targets.", 648)
    footer(s, 7)
    notes(s, [
        "Both excerpts are verbatim from the repository sample at components/money-calculation/. Nothing on this slide is illustrative prose.",
        "This is the slide that earns the thesis. A deck claiming readable intent is the product must show the readable intent.",
        "The right panel is the reuse boundary: consumers bind to a public process contract, never to provider source layout. That is what makes a provider's private implementation replaceable without touching its consumers.",
    ])

    # 08 - HOW IT WORKS 2/5 - the generation key
    s = add_slide(C["ink"])
    add_image_cover(s, "generation-key")
    wash(s, 0, 0, W, 268, 0.72)
    shape(s, "rect", 0, 268, 430, 314, C["ink"], opacity=0.82)
    shape(s, "rect", 960, 268, 320, 200, C["ink"], opacity=0.72)
    title(s, "What a generation key binds — and what it refuses to.", "Cache identity is the narrow boundary the whole model rests on. Bind too much and reuse dies; bind too little and authority leaks across the line.", True, 8, "HOW IT WORKS · 2/5")
    text(s, "INSIDE THE KEY", 70, 278, 360, 22, 13, C["orange"], True)
    binds = [
        "Spec set + document identities",
        "Target and Flavors",
        "Skills, workflow, routing",
        "Exact model + locked assets",
        "Own exported interfaces",
        "Direct public contracts",
    ]
    for i, label in enumerate(binds):
        chip(s, label, 70, 306 + i * 38, 340, C["panel"], C["fog"], 12)
    text(s, "OUTSIDE", 980, 278, 220, 22, 13, C["muted"], True)
    refuses = [
        "Authoring revisions",
        "Private dep specs",
        "Dep source / tests",
        "Dep routing / skills",
    ]
    for i, label in enumerate(refuses):
        chip(s, label, 980, 306 + i * 38, 220, C["code"], C["muted"], 12)
    shape(s, "rect", 0, 582, W, 138, C["ink"], opacity=0.78)
    text(s, "BLAST RADIUS", 70, 592, 220, 18, 12, C["orange2"], True)
    br = [
        ("leaf", "invalidates itself"),
        ("exported interface", "leaf + consumers"),
        ("diamond", "once per layer"),
        ("deeper private", "consumer reusable"),
    ]
    for i, (a, b) in enumerate(br):
        x = 70 + i * 288
        # Mini graph: one highlighted node, optional consumers.
        cy = 628
        if i == 0:
            dot(s, x + 110, cy, 18, C["orange"])
        elif i == 1:
            dot(s, x + 110, cy, 16, C["orange"])
            dot(s, x + 70, cy + 22, 12, C["blue"])
            dot(s, x + 150, cy + 22, 12, C["blue"])
            line(s, x + 116, cy + 16, 2, 12, C["steel"])
            line(s, x + 124, cy + 16, 2, 12, C["steel"])
        elif i == 2:
            dot(s, x + 110, cy + 22, 16, C["orange"])
            dot(s, x + 70, cy, 12, C["green2"])
            dot(s, x + 150, cy, 12, C["green2"])
        else:
            dot(s, x + 70, cy, 12, C["muted"])
            dot(s, x + 150, cy + 18, 16, C["panel"], C["steel"])
        text(s, a, x, 652, 250, 18, 13, C["white"], True)
        text(s, b, x, 670, 250, 18, 12, C["muted"])
    footer(s, 8, True)
    notes(s, [
        "Authority: docs/architecture/component-execution-plans.md, \"Generation-key boundary\". Every line on this slide is a stated rule, not a summary.",
        "The refusal column is the substantive engineering claim. Binding aggregate revisions would be the easy implementation and would destroy both reuse and the acceptance-oracle separation.",
        "ComponentGenerationPlan still retains the exact direct edges for audit; cache membership uses generation_key.identity. The audit plan may legitimately change when a provider revision changes even while the consumer source key remains reusable.",
    ])

    # 09 - HOW IT WORKS 3/5 - layers, concurrency, budgets
    s = add_slide(C["white"])
    title(s, "Layered execution. Bounded concurrency. Exact budgets.", "Ordering and cost are decided before any model runs. A plan that cannot be scheduled is a stable planning error, not a failed generation.", False, 9, "HOW IT WORKS · 3/5")
    shape(s, "roundRect", 70, 300, 556, 330, C["fog"], radius="rounded-lg")
    layers = [("LAYER 0", ["A", "B", "C"], C["orange"]), ("LAYER 1", ["D", "E"], C["blue"]), ("LAYER 2", ["F"], C["green2"])]
    for i, (label, nodes, color) in enumerate(layers):
        y = 326 + i * 100
        text(s, label, 92, y + 16, 86, 20, 12, C["steel"], True)
        for j, n in enumerate(nodes):
            x = 190 + j * 118
            shape(s, "roundRect", x, y, 100, 52, C["white"], radius="rounded-lg", stroke=color, strokeWidth=2)
            text(s, n, x, y + 14, 100, 24, 19, C["ink"], True, align="center")
        if i < 2:
            shape(s, "rect", 238, y + 52, 4, 48, C["line"])
    shape(s, "rect", 186, 318, 4, 68, C["orange"])
    text(s, "concurrent, up to an explicit bound", 190, 392, 240, 32, 11, C["orange"], True)
    text(s, "Every applicable edge requires the provider to occupy an earlier layer than its consumer.", 92, 592, 510, 32, 13, C["steel"])
    facts9 = [
        ("Emission is deterministic", "Results emit in canonical Component-revision order, not completion order."),
        ("Budgets are exact", "A reported measurement that exceeds the node's budget fails that node and retains the observed values for diagnosis."),
        ("Absent is not zero", "Attempts, wall time, tokens, and cost each stay null when unmeasured. The framework never invents a zero."),
        ("Reuse is a strict predicate", "Key, context manifest, budget and decision, prompt, recipe, workspace allocation, and complete typed output must all match."),
    ]
    for i, (a, b) in enumerate(facts9):
        y = 302 + i * 84
        line(s, 656, y, 7, 58, C["orange"] if i == 3 else C["ink"])
        text(s, a, 678, y - 4, 520, 24, 17, C["ink"], True)
        text(s, b, 678, y + 22, 520, 52, 13, C["steel"])
    footer(s, 9)
    notes(s, [
        "Authority: docs/architecture/component-execution-plans.md, sections \"Stable action layers\" and \"Bounded incremental generation\".",
        "This is the cost-control answer. If asked \"what does a run cost\": concurrency is explicitly bounded, per-node budgets are exact and enforced after the fact, and a cache hit reports no model execution at all.",
        "ComponentExecutionPlan carries one action plan for every canonical phase: generate, validate, build, run, package, deploy.",
        "The planner rechecks closure, cycles, and exact public-interface bindings before a coding CLI can run, and never repairs an interface failure by exposing a dependency's private material.",
    ])

    # 10 - HOW IT WORKS 4/5 - the negative path
    s = add_slide(C["ink"])
    add_image_cover(s, "gate-failure")
    wash(s, 0, 0, W, 268, 0.72)
    shape(s, "rect", 0, 268, 560, 370, C["ink"], opacity=0.82)
    title(s, "What happens when a gate fails.", "The negative path is the design, not an afterthought. Failure stays bounded, attributable, and cheap to retry.", True, 10, "HOW IT WORKS · 4/5")
    rows10 = [
        ("FAILED PROVIDER", "cancel dependents", "independents continue", C["red"]),
        ("KEY MISMATCH", "fail closed", "explicit regen only", C["orange"]),
        ("CACHE HIT", "re-run current gates", "not republished", C["blue"]),
        ("BUDGET OVERRUN", "fail, keep values", "not charged to the hit", C["green2"]),
    ]
    for i, (a, b, c, color) in enumerate(rows10):
        y = 278 + i * 78
        shape(s, "roundRect", 70, y, 470, 68, C["panel"], radius="rounded-lg")
        line(s, 70, y, 6, 68, color)
        text(s, a, 92, y + 8, 430, 20, 13, color, True)
        chip(s, b, 92, y + 32, 186, C["code"], C["fog"], 11)
        chip(s, c, 288, y + 32, 232, C["code"], C["muted"], 11)
    caption_bar(s, "Reuse authorizes the exact source bytes only. It grants no build, acceptance, or publication authority.", 648, C["code"], C["muted"], True)
    footer(s, 10, True)
    notes(s, [
        "Authority: docs/architecture/component-execution-plans.md, \"Bounded incremental generation\" and the accepted-source membership path.",
        "The cache-hit row is the one most audiences do not expect. Matching identities authorize reuse of the immutable source artifacts only; the service creates a new candidate, output, and provenance projection bound to the current prepared node and reruns every current gate.",
        "Any prepared recipe lock must equal the current execution-plan lock. A mismatch fails before work starts.",
    ])

    # 11 - HOW IT WORKS 5/5 - the trust boundary
    s = add_slide(C["ink"])
    add_image_cover(s, "isolation-containment")
    wash(s, 0, 0, W, 268, 0.72)
    shape(s, "rect", 0, 268, 575, 370, C["ink"], opacity=0.88)
    title(s, "What never crosses the model boundary.", "Generated bytes are untrusted input. The build contract has to exist before they do.", True, 11, "HOW IT WORKS · 5/5")
    text(s, "DECLARATION FIRST", 70, 278, 360, 20, 13, C["orange2"], True)
    shape(s, "roundRect", 70, 304, 470, 70, C["panel"], radius="rounded-lg", stroke=C["orange"], strokeWidth=2)
    text(s, "BuildRequestDeclaration", 90, 314, 430, 20, 15, C["white"], True)
    text(s, "builder · toolchain · sandbox · privileges · outputs", 90, 340, 430, 22, 12, C["muted"])
    text(s, "cannot name a source bundle", 90, 358, 430, 18, 13, C["orange"], True)
    arrow(s, 220, 386, 340, C["orange"])
    shape(s, "roundRect", 70, 404, 470, 58, C["code"], radius="rounded-lg")
    text(s, "Generated tree + tests + SBOM admit a source-bound BuildRequest", 90, 420, 430, 30, 13, C["fog"], False, fit=True)
    text(s, "ISOLATION LADDER", 70, 478, 360, 20, 13, C["steel"], True)
    lv = [
        ("host-yolo", "no containment", C["red"]),
        ("process-limited", "limits, not a security boundary", C["orange"]),
        ("os-sandboxed", "OS-enforced controls", C["green2"]),
    ]
    for i, (a, b, color) in enumerate(lv):
        x = 70 + i * 158
        shape(s, "roundRect", x, 504, 148, 70, C["panel"], radius="rounded-lg")
        line(s, x, 504, 148, 4, color)
        text(s, a, x + 8, 516, 132, 22, 11, C["white"], True, font=MONO, align="center", fit=True)
        text(s, b, x + 8, 540, 132, 28, 11, C["muted"], False, align="center", fit=True)
    caption_bar(s, "Live samples run with explicit YOLO as the host user. Production containment is an architecture contract — not a shipped backend.", 648, "#3A2A22", C["orange2"], True)
    footer(s, 11, True)
    notes(s, [
        "Authority: docs/architecture/production-containment-threat-model.md and the typed build boundary in component-execution-plans.md.",
        "Do not soften the orange band. The threat model document itself opens by saying it is a contract, not a claim that production containment backends exist.",
        "The declaration-cannot-name-a-source-bundle rule is the concrete expression of \"generated source is untrusted\": the build's authority is fixed before the model produces anything.",
        "A future trusted launcher authorization must precede execution, and authenticated OPS-300 evidence must qualify the resulting report.",
    ])

    # 12 - evidence
    s = add_slide(C["ink"])
    add_image_cover(s, "evidence-artifact")
    wash(s, 0, 0, 620, H, 0.58)
    title(s, "Correctness ships with the artifact.", "Source plus the evidence to trust, review, release, and reproduce it. Failed steps retain diagnostics; successful steps clean up.", True, 12)
    pillars = [
        ("BEHAVIOR", "Tests + bounded execution", C["orange"]),
        ("INTENT", "Independent acceptance", C["blue"]),
        ("PROVENANCE", "SBOMs + retained pointers", C["green2"]),
    ]
    for i, (a, b, color) in enumerate(pillars):
        y = 278 + i * 92
        line(s, 70, y, 8, 70, color)
        text(s, a, 96, y, 400, 28, 22, C["white"], True)
        text(s, b, 96, y + 32, 400, 28, 16, C["fog"])
    caption_bar(s, "Acceptance is a property of the release — not a memory of the process.", 648, C["orange"], C["ink"], True)
    footer(s, 12, True)
    notes(s, [
        "Independent acceptance is a separate oracle from the generating model. That separation is exactly why the generation key refuses to bind aggregate authoring revisions (slide 8).",
        "Pre-build and post-build CycloneDX evidence are supported today; authority is docs/architecture/sbom-and-dependency-graph.md.",
        "Each per-node result binds the current context and budget identities and is the common journal, benchmark, and receipt-facing evidence surface.",
        "The release evidence ledger retains failed sample scratch, installed workspaces, transcripts, and diagnostics while successful steps still clean up.",
    ])

    # 13 - component DAG
    s = add_slide(C["ink"])
    title(s, "Applications are exact Component DAGs—not flattened prompts.", "The 0.9 durable split portfolio keeps upstream credentials, durable writes, read-only service, and browser presentation behind separate public contracts.", True, 13)
    text(s, "ROOT 1 · COLLECTION", 70, 286, 490, 22, 13, C["orange2"], True)
    text(s, "ROOT 2 · SERVING", 650, 286, 530, 22, 13, C["blue"], True)
    ns = [
        (70, 350, 210, "COLLECTOR", "only upstream caller", C["orange"]),
        (360, 350, 220, "SNAPSHOT CACHE", "SQLite schema owner", C["green2"]),
        (660, 350, 200, "READ-ONLY API", "no credentials", C["blue"]),
        (940, 350, 240, "BROWSER FRONTEND", "same-origin API only", C["orange2"]),
    ]
    for x1, x2, color in ((280, 360, C["orange"]), (580, 660, C["steel"]), (860, 940, C["steel"])):
        arrow(s, x1, 402, x2, color)
    for x, y, w, label, sub, color in ns:
        shape(s, "roundRect", x, y, w, 106, C["panel"], radius="rounded-xl", stroke=color, strokeWidth=2)
        text(s, label, x + 12, y + 22, w - 24, 28, 15, C["white"], True, align="center", fit=True)
        text(s, sub, x + 12, y + 60, w - 24, 24, 12, C["muted"], False, align="center", fit=True)
    shape(s, "roundRect", 70, 584, 1120, 54, C["code"], radius="rounded-lg")
    text(s, "Two Standard roots share public capability contracts; private specifications, source, tests, and credentials never flatten across an edge.", 92, 600, 1076, 26, 15, C["orange2"], True, align="center", fit=True)
    footer(s, 13, True)
    notes(s, [
        "This is the implemented durable-split-service portfolio from samples/_harness/durable-split-service/portfolio.json, not an illustrative architecture. Collection and serving are independently executable Standard roots that share the snapshot-cache capability.",
        "The cache owns exact schema and migration; the collector alone invokes the upstream fixture; the API is read-only; browser acceptance exercises the frontend. Failure, retry, lease, restart, and idempotence are verified as cross-process flows.",
        "The general planner still supports arbitrary acyclic graphs, rejects cycles, validates exact interface bindings, emits provider-before-consumer layers, and never gives a consumer private transitive Component detail.",
    ])

    # 14 - one intent, many targets
    s = add_slide(C["ink"])
    add_image_cover(s, "one-many")
    wash(s, 0, 0, 585, H, 0.30)
    pill(s, "COMPOUNDING REUSE", 70, 48, 202, C["white"], C["ink"])
    text(s, "One application intent\ncan serve many products\nand runtimes.", 70, 122, 500, 158, 36, C["white"], True)
    text(s, "Flavors make language, OS, build, packaging, deployment, and hardware variation explicit—without forking behavior.", 72, 336, 430, 112, 20, C["fog"])
    shape(s, "roundRect", 72, 462, 440, 58, C["panel"], radius="rounded-lg")
    text(s, "Packaging composes too: pip + Conan can serve different\ncommunities from the same exact Component authority.", 92, 474, 410, 36, 13, C["fog"])
    text(s, "Variation becomes a first-class product decision.", 72, 542, 440, 50, 24, C["orange2"], True)
    footer(s, 14, True)
    notes(s, [
        "Flavor axes include build.system, implementation.language-ecosystem, platform.os, packaging, toolchain, and documentation.ecosystem.",
        "Packaging is multi-value: compatible providers form independent plans. OS constraints still reject apt, Homebrew, WinGet, or Chocolatey on incompatible targets before generation.",
        "The documentation.ecosystem axis governs format and collaboration surface, never product claims, approval state, build execution, or release authority.",
    ])

    # 15 - cross-platform fan-out
    s = add_slide(C["ink"])
    title(s, "One command fans proof across real operating systems.", "The user supplies private runner destinations. Literate-AI selects each platform Flavor, checks out the exact revision, and executes targets in parallel.", True, 15)
    shape(s, "roundRect", 70, 326, 250, 224, C["orange"], radius="rounded-xl")
    text(s, "FAN-OUT DRIVER", 96, 354, 198, 28, 20, C["ink"], True, align="center")
    mono(s, "sample: *\nrevision: exact Git SHA\nmode: fail-fast\nresume: checkpoint", 96, 406, 198, 100, 14, C["ink"], True)
    runners = [
        (420, 310, "macOS ARM64", "one worker", C["blue"]),
        (730, 310, "Windows 11", "CPU + NVIDIA workers", C["orange2"]),
        (420, 470, "Ubuntu 24.04", "CPU + NVIDIA workers", C["green2"]),
        (730, 470, "Ubuntu 26.04", "one CPU worker", C["green2"]),
    ]
    for i, (x, y, label, sub, color) in enumerate(runners):
        arrow(s, 320, 390 if i < 2 else 486, x, color)
        shape(s, "roundRect", x, y, 250, 106, C["panel"], radius="rounded-xl", stroke=color, strokeWidth=2)
        text(s, label, x + 20, y + 20, 210, 28, 20, C["white"], True, align="center")
        text(s, sub, x + 20, y + 58, 210, 30, 13, C["muted"], False, align="center")
    shape(s, "roundRect", 1010, 348, 200, 178, C["code"], radius="rounded-xl", stroke=C["green2"], strokeWidth=2)
    text(s, "COMPACT\nEVIDENCE", 1032, 376, 156, 54, 19, C["green2"], True, align="center")
    text(s, "passed targets\nfail-fast repair\nfull rerun resets", 1032, 444, 156, 60, 13, C["fog"], False, align="center")
    text(s, "Runner identities never enter the repository. The matrix is operator-owned configuration.", 215, 606, 850, 28, 18, C["orange2"], True, align="center")
    footer(s, 15, True)
    notes(s, [
        "Implemented by scripts/fanout_samples.py and documented in docs/user/samples.md. Six configured worker entries execute with bounded parallelism and platform Flavors selected from the user-owned inventory.",
        "The catalog retains every sample for readers. Executable discovery admits a pinned sample only when its platform matches the worker, before a coding agent is invoked.",
        "Inventory is not passing evidence. Successful target IDs are checkpointed under OBJ_DIR, and a completed repair cycle still requires one clean from-zero rerun for release evidence.",
    ])

    # 16 - one operating model
    s = add_slide(C["ink"])
    add_image_cover(s, "manager-section")
    wash(s, 0, 0, 620, H, 0.40)
    pill(s, "ONE OPERATING MODEL", 70, 50, 205, C["white"], C["ink"])
    text(s, "One authority connects\nroadmap to operations.", 70, 136, 500, 96, 34, C["white"], True)
    text(s, "Product intent, engineering execution, program dependencies, and operational evidence become different views of the same content-identified system.", 72, 286, 460, 118, 19, C["fog"])
    for i, label in enumerate(["ROADMAP", "ENGINEERING", "RELEASE", "OPERATIONS"]):
        pill(s, label, 620 + i * 150, 620, 132, C["green2"] if i == 3 else C["panel"], C["white"])
    footer(s, 16, True)
    notes(s, [
        "\"Content-identified\" is literal: identities are content addresses, which is what lets these four views reference the same objects without a synchronization process.",
        "This is a consequence slide. Its mechanism was established on slides 8 and 9.",
    ])

    # 17 - modernization
    s = add_slide(C["ink"])
    add_image_cover(s, "legacy-transform")
    shape(s, "rect", 0, 0, 660, H, C["ink"])
    pill(s, "MODERNIZATION", 70, 50, 155, C["white"], C["ink"])
    text(s, "Existing systems become\nstarting knowledge.", 70, 124, 540, 96, 35, C["white"], True)
    steps = [
        ("INDEX", "inert mirror", "01"),
        ("DRAFT", "reviewable specs", "02"),
        ("QUALIFY", "human + evidence", "03"),
    ]
    for i, (a, b, num) in enumerate(steps):
        y = 278 + i * 88
        shape(s, "roundRect", 70, y, 520, 76, C["panel"], radius="rounded-lg")
        text(s, num, 88, y + 26, 44, 24, 15, C["orange"], True)
        text(s, a, 138, y + 16, 170, 24, 18, C["white"], True)
        text(s, b, 330, y + 20, 240, 36, 16, C["muted"], True)
    caption_bar(
        s,
        "Draft extraction is available. Authority stays source-baseline until current qualification evidence.",
        648,
        "#3A2A22",
        C["orange2"],
        True,
    )
    footer(s, 17, True)
    notes(s, [
        "Authority: docs/architecture/source-promotion.md and the source-qualification schema.",
        "The current qualification model carries a v2-required boundary. Draft generation is explicitly not automatic authority transfer.",
        "Do not claim live repository acquisition as an ordinary generation behavior. That has not become implemented and verified.",
    ])

    # 18 - litai CLI
    s = add_slide(C["fog"])
    title(s, "litai exposes the lifecycle without replacing native tools.", "The CLI owns specification, deterministic connector, target, package-plan, and release authority; native ecosystems perform their own work.", False, 18)
    stages = [
        ("AUTHOR", "init · design · spec · lock", C["orange"]),
        ("RESOLVE", "verify · plan · catalog · skills", C["blue"]),
        ("REALIZE", "generate · build · test · run", C["green2"]),
        ("OPERATE", "config · work · document\npackage · release", C["orange2"]),
    ]
    for i, (a, b, color) in enumerate(stages):
        x = 70 + i * 286
        shape(s, "roundRect", x, 328, 262, 164, C["white"], radius="rounded-xl", stroke=color, strokeWidth=3)
        text(s, a, x + 20, 350, 222, 28, 18, color, True, align="center")
        line(s, x + 72, 394, 118, 4, color)
        mono(s, b, x + 22, 422, 218, 48, 13, C["ink"], True)
    shape(s, "roundRect", 144, 536, 992, 82, C["ink"], radius="rounded-xl")
    mono(s, "litai package plan  →  build --allow-host-execution  →  verify  →  release", 174, 554, 932, 26, 16, C["orange2"], True)
    text(s, "One accepted closure  •  multiple compatible native formats  •  publication remains separately authorized", 174, 586, 932, 22, 14, C["fog"], False, align="center")
    footer(s, 18)
    notes(s, [
        "Current litai help includes deterministic design, config, work, document, skills, and prompt surfaces alongside release, package, lifecycle, worker, graph, and source-to-specification commands. Diagnostic and connector verbs do not authorize a release.",
        "Package plan is read-only. Package build reruns the accepted Standard lifecycle before constructing selected pip, Conan, or (on compatible Linux hosts) Debian bytes beneath OBJ_DIR; package verify independently reopens them. None of these verbs publishes.",
        "Host configuration paths and 0.8.x migration are centralized behind litai config. make install reads a tuple-specific native prerequisite SBOM; make uninstall removes only manifest-owned Literate AI paths.",
        "Native build and package managers remain delegated execution engines, never specification authority.",
    ])

    # 19 - RELEASE ENGINEERING 1/4 - fail-fast checks that rerun from gate one
    s = add_slide(C["white"])
    title(s, "Release checks fail fast, then rerun from gate one.", "Not selective testing: a gate can read anything, so no earlier pass, stored receipt or known-failure note lets the outer runner skip a gate or test. Pins name the run; they prove no coverage.", False, 19, "RELEASE ENGINEERING · 1/4")
    # Order is the Makefile RELEASE_GATES order.
    gates = ["layout", "export", "lint", "format", "openspec", "doc-check", "python", "driver", "skills", "e2e", "wheel", "install", "proj-e2e", "samples", "receipt"]
    gate_w = 71
    start_x = 70
    y0 = 316
    for i, g in enumerate(gates):
        x = start_x + i * (gate_w + 5)
        state = "passed" if i < 7 else ("failed" if i == 7 else "not-run")
        fill = C["green2"] if state == "passed" else (C["red"] if state == "failed" else C["fog"])
        stroke = "none" if state != "not-run" else C["line"]
        shape(s, "roundRect", x, y0, gate_w, 44, fill, radius="rounded-lg", stroke=stroke, strokeWidth=1)
        text(s, g, x, y0 + 15, gate_w, 20, 8, C["ink"] if state != "not-run" else C["steel"], True, align="center")
    text(s, "FIRST RUN — fails at driver-review; the gates after it never start", 70, 368, 900, 20, 13, C["red"], True)
    # The repair arrow spans the seven gates that passed before: they run again.
    arrow(s, 70, 412, 70 + 7 * (gate_w + 5) - 5, C["orange"])
    text(s, "fix, then rerun: these seven are invoked again", 80, 390, 520, 18, 12, C["orange"], True)
    for i, g in enumerate(gates):
        x = start_x + i * (gate_w + 5)
        shape(s, "roundRect", x, 432, gate_w, 44, C["green2"], radius="rounded-lg")
        text(s, g, x, 432 + 15, gate_w, 20, 8, C["ink"], True, align="center")
    text(s, "REPAIR RUN — all 15 gates are invoked again from gate one; no passed prefix is skipped", 70, 484, 900, 20, 13, C["green"], True)
    shape(s, "roundRect", 70, 524, 1140, 116, C["code"], radius="rounded-lg")
    mono(s, "python-check:  starts at test one; known-failure tests still run\nrelease-check: starts at gate one; a stored receipt never skips a gate\npins:          identify the run; they do not prove what it read\nfull pass:     exit 0 is an observed fresh run under unqualified coverage, not acceptance\ninstalled-e2e: runs every invocation, never reads the legacy sentinel; release-check needs clean source", 92, 536, 1096, 98, 13, C["fog"])
    footer(s, 19)
    notes(s, [
        "Authority: scripts/run_checkpointed_gates.py, scripts/run_checkpointed_unittests.py, src/literate_ai/test_checkpointing.py, scripts/installed_e2e_gate.py, the Makefile's release-check recipe, docs/user/troubleshooting.md's \"make python-check/make release-check reruns everything after a small edit\" section, and docs/roadmap/pinned-test-dispatch.md (TEST-CACHE-001 slice 1a and the installed-e2e no-reuse slice).",
        "Gate names abbreviated for slide width; the real 15-gate list, in order, is repository-layout-check, public-export-check, lint, format-check, openspec-check, documentation-check, python-check, driver-review, skills-check, installed-e2e, wheel-check, install-check, installed-project-e2e, samples, test-receipt-current (the Makefile's RELEASE_GATES).",
        "Current behaviour (after TEST-CACHE slice 1a): a Make recipe or Python test can read any file, environment variable, tool or remote state, and nothing verifies those reads, so input coverage is unknown and unknown means execution. release-check and python-check therefore start at gate one or test one on every run, stop at the first failure, discard progress from an earlier failed run, never skip a gate or suite because a stored receipt is trusted, and execute every test that carries a known-failure annotation. The lifecycle-driver TCB, documentation-authority and suite pins identify the run; they are report coordinates, not coverage. This is outer-runner behaviour only: native build caches and the selected-wheel artifact sharing inside the release sequence are kept intentionally, so a re-invoked gate does not necessarily start cold.",
        "Limits: a complete pass returns 0, but that is an observed outcome of a fresh run, not acceptance of a qualified candidate. Guards against inputs changing during a run are not implemented, retained known-failure debt is never cleared by a pass, and final release acceptance remains open (TEST-CACHE-001).",
        "installed-e2e (scripts/installed_e2e_gate.py): the nested gate now executes its proof on every invocation and never reads, writes or removes the legacy success sentinel. It resolves HEAD once, exports that commit, and records the commit, its tree and the observed source match on its installed/e2e evidence node. make release-check requires a clean source for it and refuses a command-line override; a change to HEAD or the working tree seen during the run fails the gate. Coverage remains unqualified: this is execution under unknown input coverage, not qualification, the before/after observation is not a mutation guard, and no release acceptance owner yet checks that the passing installed-e2e subject is the release candidate commit. Windows has no installed-e2e run yet.",
        "Historical: earlier editions of this slide showed release-check reusing an exact gate prefix and python-check reusing passed tests under unchanged pins, with a resumed repair exiting 2. Slice 1a removed that diagnostic resume and the special exit status 2 for a completed resumed repair from both runners; a failing gate's own exit code, which may be 2, is still propagated. The separate sample fan-out runner (scripts/fanout_samples.py, slide 15) is unchanged: it still resumes provisional target checkpoints and exits 2, asking for a from-the-beginning rerun before release evidence.",
    ])

    # 20 - RELEASE ENGINEERING 2/4 - Release Policy
    s = add_slide(C["ink"])
    title(s, "Release Policy", "Writable trunk. Exact-main release candidates. Locked release lines with named authority.", True, 20, "RELEASE ENGINEERING · 2/4")
    labeled_card(s, 70, 300, 330, 168, C["panel"], "FREE / PRE-RELEASE", "main stays writable\nPre-release targets major.minor\ngreen RC tags: exact main only", C["orange2"], C["fog"], 18, 13, stroke=C["orange"], strokeWidth=2)
    arrow(s, 400, 382, 470, C["orange"])
    labeled_card(s, 470, 300, 330, 168, C["panel"], "CUT + LOCKDOWN", "release/<major>.<minor>.x\nREADME Release Engineers merge\nand create/publish major.minor", C["blue"], C["fog"], 18, 13, stroke=C["blue"], strokeWidth=2)
    arrow(s, 800, 382, 870, C["orange"])
    labeled_card(s, 870, 300, 340, 168, C["panel"], "PATCH AUTHORITY", "strict: Release Engineers only\nloose: listed writer + reason\ntrunk-first break-glass", C["green2"], C["fog"], 18, 13, stroke=C["green2"], strokeWidth=2)
    shape(s, "roundRect", 70, 500, 1140, 82, C["code"], radius="rounded-lg")
    mono(s, "Literate-AI-Release: major.minor     or     Literate-AI-Release: none", 98, 522, 1084, 24, 15, C["orange2"], True)
    text(s, "LitAI enforces release commands. Forge protection should mirror policy; it is not implied or claimed live.", 98, 552, 1084, 20, 12, C["muted"], fit=True)
    caption_bar(
        s,
        "Contribution sweep + document-pair preflight bind every minor cut; markers protect branch cleanup.",
        648,
        C["code"],
        C["orange2"],
        True,
    )
    footer(s, 20, True)
    notes(s, [
        "Release Policy authority: docs/architecture/project-releases.md, repository_policy in literate.project.json, and README.md's exact Release Engineers section.",
        "Free and Pre-release both keep main writable for ordinary work. Pre-release binds one major.minor target; release rc accepts only exact green main. Cutting release/<major>.<minor>.x starts line lockdown.",
        "Only README Release Engineers merge release-line PRs or create/publish major or minor releases. Loose mode permits only configured writers to use reason-bearing break-glass for a commit already landed on main; strict mode does not.",
        "Every PR body has exactly one Literate-AI-Release: major.minor or Literate-AI-Release: none line. Missing, duplicate, malformed, stale, and other-line values remain unknown.",
        "LitAI enforces command authorization and state. Forge branch protection is separate and should mirror this policy; no live forge-protection claim is made here.",
        "Peer-work collection records exact merged or reason-bearing dead markers, inspects open PRs and every worktree, rejects stale/unmerged/protected/dirty state, plans by default, and requires --apply --authorize-delete.",
        "ADR 0034 adds a Python-owned contribution sweep and authenticated document-pair preflight for every major or minor cut. The release operator verifies both published documents before cutting a minor release.",
        "Gate target selection remains local worker fleet or GitHub Actions with the same declared gate; GitLab is recognized but fail-closed, and a single legacy-local VM remains complete when no fleet is configured.",
        "The candidate retains the explicit SemVer release policy. When the policy declares qualification, release check defaults to a tiered target: each platform x action cell is covered by the host running the coding CLI, then one workers.json worker per remaining platform, then CI; litai release qualify records exact-HEAD coverage.",
    ])

    # 21 - RELEASE ENGINEERING 3/4 - every step times itself
    s = add_slide(C["white"])
    title(s, "Every step times itself.", "Every litai command records one structured span — diagnostic, never authority.", False, 21, "RELEASE ENGINEERING · 3/4")
    # Verbatim recorded spans: one real working session, 2026-11-10T17:36-17:38Z
    # (verification/manager-overview-recorded-spans.json).
    session21 = [
        ("project.tracker", 47),
        ("project.tracker", 24),
        ("work", 64),
        ("project.validate", 2708),
        ("project.guidance", 67),
        ("project.guidance", 63),
    ]
    box_w = 182
    longest = max(ms for _label, ms in session21)
    x = 70
    for label, ms in session21:
        shape(s, "roundRect", x, 316, box_w, 56, C["panel"], radius="rounded-lg")
        text(s, label, x, 336, box_w, 20, 12, C["white"], True, align="center")
        bar_w = max(4, round((box_w - 20) * ms / longest))
        shape(s, "rect", x + 10, 388, bar_w, 10, C["orange"])
        text(s, f"{ms:,} ms", x + 10, 400, box_w - 20, 16, 10, C["steel"])
        x += box_w + 8
    text(s, "recorded duration_ms per command, one real working session (2026-11-10)", 70, 418, 700, 20, 12, C["steel"])
    shape(s, "roundRect", 70, 440, 1140, 188, C["code"], radius="rounded-lg")
    text(s, "one recorded JSON-Lines span (verbatim)", 92, 454, 500, 18, 11, C["orange2"], True)
    mono(s, '{"coding_cli": null, "duration_ms": 2708,\n "ended_at": "2026-11-10T17:37:56.525444+00:00", "error_code": null,\n "extra": {}, "model": null, "ok": true, "run_id": "1386172621bc4bc485ae23e221e6a27e",\n "schema": "urn:literate-ai:schema:v1:performance-span", "stage": "cli.project.validate",\n "started_at": "2026-11-10T17:37:53.817220+00:00", "target_id": "project.validate",\n "target_kind": "command"}', 92, 478, 1096, 140, 12, C["fog"])
    caption_bar(s, "Diagnostic, never authority: a read-only or missing build root never fails the command it observes.", 648)
    footer(s, 21)
    notes(s, [
        "Authority: src/literate_ai/perf.py and src/literate_ai/cli/perf.py.",
        "Every top-level litai command, and every worker dispatched during a --target local fan-out, records one span: stage, target kind and id, coding CLI, model, start/end timestamps, duration_ms, ok and error code.",
        "litai perf show / litai perf chart --dir PATH can report on an archived copy of that telemetry directly, so it survives past the disposable build directory being cleaned.",
        "The six bars and the JSON span are verbatim recorded telemetry from one real working session on 2026-11-10 (17:36-17:38 UTC); bar lengths are proportional to the recorded duration_ms. The spans are retained in verification/manager-overview-recorded-spans.json.",
    ])

    # 22 - RELEASE ENGINEERING 4/4 - provenance pin
    s = add_slide(C["ink"])
    title(s, "Every release is pinned—and leaves an evidence trail.", "The exact source reviewed is the exact source shipped. The ledger indexes pointers; it does not authorize or accept the release.", True, 22, "RELEASE ENGINEERING · 4/4")
    shape(s, "roundRect", 70, 272, 552, 250, C["panel"], radius="rounded-lg", stroke=C["orange"], strokeWidth=2)
    text(s, "WHAT THE PIN PROTECTS", 92, 288, 500, 22, 15, C["orange"], True)
    text(s, "One content-addressed digest over the declared source-file closure. Any change invalidates it. Re-recording is an explicit one-line diff.", 92, 318, 508, 56, 14, C["fog"], fit=True)
    # Read from this source revision's literate.project.json at build time, so the
    # slide never shows another revision's digest as current.
    driver = json.loads((REPO / "literate.project.json").read_text(encoding="utf-8"))[
        "lifecycle_driver"
    ]
    pinned = driver["implementation_identity"]["digest"]
    chip(s, f"recorded pin  sha256:{pinned[:12]}…", 92, 384, 508, C["code"], C["green2"], 13)
    text(s, "driver-review recomputes it and refuses any mismatch", 92, 430, 508, 40, 13, C["orange2"], True)
    shape(s, "roundRect", 658, 272, 552, 250, C["code"], radius="rounded-lg")
    text(s, "DECLARED TCB IN THIS SOURCE", 680, 288, 500, 22, 13, C["orange2"], True)
    paths = driver["implementation_paths"]
    listing = "\n".join(f"    {path}" for path in paths[:5]) + ("\n    …" if len(paths) > 5 else "")
    mono(s, f"lifecycle driver : {driver['driver_id']}\nrecorded pin     : sha256:{pinned[:12]}…\nimplementation paths:\n{listing}", 680, 318, 508, 180, 12, C["fog"])
    # Evidence chain as chevrons, not a paragraph.
    stages22 = ["release", "gate", "host", "sample", "variant", "phase"]
    for i, label in enumerate(stages22):
        x = 70 + i * 190
        shape(s, "chevron", x, 540, 170, 44, C["orange"] if i == 0 else C["panel"])
        text(s, label, x + 12, 552, 140, 22, 14, C["ink"] if i == 0 else C["white"], True, align="center")
    caption_bar(s, "The documentation-authority marker applies the same fail-closed pattern: a stale marker blocks validation too.", 648, "#3A2A22", C["muted"], True)
    footer(s, 22, True)
    notes(s, [
        "Authority: src/literate_ai/adapters/project_lifecycle_driver.py (lifecycle_driver_implementation_identity, the TCB pin), scripts/review_lifecycle_driver.py, and docs/user/troubleshooting.md.",
        "The recorded pin and the declared implementation paths are read from literate.project.json of the source revision this deck was built from; they are not a claim about any other revision. make driver-review (scripts/review_lifecycle_driver.py) recomputes the digest over those paths and refuses when it differs from the recorded pin.",
        f"Full recorded lifecycle-driver pin in this source: sha256:{pinned}.",
        "The documentation-authority marker (docs/architecture/design-traceability.md) is the same fail-closed pattern applied to the documentation surface instead of the source closure. Its digest is deliberately not printed here: the marker covers the documentation roots, which include this deck's own source, so any value printed in the deck would be stale by construction once this edition is recorded.",
        "Evidence authority: src/literate_ai/evidence_ledger.py, src/literate_ai/project_releases.py, and src/literate_ai/step_harness.py. The ledger indexes and points; it does not authorize a build or accept a release.",
        "Failure custody retains failed sample scratch, installed workspaces, and diagnostics; successful steps still clean up. The sample scratch remains external to the checkout.",
    ])

    # 23 - the investment horizon
    s = add_slide(C["ink"])
    add_image_cover(s, "engineering-section")
    wash(s, 0, 0, 700, H, 0.58)
    wash(s, 700, 0, W - 700, 252, 0.62)
    title(s, "How a team admits a retained Cargo library", "The 1.4 candidate gives importers four steps from a locked SDK to a tested consumer.", True, 23)
    work = [
        ("PREPARE", "Prepare the SDK and qualify the provider"),
        ("CHECK", "Verify the archive and identify missing packages"),
        ("MATERIALIZE", "Provision the reviewed packages"),
        ("ADMIT", "Run consumer gates and per-target tests"),
    ]
    for i, (a, b) in enumerate(work):
        y = 272 + i * 80
        line(s, 70, y, 8, 64, C["green2"] if i == 0 else C["orange"])
        text(s, a, 96, y, 480, 26, 18, C["white"], True)
        text(s, b, 96, y + 28, 480, 28, 15, C["fog"])
    caption_bar(s, "Independent provider and consumer qualification is pending.", 648, C["code"], C["orange2"], True)
    footer(s, 23, True)
    notes(s, [
        "The operator procedure in docs/user/retained-cargo.md describes the provider and importer responsibilities under ADR 0040.",
        "For a locked native SDK, the provider prepares the selected component and target. The provider uses the SDK completion digest and size to plan qualification. Applying the acknowledged plan publishes the qualification reference and archive for the importer.",
        "Check verifies the provider qualification, reviewed importer files, archive, and any installed packages. Materialize provisions missing packages under the declared disposable roots.",
        "Admission requires the reviewed source roots to be absent and runs the ordered consumer gates and independently reviewed per-target tests. The release still needs a genuine independent provider archive and matching consumer run.",
    ])

    # 24 - CURRENT STATUS - the release is in progress, not complete
    s = add_slide(C["ink"])
    title(s, "Status as of 2026-11-29: release in progress", "1.4.0 is not released. This edition reports the candidate's current state; it is not a completion announcement.", True, 24, "CURRENT STATUS")
    rows24 = [
        ("DONE", C["green2"], "Unsafe reuse removed", "release-check, python-check and installed-e2e execute on every run; release-check needs a clean source"),
        ("OPEN", C["red"], "TEST-CACHE-001", "All nine rows open. Qualified development reuse not yet delivered; foundations in review"),
        ("OPEN", C["red"], "Exact-head CI", "Pending for this head. Last integration run failed a Windows 3.12 shard (under triage); Ubuntu 3.11 oracle fix integrated"),
        ("OPEN", C["red"], "Platform qualification", "Full macOS on hosted qualification, Windows native, installed and model-backed runs; worker readiness gaps"),
        ("BLOCKED", C["orange"], "Release film", "Narration credential blocked; human listening and viewing approval pending"),
        ("PENDING", C["orange"], "Release publication", "Release publication and post-release readback pending. This progress edition is separate from release completion"),
    ]
    for i, (state, color, label, detail) in enumerate(rows24):
        y = 270 + i * 60
        shape(s, "roundRect", 70, y, 1140, 52, C["panel"], radius="rounded-lg")
        shape(s, "roundRect", 82, y + 11, 104, 30, color, radius="rounded-full")
        text(s, state, 88, y + 18, 92, 18, 12, C["ink"], True, align="center")
        text(s, label, 204, y + 15, 216, 22, 15, C["white"], True, fit=True)
        text(s, detail, 432, y + 17, 762, 32, 13, C["fog"], fit=True)
    caption_bar(s, "No claim of release, qualification or release publication until every open row closes.", 648, C["code"], C["orange2"], True)
    footer(s, 24, True)
    notes(s, [
        "Current status, labelled as of 2026-11-29. The 1.4.0 release is in progress and is not complete. This slide replaces the earlier image-led end-state slide for this current-status edition; the portfolio destination remains on slides 6 and 26 and in the narrative.",
        "Done: TEST-CACHE slice 1a removed outer repair resume from release-check and python-check, and the installed-e2e no-reuse slice makes scripts/installed_e2e_gate.py execute on every invocation without reading the legacy sentinel; make release-check requires a clean source for it. Coverage remains unqualified: these are executions under unknown input coverage, not qualification (docs/roadmap/pinned-test-dispatch.md, docs/user/troubleshooting.md).",
        "TEST-CACHE-001: all nine acceptance rows in docs/roadmap/pinned-test-dispatch.md remain open. Removing unsafe reuse is done; qualified development reuse, which needs a real bounded consumer whose reads are enforced or verified, is not yet delivered. Foundation work is in review; the two foundations already integrated (the roadmap read port and PinnedInputClosure absence custody) bind nothing.",
        "Exact-head CI: no qualifying CI result exists for this edition's frozen source head (0ff9de1e0); exact-head CI is pending. The most recent integration run, GitHub Actions run 46324867138 on head a73ca5d9b (the first head carrying the Ubuntu 3.11 bytecode-oracle fix), is completed and cancelled: its Windows Python 3.12 test shard 2 of 3 failed and the remaining jobs were cancelled. That failure is under triage; it is a result for a73ca5d9b, not for 0ff9de1e0. The Ubuntu 3.11 oracle fix (exact-byte bytecode oracles compiled in a fresh isolated interpreter, 8babd215f) is integrated.",
        "Platform qualification is open: full macOS qualification on hosted runners (PR smoke is not release qualification), native Windows, and installed and model-backed runs. Worker readiness has gaps: several workers are unreachable or missing prerequisites, and no aligned POSIX worker exists yet for the SSH cache fixture. Windows has no installed-e2e run.",
        "Release film: approved-voice narration is blocked because the configured narration credential is rejected; human listening, viewing, factual and accessibility approval is still required before publication (docs/courses/release-1.4, verification/release-collateral-1.4-review.json).",
        "Release publication: publishing the 1.4.0 release and the post-release readbacks (README latest-release update, website rebuild, verify-published and v1.4.0 link readback) are pending (verification/release-collateral-1.4-review.json open items). This progress edition is separate from release completion: publishing this status update does not publish or complete the release.",
        "No performance timing is claimed for this release: earlier figures were withdrawn and measured improvements will come only from fresh qualified measurements (verification/performance-observations-1.4.json).",
    ])

    # 25 - the ask
    s = add_slide(C["fog"])
    title(s, "Use the exact parallel path. Harden for the portfolio.", "Take one demanding downstream application through installed 1.4 candidate retained-source, worker, package, and native-custody paths, then invest in production operations.", False, 25)
    asks = [
        ("TWO WEEKS", "Containment + operational hardening", C["orange"]),
        ("ONE APPLICATION", "Installed adoption through retained", C["blue"]),
        ("CURRENT GATES", "No shortcuts around build, test, acceptance, or evidence", C["green2"]),
    ]
    for i, (a, b, color) in enumerate(asks):
        x = 72 + i * 390
        line(s, x, 300, 330, 8, color)
        text(s, a, x, 328, 330, 34, 22, C["ink"], True)
        text(s, b, x, 372, 330, 72, 17, C["steel"])
    shape(s, "roundRect", 240, 560, 800, 46, C["ink"], radius="rounded-full")
    text(s, "Fund hardening and select one downstream application.", 268, 574, 744, 22, 16, C["white"], True, align="center", fit=True)
    footer(s, 25)
    notes(s, [
        "This is the decision slide. The requested outcome is production-hardening investment plus selection of a downstream application for qualification.",
        "The third column is not boilerplate: proving the loop while relaxing the gates would prove nothing, because acceptance is what makes the result a release candidate rather than a code dump.",
    ])

    # 26 - close
    s = add_slide(C["ink"])
    add_image_cover(s, "living-portfolio")
    wash(s, 0, 0, 720, H, 0.50)
    pill(s, "LITERATE-AI", 70, 48, 132, C["white"], C["ink"])
    text(s, "Build the system\nthat builds the software.", 70, 140, 620, 140, 44, C["white"], True, fit=True)
    line(s, 74, 300, 120, 8, C["orange"])
    text(s, "Durable intent. Renewable implementation.\nEvidence-backed applications. A portfolio that compounds.", 74, 328, 560, 80, 20, C["fog"])
    shape(s, "roundRect", 74, 548, 560, 54, C["orange"], radius="rounded-full")
    text(s, "ONE APPLICATION  →  A REGENERATABLE PORTFOLIO", 90, 564, 528, 24, 15, C["ink"], True, align="center", fit=True)
    text(s, "26", 1162, 698, 48, 16, 12, C["muted"], True, align="right")
    notes(s, [
        "Close on the decision from slide 25, not on the vision.",
        "The end state is a living portfolio of intent: shared capabilities evolve once, products compose them independently, and every change carries its dependency path and proof forward. This is the long-term destination, not near-term investment, and not a claim about the 1.4.0 release, which slide 24 shows is still in progress.",
        "For follow-up questions on mechanism, return to slides 7 through 11 and 19 through 22. The full authority is docs/architecture/component-execution-plans.md, production-containment-threat-model.md, and source-notes.md's release-engineering section.",
    ])

    OUT.parent.mkdir(parents=True, exist_ok=True)
    p.save(str(OUT))
    return OUT


def _capability_manifest(pptx_path: Path) -> dict:
    return {
        "schema": "literate-ai/document-pair-manifest@1",
        "ecosystem": "google-workspace",
        "members": {
            "presentation": {
                "local_artifact": str(pptx_path),
                "published_location": None,
                "publication_authorized": False,
                "access": {
                    "audience": "organization",
                    "principals": [],
                    "permission": "view",
                    "link_sharing": "organization-restricted",
                },
            }
        },
        "authoring_package": {
            "root": str(SOURCE),
            "elements": {
                "narrative_specification": "narrative-specification.md",
                "factual_ledger": "source-notes.md",
                "generation_prompts": "prompts",
                "build_source": "build_deck.py",
                "assets": "assets",
                "regeneration_entry_point": "regenerate.sh",
                "deliverable_links": "current-deliverables.md",
                "qa_record": "qa-ledger.md",
            },
        },
    }


def main() -> None:
    out = build()
    slide_count = len(Presentation(str(out)).slides)
    print(f"built {slide_count} slides -> {out}")
    manifest_path = _obj_dir() / "literate-ai-manager-overview" / "capability-manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(_capability_manifest(out), indent=2) + "\n", encoding="utf-8"
    )
    print(f"capability manifest -> {manifest_path}")


if __name__ == "__main__":
    main()
