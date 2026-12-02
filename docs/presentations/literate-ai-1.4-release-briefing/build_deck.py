#!/usr/bin/env python3
"""Build the Literate AI 1.4 release briefing deck and check its structure.

Run with the pinned document toolchain from ``make doc-toolchain-bootstrap``::

    _build/doc-toolchain/bin/python \\
        docs/presentations/literate-ai-1.4-release-briefing/build_deck.py \\
        --output _build/literate-ai-1.4-release-briefing/deck.pptx \\
        --report _build/literate-ai-1.4-release-briefing/structure.json

Every slide's text and speaker notes live in ``SLIDES`` below. Facts must come
from the sources named in each slide's notes; see ``deck-specification.md``.

Without ``--candidate``/``--readiness`` the builder reproduces the tracked, dated
snapshot at candidate ``cb9073b2c`` (the tracked deck and ``validation.json``). The
final readiness rendering against the release commit passes both explicitly::

    build_deck.py --candidate <sha> --readiness <readiness.json> \
        --output <private path>/deck.pptx --report <private path>/manifest.json

``readiness.json`` is ``{"candidate", "included", "complete", "open",
"partly_complete", "open_goals"}``, computed from that commit's
``docs/roadmap/release-goals.json`` and ``docs/roadmap/active-work.md``. Such a
rendering is a publication artifact only: its output and report must lie outside
this repository, so no tracked file is edited after the release commit.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

FONT = "Aptos"
NAVY = RGBColor(0x13, 0x2E, 0x3E)
CREAM = RGBColor(0xFB, 0xF7, 0xEE)
ORANGE = RGBColor(0xE0, 0x7A, 0x1F)
TEAL = RGBColor(0x08, 0x7C, 0x79)
MUTED = RGBColor(0x50, 0x67, 0x78)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
PALE = RGBColor(0xE6, 0xF0, 0xF1)

WIDTH, HEIGHT = Emu(12192000), Emu(6858000)
MARGIN = Inches(0.6)
CANDIDATE = "cb9073b2c"
OBSERVATION_SOURCES = (
    "src/literate_ai/projects.py (project_observation_pass, added in b39a27a10) and "
    "src/literate_ai/adapters/locked_generation_authority.py "
    "(_locked_authority_observation_pass, added in b126dab44)"
)

# Each slide: kind, eyebrow, title, body (list of lines or table rows), notes.
SLIDES: list[dict] = [
    {
        "kind": "cover",
        "title": "Literate AI 1.4.0",
        "subtitle": "Less repeated work. Dependable adoption.",
        "footer": f"Release briefing · reviewed against candidate {CANDIDATE} · before publication",
        "notes": (
            "This briefing introduces Literate AI 1.4.0. It was reviewed against "
            f"release candidate {CANDIDATE} before publication. Its status slide is a "
            "snapshot; the release-goal manifest and the published release are the "
            "authority. Sources: CHANGELOG.md (1.4.0 highlights), "
            "docs/roadmap/release-goals.json, docs/roadmap/active-work.md."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "Summary",
        "title": "What 1.4.0 delivers",
        "body": [
            "Less repeated work in pull-request cycles: validation and locked reads "
            "share bounded observations instead of recomputing them, without "
            "weakening a check.",
            "CI that reports what it measured: critical-path and runner time come only "
            "from explicit records, and full qualification drops duplicate jobs.",
            "Native adoption you can trust: retained trees, Git custody, rollback and "
            "diagnostics behave predictably, with an explicit Cursor handoff.",
            "Broader library and platform qualification across Rust, JavaScript, "
            "Python, Go, Windows and worker hosts.",
            "29 programs move to 1.5.0 with recorded user approval. They are not "
            "1.4.0 claims.",
        ],
        "notes": (
            "The user set pull-request cycle time as the 1.4.0 priority: the time to "
            "take a change all the way through a Literate AI-managed repository, "
            "including Literate AI itself. Sources: CHANGELOG.md 1.4.0 highlights; "
            "verification/1.4.0-approved-deferrals.json for the deferrals."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "Refresher",
        "title": "What Literate AI is",
        "body": [
            "A release-engineering and SDLC harness. Existing repositories keep their "
            "native source, build tools and CI as authority.",
            "litai doctor checks the host. litai onboard create or adopt shows a "
            "read-only plan, applied only with acknowledgement.",
            "Locks, plans and receipts record exactly what was selected and checked.",
            "Optional generation profiles treat specifications as authority and "
            "generated source as disposable, independently verified output.",
        ],
        "notes": (
            "Keep this short for audiences who already know the framework. Sources: "
            "README.md and SKILL.md (operator front door), docs/user/getting-started.md."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "Priority",
        "title": "Why pull-request time came first",
        "body": [
            "Each retained guard revalidated full project authority. One validation "
            "pass recomputed the same manifest context and catalogs repeatedly.",
            "Native SDK work repeated locked-authority rechecks throughout a build, "
            "reparsing import provenance once per Flavor reference.",
            "The goal: remove repeated work, never the checks. Every reused value is "
            "observed again before it can affect a result.",
        ],
        "notes": (
            "Sources: the source changes, not their commit messages: "
            f"{OBSERVATION_SOURCES}."
        ),
    },
    {
        "kind": "table",
        "eyebrow": "Source",
        "title": "Where the repeated work was removed",
        "header": ["Operation", "Before 1.4.0", "In 1.4.0"],
        "widths": [3.0, 4.6, 4.53],
        "row_height": 1.0,
        "size": 16,
        "center": [],
        "rows": [
            ["Project validation pass",
             "Recomputed manifest context, catalog coordinates and skill catalog for "
             "every retained guard",
             "Observed once per pass, then re-observed before the pass closes"],
            ["Locked Component read or recheck",
             "Recomputed contained catalog coordinates for every Flavor reference",
             "One bounded pass per call; every pinned byte is still read afresh"],
        ],
        "footnote": (
            "No timing is claimed. Measured improvements will be reported from fresh "
            "qualified measurements."
        ),
        "notes": (
            "This slide states what the source changed, not how much time it saved. "
            "Earlier drafts quoted timings from commit messages; none was bound to the "
            "source that actually ran, so all were withdrawn. Do not quote a speed-up "
            f"for this release. Sources: {OBSERVATION_SOURCES}."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "Safety",
        "title": "Reuse without trusting stale state",
        "body": [
            "An observation pass is scoped to one validation call, one Component read "
            "or one recheck. Nothing is shared across calls or guards.",
            "Atomic writers and bounded role captures bypass the pass.",
            "On close, every reused value is observed again with no pass active. Any "
            "difference refuses the pass.",
            "Every pinned byte is still read afresh. A change during the call fails "
            "closed as a reader error.",
        ],
        "notes": (
            "This is the answer to 'did you make it faster by checking less?'. No. "
            f"Sources: {OBSERVATION_SOURCES}."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "CI",
        "title": "CI that measures and repeats less",
        "body": [
            "Critical-path and runner time are reported only when every node supplies "
            "explicit dependency or runner records (PR #519).",
            "Parent containment is not a dependency, and overlapping intervals on one "
            "runner are merged.",
            "Full qualification no longer reruns platform-smoke modules already covered "
            "by the Windows shards and macOS qualification (PR #520).",
            "CI profile selection has a draft Component specification for review; the "
            "script stays authority (PR #522).",
        ],
        "notes": (
            "Ordinary pull requests keep their platform-smoke rows; only full "
            "qualification drops the duplicates. Sources: merges 57b8238b5 (#519), "
            "44d46a54d (#520), 75a115013 (#522); "
            "docs/architecture/ci-profile-selection-component.md."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "Adoption",
        "title": "Adopting an existing repository",
        "body": [
            "litai onboard adopt PATH, then --apply --acknowledge --expect-plan PLAN_ID. "
            "The default profile writes only litai/.",
            "Retained dependency trees stay out of Component discovery. Planning "
            "telemetry stays out of the reviewed target.",
            "Tracked-but-ignored files and relative aliases survive conversion moves. "
            "A failed lift-shift parity run restores original custody.",
            "--provider-delegate cursor installs one reviewed Cursor rule. litai status "
            "names the repository's own checks; framework publication stays unselected.",
        ],
        "notes": (
            "Sources: docs/user/getting-started.md (existing repository section); goals "
            "ADOPT-CATALOG-001, ADOPT-PLAN-READONLY-001, ADOPT-GIT-CUSTODY-001, "
            "ADOPT-LIFT-ROLLBACK-001, ADOPT-FAILURE-DIAGNOSTICS-001, "
            "ADOPT-BASELINE-COMMANDS-001; merge 26b240703 (#518) for the Cursor handoff."
        ),
    },
    {
        "kind": "grid",
        "eyebrow": "Qualification",
        "title": "Libraries, languages and hosts",
        "cells": [
            ("Libraries", "Rust symbols shared by several capabilities; JavaScript export "
             "maps independent of key order; isolated Python imports."),
            ("Sources", "JavaScript and TypeScript module variants in inert conversion; "
             "compiled Go runtime tests; no duplicate scan findings."),
            ("Windows", "Bound retained system context, complete fixture inputs and "
             "bounded native CPU pressure."),
            ("Workers", "glibc-aware wheelhouses, NVIDIA memory reports, preserved file "
             "ceilings and a reference HTTP shared cache."),
        ],
        "notes": (
            "Sources: CHANGELOG.md 1.4.0 highlights and the completed goals "
            "RUST-IMPORT-DEDUP-001, LIBRARY-EXPORT-ORDER-001, "
            "LIBRARY-IMPORT-ISOLATION-001, SOURCE-MODULE-VARIANTS-001, GO-001, "
            "RETAINED-WIN-CONTEXT-001, WORKER-CPU-001, WORKER-WHEELHOUSE-GLIBC-001, "
            "HTTP-CACHE-REFERENCE-001."
        ),
    },
    {
        "kind": "code",
        "eyebrow": "Upgrade",
        "title": "Upgrading from 1.3.1",
        "code": [
            "python3 -m venv .venv",
            ". .venv/bin/activate",
            "python -m pip install literate_ai-1.4.0-py3-none-any.whl",
            "litai doctor",
        ],
        "body": [
            "Download the wheel from the v1.4.0 release page and compare its SHA-256.",
            "Existing 1.3.1 root-layout projects keep their recorded paths.",
            "After upgrading a non-editable framework wheel, use the reviewed "
            "litai project lifecycle rebind-standard plan and apply before rebuilding.",
        ],
        "notes": (
            "Python 3.11 or newer. Never hand-edit a Standard distribution pin. Sources: "
            "docs/user/getting-started.md and SKILL.md."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "Not in 1.4.0",
        "title": "Deferred to 1.5.0 with approval",
        "body": [
            "Complete litai/ containment and migration; existing-repository delivery as "
            "the primary adoption path.",
            "Execution-worker routing, command-worker reachability and worker telemetry.",
            "Bounded cost for repeated SDK, retained, HTML and native observations.",
            "Large and relocated retained trees, retained packages and qualified "
            "native child addition and revision.",
            "Shadow repositories, worktree placement, Windows ARM64 hosts and the lab "
            "refresh.",
        ],
        "notes": (
            "Twenty-nine goals were deferred with explicit user approval: 28 on "
            "2026-11-28 and RETAINED-SCALE-LIMITS-001 on 2026-11-29. Each keeps its "
            "acceptance criteria. Sources: verification/1.4.0-approved-deferrals.json, "
            "verification/retained-scale-limits-deferral.json."
        ),
    },
    {
        "kind": "bullets",
        "eyebrow": "Status",
        "title": f"Readiness at candidate {CANDIDATE}",
        "body": [
            "54 goals are included in 1.4.0. 39 are complete; 15 remain open, two of "
            "them partly complete.",
            "Every included goal must finish before publication; none may be dropped "
            "without recorded approval.",
            "Remaining release steps: collateral review, release check on the prepared "
            "commit, publication, verification and the README readback.",
            "This slide is a snapshot. Regenerate the deck if these counts change.",
        ],
        "notes": (
            "Counts are computed from docs/roadmap/release-goals.json and the parent "
            "checkboxes in docs/roadmap/active-work.md at the candidate. The open "
            "goals include RELEASE-COLLATERAL-001, which this briefing belongs to."
        ),
    },
]


# Current claims for the explicit final rendering only. ``SLIDES`` stays the dated
# snapshot at ``CANDIDATE``; these replace whole lines of the named slides after
# PROJECT-LAYOUT-001 returned to 1.4.0 on 2026-11-30 (user_amendments in
# verification/1.4.0-approved-deferrals.json): 28 deferred goals, and existing
# projects are migrated through litai update.
CURRENT_CLAIMS: dict[str, dict] = {
    "What 1.4.0 delivers": {
        "body": {
            4: "28 programs move to 1.5.0 with recorded user approval. They are not "
            "1.4.0 claims.",
        },
    },
    "Upgrading from 1.3.1": {
        "body": {
            1: "Existing 1.3.1 projects move into litai/ through one reviewed "
            "litai update plan, applied by running the exact apply_command the "
            "plan returns.",
        },
        "notes": (
            "Python 3.11 or newer. Typed blockers stop the plan before any write; "
            "litai update --recover resumes an interrupted update; the test receipt "
            "and documentation review are reported as pending qualification after "
            "migration. Never hand-edit a Standard distribution pin. Sources: "
            "docs/user/project-layout.md (upgrading a 1.3.1 project), "
            "docs/user/getting-started.md and SKILL.md."
        ),
    },
    "Deferred to 1.5.0 with approval": {
        "body": {
            0: "Existing-repository delivery as the primary adoption path.",
        },
        "notes": (
            "Twenty-eight goals are deferred with explicit user approval: 27 on "
            "2026-11-28 and RETAINED-SCALE-LIMITS-001 on 2026-11-29. PROJECT-LAYOUT-001, "
            "also deferred on 2026-11-28, returned to 1.4.0 at the user's direction on "
            "2026-11-30. Each deferred goal keeps its acceptance criteria. Sources: "
            "verification/1.4.0-approved-deferrals.json (user_amendments), "
            "verification/retained-scale-limits-deferral.json."
        ),
    },
}


def _apply_current_claims(slides: list[dict]) -> None:
    titles = {slide.get("title"): slide for slide in slides}
    for title, claim in CURRENT_CLAIMS.items():
        slide = titles[title]
        for index, line in claim.get("body", {}).items():
            slide["body"][index] = line
        if "notes" in claim:
            slide["notes"] = claim["notes"]


REPOSITORY = Path(__file__).resolve().parents[3]
_NUMBERS = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")


def readiness_from(path: Path) -> dict:
    """An explicit readiness input; every count is a non-negative integer."""

    value = json.loads(Path(path).read_text(encoding="utf-8"))
    counts = ("included", "complete", "open", "partly_complete")
    if (
        not isinstance(value, dict)
        or set(value) != {"candidate", *counts, "open_goals"}
        or not isinstance(value["candidate"], str)
        or not re.fullmatch(r"[0-9a-f]{9,40}", value["candidate"])
        or any(type(value[k]) is not int or value[k] < 0 for k in counts)
        or value["complete"] + value["open"] != value["included"]
        or value["partly_complete"] > value["open"]
        or not isinstance(value["open_goals"], list)
        or len(value["open_goals"]) != value["open"]
        or not all(isinstance(goal, str) and goal for goal in value["open_goals"])
    ):
        raise SystemExit(f"{path}: not a well-formed readiness input")
    return value


def slides_for(candidate: str, readiness: dict) -> list[dict]:
    """``SLIDES`` with an explicit candidate and readiness (the final rendering)."""

    slides = copy.deepcopy(SLIDES)
    _apply_current_claims(slides)
    cover, status = slides[0], slides[-1]
    for key in ("footer", "notes"):
        cover[key] = cover[key].replace(CANDIDATE, candidate)
    status["title"] = f"Readiness at candidate {candidate}"
    included, complete, remaining = (
        readiness["included"],
        readiness["complete"],
        readiness["open"],
    )
    partly = readiness["partly_complete"]
    if remaining:
        line = f"{included} goals are included in 1.4.0. {complete} are complete; {remaining} remain open"
        line += f", {_NUMBERS[partly] if partly < 10 else partly} of them partly complete." if partly else "."
    else:
        line = f"{included} goals are included in 1.4.0. All {complete} are complete."
    status["body"][0] = line
    status["notes"] = (
        "Counts are computed from docs/roadmap/release-goals.json and the parent "
        "checkboxes in docs/roadmap/active-work.md at the candidate."
        + (
            " The open goals are " + ", ".join(readiness["open_goals"]) + "."
            if readiness["open_goals"]
            else " No included goal is open."
        )
    )
    return slides


def _text(frame, lines, *, size, color, bold=False, bullet=False, spacing=6):
    frame.word_wrap = True
    frame.margin_left = frame.margin_right = Inches(0.05)
    frame.margin_top = frame.margin_bottom = Inches(0.03)
    for index, line in enumerate(lines):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        paragraph.space_after = Pt(spacing)
        run = paragraph.add_run()
        run.text = ("•  " if bullet else "") + line
        run.font.name = FONT
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.color.rgb = color


def _box(slide, left, top, width, height, lines, **kwargs):
    shape = slide.shapes.add_textbox(left, top, width, height)
    _text(shape.text_frame, lines, **kwargs)
    return shape


def _rect(slide, left, top, width, height, color):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, left, top, width, height)
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()
    return shape


def _header(slide, spec, number):
    _rect(slide, 0, 0, WIDTH, HEIGHT, CREAM)
    _rect(slide, 0, 0, Inches(0.18), HEIGHT, TEAL)
    _box(slide, MARGIN, Inches(0.45), Inches(9), Inches(0.4), [spec["eyebrow"].upper()],
         size=13, color=ORANGE, bold=True)
    _box(slide, MARGIN, Inches(0.85), WIDTH - 2 * MARGIN, Inches(0.9), [spec["title"]],
         size=34, color=NAVY, bold=True)
    _box(slide, WIDTH - Inches(3.6), HEIGHT - Inches(0.55), Inches(3.0), Inches(0.35),
         [f"Literate AI 1.4.0 · {number}"], size=11, color=MUTED)


def build(output: Path, slides: list[dict] | None = None) -> None:
    deck = Presentation()
    deck.slide_width, deck.slide_height = WIDTH, HEIGHT
    blank = deck.slide_layouts[6]
    for number, spec in enumerate(SLIDES if slides is None else slides, 1):
        slide = deck.slides.add_slide(blank)
        kind = spec["kind"]
        if kind == "cover":
            _rect(slide, 0, 0, WIDTH, HEIGHT, NAVY)
            _rect(slide, MARGIN, Inches(3.55), Inches(1.6), Inches(0.08), ORANGE)
            _box(slide, MARGIN, Inches(1.9), Inches(11), Inches(1.4), [spec["title"]],
                 size=60, color=WHITE, bold=True)
            _box(slide, MARGIN, Inches(3.85), Inches(11), Inches(0.8), [spec["subtitle"]],
                 size=28, color=PALE)
            _box(slide, MARGIN, HEIGHT - Inches(1.1), Inches(11.5), Inches(0.5),
                 [spec["footer"]], size=14, color=PALE)
        else:
            _header(slide, spec, number)
            top = Inches(2.0)
            width = WIDTH - 2 * MARGIN
            if kind == "bullets":
                _box(slide, MARGIN, top, width, HEIGHT - top - Inches(0.8), spec["body"],
                     size=21, color=NAVY, bullet=True, spacing=12)
            elif kind == "table":
                rows, cols = len(spec["rows"]) + 1, len(spec["header"])
                row_h = Inches(spec.get("row_height", 0.62))
                table = slide.shapes.add_table(
                    rows, cols, MARGIN, top, width, row_h * rows
                ).table
                widths = [Inches(w) for w in spec.get("widths", [4.9, 1.6, 1.6, 4.03])]
                centered = spec.get("center", [1, 2])
                for index, column_width in enumerate(widths):
                    table.columns[index].width = column_width
                for r, values in enumerate([spec["header"], *spec["rows"]]):
                    for c, value in enumerate(values):
                        cell = table.cell(r, c)
                        cell.fill.solid()
                        cell.fill.fore_color.rgb = NAVY if r == 0 else (WHITE if r % 2 else PALE)
                        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
                        cell.text_frame.paragraphs[0].text = ""
                        _text(cell.text_frame, [value], size=spec.get("size", 17),
                              color=WHITE if r == 0 else NAVY,
                              bold=r == 0 or c in centered)
                        if c in centered:
                            cell.text_frame.paragraphs[0].alignment = PP_ALIGN.CENTER
                _box(slide, MARGIN, top + row_h * rows + Inches(0.35), width,
                     Inches(0.6), [spec["footnote"]], size=15, color=MUTED)
            elif kind == "grid":
                gap = Inches(0.3)
                cell_w = (width - gap) // 2
                cell_h = Inches(2.05)
                for index, (label, text) in enumerate(spec["cells"]):
                    left = MARGIN + (index % 2) * (cell_w + gap)
                    cell_top = top + (index // 2) * (cell_h + gap)
                    _rect(slide, left, cell_top, cell_w, cell_h, WHITE)
                    _rect(slide, left, cell_top, Inches(0.09), cell_h, ORANGE)
                    _box(slide, left + Inches(0.3), cell_top + Inches(0.2),
                         cell_w - Inches(0.5), Inches(0.5), [label], size=20,
                         color=TEAL, bold=True)
                    _box(slide, left + Inches(0.3), cell_top + Inches(0.75),
                         cell_w - Inches(0.5), cell_h - Inches(0.9), [text], size=17,
                         color=NAVY)
            elif kind == "code":
                code_h = Inches(0.42) * len(spec["code"]) + Inches(0.3)
                panel = _rect(slide, MARGIN, top, width, code_h, NAVY)
                panel.name = "code panel"
                code = _box(slide, MARGIN + Inches(0.3), top + Inches(0.15),
                            width - Inches(0.6), code_h - Inches(0.3), spec["code"],
                            size=18, color=WHITE, spacing=2)
                for paragraph in code.text_frame.paragraphs:
                    for run in paragraph.runs:
                        run.font.name = "Consolas"
                _box(slide, MARGIN, top + code_h + Inches(0.35), width,
                     HEIGHT - top - code_h - Inches(1.2), spec["body"], size=20,
                     color=NAVY, bullet=True, spacing=10)
        slide.notes_slide.notes_text_frame.text = spec["notes"]
    output.parent.mkdir(parents=True, exist_ok=True)
    deck.save(output)


def check(path: Path) -> dict:
    """Structural checks: geometry, notes, fonts and placeholder text."""

    deck = Presentation(path)
    findings: list[str] = []
    fonts: dict[str, int] = {}
    for number, slide in enumerate(deck.slides, 1):
        notes = slide.notes_slide.notes_text_frame.text.strip() if slide.has_notes_slide else ""
        if not notes:
            findings.append(f"slide {number}: missing speaker notes")
        for shape in slide.shapes:
            right = shape.left + shape.width
            bottom = shape.top + shape.height
            if shape.left < 0 or shape.top < 0 or right > deck.slide_width or bottom > deck.slide_height:
                findings.append(f"slide {number}: {shape.name} escapes the slide")
            frames = []
            if shape.has_text_frame:
                frames.append(shape.text_frame)
            if shape.has_table:
                frames.extend(cell.text_frame for row in shape.table.rows for cell in row.cells)
            for frame in frames:
                for paragraph in frame.paragraphs:
                    for run in paragraph.runs:
                        if any(token in run.text for token in ("TODO", "TBD", "XXX", "{", "}")):
                            findings.append(f"slide {number}: placeholder text {run.text!r}")
                        fonts[run.font.name] = fonts.get(run.font.name, 0) + 1
    data = path.read_bytes()
    return {
        "schema": "literate-ai/release-briefing-structure@1",
        "path": path.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_count": len(data),
        "slide_count": len(deck.slides),
        "slide_size_emu": [int(Emu(deck.slide_width)), int(Emu(deck.slide_height))],
        "notes_pages": sum(
            1 for s in deck.slides
            if s.has_notes_slide and s.notes_slide.notes_text_frame.text.strip()
        ),
        "font_use_counts": dict(sorted(fonts.items())),
        "findings": findings,
        "passed": not findings,
        "claim_boundary": (
            "Structural package checks only. Text fit and overlap are reviewed on a "
            "LibreOffice rendering, which substitutes fonts; native PowerPoint "
            "rendering is not claimed."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--candidate", help="the release commit the rendering is for")
    parser.add_argument("--readiness", type=Path, help="readiness JSON at that commit")
    args = parser.parse_args()
    slides = None
    if (args.candidate is None) != (args.readiness is None):
        parser.error("--candidate and --readiness go together")
    if args.candidate is not None:
        readiness = readiness_from(args.readiness)
        if readiness["candidate"] != args.candidate:
            parser.error("--readiness was computed at another candidate")
        # A final rendering is a publication artifact, never a tracked edit.
        for path in (args.output, args.report):
            if path is not None and Path(path).resolve().is_relative_to(REPOSITORY):
                parser.error(f"{path}: a final rendering is written outside the repository")
        slides = slides_for(args.candidate, readiness)
    build(args.output, slides)
    report = check(args.output)
    if slides is not None:
        report["source"] = {
            "builder": "build_deck.py",
            "builder_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "candidate": args.candidate,
            "readiness_sha256": hashlib.sha256(args.readiness.read_bytes()).hexdigest(),
            "readiness": readiness,
        }
    text = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
