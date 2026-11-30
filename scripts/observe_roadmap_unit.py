#!/usr/bin/env python3
"""Opt-in diagnostic: run the roadmap semantic unit fresh and report parity.

This runs the canonical in-package roadmap gate and, separately, one fresh
standalone unit execution (ADR 0077), then prints both outcomes as JSON. It is
an observation only. No gate, marker, record, trust or reuse decision reads it,
and its exit status reflects only whether the report could be produced and
whether an observed unit outcome disagreed with the canonical gate.

Usage:
    observe_roadmap_unit.py [PROJECT] [--additional-queue PATH]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from literate_ai.adapters.roadmap_unit import (  # noqa: E402
    project_roadmap_unit_parity,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--additional-queue")
    parser.add_argument(
        "--include-modules",
        action="store_true",
        help="include the child's loaded-module inventory",
    )
    args = parser.parse_args(argv)
    report = project_roadmap_unit_parity(
        args.project, additional_queue=args.additional_queue
    )
    if not args.include_modules:
        modules = report["unit"].pop("loaded_modules")
        report["unit"]["loaded_module_count"] = len(modules)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["parity"] is False else 0


if __name__ == "__main__":
    raise SystemExit(main())
