"""ONE cross-process producer of the composed documentation operation (TEST).

Run as ``python -m tests.support.documentation_authority_worker MANIFEST``.
It loads the SAME labelled TEST trust another process registered (never
re-creating or rewriting a configuration), enters the same in-process TEST
patches, announces ``ready``, waits for the manifest's start file, runs the
PRODUCTION composed runner once (``MediatedInputObserver`` and the reviewed
``RunUnitGate`` for both participants) and prints one JSON result line.
Test-only behaviour evidence; nothing here is production evidence.
"""

from __future__ import annotations

import json
import os
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace


def main(manifest_path: str) -> int:
    from literate_ai.adapters import development_evidence as owner
    from literate_ai.adapters.documentation_authority_run import (
        production_composed_runner,
    )
    from tests.support.documentation_authority_fixtures import (
        TEST_REVISION,
        TestTrust,
        documentation_project,
        enter_test_trust,
    )

    manifest = json.loads(Path(manifest_path).read_text())
    trust = TestTrust.from_manifest(manifest["trust"])
    fallback = trust.inputs[manifest["roadmap_workflow"]]
    with ExitStack() as stack:
        trust.install_paths(stack, SimpleNamespace(**vars(fallback)))
        enter_test_trust(
            stack, real_participant_gates=manifest.get("real_gates", False)
        )
        project = documentation_project(Path(manifest["root"]))
        print("ready", flush=True)
        start = Path(manifest["start"])
        waited = time.monotonic() + 120
        while not start.exists():
            if time.monotonic() > waited:
                print(json.dumps({"error": "start_timeout"}), flush=True)
                return 2
            time.sleep(0.005)
        runner = production_composed_runner(
            owner.DevelopmentEvidenceDeadline(600),
            load_configuration=trust,
            revision=lambda *_: TEST_REVISION,
        )
        result = runner(project)
        print(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "accepted": result.accepted,
                    "reason": result.reason,
                    "verdict": result.verdict,
                    "sources": result.sources,
                    "published": list(result.published),
                }
            ),
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
