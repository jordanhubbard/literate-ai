"""Run the operable release-evidence steps in order, over the existing owners (G6).

This adds no trust decision. It only sequences the reviewed owners, after the
prepared head's CI run was signed (``scripts/receipt_evidence.py sign``):

1. **head** - the checkout is exactly clean and at the signed matrix's head
   (``release_evidence.exact_clean_head``);
2. **publish** - ``publish_release_evidence``: separate store, readback 1,
   current map, readback 2 and readback 3 (the gate's own authentication);
3. **check** - the unchanged ``litai release check`` owner
   (``project_releases.check_release``) authenticates the same evidence with
   every other gate, on the caller's explicit ``target`` (for example
   ``github``, so a policy that declares qualification does not re-run its
   tiered native gates at the evidenced head); ``None`` keeps the owner's
   default;
4. **unchanged** - the head is still the published head afterwards.

A step runs only when every earlier step succeeded; the first failure stops the
run and is raised as :class:`ReleaseEvidenceRunError` naming that step, with the
completed steps and the original error chained. Creating the release tag stays
with the unchanged release owner (``litai release publish``), after this returns.
Nothing here creates a key, a store, a setting or a tag; the token is the
caller's, passed through to the store owner and never printed.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from literate_ai.application.receipt_evidence_matrix import PreparedReceiptEvidence

STEPS = ("head", "publish", "check", "unchanged")


class ReleaseEvidenceRunError(RuntimeError):
    """One release-evidence step refused; later steps did not run."""

    def __init__(self, step: str, completed: tuple[str, ...], reason: str) -> None:
        self.step = step
        self.completed = completed
        self.code = f"release.evidence_run.{step}"
        super().__init__(f"release evidence step {step!r} refused: {reason}")


def _signed_head(prepared: PreparedReceiptEvidence) -> str:
    revisions = {r.expectation.revision for r in prepared.plan.requirements}
    if len(revisions) != 1:
        raise ValueError("the signed matrix names no single head")
    (head,) = revisions
    return head


def run_release_evidence(
    project: Path,
    plan_path: Path,
    prepared: PreparedReceiptEvidence,
    *,
    token: str,
    output: Path,
    store: Callable | None = None,
    clock: Callable[[], float] = time.time,
    target: str | None = None,
) -> dict:
    """Publish one exact head's signed matrix and pass the real release check."""

    from literate_ai.project_releases import check_release

    from .release_evidence import exact_clean_head
    from .release_evidence_publication import publish_release_evidence

    project = Path(project)
    completed: list[str] = []
    record: dict[str, object] = {"schema": "literate-ai/release-evidence-run@1"}

    def step(name: str, action: Callable[[], object]) -> object:
        try:
            value = action()
        except Exception as exc:
            reason = getattr(exc, "code", None) or type(exc).__name__
            raise ReleaseEvidenceRunError(name, tuple(completed), str(reason)) from exc
        completed.append(name)
        return value

    def head() -> str:
        signed = _signed_head(prepared)
        if exact_clean_head(project) != signed:
            raise ValueError("the checkout is not the signed head")
        return signed

    signed = step("head", head)
    record["head"] = signed
    publish_options = {"token": token, "clock": clock}
    if store is not None:
        publish_options["store"] = store
    record["publication"] = step(
        "publish",
        lambda: publish_release_evidence(project, prepared, **publish_options),
    )
    record["target"] = target
    checked = step(
        "check",
        lambda: check_release(project, plan_path, output=output, target=target),
    )
    if not isinstance(checked, dict) or not checked.get(
        "authenticated_receipt_identity"
    ):
        raise ReleaseEvidenceRunError(
            "check", tuple(completed), "no authenticated receipt"
        )
    record["authenticated_receipt_identity"] = checked["authenticated_receipt_identity"]

    def unchanged() -> None:
        if exact_clean_head(project) != signed:
            raise ValueError("the head changed during the run")

    step("unchanged", unchanged)
    record["steps"] = list(completed)
    return record


__all__ = ["STEPS", "ReleaseEvidenceRunError", "run_release_evidence"]
