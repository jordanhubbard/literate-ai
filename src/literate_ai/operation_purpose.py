"""The explicit operation purpose (ADR 0081): ``release-fresh`` dominates.

A development reuse route may engage only when the operation's purpose is
explicitly ``development`` AND nothing in the operation says ``release-fresh``.
Environment and CI heuristics are never the authority that ENABLES a route; they
can only force the fresh, canonical route.

* **Values.** ``LITAI_OPERATION_PURPOSE`` and a command's ``--purpose`` take
  ``release-fresh`` or ``development``. Any other non-empty value refuses.
  Absent means canonical (fresh).
* **Dominance.** ``release-fresh`` from ANY source wins over ``development``
  from any other source, in both directions: a ``release-fresh`` environment
  with a ``development`` argument is ``release-fresh``, and a ``development``
  environment with a ``release-fresh`` argument is ``release-fresh``. A
  development hint (the operator-private configuration naming a profile) is
  never a purpose and never overrides one.
* **CI.** A recognised CI environment (``CI``, ``GITHUB_ACTIONS`` or
  ``GITLAB_CI`` set to a true value) also forces ``release-fresh``. It is an
  additional fresh-only signal, never an enabling one.
* **Propagation.** :func:`propagate_operation_purpose` writes the resolved
  purpose into the environment nested calls inherit, after reconciling it
  with the destination's CURRENT purpose and CI signal under the same
  dominance, so a cached ``development`` resolution never downgrades a nested
  ``release-fresh`` scope and a nested call never observes a weaker purpose
  than its caller. Make supplies it before prerequisites run:
  ``release-check`` sets it as an exported override for its whole tree.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass

ENVIRONMENT_VARIABLE = "LITAI_OPERATION_PURPOSE"
RELEASE_FRESH = "release-fresh"
DEVELOPMENT = "development"
PURPOSES = (RELEASE_FRESH, DEVELOPMENT)
FRESH_FORCING_ENVIRONMENT = ("CI", "GITHUB_ACTIONS", "GITLAB_CI")
_FALSE_VALUES = frozenset({"", "0", "false", "no", "off"})


class OperationPurposeError(ValueError):
    """An operation purpose value is not one of the reviewed values."""

    def __init__(self, source: str, value: str) -> None:
        self.code = "operation_purpose.invalid"
        self.source = source
        super().__init__(
            f"{source} operation purpose must be {' or '.join(PURPOSES)}, not {value!r}"
        )


@dataclass(frozen=True, slots=True)
class OperationPurpose:
    """The resolved purpose; ``value`` is None for the canonical default."""

    value: str | None
    reason: str

    @property
    def development(self) -> bool:
        return self.value == DEVELOPMENT

    @property
    def release_fresh(self) -> bool:
        return self.value == RELEASE_FRESH


def _checked(source: str, value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise OperationPurposeError(source, repr(value))
    if value == "":
        return None
    if value not in PURPOSES:
        raise OperationPurposeError(source, value)
    return value


def _ci_signal(environ: Mapping[str, str]) -> str | None:
    for name in FRESH_FORCING_ENVIRONMENT:
        value = environ.get(name)
        if value is not None and value.strip().casefold() not in _FALSE_VALUES:
            return name
    return None


def resolve_operation_purpose(
    argument: str | None = None, *, environ: Mapping[str, str] | None = None
) -> OperationPurpose:
    """Resolve the purpose from the environment and an optional argument.

    Both sources are validated before either is used, so an invalid value
    refuses even when the other source says ``release-fresh``.
    """

    environ = os.environ if environ is None else environ
    from_environment = _checked(
        "environment " + ENVIRONMENT_VARIABLE, environ.get(ENVIRONMENT_VARIABLE)
    )
    from_argument = _checked("argument --purpose", argument)
    if from_environment == RELEASE_FRESH:
        return OperationPurpose(RELEASE_FRESH, "environment")
    if from_argument == RELEASE_FRESH:
        return OperationPurpose(RELEASE_FRESH, "argument")
    ci = _ci_signal(environ)
    if ci is not None:
        return OperationPurpose(RELEASE_FRESH, "ci:" + ci)
    if DEVELOPMENT in (from_environment, from_argument):
        return OperationPurpose(
            DEVELOPMENT,
            "environment" if from_environment == DEVELOPMENT else "argument",
        )
    return OperationPurpose(None, "canonical_default")


def propagate_operation_purpose(
    purpose: OperationPurpose, *, environ: MutableMapping[str, str] | None = None
) -> OperationPurpose:
    """Write the purpose for nested calls; never weaken the destination.

    Before any mutation the resolved purpose is reconciled with the CURRENT
    destination: its ``LITAI_OPERATION_PURPOSE`` and its CI signal are
    validated and re-resolved with ``purpose.value`` as the argument, so the
    same dominance applies. A cached ``development`` resolution therefore never
    downgrades a destination that already says ``release-fresh`` (or is a CI
    environment); an invalid destination value refuses and nothing is written.
    The canonical default leaves the environment unchanged. Returns the
    purpose actually in force in the destination.
    """

    if type(purpose) is not OperationPurpose:
        raise TypeError("purpose must be a resolved OperationPurpose")
    environ = os.environ if environ is None else environ
    reconciled = resolve_operation_purpose(purpose.value, environ=environ)
    if reconciled.value is not None:
        environ[ENVIRONMENT_VARIABLE] = reconciled.value
    return reconciled


def reuse_route_permitted(purpose: OperationPurpose) -> bool:
    """A development reuse route may engage only for resolved ``development``."""

    return type(purpose) is OperationPurpose and purpose.value == DEVELOPMENT


__all__ = [
    "DEVELOPMENT",
    "ENVIRONMENT_VARIABLE",
    "FRESH_FORCING_ENVIRONMENT",
    "PURPOSES",
    "RELEASE_FRESH",
    "OperationPurpose",
    "OperationPurposeError",
    "propagate_operation_purpose",
    "resolve_operation_purpose",
    "reuse_route_permitted",
]
