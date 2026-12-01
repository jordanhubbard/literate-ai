"""Profile-scoped consumer-input closure of the zero-child mediated consumer (D71).

FOR REVIEW. For one reviewed mediated consumer profile, this names every
input the zero-child consumer binds, what it trusts only as the producer's
authenticated attestation, and what it never claims. While a profile is
listed here, the production residual gate drops ``consumer-subject-not-observed``
and the reuse review barrier for documents of that profile, and ONLY when
every other closure holds:
- the per-subject native closure re-derives (D61);
- ``kernel-provided-inputs`` is absent through the validated attestation (D70);
- the documents' runtime target is the profile's.

An unmediated subject, any other profile, or a failed closure keeps every
residual (Unknown, RUN).

The consumer never executes the producer's child. Which bounded images and
modules executed, and what R computed, are trusted as the producer's signed
R and S. They are authenticated by the S4c graph (purpose-bound key, trust
and retention policy) after the producer's live witness closed its own
residuals. Caching does not re-execute R; this closure does not claim that
it did.
"""

from __future__ import annotations

from dataclasses import dataclass

from .identity import canonical_identity

CONSUMER_INPUT_CLOSURE_SCHEMA = "literate-ai/mediated-consumer-input-closure@1"
CONSUMER_SUBJECT_RESIDUAL = "consumer-subject-not-observed"


@dataclass(frozen=True, slots=True)
class ConsumerInputClosure:
    profile: str
    bound: tuple[tuple[str, str], ...]
    attested: tuple[tuple[str, str], ...]
    # Trusted assumptions and qualified static records, each with its own
    # reviewed rationale (no blanket relabelling).
    trusted_assumptions: tuple[tuple[str, str], ...]
    # Actual UNBOUND execution inputs. Any entry keeps the result at RUN: the
    # gate names ``consumer-input-unbound:<name>`` and keeps the barrier.
    unbound_execution_inputs: tuple[tuple[str, str], ...]
    not_claimed: tuple[str, ...]


_BOUND = (
    (
        "profile and runtime",
        "operator-named profile from the reviewed table; runtime executable and "
        "libraries held by descriptor at their approved digests; target T from "
        "the profile",
    ),
    (
        "project",
        "project observation, unit-module, startup and archive closures pinned "
        "by the producer's own owners",
    ),
    (
        "data and stdlib",
        "the producer's typed coordinates preflighted, then replayed and pinned "
        "at their recorded identities; M rebuilt byte-equal",
    ),
    (
        "projection P",
        "zero-child: policy, bound namespace, launch and kernel-inputs "
        "identities of the consumer's own process; rebuilt fresh at recheck",
    ),
    (
        "consumer contract and pin",
        "C from P; all pin roles rebuilt; R and B rebuilt byte-equal",
    ),
    (
        "subject S fields",
        "shape, outcome, mediation section, archive, runtime report, served / "
        "served-stdlib / archive modules, residual derivation",
    ),
    (
        "subject sections",
        "subject_observation recomputed; flags, environment, bytecode mode, "
        "empty native/startup/data sections, interpreter-configuration "
        "absences, archive exact; policy, namespace, launch, kernel inputs, "
        "projection equal to P; loader, images and history keys of the "
        "consumer's own namespace at equal sealed digests and sizes",
    ),
    (
        "runtime record",
        "runtime facts and toolchain identity equal to the reviewed record, "
        "which must agree with the supported-runtime contract; built-in and "
        "frozen modules within the reviewed inventory bound to the approved "
        "libpython digest; aliases verified against the pinned stdlib",
    ),
    (
        "configuration and key",
        "held operator configuration scoped to C and T; purpose-bound key "
        "document; trust policy and revocations held",
    ),
)
_ATTESTED = (
    (
        "producer behaviour",
        "which bounded images and modules executed, and the PASS outcome R; "
        "signed by the purpose-bound key, authenticated by the S4c graph",
    ),
    (
        "native and kernel closure",
        "the producer's live witness closed the S1 natives and "
        "kernel-provided-inputs; carried by the signed S as the mediation "
        "section and the validated kernel_inputs_closure",
    ),
    (
        "enforced profile",
        "the enforced_profile digest of the producer's exec-stop record; "
        "sha256-shaped and signed, not recomputable zero-child",
    ),
)
_TRUSTED_ASSUMPTIONS = (
    (
        "host wall clock",
        "trusted assumption, not an execution input: it only places the "
        "decision inside the signed retention and maximum-age windows; the "
        "same assumption release evidence verification makes (ADR 0078)",
    ),
    (
        "toolchain identity record",
        "qualified static record: the producer's E-v2 toolchain identity must "
        "equal the reviewed record of the pinned runtime, whose executable and "
        "libraries the consumer holds at their approved digests; the consumer "
        "runs no probe to recompute it",
    ),
)
# None: every execution input of this profile is bound or attested above.
_UNBOUND_EXECUTION_INPUTS: tuple[tuple[str, str], ...] = ()
_NOT_CLAIMED = (
    "the consumer never executes the producer's child or the unit",
    "an unmediated subject, another profile or a failed closure stays Unknown",
    "no real operator key, trust root or configuration is activated by this contract",
)

CONSUMER_INPUT_CLOSURES: tuple[ConsumerInputClosure, ...] = (
    ConsumerInputClosure(
        profile="roadmap-bound-unit-homebrew-3.15.2-linux-aarch64",
        bound=_BOUND,
        attested=_ATTESTED,
        trusted_assumptions=_TRUSTED_ASSUMPTIONS,
        unbound_execution_inputs=_UNBOUND_EXECUTION_INPUTS,
        not_claimed=_NOT_CLAIMED,
    ),
)


def consumer_input_closure(profile: str) -> ConsumerInputClosure | None:
    matches = [item for item in CONSUMER_INPUT_CLOSURES if item.profile == profile]
    return matches[0] if len(matches) == 1 else None


def consumer_input_closure_document(closure: ConsumerInputClosure) -> dict:
    return {
        "schema": CONSUMER_INPUT_CLOSURE_SCHEMA,
        "profile": closure.profile,
        "bound": [list(item) for item in closure.bound],
        "attested": [list(item) for item in closure.attested],
        "trusted_assumptions": [list(item) for item in closure.trusted_assumptions],
        "unbound_execution_inputs": [
            list(item) for item in closure.unbound_execution_inputs
        ],
        "not_claimed": list(closure.not_claimed),
    }


def consumer_input_closure_identity(closure: ConsumerInputClosure) -> str:
    return canonical_identity(consumer_input_closure_document(closure)).uri


# --- The documentation-graph unit (ADR 0081; FOR REVIEW; inactive) ----------
#
# The zero-child DOCUMENTATION consumer (the stamp-catalog P_D decision) under
# the SAME reviewed mediated runtime profile. It is a separate table, so the
# roadmap consumer policy identity (and every P_R pin) is unchanged. A listed
# profile lets the production residual gate drop
# ``consumer-subject-not-observed`` for documentation documents ONLY when the
# per-subject native closure re-derives (D61), ``kernel-provided-inputs`` and
# both documentation residuals are absent, and the runtime target is the
# profile's. It grants no key, signer, configuration, registration or
# approval: ``C_D`` stays unregistered and every review set stays empty.

_DOCUMENTATION_BOUND = (
    (
        "profile and runtime",
        "operator-named profile from the reviewed table; T names the profile "
        "runtime's executable; the consumer's own projection P binds the "
        "runtime namespace (executable and libraries) at approved digests",
    ),
    (
        "projection P",
        "zero-child: policy, bound namespace, documentation launch and "
        "kernel-inputs identities of the consumer's own process; must equal "
        "the mediation section of the signed S",
    ),
    (
        "documentation inputs",
        "every pinned file, held listing, the agent skill, both "
        "project-definition candidates, every link-target and component, the "
        "unit modules, the runtime executable and every served or absent "
        "stdlib coordinate: the stamp catalog of the signed M, each stamp "
        "re-observed by one no-follow lstat (no open, read or listing)",
    ),
    (
        "consumer contract and pin",
        "C_D (unit, mediated unit and consumer policy identities); P, R and B "
        "rebuilt byte-equal from the consumer's own S and M objects",
    ),
    (
        "residual derivation",
        "open residuals re-derived from S's subject residuals, the kernel "
        "attestation checked against the consumer's own P and S's held "
        "link-target record",
    ),
    (
        "configuration and key",
        "held operator configuration scoped to C_D and T; purpose-bound key "
        "document; trust policy and revocations held",
    ),
)
_DOCUMENTATION_ATTESTED = (
    (
        "producer behaviour",
        "which modules executed (S modules), the typed outcome and the held "
        "link-target derivation; signed by the purpose-bound key and "
        "authenticated by the S4c graph",
    ),
    (
        "native and kernel closure",
        "the producer's live witness closed the S1 natives and "
        "kernel-provided-inputs; carried by the signed S",
    ),
)
_DOCUMENTATION_TRUSTED_ASSUMPTIONS = (
    _TRUSTED_ASSUMPTIONS[0],
    (
        "filesystem stamps",
        "an unprivileged writer cannot set ctime and cannot reuse an inode "
        "identity unnoticed on an eligible local block filesystem; a wall "
        "clock reset or a raw-device write is a stated residual",
    ),
)
_DOCUMENTATION_NOT_CLAIMED = (
    "the consumer never executes the producer's child or the unit",
    "an unmediated subject, an unheld link target, another profile or a "
    "failed closure stays at RUN",
    "no real operator key, trust root, configuration, registration or "
    "approval is created or activated by this contract",
)
DOCUMENTATION_CONSUMER_INPUT_CLOSURES: tuple[ConsumerInputClosure, ...] = (
    ConsumerInputClosure(
        profile="roadmap-bound-unit-homebrew-3.15.2-linux-aarch64",
        bound=_DOCUMENTATION_BOUND,
        attested=_DOCUMENTATION_ATTESTED,
        trusted_assumptions=_DOCUMENTATION_TRUSTED_ASSUMPTIONS,
        unbound_execution_inputs=(),
        not_claimed=_DOCUMENTATION_NOT_CLAIMED,
    ),
)


def documentation_consumer_input_closure_for(
    profile: str,
) -> ConsumerInputClosure | None:
    matches = [
        item
        for item in DOCUMENTATION_CONSUMER_INPUT_CLOSURES
        if item.profile == profile
    ]
    return matches[0] if len(matches) == 1 else None


def documentation_consumer_policy_identity() -> str:
    """The documentation closures as ONE identity, folded into ``C_D``."""

    return canonical_identity(
        {
            "schema": "literate-ai/documentation-consumer-policy@1",
            "closures": [
                consumer_input_closure_document(item)
                for item in DOCUMENTATION_CONSUMER_INPUT_CLOSURES
            ],
        }
    ).uri


MEDIATED_CONSUMER_POLICY_SCHEMA = "literate-ai/mediated-consumer-policy@1"


def mediated_consumer_policy_identity() -> str:
    """Every reviewed consumer-input closure and runtime record, as ONE identity.

    Folded into the MEDIATED consumer contract C (and so into the pin and the
    trust-policy scope): changing any closure record, or any runtime inventory,
    alias or facts record, invalidates every mediated pin. The unmediated C
    does not fold it.
    """

    from .mediated_consumer_inventory import RUNTIME_MODULE_INVENTORIES

    return canonical_identity(
        {
            "schema": MEDIATED_CONSUMER_POLICY_SCHEMA,
            "closures": [
                consumer_input_closure_document(item)
                for item in CONSUMER_INPUT_CLOSURES
            ],
            "inventories": [
                {
                    "runtime": item.runtime,
                    "libpython": item.libpython,
                    "libpython_digest": item.libpython_digest,
                    "builtin_modules": list(item.builtin_modules),
                    "frozen_modules": list(item.frozen_modules),
                    "frozen_aliases": [list(alias) for alias in item.frozen_aliases],
                    "runtime_facts": [list(fact) for fact in item.runtime_facts],
                    "toolchain_identity": item.toolchain_identity,
                }
                for item in RUNTIME_MODULE_INVENTORIES
            ],
        }
    ).uri


__all__ = [
    "DOCUMENTATION_CONSUMER_INPUT_CLOSURES",
    "documentation_consumer_input_closure_for",
    "documentation_consumer_policy_identity",
    "CONSUMER_INPUT_CLOSURES",
    "CONSUMER_INPUT_CLOSURE_SCHEMA",
    "CONSUMER_SUBJECT_RESIDUAL",
    "ConsumerInputClosure",
    "consumer_input_closure",
    "consumer_input_closure_document",
    "consumer_input_closure_identity",
    "MEDIATED_CONSUMER_POLICY_SCHEMA",
    "mediated_consumer_policy_identity",
]
