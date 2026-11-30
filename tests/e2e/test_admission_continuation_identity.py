"""TEST-CACHE-001 S5 first slice: public admission-to-continuation facts.

These tests establish facts on today's public path before any producer handoff
exists. `litai generate --admit` runs the real Standard generation adapter
(`StandardProjectApplicationService.generate_sources` over generate's own
prepared project) with only the model provider faked by `tests/support/
fake_claude.py`. `litai rebuild --from-accepted-source` then prepares the same
project again from its own `PreparedLockedGeneration` and checks each restored
member with `require_source_admission_for_worker`. Locking, admission, cache
publication, restoration, build, generated tests and acceptance are real.

Observation is by wrapping the real owners and delegating to them unchanged;
no identity is supplied, substituted or reconstructed by the test.

Facts recorded here:

1. Plan and key equality. Generate's prepared node, the admitted evidence and
   rebuild's prepared node bind the same component lock, generation plan,
   generation key, Flavor set and skill closure, so the existing worker check
   accepts the member and the continuation runs once without generating.
2. Producer request (CURRENT GAP, see `ProducerRequestCurrentGapTests`). The
   public continuation never passes
   `expected_admission_orchestration_request_identity`; the parameter has no
   caller in `src/`. A member admitted by an earlier invocation is therefore
   accepted whatever its admission transaction was. The owner check itself
   refuses a wrong identity when one is supplied. A tripwire fails as soon as
   any caller is added, so the handoff slice must replace the gap assertions
   with the positive refusal control rather than leave them passing.
3. Old member. A user-selected member restored from an earlier admission reaches
   the worker only through restoration: no admission producer, no admission
   publisher and no new accepted-cache entry, so it cannot become an event.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import literate_ai
import literate_ai.adapters.standard_project as standard_project
from literate_ai.adapters.cache import FileSystemSourceCache
from literate_ai.adapters.cache.standard import (
    FilesystemStandardSourceAdmissionPublisher,
    FilesystemStandardSourceRestorer,
)
from literate_ai.adapters.standard_lifecycle_binding import (
    resolve_standard_project_lifecycle_driver,
)
from literate_ai.application import (
    StandardProjectApplicationService,
    StandardSourceAdmissionError,
    StandardSourceAdmissionService,
    require_source_admission_for_worker,
)
from literate_ai.cli import main
from literate_ai.contracts import (
    ContentIdentity,
    StandardSourceAdmissionMembership,
    canonical_identity,
)
from tests.e2e import test_cli_model_free_rebuild as fixture

SAMPLE = "litai/samples/hello-component"
ORCHESTRATION_KEYWORD = "expected_admission_orchestration_request_identity"


@dataclass
class Observation:
    """What the real owners saw during one public command."""

    generated_nodes: list[dict[str, dict[str, str]]] = field(default_factory=list)
    prepared_nodes: list[dict[str, dict[str, str]]] = field(default_factory=list)
    worker_checks: list[tuple[StandardSourceAdmissionMembership, dict]] = field(
        default_factory=list
    )
    restored: list[object] = field(default_factory=list)
    admission_calls: list[str] = field(default_factory=list)
    publications: list[str] = field(default_factory=list)


def _node_identities(prepared) -> dict[str, dict[str, str]]:
    return {
        uri: {
            "plan": node.plan.identity.uri,
            "key": node.plan.generation_key.identity.uri,
            "flavor_set": node.plan.generation_key.flavor_selection_identity.uri,
            "request": node.request.request.identity.uri,
        }
        for uri, node in prepared.nodes_by_revision.items()
    }


@contextlib.contextmanager
def observe_owners():
    """Wrap the real owners; every wrapper delegates unchanged."""

    seen = Observation()
    generate_sources = StandardProjectApplicationService.generate_sources
    prepare = StandardProjectApplicationService.prepare
    worker_check = standard_project.require_source_admission_for_worker
    restore = FilesystemStandardSourceRestorer.restore_prepared
    admit = StandardSourceAdmissionService.admit
    admission_prepare = StandardSourceAdmissionService.prepare
    publish = FilesystemStandardSourceAdmissionPublisher.publish

    def observed_generate_sources(prepared, *args, **kwargs):
        seen.generated_nodes.append(_node_identities(prepared))
        return generate_sources(prepared, *args, **kwargs)

    def observed_prepare(*args, **kwargs):
        prepared = prepare(*args, **kwargs)
        seen.prepared_nodes.append(_node_identities(prepared))
        return prepared

    def observed_worker_check(membership, **kwargs):
        seen.worker_checks.append((membership, dict(kwargs)))
        return worker_check(membership, **kwargs)

    def observed_restore(self, *args, **kwargs):
        restored = restore(self, *args, **kwargs)
        seen.restored.append(restored)
        return restored

    def observed_admit(self, request):
        seen.admission_calls.append("admit")
        return admit(self, request)

    def observed_admission_prepare(self, request):
        seen.admission_calls.append("prepare")
        return admission_prepare(self, request)

    def observed_publish(self, membership):
        seen.publications.append(membership.identity.uri)
        return publish(self, membership)

    with (
        patch.object(
            StandardProjectApplicationService,
            "generate_sources",
            staticmethod(observed_generate_sources),
        ),
        patch.object(
            StandardProjectApplicationService, "prepare", staticmethod(observed_prepare)
        ),
        patch.object(
            standard_project,
            "require_source_admission_for_worker",
            observed_worker_check,
        ),
        patch.object(
            FilesystemStandardSourceRestorer, "restore_prepared", observed_restore
        ),
        patch.object(StandardSourceAdmissionService, "admit", observed_admit),
        patch.object(
            StandardSourceAdmissionService, "prepare", observed_admission_prepare
        ),
        patch.object(
            FilesystemStandardSourceAdmissionPublisher, "publish", observed_publish
        ),
    ):
        yield seen


class _PublicAdmissionContinuation(unittest.TestCase):
    """Generate-and-admit, then continue from accepted source, through `main`."""

    setUp = fixture.ModelFreeRebuildTests.setUp

    def invoke(self, *arguments: str) -> tuple[int, dict]:
        output, errors = io.StringIO(), io.StringIO()

        def resolved(driver):
            return resolve_standard_project_lifecycle_driver(
                driver, distribution_observer=lambda: self.distribution
            )

        with (
            patch.dict(os.environ, self.environment),
            patch(
                "literate_ai.cli.rebuild.resolve_standard_project_lifecycle_driver",
                resolved,
            ),
            patch(
                "literate_ai.cli.generation.resolve_standard_project_lifecycle_driver",
                resolved,
            ),
        ):
            status = main(["--json", *arguments], stdout=output, stderr=errors)
        return status, json.loads(output.getvalue() or errors.getvalue())

    def generate_and_admit(self, label: str) -> tuple[dict, Observation]:
        with observe_owners() as seen:
            status, envelope = self.invoke(
                "generate",
                str(self.project / SAMPLE),
                "--output",
                str(self.root / "build" / f"generated-{label}"),
                "--admit",
                "--source-test-command",
                json.dumps([sys.executable, "source/main.py", "--litai-test"]),
            )
        self.assertEqual(status, 0, envelope)
        self.assertEqual(len(seen.generated_nodes), 1, seen.generated_nodes)
        self.assertEqual(len(envelope["result"]["source_admissions"]), 1)
        self.assertEqual(seen.admission_calls, ["admit", "prepare"])
        self.assertEqual(len(seen.publications), 1)
        return envelope["result"], seen

    def continue_from_accepted(
        self, *extra: str, refused: str | None = None
    ) -> tuple[dict, Observation]:
        with observe_owners() as seen:
            status, envelope = self.invoke(
                "rebuild",
                SAMPLE,
                "--project",
                str(self.project),
                "--allow-host-execution",
                "--from-accepted-source",
                *extra,
            )
        if refused is not None:
            self.assertNotEqual(status, 0, envelope)
            self.assertEqual(envelope["error"]["code"], refused, envelope)
            return envelope["error"], seen
        self.assertEqual(status, 0, envelope)
        self.assertTrue(envelope["result"]["passed"], envelope)
        return envelope["result"], seen

    def accepted_entries(self) -> tuple:
        return FileSystemSourceCache(
            "standard-local", self.root / "build" / "accepted-source-cache"
        ).published_entries()

    def require_continuation_without_production(self, seen: Observation) -> None:
        # Accepted-only continuation must not generate, admit or publish.
        self.assertEqual(seen.generated_nodes, [])
        self.assertEqual(seen.admission_calls, [])
        self.assertEqual(seen.publications, [])
        # One restored member and one worker check per planned Component.
        self.assertEqual(len(seen.prepared_nodes), 1, seen.prepared_nodes)
        planned = set(seen.prepared_nodes[0])
        self.assertEqual(len(seen.restored), len(planned))
        self.assertEqual(
            {m.evidence.component_revision_identity.uri for m, _ in seen.worker_checks},
            planned,
        )
        self.assertEqual(len(seen.worker_checks), len(planned))


class PlanAndKeyEqualityTests(_PublicAdmissionContinuation):
    def test_generate_and_rebuild_prepare_equal_plan_and_key_identities(self):
        generated, producer = self.generate_and_admit("equality")
        _, consumer = self.continue_from_accepted()
        self.require_continuation_without_production(consumer)

        [generate_nodes] = producer.generated_nodes
        [rebuild_nodes] = consumer.prepared_nodes
        self.assertEqual(set(generate_nodes), set(rebuild_nodes))
        for uri, produced in generate_nodes.items():
            continued = rebuild_nodes[uri]
            self.assertEqual(produced["plan"], continued["plan"], uri)
            self.assertEqual(produced["key"], continued["key"], uri)
            self.assertEqual(produced["flavor_set"], continued["flavor_set"], uri)

        for membership, expected in consumer.worker_checks:
            uri = membership.evidence.component_revision_identity.uri
            evidence = membership.evidence
            produced = generate_nodes[uri]
            # The admitted evidence binds generate's prepared identities ...
            self.assertEqual(evidence.generation_plan_identity.uri, produced["plan"])
            self.assertEqual(evidence.generation_key_identity.uri, produced["key"])
            self.assertEqual(
                evidence.component_lock_identity.uri,
                generated["component_lock_identity"],
            )
            # ... and rebuild's own prepared node expects exactly those.
            self.assertEqual(
                expected["expected_generation_plan_identity"].uri, produced["plan"]
            )
            self.assertEqual(
                expected["expected_generation_key_identity"].uri, produced["key"]
            )
            self.assertEqual(
                expected["expected_flavor_set_identity"],
                evidence.flavor_set_identity,
            )
            self.assertEqual(
                expected["expected_skill_closure_identity"],
                evidence.skill_closure_identity,
            )
            self.assertEqual(
                expected["expected_component_lock_identity"],
                evidence.component_lock_identity,
            )
            self.assertEqual(
                expected["expected_framework_distribution_identity"],
                evidence.framework_distribution_identity,
            )
            self.assertIn(
                membership.identity.uri,
                {
                    item["membership_identity"]
                    for item in generated["source_admissions"]
                },
            )


def _orchestration_keyword_callers() -> list[str]:
    """Every call in `src/` that supplies the producer-request keyword."""

    package = Path(literate_ai.__file__).resolve().parent
    callers = []
    for path in sorted(package.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and any(
                keyword.arg == ORCHESTRATION_KEYWORD for keyword in node.keywords
            ):
                callers.append(f"{path.relative_to(package)}:{node.lineno}")
    return callers


class ProducerRequestCurrentGapTests(_PublicAdmissionContinuation):
    """CURRENT GAP, pending the TEST-CACHE-001 S5 producer handoff slice.

    These assertions describe today's behaviour; they are not a desired property.
    `test_current_gap_tripwire_no_caller_supplies_producer_request` fails as soon
    as any source call supplies the keyword. The handoff slice must then replace
    the CURRENT GAP assertions with its positive control instead of leaving them
    passing.
    """

    def test_current_gap_tripwire_no_caller_supplies_producer_request(self):
        self.assertEqual(
            _orchestration_keyword_callers(),
            [],
            "the producer handoff has landed: replace the CURRENT GAP assertions "
            "in ProducerRequestCurrentGapTests with the positive refusal control",
        )

    def test_current_gap_continuation_does_not_check_the_producer_request(self):
        _, producer = self.generate_and_admit("producer")
        _, consumer = self.continue_from_accepted()
        self.require_continuation_without_production(consumer)
        [generate_nodes] = producer.generated_nodes
        for membership, expected in consumer.worker_checks:
            uri = membership.evidence.component_revision_identity.uri
            admitted = membership.evidence.orchestration_request_identity
            # The evidence names the producer's prepared generation request.
            self.assertEqual(admitted.uri, generate_nodes[uri]["request"])
            # CURRENT GAP: the public continuation never asks for it.
            self.assertNotIn(ORCHESTRATION_KEYWORD, expected)

            # The owner check itself is live: given the producer's identity it
            # passes; given a different identity it refuses.
            self.assertIs(
                require_source_admission_for_worker(
                    membership, **expected, **{ORCHESTRATION_KEYWORD: admitted}
                ),
                membership,
            )
            wrong = canonical_identity({"s5-control": "another request identity"})
            self.assertNotEqual(wrong, admitted)
            with self.assertRaises(StandardSourceAdmissionError) as refused:
                require_source_admission_for_worker(
                    membership, **expected, **{ORCHESTRATION_KEYWORD: wrong}
                )
            self.assertEqual(
                refused.exception.code,
                "source_admission.orchestration_request_mismatch",
            )

    def test_current_gap_request_identity_does_not_name_one_transaction(self):
        """FINDING: the identity is the same in every invocation.

        `orchestration_request_identity` is the prepared node's generation request
        identity. It is derived from locked authority, not from the invocation, so
        two separate `generate --admit` runs and the later continuation all bind
        the same value. A member admitted by an earlier invocation therefore
        passes the owner check even when the check is given the current
        producer's identity. Supplying this identity alone cannot tell this
        transaction's members from older ones.
        """

        _, earlier = self.generate_and_admit("earlier")
        [old_entry] = self.accepted_entries()
        _, current = self.generate_and_admit("current")
        _, consumer = self.continue_from_accepted(refused="source-cache.ambiguous")
        self.assertEqual(consumer.restored, [])
        self.assertEqual(consumer.worker_checks, [])
        [earlier_nodes] = earlier.generated_nodes
        [current_nodes] = current.generated_nodes
        self.assertEqual(earlier_nodes, current_nodes)
        [consumer_nodes] = consumer.prepared_nodes
        old = old_entry.membership
        uri = old.evidence.component_revision_identity.uri
        self.assertEqual(consumer_nodes[uri]["request"], current_nodes[uri]["request"])
        # The old member's request identity equals the current producer's ...
        current_request = _identity(current_nodes[uri]["request"])
        self.assertEqual(old.evidence.orchestration_request_identity, current_request)
        # ... so the owner check, given the current producer's identity, accepts it.
        self.assertIs(
            require_source_admission_for_worker(
                old,
                expected_component_lock_identity=old.evidence.component_lock_identity,
                expected_generation_plan_identity=_identity(current_nodes[uri]["plan"]),
                expected_generation_key_identity=_identity(current_nodes[uri]["key"]),
                expected_flavor_set_identity=_identity(
                    current_nodes[uri]["flavor_set"]
                ),
                expected_skill_closure_identity=old.evidence.skill_closure_identity,
                expected_framework_distribution_identity=(
                    old.evidence.framework_distribution_identity
                ),
                worker_selectors=old.evidence.source_selectors,
                **{ORCHESTRATION_KEYWORD: current_request},
            ),
            old,
        )


def _identity(uri: str) -> ContentIdentity:
    return ContentIdentity.parse_uri(uri)


class OldMemberNoEventTests(_PublicAdmissionContinuation):
    def test_old_restored_member_reaches_the_worker_without_an_admission(self):
        admitted, _ = self.generate_and_admit("old")
        [old_entry] = self.accepted_entries()
        old_membership = admitted["source_admissions"][0]["membership_identity"]
        self.assertEqual(old_entry.membership.identity.uri, old_membership)

        result, consumer = self.continue_from_accepted()
        self.require_continuation_without_production(consumer)
        # The old member is what restoration returned and what the worker
        # checked; this invocation neither produced nor published it.
        self.assertEqual(
            [item.identity.uri for item in consumer.restored], [old_membership]
        )
        self.assertEqual(
            [m.identity.uri for m, _ in consumer.worker_checks], [old_membership]
        )
        self.assertNotIn("source_admissions", result)
        self.assertEqual(result.get("source_cache_published_entry_identities", []), [])
        self.assertEqual(self.accepted_entries(), (old_entry,))

    def test_current_defect_user_selected_generated_member_is_not_applicable(self):
        """CURRENT DEFECT, reported and not fixed in this slice.

        A `generate --admit` member's derivation cache key binds the planned
        coding-CLI request identity, which differs in every invocation even
        though plan, key and source semantics are equal. Exact selection compares
        that key with the continuation's own planned key, so a user-selected
        generated member never applies. The no-event property holds here only
        because the continuation refuses before restoration. When the defect is
        fixed this test fails; replace it with the positive user-selected
        restoration control.
        """

        self.generate_and_admit("first")
        [old_entry] = self.accepted_entries()
        self.generate_and_admit("second")
        entries = self.accepted_entries()
        self.assertEqual(len(entries), 2, entries)
        keys = [entry.cache_key for entry in entries]
        self.assertEqual(len({key.source_semantics_identity for key in keys}), 1)
        self.assertEqual(len({key.request_identity for key in keys}), 2, keys)
        plans = {
            entry.membership.evidence.generation_plan_identity for entry in entries
        }
        self.assertEqual(len(plans), 1)

        _, consumer = self.continue_from_accepted(
            "--source-cache-entry",
            old_entry.identity.uri,
            refused="source-cache.selection-not-applicable",
        )
        self.assertEqual(consumer.restored, [])
        self.assertEqual(consumer.worker_checks, [])
        self.assertEqual(consumer.generated_nodes, [])
        self.assertEqual(consumer.admission_calls, [])
        self.assertEqual(consumer.publications, [])
        self.assertEqual(self.accepted_entries(), entries)


if __name__ == "__main__":
    unittest.main()
