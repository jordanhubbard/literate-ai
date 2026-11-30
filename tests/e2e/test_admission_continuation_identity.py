"""TEST-CACHE-001 S5: public admission-to-continuation facts and controls.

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
2. Producer request (see `ProducerRequestTests`). The request identity is
   deterministic over locked authority, so it is correspondence only. Only the
   S5c same-process handoff supplies it to the worker check; an ordinary later
   `rebuild` has no producer and supplies none.
3. Old member. A member restored from an earlier admission, with or without
   explicit user selection, reaches the worker only through restoration: no
   admission producer, no admission publisher and no new accepted-cache entry.
   Such a member never creates an admission event (see 5).
4. Explicit selection (S5b). A selected generated member is matched by the
   accepted-source lookup identity that the cache indexes, not by the full
   derivation key, whose planned coding-CLI request differs in every
   invocation. The exact selected entry is restored unchanged. Unknown entries,
   other Flavor selectors, targets or framework distributions, and a changed
   specification and lock are refused; unselected ambiguity is still refused.
5. Admitted continuation (S5c, see `AdmittedRebuildTests`).
   `litai generate --admit --rebuild-after-admit` holds one project lifecycle
   lock across generation, admission and an accepted-source Standard rebuild.
   One admission event exists per member the admission producer returned in
   that command, joined to its current GRAPH-001 Component pin; the existing
   pin schedule drives the invalidation (nothing regenerated, every node
   rebuilt and retested once). An older member, even with an equal
   deterministic request identity, never becomes an event or a handed-off
   member, and a mismatched request, publication or authority is refused.

The repository-sourced SDK continuation and its lifecycle-lock borrow controls
run against a real locked repository source and native SDK build in
`test_admission_continuation_real_sdk`.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import sys
import unittest
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import literate_ai
import literate_ai.adapters.lifecycle_lock as lifecycle_lock_module
import literate_ai.adapters.standard_project as standard_project
import literate_ai.cli.generation as generation_cli
import literate_ai.cli.rebuild as rebuild_cli
from literate_ai.adapters.admitted_source_dispatch import (
    AdmittedSourceDispatchError,
    admitted_pin_catalog,
    schedule_admitted_rebuild,
)
from literate_ai.adapters.cache import FileSystemSourceCache
from literate_ai.adapters.cache.standard import (
    FilesystemStandardSourceAdmissionPublisher,
    FilesystemStandardSourceRestorer,
)
from literate_ai.adapters.project_validation import (
    FilesystemProjectValidationAdapter,
    ProjectValidationError,
)
from literate_ai.adapters.standard_lifecycle_binding import (
    InstalledFrameworkDistribution,
    InstalledFrameworkDistributionMember,
    resolve_standard_project_lifecycle_driver,
)
from literate_ai.application import (
    StandardProjectApplicationService,
    StandardSourceAdmissionError,
    StandardSourceAdmissionService,
    require_source_admission_for_worker,
)
from literate_ai.application.pinned_test_dispatch import AdmissionEvent, DispatchAction
from literate_ai.cli import main
from literate_ai.contracts import (
    ContentIdentity,
    StandardSourceAdmissionMembership,
    canonical_identity,
)
from literate_ai.contracts.authoring_markdown import (
    parse_authoring_markdown,
    render_authoring_markdown,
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
    # Lifecycle-lock acquisitions by operation, and the hold depth at each
    # producer return and worker check.
    locks: list[str] = field(default_factory=list)
    held: int = 0
    admit_depths: list[int] = field(default_factory=list)
    check_depths: list[int] = field(default_factory=list)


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
    lifecycle_lock = lifecycle_lock_module.project_lifecycle_lock

    @contextlib.contextmanager
    def observed_lock(root, *, operation, **kwargs):
        with lifecycle_lock(root, operation=operation, **kwargs):
            seen.locks.append(operation)
            seen.held += 1
            try:
                yield
            finally:
                seen.held -= 1

    def observed_generate_sources(prepared, *args, **kwargs):
        seen.generated_nodes.append(_node_identities(prepared))
        return generate_sources(prepared, *args, **kwargs)

    def observed_prepare(*args, **kwargs):
        prepared = prepare(*args, **kwargs)
        seen.prepared_nodes.append(_node_identities(prepared))
        return prepared

    def observed_worker_check(membership, **kwargs):
        seen.worker_checks.append((membership, dict(kwargs)))
        seen.check_depths.append(seen.held)
        return worker_check(membership, **kwargs)

    def observed_restore(self, *args, **kwargs):
        restored = restore(self, *args, **kwargs)
        seen.restored.append(restored)
        return restored

    def observed_admit(self, request):
        seen.admission_calls.append("admit")
        seen.admit_depths.append(seen.held)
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
        patch.object(lifecycle_lock_module, "project_lifecycle_lock", observed_lock),
        patch.object(rebuild_cli, "project_lifecycle_lock", observed_lock),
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


class ProducerRequestTests(_PublicAdmissionContinuation):
    """Producer request identity: correspondence for the handoff, never freshness.

    Before S5c no caller supplied the producer request (the S5 CURRENT GAP). Now
    only the same-process handoff does, and an ordinary cross-invocation
    continuation still has no producer of its own.
    """

    def test_only_the_producer_handoff_supplies_the_producer_request(self):
        callers = _orchestration_keyword_callers()
        self.assertEqual(len(callers), 1, callers)
        self.assertTrue(callers[0].startswith("adapters/standard_project.py:"))

    def test_ordinary_continuation_has_no_producer_request(self):
        _, producer = self.generate_and_admit("producer")
        _, consumer = self.continue_from_accepted()
        self.require_continuation_without_production(consumer)
        [generate_nodes] = producer.generated_nodes
        for membership, expected in consumer.worker_checks:
            uri = membership.evidence.component_revision_identity.uri
            admitted = membership.evidence.orchestration_request_identity
            # The evidence names the producer's prepared generation request.
            self.assertEqual(admitted.uri, generate_nodes[uri]["request"])
            # A later rebuild invocation has no producer, so it asks for none.
            self.assertIsNone(expected.pop(ORCHESTRATION_KEYWORD))

            # The owner check is live: given the producer's identity it passes;
            # given a different identity it refuses.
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

    def test_request_identity_is_correspondence_not_freshness(self):
        """FINDING (S5): the identity is the same in every invocation.

        `orchestration_request_identity` is the prepared node's generation request
        identity. It is derived from locked authority, not from the invocation, so
        two separate `generate --admit` runs and the later continuation all bind
        the same value. A member admitted by an earlier invocation therefore
        passes the owner check even when the check is given the current
        producer's identity. Supplying this identity alone cannot tell this
        transaction's members from older ones; S5c's provenance is the producer's
        own return value and control flow (see `AdmittedRebuildTests`).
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

    def test_user_selected_old_member_restores_exactly_without_production(self):
        first, _ = self.generate_and_admit("first")
        [old_entry] = self.accepted_entries()
        second, _ = self.generate_and_admit("second")
        entries = self.accepted_entries()
        self.assertEqual(len(entries), 2, entries)
        [new_entry] = [entry for entry in entries if entry != old_entry]
        # The full derivation keys differ only by transaction-local request
        # custody; the reusable accepted-source lookup is shared.
        self.assertNotEqual(old_entry.cache_key, new_entry.cache_key)
        self.assertNotEqual(
            old_entry.cache_key.request_identity, new_entry.cache_key.request_identity
        )
        self.assertEqual(
            old_entry.cache_key.accepted_source_lookup_identity,
            new_entry.cache_key.accepted_source_lookup_identity,
        )
        for entry, admitted in ((old_entry, first), (new_entry, second)):
            membership = admitted["source_admissions"][0]["membership_identity"]
            self.assertEqual(entry.membership.identity.uri, membership)
            result, consumer = self.continue_from_accepted(
                "--source-cache-entry", entry.identity.uri
            )
            self.require_continuation_without_production(consumer)
            # Exactly the selected member, with its original evidence, is
            # restored and checked; nothing is rebound into its evidence.
            self.assertEqual(consumer.restored, [entry.membership])
            self.assertEqual([m for m, _ in consumer.worker_checks], [entry.membership])
            self.assertNotIn("source_admissions", result)
            self.assertEqual(
                result.get("source_cache_published_entry_identities", []), []
            )
            self.assertEqual(self.accepted_entries(), entries)

    def test_selected_member_is_refused_under_other_authority(self):
        self.generate_and_admit("refused")
        [entry] = self.accepted_entries()
        selected = ("--source-cache-entry", entry.identity.uri)
        original = self.distribution
        other = InstalledFrameworkDistribution(
            "literate-ai",
            "1.1.0",
            (
                InstalledFrameworkDistributionMember(
                    "literate_ai/__init__.py", 1, "sha256:" + "b" * 64
                ),
            ),
        )
        cases = (
            (
                "unknown entry",
                ("--source-cache-entry", "sha256:" + "0" * 64),
                "source-cache.entry-not-found",
                None,
            ),
            (
                "other Flavor selectors",
                (*selected, "--flavor=-python"),
                "locked_generation.selector_mismatch",
                None,
            ),
            (
                "other target",
                (*selected, "--target", "linux-host"),
                "locked_generation.target_mismatch",
                None,
            ),
            (
                "other framework distribution",
                selected,
                "rebuild.standard_distribution_mismatch",
                other,
            ),
        )
        for label, extra, code, distribution in cases:
            with self.subTest(label):
                self.distribution = distribution or original
                try:
                    _, consumer = self.continue_from_accepted(*extra, refused=code)
                finally:
                    self.distribution = original
                self.require_nothing_restored_or_produced(consumer)
                self.assertEqual(self.accepted_entries(), (entry,))

        # A changed specification and its new lock leave the old member with no
        # applicable current derivation, whether selected or not.
        component = self.project / SAMPLE
        specification = component / "component.md"
        specification.write_text(
            specification.read_text().rstrip("\n")
            + "\n\nThe greeting is reviewed again.\n"
        )
        (component / "component.lock.json").unlink()
        status, envelope = self.invoke("lock", str(component))
        self.assertEqual(status, 0, envelope)
        for extra, code in (
            (selected, "source-cache.selection-not-applicable"),
            ((), "execution.accepted_source_cache_missing"),
        ):
            with self.subTest("changed specification and lock", selected=bool(extra)):
                _, consumer = self.continue_from_accepted(*extra, refused=code)
                self.require_nothing_restored_or_produced(consumer)
                self.assertEqual(self.accepted_entries(), (entry,))

    def require_nothing_restored_or_produced(self, seen: Observation) -> None:
        self.assertEqual(seen.restored, [])
        self.assertEqual(seen.worker_checks, [])
        self.assertEqual(seen.generated_nodes, [])
        self.assertEqual(seen.admission_calls, [])
        self.assertEqual(seen.publications, [])


class AdmittedRebuildTests(_PublicAdmissionContinuation):
    """S5c: `generate --admit --rebuild-after-admit` producer handoff and schedule."""

    def admit_and_rebuild(
        self, label: str, *extra: str, refused: str | None = None
    ) -> tuple[dict, Observation]:
        with observe_owners() as seen:
            status, envelope = self.invoke(
                "generate",
                str(self.project / SAMPLE),
                "--output",
                str(self.root / "build" / f"generated-{label}"),
                "--admit",
                "--source-test-command",
                json.dumps([sys.executable, "source/main.py", "--litai-test"]),
                *extra,
            )
        if refused is not None:
            self.assertNotEqual(status, 0, envelope)
            self.assertEqual(envelope["error"]["code"], refused, envelope)
            return envelope["error"], seen
        self.assertEqual(status, 0, envelope)
        return envelope["result"], seen

    def continued(self, label: str, **kwargs) -> tuple[dict, Observation]:
        return self.admit_and_rebuild(
            label, "--rebuild-after-admit", "--allow-host-execution", **kwargs
        )

    def test_producer_return_is_the_one_event_and_drives_one_continuation(self):
        result, seen = self.continued("one")
        [admission] = result["source_admissions"]
        dispatch = result["admission_dispatch"]
        rebuilt = result["admitted_rebuild"]
        self.assertTrue(rebuilt["passed"], rebuilt)
        # One generation and one admission, both by the producer; the
        # continuation neither regenerates nor admits nor publishes.
        self.assertEqual(len(seen.generated_nodes), 1)
        self.assertEqual(seen.admission_calls, ["admit", "prepare"])
        self.assertEqual(seen.publications, [admission["membership_identity"]])
        # One lifecycle lock spans the producer return and the worker check.
        self.assertEqual(seen.locks, ["rebuild"])
        self.assertEqual(seen.admit_depths, [1])
        self.assertEqual(seen.check_depths, [1])
        # Exactly one event: the producer's returned member on its current pin.
        [event] = dispatch["events"]
        self.assertEqual(event["admission_identity"], admission["membership_identity"])
        [scheduled] = dispatch["scheduled"]
        self.assertEqual(scheduled["pin_identity"], event["pin_identity"])
        self.assertEqual(
            (scheduled["kind"], scheduled["action"], scheduled["pipeline"]),
            ("component", "run", ["generated-tests", "acceptance"]),
        )
        # The continuation restores the exact published bytes, hands the
        # producer's member to the worker and checks its request correspondence.
        [generate_nodes] = seen.generated_nodes
        [_, continued_nodes] = seen.prepared_nodes
        self.assertEqual(
            {uri: (n["plan"], n["key"]) for uri, n in generate_nodes.items()},
            {uri: (n["plan"], n["key"]) for uri, n in continued_nodes.items()},
        )
        self.assertEqual(
            [item.identity.uri for item in seen.restored],
            [admission["membership_identity"]],
        )
        [(membership, expected)] = seen.worker_checks
        self.assertEqual(membership.identity.uri, admission["membership_identity"])
        uri = admission["component_revision"]
        self.assertEqual(
            expected[ORCHESTRATION_KEYWORD].uri, generate_nodes[uri]["request"]
        )
        # Every execution node runs once from accepted source.
        components = [
            item for layer in rebuilt["dag"]["layers"] for item in layer["components"]
        ]
        self.assertEqual([item["revision"] for item in components], [uri])
        self.assertEqual({item["source"] for item in components}, {"reused"})

    def test_older_member_is_never_an_event_or_a_handed_off_member(self):
        older, _ = self.generate_and_admit("older")
        old_membership = older["source_admissions"][0]["membership_identity"]
        [old_entry] = self.accepted_entries()
        result, seen = self.continued("current")
        [admission] = result["source_admissions"]
        current = admission["membership_identity"]
        self.assertNotEqual(current, old_membership)
        self.assertEqual(
            [
                event["admission_identity"]
                for event in result["admission_dispatch"]["events"]
            ],
            [current],
        )
        self.assertEqual([item.identity.uri for item in seen.restored], [current])
        [(membership, expected)] = seen.worker_checks
        self.assertEqual(membership.identity.uri, current)
        # The older member binds the same deterministic request identity, yet
        # it is not promoted: provenance is the producer return, not the hash.
        self.assertEqual(
            old_entry.membership.evidence.orchestration_request_identity,
            expected[ORCHESTRATION_KEYWORD],
        )
        self.assertIn(old_entry, self.accepted_entries())
        self.assertEqual(len(self.accepted_entries()), 2)

    def test_mismatched_request_publication_or_authority_is_refused(self):
        self.generate_and_admit("older")
        [old_entry] = self.accepted_entries()
        wrong = canonical_identity({"s5c-control": "another request identity"})
        producer_return = generation_cli._AdmittedProducerReturn
        authority_inventory = FilesystemProjectValidationAdapter.authority_inventory

        def inventory_fault(refuse_call: int, refuse):
            calls = []

            def fault(adapter, *args, **kwargs):
                calls.append(None)
                if len(calls) == refuse_call:
                    return refuse(adapter, *args, **kwargs)
                return authority_inventory(adapter, *args, **kwargs)

            return patch.object(
                FilesystemProjectValidationAdapter, "authority_inventory", fault
            )

        def refused_first(_adapter, *_args, **_kwargs):
            raise ProjectValidationError(
                "project.control_refusal", "controlled first inventory refusal"
            )

        def changed_second(adapter, *args, **kwargs):
            inventory, _identity = authority_inventory(adapter, *args, **kwargs)
            return inventory, canonical_identity({"s5c-control": "changed authority"})

        cases = (
            (
                "wrong producer request",
                patch.object(
                    generation_cli,
                    "_AdmittedProducerReturn",
                    lambda membership, _request, entry: producer_return(
                        membership, wrong, entry
                    ),
                ),
                "source_admission.orchestration_request_mismatch",
            ),
            (
                "publisher names an older entry",
                patch.object(
                    FilesystemStandardSourceAdmissionPublisher,
                    "published_entry_identity",
                    lambda _publisher, _membership: old_entry.identity,
                ),
                "source_admission.handoff_mismatch",
            ),
            (
                "publication unobserved",
                patch.object(
                    FilesystemStandardSourceAdmissionPublisher,
                    "published_entry_identity",
                    lambda _publisher, _membership: None,
                ),
                "source_admission.publication_unobserved",
            ),
            (
                "first continuation inventory read refused",
                inventory_fault(1, refused_first),
                "project.control_refusal",
            ),
            (
                "authority changed before the continuation",
                inventory_fault(2, changed_second),
                "admission_dispatch.catalog_changed",
            ),
        )
        for index, (label, fault, code) in enumerate(cases):
            with self.subTest(label), fault:
                before = set(self.accepted_entries())
                error, seen = self.continued(f"refused-{index}", refused=code)
                self.assertEqual(len(seen.generated_nodes), 1)
                self.assertEqual(seen.locks, ["rebuild"])
                # The admission stays published, is never rolled back, and the
                # refusal keeps its own code while naming the published member.
                [published] = seen.publications
                [added] = set(self.accepted_entries()) - before
                self.assertEqual(added.membership.identity.uri, published)
                self.assertIn("source admission completed", error["message"])
                self.assertIn(published, error["message"])

    def test_continuation_requires_admit_and_host_acknowledgement(self):
        for extra, code in (
            (("--rebuild-after-admit",), "rebuild.host_execution_not_acknowledged"),
        ):
            _, seen = self.admit_and_rebuild("unacknowledged", *extra, refused=code)
            self.assertEqual(seen.generated_nodes, [])
            self.assertEqual(seen.locks, [])
        with observe_owners() as seen:
            status, envelope = self.invoke(
                "generate",
                str(self.project / SAMPLE),
                "--output",
                str(self.root / "build" / "generated-unadmitted"),
                "--rebuild-after-admit",
                "--allow-host-execution",
            )
        self.assertNotEqual(status, 0)
        self.assertEqual(
            envelope["error"]["code"], "generate.rebuild_after_admit_requires_admit"
        )
        self.assertEqual(seen.generated_nodes, [])
        self.assertEqual(seen.locks, [])

    def test_shared_component_event_reaches_its_full_participant_composition(self):
        """Schedule semantics over the real reviewed inventory of this project.

        The fixture provider yields one Component, so a second locked node is
        represented by a copy of the real inventory entry under another
        coordinate; this exercises the existing composition helper and the
        mapping refusals, not a public multi-Component build.
        """

        inventory, authority = FilesystemProjectValidationAdapter().authority_inventory(
            self.project, synchronize_source_intelligence=False
        )
        [entry] = inventory.components
        shared = replace(
            entry,
            coordinate="component://example/shared",
            revision=canonical_identity({"s5c": "shared"}).uri,
            input_closure=canonical_identity({"s5c": "shared-closure"}).uri,
        )
        widened = replace(inventory, components=(entry, shared))

        def node(revision, authoring, coordinate):
            return SimpleNamespace(
                revision=SimpleNamespace(
                    identity=_identity(revision),
                    authoring_identity=_identity(authoring),
                    coordinate=SimpleNamespace(uri=coordinate),
                )
            )

        root = canonical_identity({"s5c": "root-revision"})
        dependency = canonical_identity({"s5c": "dependency-revision"})
        lock = SimpleNamespace(
            identity=canonical_identity({"s5c": "lock"}),
            root_revision=root,
            nodes=(
                node(root.uri, entry.revision, entry.coordinate),
                node(dependency.uri, shared.revision, shared.coordinate),
            ),
        )
        catalog = admitted_pin_catalog(
            widened,
            authority_identity=authority,
            lock=lock,
            project_identity=canonical_identity({"s5c": "project"}),
        )
        self.assertIsNotNone(catalog.composition)
        dependency_pin = catalog.pin_for_revision(dependency.uri)
        event = AdmissionEvent(
            dependency_pin.identity, canonical_identity({"s5c": "member"})
        )
        schedule = schedule_admitted_rebuild(
            catalog, (event,), root_revision=root, revisions=(root, dependency)
        )
        self.assertEqual(
            [item.pin.identity for item in schedule.scheduled],
            [dependency_pin.identity, catalog.composition.identity],
        )
        self.assertEqual(
            {item.action for item in schedule.scheduled}, {DispatchAction.RUN}
        )
        self.assertEqual(schedule.invalidation.regenerate, ())
        self.assertEqual(set(schedule.invalidation.retest), {root, dependency})
        # A scheduled participant outside the continuation is refused.
        with self.assertRaises(AdmittedSourceDispatchError) as outside:
            schedule_admitted_rebuild(
                catalog, (event,), root_revision=root, revisions=(root,)
            )
        self.assertEqual(
            outside.exception.code, "admission_dispatch.scheduled_not_retested"
        )
        # Missing or mismatched mappings are refused, never synthesized.
        for changed in (
            replace(inventory, components=(entry,)),
            replace(
                widened,
                components=(entry, replace(shared, coordinate="component://x/y")),
            ),
        ):
            with self.assertRaises(AdmittedSourceDispatchError) as refused:
                admitted_pin_catalog(
                    changed,
                    authority_identity=authority,
                    lock=lock,
                    project_identity=canonical_identity({"s5c": "project"}),
                )
            self.assertEqual(
                refused.exception.code, "admission_dispatch.catalog_mapping_invalid"
            )


class SharedDependencyContinuationTests(_PublicAdmissionContinuation):
    """Public multi-Component continuation with a shared dependency (diamond).

    The starter root and a second Component both require one shared core, so
    the locked graph has three participants and core is a dependency of two
    consumers. The public command admits every producer return once, schedules
    one Component pin per participant plus one full-participant composition,
    and continues with one accepted-source rebuild of every node.

    This graph has no repository source or SDK. It proves admission, scheduling
    and composition over three generation participants, not one shared SDK
    acquisition across several runtime SDK consumers.
    """

    admit_and_rebuild = AdmittedRebuildTests.admit_and_rebuild
    continued = AdmittedRebuildTests.continued

    def setUp(self) -> None:
        super().setUp()
        root = self.project / SAMPLE
        components = self.project / "litai/components"

        def requirement(requirement_id, capability):
            return {
                "requirement_id": requirement_id,
                "capability": capability,
                "version_range": ">=1,<2",
                "dependency_kind": "generation",
                "optional": False,
                "constraints": [],
            }

        def author(path, name, capability, requires):
            document, body = parse_authoring_markdown(
                (root / "component.md").read_bytes(), source="component.md"
            )
            document["display_name"] = name
            document["sample"] = False
            if capability is not None:
                interface = path / "interfaces" / f"{name}.md"
                interface.parent.mkdir(parents=True)
                interface.write_text(
                    f"# {name}\n\nThe {capability} capability greets a JSON name.\n"
                )
                document["provides"] = [
                    *document["provides"],
                    {
                        "name": capability,
                        "version": "1.0.0",
                        "interface": {"uri": f"interfaces/{name}.md", "pin": None},
                    },
                ]
            document["requires"] = requires
            (path / "component.md").write_bytes(
                render_authoring_markdown(document, body)
            )

        author(
            components / "greeting-core", "greeting-core", "example.greeting-core", []
        )
        author(
            components / "greeting-mid",
            "greeting-mid",
            "example.greeting-mid",
            [requirement("core", "example.greeting-core")],
        )
        document, body = parse_authoring_markdown(
            (root / "component.md").read_bytes(), source="component.md"
        )
        document["requires"] = [
            requirement("core", "example.greeting-core"),
            requirement("mid", "example.greeting-mid"),
        ]
        (root / "component.md").write_bytes(render_authoring_markdown(document, body))
        (root / "component.lock.json").unlink()
        status, envelope = self.invoke("lock", str(root))
        self.assertEqual(status, 0, envelope)
        nodes = json.loads((root / "component.lock.json").read_text())["nodes"]
        self.names = {node["revision"]["coordinate"]["name"] for node in nodes}
        self.assertEqual(
            self.names, {"hello-component", "greeting-mid", "greeting-core"}
        )
        # The reviewed root oracle is unchanged; its specification set grew.
        [root_node] = [
            node
            for node in nodes
            if node["revision"]["coordinate"]["name"] == "hello-component"
        ]
        identity = root_node["revision"]["specification_set_identity"]
        oracle_path = (
            self.project / "litai/verification/acceptance/hello-component.json"
        )
        oracle = json.loads(oracle_path.read_text())
        oracle["specification_set_identity"] = (
            f"{identity['algorithm']}:{identity['digest']}"
        )
        oracle_path.write_text(json.dumps(oracle, indent=2) + "\n")
        status, envelope = self.invoke(
            "project", "documentation-review", str(self.project), "--record"
        )
        self.assertEqual(status, 0, envelope)

    def test_shared_dependency_is_one_event_and_one_full_composition(self):
        result, seen = self.continued("shared")
        admissions = result["source_admissions"]
        dispatch = result["admission_dispatch"]
        rebuilt = result["admitted_rebuild"]
        self.assertTrue(rebuilt["passed"], rebuilt)
        # One generation and one admission per participant, by the producer,
        # under one lifecycle lock; the shared core is admitted once.
        self.assertEqual(len(seen.generated_nodes), 1)
        self.assertEqual(len(admissions), 3)
        self.assertEqual(seen.admission_calls, ["admit", "prepare"] * 3)
        self.assertEqual(
            sorted(seen.publications),
            sorted(item["membership_identity"] for item in admissions),
        )
        self.assertEqual(seen.locks, ["rebuild"])
        # One event per producer-returned member, joined to its own pin.
        self.assertEqual(
            sorted(event["admission_identity"] for event in dispatch["events"]),
            sorted(item["membership_identity"] for item in admissions),
        )
        components = [
            item for item in dispatch["scheduled"] if item["kind"] == "component"
        ]
        [composition] = [
            item for item in dispatch["scheduled"] if item["kind"] == "composition"
        ]
        self.assertEqual(
            {item["coordinate"] for item in components},
            {f"component://example/{name}" for name in self.names},
        )
        self.assertEqual(
            {item["pin_identity"] for item in components},
            {event["pin_identity"] for event in dispatch["events"]},
        )
        self.assertEqual(len(dispatch["scheduled"]), 4)
        for item in dispatch["scheduled"]:
            self.assertEqual(item["action"], "run")
            self.assertEqual(item["pipeline"], ["generated-tests", "acceptance"])
        self.assertTrue(composition["coordinate"].startswith("standard-rebuild:"))
        # The continuation restores, checks and rebuilds every node exactly once
        # from accepted source; nothing is regenerated.
        self.assertEqual(len(seen.restored), 3)
        self.assertEqual(len(seen.worker_checks), 3)
        self.assertEqual(seen.check_depths, [1, 1, 1])
        nodes = [
            item for layer in rebuilt["dag"]["layers"] for item in layer["components"]
        ]
        self.assertEqual(
            sorted(item["revision"] for item in nodes),
            sorted(item["component_revision"] for item in admissions),
        )
        self.assertEqual({item["source"] for item in nodes}, {"reused"})


if __name__ == "__main__":
    unittest.main()
