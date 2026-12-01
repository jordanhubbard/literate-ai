"""S1b bound successor consumers (PROJECT-LAYOUT-001 integration-10).

A resident file that consumes a moved framework coordinate (published 1.3.1:
``samples/hello-component/component.lock.json``) is recorded by the framework
owner in COMPOSED mode as a bound successor consumer row; the composer admits
the plan only when the content step of the SAME update retires exactly that
path/identity, and the mutating framework owner requires the composer's
ISSUED, OPEN retirement capability. A standalone selection keeps the typed
blocker.

CURRENT-source ``LEGACY_ROOT_FIXTURE`` / finite-creation fixture with the
modelled initialization origin; the content retirement is MODELLED by
``RetiringStep`` (the real content owner's S1 retirement is exercised by the
published-1.3.1 journey). NOT published 1.3.1, NOT native-platform.

Codex counter ``codex-int10-successor-consumer-bound-record-counter.json``: a
caller-constructed ``bound`` dict with no composer/content step applied the
framework plan and left the consumer in place. Now refused typed before any
write (``test_codex_counter_constructed_bound_is_refused``).
"""

from __future__ import annotations

import copy
import hashlib
import os
import subprocess
import unittest
from unittest import mock

from literate_ai.adapters import project_layout_successor_consumer as consumer
from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_framework_step import framework_step
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    commit,
    modeled_origin,
)

_DECISIONS = {"rewrite_reference": (_REFERENCE,)}
_CONSUMER = "resident-consumer.txt"
_MOVED = "docs/user/getting-started.md"
_BYTES = b"resident note naming docs/user/getting-started.md literally\n"
_IDENTITY = "sha256:" + hashlib.sha256(_BYTES).hexdigest()
_UNRETIRED = "project.layout.successor_consumer_unretired"


def _no_findings(*_args, **_kwargs):
    return ()


class RetiringStep(composer.OwnerStep):
    """Models the content owner retiring the consumer in the SAME update."""

    name = "content"
    successor = True

    def __init__(self, root, *, before=_IDENTITY, after=None, path=_CONSUMER):
        self.root = root
        self.row = {"path": path, "before": before, "after": after, "proof": "content"}
        self.calls = []

    def plan_after(self, root, decisions, planned):
        return composer.StepPlan(self.name, "sha256:" + "5" * 64, (dict(self.row),))

    def apply_bound(self, root, bound, decisions, plan, **_):
        target = root / self.row["path"]
        content = target.read_bytes()
        if "sha256:" + hashlib.sha256(content).hexdigest() != self.row["before"]:
            raise ProjectLayoutPlanError("closure_changed", "consumer bytes changed")
        self.saved = content
        target.unlink()
        self.calls.append("apply")
        return {}

    def applied(self, root, identity):
        return "apply" in self.calls

    def compensate(self, root, identity):
        if "apply" in self.calls and not (root / self.row["path"]).exists():
            (root / self.row["path"]).write_bytes(self.saved)
        self.calls.append("compensate")
        return {}

    def archive(self, root, identity):
        self.calls.append("archive")
        return {}


def _codes(plan):
    return {(row.get("code"), row.get("path")) for row in plan["blockers"]}


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class SuccessorConsumerComposerTests(LegacyFixture):
    def setUp(self):
        super().setUp()
        (self.root / _CONSUMER).write_bytes(_BYTES)
        commit(self.root)

    def planned(self, *tail):
        steps = (composer.MetadataStep(), framework_step(), *tail)
        self.steps = steps
        with modeled_origin():
            return composer._plan_update_layout(self.root, _DECISIONS, steps=steps)

    def consumer_effects(self, plan):
        framework = next(row for row in plan["steps"] if row["owner"] == "framework")
        return [
            effect
            for effect in framework["effects"]
            if effect.get("kind") == "successor-consumer"
        ]

    def test_without_a_retiring_successor_the_consumer_blocks_typed(self):
        plan, _issued = self.planned()
        self.assertEqual(
            self.consumer_effects(plan),
            [
                {
                    "kind": "successor-consumer",
                    "path": _CONSUMER,
                    "identity": _IDENTITY,
                    "proof": "P_fw",
                }
            ],
        )
        self.assertIn((_UNRETIRED, _CONSUMER), _codes(plan))
        self.assertNotIn(
            "project.layout.framework_owner_required",
            {code for code, _path in _codes(plan)},
        )
        self.assertFalse(plan["applicable"])

    def test_standalone_selection_keeps_the_required_owner_blocker(self):
        self.apply_metadata()
        commit(self.root)
        with modeled_origin():
            public, _selection = self.read_native()
        self.assertFalse(public["applicable"])
        self.assertNotIn("successor_consumers", public)
        self.assertIn(
            (_CONSUMER, "original-reference-consumer"),
            {(row["path"], row["owner"]) for row in public["required_owners"]},
        )

    def test_exact_content_retirement_admits_the_plan(self):
        plan, _issued = self.planned(RetiringStep(self.root))
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertNotIn((_UNRETIRED, _CONSUMER), _codes(plan))

    def test_other_bytes_rewrite_or_other_path_do_not_admit(self):
        for step in (
            RetiringStep(self.root, before="sha256:" + "6" * 64),
            RetiringStep(self.root, after=_IDENTITY),
            RetiringStep(self.root, path="other-consumer.txt"),
        ):
            with self.subTest(row=step.row):
                plan, _issued = self.planned(step)
                self.assertIn((_UNRETIRED, _CONSUMER), _codes(plan))
                self.assertFalse(plan["applicable"])

    def issue(self, operation, issued):
        return consumer.issue_consumer_retirement_authorization(
            operation, issued, issued.planned[1], issued.planned[2]
        )

    def check(self, candidate, framework, **override):
        arguments = {
            "root": self.root,
            "framework_plan_identity": framework.plan_identity,
            "consumers": {_CONSUMER: _IDENTITY},
            **override,
        }
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            consumer.require_consumer_retirement_authorization(candidate, **arguments)
        self.assertEqual(raised.exception.code, _UNRETIRED)

    def test_issuance_needs_a_live_apply_operation_and_custody_objects(self):
        import dataclasses

        _plan, issued = self.planned(RetiringStep(self.root))
        framework, content = issued.planned[1], issued.planned[2]
        # Read-only planned custody alone (no live apply operation) never issues.
        for operation in (None, object()):
            with self.assertRaises(ProjectLayoutPlanError):
                consumer.issue_consumer_retirement_authorization(
                    operation, issued, framework, content
                )
        with consumer.consumer_retirement_operation(self.root) as operation:
            token = self.issue(operation, issued)
            self.assertEqual(dict(token.consumers), {_CONSUMER: _IDENTITY})
            self.assertIs(
                consumer.require_consumer_retirement_authorization(
                    token,
                    root=self.root,
                    framework_plan_identity=framework.plan_identity,
                    consumers={_CONSUMER: _IDENTITY},
                ),
                token,
            )
            forged_plan = composer.IssuedUpdatePlan(
                issued.update_plan_identity,
                issued.selected,
                issued.planned,
                issued.closures,
                issued.local_edit_dispositions,
            )
            refused = [
                (operation, issued, framework, content, {"consumers": {}}),
                (operation, issued, dataclasses.replace(framework), content, {}),
                (operation, issued, framework, dataclasses.replace(content), {}),
                (operation, issued, content, framework, {}),
                (operation, forged_plan, framework, content, {}),
            ]
            for *args, claimed in refused:
                with self.assertRaises(ProjectLayoutPlanError):
                    consumer.issue_consumer_retirement_authorization(*args, **claimed)
        # The operation ended: no issuance and the token is stale.
        with self.assertRaises(ProjectLayoutPlanError):
            self.issue(operation, issued)
        self.check(token, framework)

    def test_issuer_refuses_a_content_plan_that_does_not_retire(self):
        _plan, issued = self.planned(RetiringStep(self.root, after=_IDENTITY))
        with consumer.consumer_retirement_operation(self.root) as operation:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.issue(operation, issued)
        self.assertEqual(raised.exception.code, _UNRETIRED)

    def test_constructed_copied_mutated_foreign_and_closed_tokens_are_refused(self):
        _plan, issued = self.planned(RetiringStep(self.root))
        framework = issued.planned[1]
        with consumer.consumer_retirement_operation(self.root) as operation:
            token = self.issue(operation, issued)
            self.check(None, framework)
            self.check(copy.copy(token), framework)
            self.check(
                consumer.ConsumerRetirementAuthorization(
                    operation,
                    token.root,
                    token.update_plan_identity,
                    token.framework_plan_identity,
                    token.content_plan_identity,
                    token.consumers,
                    token.identity,
                ),
                framework,
            )
            self.check(token, framework, framework_plan_identity="sha256:" + "7" * 64)
            self.check(token, framework, root=self.root.parent)
            self.check(token, framework, consumers={_CONSUMER: "sha256:" + "8" * 64})
            mutated = self.issue(operation, issued)
            object.__setattr__(
                mutated,
                "consumers",
                consumer.MappingProxyType({_CONSUMER: "sha256:" + "8" * 64}),
            )
            self.check(mutated, framework, consumers={_CONSUMER: "sha256:" + "8" * 64})
            consumer.close_consumer_retirement_authorization(token)
            self.check(token, framework)

    def test_nested_operation_and_setattr_mutations_are_refused(self):
        """Codex codex-int10-retirement-nested-operation-and-facts-counter.json."""
        _plan, issued = self.planned(RetiringStep(self.root))
        framework = issued.planned[1]
        arguments = {
            "root": self.root,
            "framework_plan_identity": framework.plan_identity,
            "consumers": {_CONSUMER: _IDENTITY},
        }
        with consumer.consumer_retirement_operation(self.root) as outer:
            token = self.issue(outer, issued)
            with consumer.consumer_retirement_operation(self.root):
                # The outer token while a distinct nested operation is current.
                self.check(token, framework)
                # A close from the nested operation never revokes it.
                with self.assertRaises(ProjectLayoutPlanError):
                    consumer.close_consumer_retirement_authorization(token)
            self.assertIs(
                consumer.require_consumer_retirement_authorization(token, **arguments),
                token,
            )
            for field in (
                "update_plan_identity",
                "content_plan_identity",
                "framework_plan_identity",
                "identity",
                "root",
            ):
                with self.subTest(field=field):
                    mutated = self.issue(outer, issued)
                    object.__setattr__(mutated, field, "sha256:" + "9" * 64)
                    self.check(
                        mutated,
                        framework,
                        **(
                            {"framework_plan_identity": "sha256:" + "9" * 64}
                            if field == "framework_plan_identity"
                            else {}
                        ),
                    )
            object.__setattr__(token, "consumers", dict(token.consumers))
            self.check(token, framework)

    def test_foreign_thread_and_forked_child_are_refused(self):
        import threading

        _plan, issued = self.planned(RetiringStep(self.root))
        framework = issued.planned[1]
        arguments = {
            "root": self.root,
            "framework_plan_identity": framework.plan_identity,
            "consumers": {_CONSUMER: _IDENTITY},
        }
        with consumer.consumer_retirement_operation(self.root) as operation:
            token = self.issue(operation, issued)
            seen = []

            def foreign():
                try:
                    consumer.require_consumer_retirement_authorization(
                        token, **arguments
                    )
                    seen.append("accepted")
                except ProjectLayoutPlanError as error:
                    seen.append(error.code)
                try:
                    self.issue(operation, issued)
                    seen.append("issued")
                except ProjectLayoutPlanError as error:
                    seen.append(error.code)

            thread = threading.Thread(target=foreign)
            thread.start()
            thread.join()
            self.assertEqual(seen, [_UNRETIRED, _UNRETIRED])
            read, write = os.pipe()
            child = os.fork()
            if child == 0:  # pragma: no cover - child process
                os.close(read)
                try:
                    consumer.require_consumer_retirement_authorization(
                        token, **arguments
                    )
                    outcome = b"accepted"
                except ProjectLayoutPlanError as error:
                    outcome = error.code.encode()
                except BaseException:
                    outcome = b"error"
                os.write(write, outcome)
                os._exit(0)
            os.close(write)
            with os.fdopen(read, "rb") as stream:
                outcome = stream.read()
            os.waitpid(child, 0)
            self.assertEqual(outcome, _UNRETIRED.encode())
            # Still the genuine positive in the owning thread.
            self.assertIs(
                consumer.require_consumer_retirement_authorization(token, **arguments),
                token,
            )

    def test_same_update_retirement_applies_and_closes_the_capability(self):
        retiring = RetiringStep(self.root)
        plan, _issued = self.planned(retiring)
        self.assertTrue(plan["applicable"], plan["blockers"])
        tokens = []
        issue = consumer.issue_consumer_retirement_authorization

        def recording(*args, **kwargs):
            tokens.append(issue(*args, **kwargs))
            return tokens[-1]

        with (
            modeled_origin(),
            mock.patch.object(
                consumer, "issue_consumer_retirement_authorization", recording
            ),
        ):
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps,
                audit=_no_findings,
            )
        self.assertEqual(result["status"], "applied", result)
        self.assertEqual(retiring.calls[0], "apply")
        self.assertFalse((self.root / _CONSUMER).exists())
        self.assertTrue((self.root / "litai" / _MOVED).is_file())
        self.assertEqual(len(tokens), 1)
        with self.assertRaises(ProjectLayoutPlanError):
            consumer.require_consumer_retirement_authorization(
                tokens[0],
                root=self.root,
                framework_plan_identity=tokens[0].framework_plan_identity,
                consumers={_CONSUMER: _IDENTITY},
            )


@unittest.skipUnless(os.name == "posix", "exclusive legacy migration custody")
class SuccessorConsumerTransactionTests(unittest.TestCase):
    """The mutating framework owner's boundary on the finite-creation fixture
    (the Codex counter's fixture): a composed-mode selection never applies on
    a constructed ``bound`` alone."""

    def fixture(self):
        from literate_ai.adapters import project_layout_framework_ingress as ingress
        from tests.critical.test_project_layout_framework_transaction import (
            FrameworkAuthorityTransactionTests,
        )

        helper = FrameworkAuthorityTransactionTests("run")
        self.addCleanup(helper.doCleanups)
        project, _public, selected = helper.fixture()
        ingress.close_observed_framework_selection(selected)
        content = b"python scripts/bootstrap_litai.py --help\n"
        (project.root / _CONSUMER).write_bytes(content)
        subprocess.run(
            ["git", "-C", str(project.root), "add", "."],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(project.root),
                "-c",
                "user.name=Layout Fixture",
                "-c",
                "user.email=layout@example.test",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "Resident consumer",
            ],
            check=True,
            capture_output=True,
        )
        standalone, plain = ingress.read_existing_framework_authority(project.root)
        ingress.close_observed_framework_selection(plain)
        self.assertFalse(standalone["applicable"])
        public, selected = ingress.read_existing_framework_authority(
            project.root, successor_consumers=True
        )
        self.addCleanup(ingress.close_observed_framework_selection, selected)
        self.assertTrue(public["applicable"], public["required_owners"])
        self.assertEqual(
            [row["path"] for row in public["successor_consumers"]], [_CONSUMER]
        )
        return project, public, selected, content

    def test_codex_counter_constructed_bound_is_refused(self):
        from literate_ai.adapters import project_layout_framework_transaction as tx
        from literate_ai.projects import ProjectConfigurationStore

        project, public, selected, content = self.fixture()
        bound = {
            "plan_identity": public["plan_identity"],
            "framework_node": public["framework_node"],
        }
        forged = consumer.ConsumerRetirementAuthorization(
            object(),
            str(project.root),
            "sha256:" + "1" * 64,
            public["plan_identity"],
            "sha256:" + "2" * 64,
            consumer.MappingProxyType(
                {_CONSUMER: "sha256:" + hashlib.sha256(content).hexdigest()}
            ),
            "sha256:" + "3" * 64,
        )
        for extra in ({}, {"consumer_retirement": forged}):
            with self.subTest(token=bool(extra)):
                with ProjectConfigurationStore.layout_lock(project.root):
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        tx.apply_framework_authority(
                            selected, public["plan_identity"], bound=bound, **extra
                        )
                self.assertEqual(raised.exception.code, _UNRETIRED)
                self.assertTrue((project.root / "scripts/bootstrap_litai.py").exists())
                self.assertFalse(
                    (project.root / "litai/scripts/bootstrap_litai.py").exists()
                )
                self.assertEqual((project.root / _CONSUMER).read_bytes(), content)


if __name__ == "__main__":
    unittest.main()
