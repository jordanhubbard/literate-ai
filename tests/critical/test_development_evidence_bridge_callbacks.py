"""Mutating callbacks against the REAL bridge: never publish, never SKIP.

Each callback point of the actual S4c producer and consumer mutates a real input
of the real bound unit (its roadmap data, the manifest, the layout) or of the
held configuration (trust policy, revocations, release policy). The S4a unit is
the real bound execution through the bridge; only the explicit test-only gates
open publication so a missed refusal would be visible. Host stdlib and native
image mutations cannot be made against the real runtime; they stay in the
isolated owner tests (test_development_evidence.py).
"""

from __future__ import annotations

import shutil
import sys
import time
import unittest
from contextlib import ExitStack
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters.evidence_storage import FileSystemEvidenceStore
from literate_ai.adapters.roadmap_unit_bridge import BridgedBoundUnitObservation
from literate_ai.application.pinned_test_dispatch import DispatchAction
from literate_ai.security.evidence import Ed25519EvidenceSigner, EvidenceRevocations
from tests.critical.test_development_evidence_bridge import BridgeTestCase
from tests.support.development_evidence_fixtures import (
    BOUND_QUEUE,
    development_policy,
    write_release_policy,
)

_REVISION = "b" * 40


@unittest.skipUnless(sys.platform == "linux", "the bound unit is a Linux form")
class RealMutatingCallbackTests(BridgeTestCase):
    def mutations(self):
        root = self.root
        manifest = root / "literate.project.json"
        queue = root / BOUND_QUEUE

        def contained_layout():
            (root / "litai").mkdir()
            (root / "litai" / "literate.project.json").write_bytes(
                manifest.read_bytes()
            )

        return {
            "data": lambda: queue.write_bytes(queue.read_bytes() + b"\n"),
            "manifest": lambda: manifest.write_bytes(manifest.read_bytes() + b" "),
            "layout": contained_layout,
            "trust-policy": lambda: self.inputs.write_policy(
                development_policy(
                    self.inputs.signer.public_key,
                    project_id=self.inputs.project_id,
                    workflow=self.consumer,
                    target=self.target,
                    maximum_run_age_seconds=999,
                )
            ),
            "revocations": lambda: self.inputs.write_revocations(
                EvidenceRevocations(int(time.time()) - 59, 10**10, (), (), ())
            ),
            "release-policy": lambda: write_release_policy(
                root, (self.inputs.signer.public_key,)
            ),
        }

    def once(self, mutate):
        done = []

        def fire():
            if not done:
                done.append(True)
                mutate()

        fire.fired = done
        return fire

    def snapshot(self):
        """Pristine copies of the project and configuration, restored per case."""
        saved = self.base / "pristine"
        shutil.copytree(self.inputs.project_root, saved / "project")
        shutil.copytree(self.inputs.config_root, saved / "config")
        return saved

    def restore(self, saved):
        """Restore IN PLACE: the project directory keeps its identity.

        Replacing the directory would change its directory binding and so the
        pin, which would hide the callback point behind an ordinary miss.
        """
        for name, target in (
            ("project", self.inputs.project_root),
            ("config", self.inputs.config_root),
        ):
            source = saved / name
            for path in sorted(target.rglob("*"), reverse=True):
                if not (source / path.relative_to(target)).exists():
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path)
                    else:
                        path.unlink()
            for path in sorted(source.rglob("*")):
                destination = target / path.relative_to(source)
                if path.is_dir():
                    destination.mkdir(exist_ok=True)
                elif (
                    not destination.exists()
                    or destination.read_bytes() != path.read_bytes()
                ):
                    destination.write_bytes(path.read_bytes())

    def producer_points(self, fire):
        real_sign = Ed25519EvidenceSigner.sign
        real_verify = owner.verify_retained_evidence_graph
        real_load = owner.load_development_evidence_configuration

        def sign(signer, *args, **kwargs):
            fire()
            return real_sign(signer, *args, **kwargs)

        def verify(*args, current_state, **kwargs):
            def state():
                fire()
                return current_state()

            return real_verify(*args, current_state=state, **kwargs)

        def load(**kwargs):
            held = real_load(**kwargs)
            fire()
            return held

        def revision(root, deadline):
            fire()
            return _REVISION

        return {
            "key-loader": ({"load_configuration": load}, ()),
            "signer": ({}, (mock.patch.object(Ed25519EvidenceSigner, "sign", sign),)),
            "verifier-state": (
                {},
                (mock.patch.object(owner, "verify_retained_evidence_graph", verify),),
            ),
            "git": ({"revision": revision}, ()),
        }

    def test_producer_callbacks_mutating_real_inputs_never_publish(self):
        saved = self.snapshot()
        for point in ("key-loader", "signer", "verifier-state", "git"):
            for name in self.mutations():
                with self.subTest(point=point, mutation=name):
                    self.restore(saved)
                    shutil.rmtree(self.inputs.state_root, ignore_errors=True)
                    fire = self.once(self.mutations()[name])
                    arguments, patches = self.producer_points(fire)[point]
                    with ExitStack() as stack:
                        for item in patches:
                            stack.enter_context(item)
                        production = self.produce(**arguments)
                    self.assertTrue(fire.fired, "mutation must happen in the callback")
                    if point == "git" and name in ("trust-policy", "revocations"):
                        # git runs before the configuration is first read: a
                        # different configuration, not a held change.
                        self.assertTrue(production.published, production.reason)
                        continue
                    self.assertFalse(production.published, (point, name))
                    self.assertEqual(self.index_files(), [])

    def test_consumer_callbacks_mutating_real_inputs_never_skip(self):
        published = self.produce()
        self.assertTrue(published.published, published.reason)
        saved = self.snapshot()
        control = self.decide()
        self.assertIs(control.action, DispatchAction.SKIP, control.reason)
        real_get = FileSystemEvidenceStore.get_bytes
        real_verify = owner.verify_retained_evidence_graph
        real_load = owner.load_development_evidence_configuration
        real_recheck = BridgedBoundUnitObservation.recheck_subject

        def points(fire):
            def get(store, reference):
                fire()
                return real_get(store, reference)

            def verify(*args, current_state, **kwargs):
                def state():
                    fire()
                    return current_state()

                return real_verify(*args, current_state=state, **kwargs)

            def load(**kwargs):
                held = real_load(**kwargs)
                fire()
                return held

            def recheck(observation, *, deadline):
                fire()
                return real_recheck(observation, deadline=deadline)

            return {
                "configuration": ({"load_configuration": load}, ()),
                "resolver": (
                    {},
                    (mock.patch.object(FileSystemEvidenceStore, "get_bytes", get),),
                ),
                "state-provider": (
                    {},
                    (
                        mock.patch.object(
                            owner, "verify_retained_evidence_graph", verify
                        ),
                    ),
                ),
                "probe": (
                    {},
                    (
                        mock.patch.object(
                            BridgedBoundUnitObservation, "recheck_subject", recheck
                        ),
                    ),
                ),
            }

        for point in ("configuration", "resolver", "state-provider", "probe"):
            for name in self.mutations():
                with self.subTest(point=point, mutation=name):
                    self.restore(saved)
                    fire = self.once(self.mutations()[name])
                    arguments, patches = points(fire)[point]
                    hinted = []
                    real_read = owner.read_index_entry

                    def read(*args, hinted=hinted, real_read=real_read):
                        hinted.append(True)
                        return real_read(*args)

                    patches = (
                        *patches,
                        mock.patch.object(owner, "read_index_entry", read),
                    )
                    with ExitStack() as stack:
                        for item in patches:
                            stack.enter_context(item)
                        decision = self.decide(**arguments)
                    self.assertTrue(fire.fired, "mutation must happen in the callback")
                    self.assertRuns(decision)
                    if point != "configuration":
                        # The restored inputs reached the evidence lookup: the
                        # refusal is the mutation's, not an ordinary miss.
                        self.assertTrue(hinted, (point, name))
        self.restore(saved)
        self.assertIs(self.decide().action, DispatchAction.SKIP)

    def test_a_pass_close_refusal_after_a_miss_is_run_not_a_raise(self):
        # Real S4c defect found by the bridge: after a lookup miss the session
        # pass closes when the decision returns; its close recheck refusal must
        # be a RUN, never an exception out of the decision.
        manifest = self.root / "literate.project.json"

        def load(**kwargs):
            manifest.write_bytes(manifest.read_bytes() + b" ")
            return None  # unconfigured: an ordinary miss

        decision = self.decide(load_configuration=load)
        self.assertRuns(decision)
        self.assertEqual(decision.reason, "project.manifest_stale")


if __name__ == "__main__":
    unittest.main()
