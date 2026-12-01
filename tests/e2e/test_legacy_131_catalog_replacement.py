"""S1 published 1.3.1: ONE public ``litai update`` reorganizes the project,
with the reviewed catalog replacement written in the one content journal.

Projects are produced by the REAL pinned 1.3.1 wheel (``generated`` in a fresh
Git repository and ``generated-no-git``). The CURRENT framework runs
in-process from this checkout (its origin is the running framework's own
discovered origin; no model), then as an INSTALLED WHEEL (no framework Git)
from ``LITAI_TEST_FRAMEWORK_WHEEL`` (a wheel built from this exact revision;
its absence fails setup). Typed setup failure when the pinned cache is
absent (never a skip).

Asserted after the real apply: installed bytes, modes, advanced import
provenance and update bases, the honestly pinned parent; then an ordinary
post-migration ``litai update`` with a local edit (the edit and the reviewed
provenance survive; no rollback to the parent's older literal) and an
idempotent apply. The composed compensation restores the exact census.
NOT native-platform qualification.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_catalog_replacement as authority
from tests.support import legacy_131_projects as legacy

_KEY = ("skill", "agent/checkout-git-repository")
_SKILL = "skills/agent/checkout-git-repository/SKILL.md"
_NOTE = b"\nLocal operator note.\n"


def _sha(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


class _Journey:
    """Shared assertions over one project copy and one ``litai`` driver."""

    def litai(self, *arguments):  # pragma: no cover - overridden
        raise NotImplementedError

    def copy(self, name):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve() / "project"
        shutil.copytree(self.projects[name].root, root, symlinks=True)
        return root

    def plan(self, root):
        code, value = self.litai("update", str(root))
        layout = value["result"]["layout"]
        references = sorted(
            {
                row["path"]
                for row in layout["blockers"]
                if row.get("code") == "project.layout.reference_authority"
            }
        )
        arguments = ["update", str(root)]
        for path in references:
            arguments += ["--rewrite-reference", path]
        if references:
            code, value = self.litai(*arguments)
            layout = value["result"]["layout"]
        return arguments, layout

    def journey(self, name):
        root = self.copy(name)
        parent = (root / ".literate/repository-parent.json").read_bytes()
        lineage = (root / ".literate/repository-lineage.json").read_bytes()
        arguments, layout = self.plan(root)
        self.assertTrue(layout["applicable"], layout["blockers"])
        steps = {row["owner"]: row for row in layout["steps"]}
        bound = [
            e for e in steps["catalog"]["effects"] if e.get("kind") == authority.KIND
        ]
        written = [
            e
            for e in steps["content"]["effects"]
            if e.get("proof") == "catalog-replacement"
        ]
        self.assertTrue(bound)
        self.assertEqual(
            {(e["path"], e["before"], e["after"]) for e in bound},
            {(e["path"], e["before"], e["after"]) for e in written},
        )
        code, applied = self.litai(
            *arguments,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            layout["update_plan_identity"],
        )
        self.assertEqual(code, 0, applied)
        contained = root / "litai"
        pins = authority.REVIEWED[_KEY]
        for path, pin in pins.items():
            self.assertEqual(_sha((contained / path).read_bytes()), pin, path)
            self.assertEqual((contained / path).stat().st_mode & 0o777, 0o644)
            self.assertFalse(os.path.lexists(root / path))
        imports = json.loads((contained / ".literate/imports.json").read_bytes())
        (item,) = [
            row for row in imports["imports"] if (row["kind"], row["name"]) == _KEY
        ]
        self.assertEqual(
            {row["path"]: row["identity"] for row in item["files"]}, dict(pins)
        )
        self.assertEqual(item["source"]["project_id"], "literate-ai")
        self.assertEqual(
            item["source"]["ref"], next(iter({e["source"] for e in bound}))
        )
        bases = json.loads((contained / ".literate/update-bases.json").read_bytes())
        for path, pin in pins.items():
            self.assertEqual(bases["catalog"][path], pin)
            self.assertEqual(bases["sources"][path], item["source"]["ref"])
        self.assertEqual(
            (contained / ".literate/repository-parent.json").read_bytes(), parent
        )
        self.assertEqual(
            (contained / ".literate/repository-lineage.json").read_bytes(), lineage
        )
        # Ordinary post-migration update with a local edit, APPLIED, then a
        # repeat apply: no rollback, every reviewed file present, the edit and
        # the advanced provenance intact (no optional path).
        skill = contained / _SKILL
        edited = skill.read_bytes() + _NOTE
        skill.write_bytes(edited)
        for attempt in ("ordinary", "repeat"):
            code, post = self.litai("update", str(root))
            self.assertEqual(code, 0, post)
            identity = post["result"].get("plan_identity") or post["result"].get(
                "update_plan_identity"
            )
            self.assertRegex(identity or "", r"^sha256:[0-9a-f]{64}$", (attempt, post))
            code, applied = self.litai(
                "update",
                str(root),
                "--apply",
                "--acknowledge",
                "--expect-plan",
                identity,
            )
            self.assertEqual(code, 0, (attempt, applied))
            self.assertEqual(skill.read_bytes(), edited, attempt)
            for path, pin in pins.items():
                self.assertTrue((contained / path).is_file(), (attempt, path))
                if path != _SKILL:
                    self.assertEqual(
                        _sha((contained / path).read_bytes()), pin, (attempt, path)
                    )
            after = json.loads((contained / ".literate/imports.json").read_bytes())
            self.assertIn(item, after["imports"], attempt)
            bases = json.loads((contained / ".literate/update-bases.json").read_bytes())
            for path, pin in pins.items():
                self.assertEqual(bases["catalog"][path], pin, (attempt, path))
                self.assertEqual(
                    bases["sources"][path], item["source"]["ref"], (attempt, path)
                )
            self.assertEqual(
                (contained / ".literate/repository-parent.json").read_bytes(), parent
            )
        return item


@unittest.skipUnless(os.name == "posix", "published 1.3.1 POSIX fixtures")
class Legacy131CatalogReplacementTests(_Journey, unittest.TestCase):
    """CURRENT framework in-process (the running checkout's own origin)."""

    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="legacy131-s1a-")
        cls.addClassCleanup(temporary.cleanup)
        work = Path(temporary.name).resolve()
        cls.env = legacy.Legacy131Environment(work / "env")
        cls.projects = {
            "generated": cls.env.generated(work / "generated"),
            "generated-no-git": cls.env.generated_without_git(
                work / "generated-no-git"
            ),
        }

    def litai(self, *arguments):
        from tests.critical.test_update_layout_cli import invoke

        return invoke(*arguments)

    def test_generated_one_update_with_reviewed_replacement(self):
        self.journey("generated")

    def test_generated_no_git_one_update_with_reviewed_replacement(self):
        self.journey("generated-no-git")

    def test_same_repository_origin_migration_then_ordinary_updates(self):
        """Codex int11 counter (same URL): the replacement authority's current
        origin is the lineage's OWN repository URL at the running revision
        (the replacement authority's installed origin, modeled for that
        authority only), so URL-only lineage matching would
        treat the advanced record as inherited. The migration, an ordinary
        update apply with a local edit, and a repeat keep the reviewed bytes,
        the edit and the record."""
        from unittest.mock import patch

        from literate_ai.contracts import ProjectInitializationOrigin

        root = self.projects["generated"].root
        lineage = json.loads((root / ".literate/repository-lineage.json").read_text())
        url = lineage["nodes"][0]["repository_url"]

        def same():
            from literate_ai.adapters import project_layout_framework_resources as r

            running = r._read_current_origin()
            return ProjectInitializationOrigin(
                url,
                running.git_revision,
                running.distribution_name,
                running.distribution_version,
            )

        with patch.object(authority, "installed_origin", same):
            item = self.journey("generated")
        self.assertTrue(item["source"]["ref"].startswith(f"git:{url}@"))

    def test_failure_after_content_compensates_to_the_exact_census(self):
        from literate_ai.adapters import project_layout_update as composer
        from tests.critical.test_update_layout_compensation_census import (
            assert_compensated_exactly,
            secure_census,
        )

        root = self.copy("generated")
        arguments, layout = self.plan(root)
        self.assertTrue(layout["applicable"], layout["blockers"])
        decisions = {
            "rewrite_reference": tuple(arguments[3::2]),
        }
        before = secure_census(root)
        seen = {}

        def boom(owner):
            if owner == "content":
                seen["installed"] = _sha((root / "litai" / _SKILL).read_bytes())
                raise ValueError("injected after the replacement was written")

        result = composer.apply_update_layout(
            root,
            layout["update_plan_identity"],
            decisions,
            after_step=boom,
            content=layout["content_decisions"],
        )
        self.assertEqual(seen.get("installed"), authority.REVIEWED[_KEY][_SKILL])
        self.assertEqual(result["status"], "compensated", result)
        assert_compensated_exactly(self, root, before, result)


@unittest.skipUnless(os.name == "posix", "published 1.3.1 POSIX fixtures")
class InstalledWheelCatalogReplacementTests(_Journey, unittest.TestCase):
    """The CURRENT framework as an INSTALLED WHEEL: no framework Git; the
    reviewed bytes are the wheel's packaged resources, the origin is the
    wheel-embedded one. Altered installed resource/provenance refuse."""

    @classmethod
    def setUpClass(cls):
        wheel = os.environ.get("LITAI_TEST_FRAMEWORK_WHEEL")
        if not wheel or not Path(wheel).is_file():
            # Mandatory: a missing wheel fails setup clearly, never a skip.
            raise RuntimeError(
                "LITAI_TEST_FRAMEWORK_WHEEL (a wheel of this exact revision) "
                "is not provided"
            )
        temporary = tempfile.TemporaryDirectory(prefix="legacy131-wheel-")
        cls.addClassCleanup(temporary.cleanup)
        work = Path(temporary.name).resolve()
        cls.env = legacy.Legacy131Environment(work / "env")
        cls.projects = {
            "generated-no-git": cls.env.generated_without_git(
                work / "generated-no-git"
            ),
        }
        cls.venv = work / "venv-current"
        subprocess.run(
            ("python3", "-m", "venv", str(cls.venv)), check=True, capture_output=True
        )
        subprocess.run(
            (
                str(cls.venv / "bin/python"),
                "-m",
                "pip",
                "install",
                "--quiet",
                "--no-index",
                "--only-binary",
                ":all:",
                "--find-links",
                str(legacy.wheelhouse_directory(cls.env.cache)),
                wheel,
            ),
            check=True,
            capture_output=True,
            env={**cls.env.env},
        )
        site = next((cls.venv / "lib").glob("python3*/site-packages"))
        cls.resources = site / "literate_ai" / authority.RESOURCE
        cls.environment = {**cls.env.env, "PATH": f"{cls.venv}/bin:/usr/bin:/bin"}

    def litai(self, *arguments):
        completed = subprocess.run(
            (str(self.venv / "bin/litai"), "--json", *arguments),
            capture_output=True,
            text=True,
            env=self.environment,
            cwd=str(self.env.work),
        )
        return completed.returncode, json.loads(completed.stdout or completed.stderr)

    def test_installed_wheel_no_git_one_update_with_reviewed_replacement(self):
        top = subprocess.run(
            ("git", "-C", str(self.resources), "rev-parse", "--show-toplevel"),
            capture_output=True,
            env=self.environment,
        )
        self.assertNotEqual(top.returncode, 0, "the installed framework has Git")
        self.journey("generated-no-git")

    def altered(self, relative, change):
        target = self.resources / relative
        original = target.read_bytes()
        self.addCleanup(target.write_bytes, original)
        target.write_bytes(change(original))
        root = self.copy("generated-no-git")
        _arguments, layout = self.plan(root)
        self.assertFalse(layout["applicable"])
        reasons = [row.get("reason", "") for row in layout["blockers"]]
        self.assertTrue(
            any("catalog replacement authority refused" in r for r in reasons), reasons
        )
        self.assertFalse((root / "litai").exists())

    def test_altered_installed_resource_refuses(self):
        self.altered(_SKILL, lambda data: data + b"\naltered\n")

    def test_altered_installed_provenance_refuses(self):
        def change(data):
            record = json.loads(data)
            record["project_id"] = "other-framework"
            return json.dumps(record).encode()

        self.altered(authority.PROVENANCE, change)


if __name__ == "__main__":
    unittest.main()
