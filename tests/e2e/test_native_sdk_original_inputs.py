"""Original live SDK inputs are reused only under the same named tool bindings.

A real two-tool recipe (CMake configure and build, then a CTest check) is built
once through the real source-build service. `require_original_native_sdk_inputs`
must accept those exact inputs under the original tool resolution and refuse a
PATH whose tool names are permuted, even though the set of toolchain identities
is unchanged.
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.lifecycle.standard_local import LocalComponentToolBinding
from literate_ai.adapters.native_sdk_acquisition import (
    require_original_native_sdk_inputs,
)
from literate_ai.adapters.native_sdk_consumer import NativeSdkConsumerInputs
from literate_ai.application.generation_preparation import GenerationPreparationError
from literate_ai.contracts.repositories import RepositoryBuildCommand
from tests.support import (
    fixtures_test_native_sdk_source_build as native_sdk_source_build,
)

TOOLS = ("cmake", "ctest")


def _native_suffix(path: Path) -> str:
    """The executable suffix PATHEXT needs on Windows; POSIX names stay bare."""
    return path.suffix if os.name == "nt" else ""


def _two_tool_recipe(fixture) -> None:
    """Add a real CTest step, so the recipe binds two distinct named tools."""

    ctest = shutil.which("ctest")
    fixture.fixture.tools["ctest"] = LocalComponentToolBinding(
        str(Path(ctest).resolve(strict=True))
    )
    fixture.recipe = dataclasses.replace(
        fixture.recipe,
        tools=TOOLS,
        commands=(
            *fixture.recipe.commands,
            RepositoryBuildCommand("check", ("ctest", "--test-dir", "_build")),
        ),
    )
    fixture.write_recipe(fixture.recipe)


@unittest.skipUnless(
    all(shutil.which(name) for name in TOOLS) and shutil.which("git"),
    "the two-tool SDK recipe needs git, CMake and CTest",
)
class OriginalSdkInputToolBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = native_sdk_source_build.NativeSdkSourceBuildTests()
        self.addCleanup(fixture.doCleanups)
        fixture.configure_recipe_fixture = _two_tool_recipe
        fixture.setUp()
        service = fixture.service()
        service.build()
        self.snapshot = fixture.snapshot
        self.inputs = NativeSdkConsumerInputs(
            snapshot=self.snapshot, services=(service,)
        )
        self.paths = {
            name: Path(shutil.which(name)).resolve(strict=True) for name in TOOLS
        }
        self.identities = {
            name: LocalComponentToolBinding(str(path)).toolchain_identity
            for name, path in self.paths.items()
        }
        self.assertNotEqual(self.identities["cmake"], self.identities["ctest"])

    def tool_path(self, bindings: dict[str, Path]) -> str:
        """A private PATH directory binding each tool name to a copy of a tool.

        Copies keep the exact content identity without symbolic-link privilege.
        Each copy is named exactly as requested on POSIX, and with the source's
        native suffix (for example ``.exe``) on Windows, so ``shutil.which``
        resolves it through PATHEXT there.
        """
        directory = Path(tempfile.mkdtemp(prefix="sdk-tools-"))
        self.addCleanup(shutil.rmtree, directory)
        for name, original in bindings.items():
            shutil.copy2(original, directory / (name + _native_suffix(original)))
        return str(directory)

    def test_original_bindings_are_accepted(self):
        environment = {"PATH": self.tool_path(self.paths)}
        self.assertIs(
            require_original_native_sdk_inputs(
                self.inputs, self.snapshot, environment=environment
            ),
            self.inputs,
        )

    def test_suffixed_tool_sources_bind_under_their_requested_names(self):
        staged = Path(tempfile.mkdtemp(prefix="sdk-tool-sources-"))
        self.addCleanup(shutil.rmtree, staged)
        sources = {}
        for name, original in self.paths.items():
            # A byte-identical source whose file name is not the tool name,
            # for example cmake.real on POSIX.
            source = staged / f"{name}.real{_native_suffix(original)}"
            shutil.copy2(original, source)
            sources[name] = source
        path = self.tool_path(sources)
        for name in TOOLS:
            resolved = shutil.which(name, path=path)
            self.assertIsNotNone(resolved, name)
            self.assertEqual(
                LocalComponentToolBinding(
                    str(Path(resolved).resolve(strict=True))
                ).toolchain_identity,
                self.identities[name],
            )
        self.assertIs(
            require_original_native_sdk_inputs(
                self.inputs, self.snapshot, environment={"PATH": path}
            ),
            self.inputs,
        )

    def test_permuted_tool_names_with_the_same_identity_set_are_refused(self):
        permuted = {"cmake": self.paths["ctest"], "ctest": self.paths["cmake"]}
        path = self.tool_path(permuted)
        # The copies keep the same identity set, bound to swapped names.
        self.assertEqual(
            {
                name: LocalComponentToolBinding(
                    str(Path(shutil.which(name, path=path)).resolve(strict=True))
                ).toolchain_identity
                for name in TOOLS
            },
            {"cmake": self.identities["ctest"], "ctest": self.identities["cmake"]},
        )
        with self.assertRaises(GenerationPreparationError) as refused:
            require_original_native_sdk_inputs(
                self.inputs,
                self.snapshot,
                environment={"PATH": path},
            )
        self.assertEqual(refused.exception.code, "native_sdk.original_inputs_changed")


if __name__ == "__main__":
    unittest.main()
