"""OpenCode version selection must preserve the model-egress boundary."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import SimpleNamespace
from unittest import mock

from literate_ai.adapters.models import coding_cli as cli
from literate_ai.diagnostics import operation_log, verbose_diagnostics
from tests.support.fixtures_test_coding_cli_generation import (
    configure_python_cli_alias,
    flavor,
    recipe,
    write_generated_test_suite,
)


def result(stdout: bytes = b"", *, status: int = 0):
    return SimpleNamespace(returncode=status, stdout=stdout, stderr=b"")


def help_output(interface: str) -> bytes:
    # Preserve the actual option/alias layout of the two released help formats.
    common = b"  --agent string\n  --format choice\n"
    if interface == "v1":
        return common + b"  --pure boolean\n  --dir string\n  --title string\n"
    return common + (
        b"  --model, -m string\n  --standalone\n"
        b"  --print-logs\n  --log-level <all|trace|debug|info|warn|error>\n"
    )


def config_output(environment):
    """A double of ``opencode debug config --standalone`` (2.4.1 shape).

    As observed natively: a directory's documents precede its directory entry,
    then the inline document. The owned provider document is migrated like the
    native loader: ``{file:}`` is substituted with the trimmed content, V1
    ``provider`` becomes ``providers`` with ``name``/``package``/``models`` and
    ``options`` (including ``apiKey``) under ``settings``. Like the native
    ``redactConfig``, every string under a secret-looking key (even an empty
    one) is printed as exactly ``***``.
    """
    native = json.loads(environment["OPENCODE_CONFIG_CONTENT"])
    native.pop("mcp")
    entries = []
    owned = Path(environment["OPENCODE_CONFIG_DIR"]) / "opencode.json"
    if owned.exists():
        text = owned.read_text()
        for reference in re.findall(r"\{file:([^}]+)\}", text):
            content = json.dumps(Path(reference).read_text().strip())[1:-1]
            text = text.replace("{file:" + reference + "}", content)
        document = json.loads(text)
        info = {}
        if "enabled_providers" in document:
            info["policies"] = [
                {"action": "provider.use", "resource": "*", "effect": "deny"},
                *(
                    {"action": "provider.use", "resource": name, "effect": "allow"}
                    for name in document["enabled_providers"]
                ),
            ]
        providers = {}
        for name, value in document["provider"].items():
            migrated = {"name": name, "settings": {"litellmProxy": False}}
            if "npm" in value:
                migrated["package"] = value["npm"]
            if "models" in value:
                migrated["models"] = value["models"]
            migrated["settings"].update(value.get("options", {}))
            providers[name] = migrated
        info["providers"] = providers
        entries.append({"type": "document", "path": str(owned), "info": info})
    entries.append({"type": "directory", "path": environment["OPENCODE_CONFIG_DIR"]})
    entries.append({"type": "document", "info": native})
    return json.dumps(redact_config(entries)).encode()


_SECRET_NAME = re.compile(
    r"(?:api.?key|secret|password|token$|authorization$|cookie$|credential|private.?key)",
    re.IGNORECASE,
)


def redact_config(value):
    """The native 2.4.1 debug-output redaction (secret names only)."""
    if isinstance(value, list):
        return [redact_config(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: "***"
        if isinstance(item, str) and _SECRET_NAME.search(key)
        else redact_config(item)
        for key, item in value.items()
    }


class OpenCodeCliTests(unittest.TestCase):
    def test_v1_projects_only_selected_api_data_and_preserves_operator_state(self):
        """Ambient integrations must never execute or reach a model request.

        The external CLI double is a real subprocess; selection, private state,
        config projection, process execution, diagnostics and cleanup are real.
        Native CLI discovery and tool enforcement have separate native coverage.
        """
        for mode in (
            "file",
            "saved",
            "environment",
            "refresh",
            "wellknown",
            "duplicate",
            "oversize",
            "missing-model",
            "sdk",
            "model-sdk",
            "literal-key",
            "bundled-sdk",
        ):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                home = root / "home"
                config = home / ".config/opencode"
                data = home / ".local/share/opencode"
                config.mkdir(parents=True)
                data.mkdir(parents=True)
                secret = "{file:do-not-read}" if mode == "literal-key" else "tiny"
                (config / "credential").write_text(secret + "\n", encoding="utf-8")
                provider = {"options": {}}
                provider["models"] = {"foreign": {"provider": {"npm": "NEVER_IMPORT"}}}
                source = {
                    "model": "openai/example",
                    "provider": {"openai": provider},
                    "instructions": ["AMBIENT_INSTRUCTION"],
                    "mcp": {"ambient": {"command": ["NEVER_EXECUTE"]}},
                    "plugin": ["NEVER_IMPORT"],
                }
                auth = {"foreign": {"type": "wellknown", "key": "NEVER_IMPORT"}}
                environment = {
                    **{
                        k: v
                        for k, v in os.environ.items()
                        if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR"}
                    },
                    "CODING_CLI": "opencode",
                    "HOME": str(home),
                    "USERPROFILE": str(home),
                }
                if mode in {"file", "literal-key"}:
                    provider["options"]["apiKey"] = (
                        "{file:{env:HOME}/.config/opencode/credential}"
                    )
                elif mode == "saved":
                    auth["openai"] = {"type": "api", "key": "tiny"}
                else:
                    environment["OPENAI_API_KEY"] = "tiny"
                if mode in {"refresh", "wellknown"}:
                    auth["openai"] = {
                        "type": "oauth" if mode == "refresh" else "wellknown",
                        "key": "NEVER_IMPORT",
                    }
                if mode == "missing-model":
                    source.pop("model")
                if mode == "sdk":
                    provider["npm"] = "UNREVIEWED_SDK"
                if mode == "model-sdk":
                    provider["models"]["example"] = {
                        "provider": {"npm": "file:///UNREVIEWED_SDK"}
                    }
                if mode == "bundled-sdk":
                    provider["npm"] = "@ai-sdk/openai"
                    provider["models"]["example"] = {
                        "provider": {"npm": "@ai-sdk/openai"}
                    }
                document = "// JSONC comment\r" + json.dumps(source)[:-1] + ",}"
                if mode == "duplicate":
                    document = '{"model":"openai/a","model":"openai/b"}'
                elif mode == "oversize":
                    document = " " * (1024 * 1024 + 1)
                (config / "opencode.jsonc").write_text(document, encoding="utf-8")
                (data / "auth.json").write_text(json.dumps(auth), encoding="utf-8")
                (data / "opencode.db").write_bytes(b"ORIGINAL_ACCOUNT_DB")
                originals = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
                captures = root / "calls.jsonl"
                double = root / "external_cli.py"
                double.write_text(
                    "import json, os, sys\nfrom pathlib import Path\n"
                    f"capture = Path({str(captures)!r})\n"
                    "args = sys.argv[1:]\n"
                    "cfg = json.loads(os.environ['OPENCODE_CONFIG_CONTENT'])\n"
                    "owned = Path(os.environ['OPENCODE_CONFIG_DIR'])\n"
                    "projected = owned / 'opencode.json'\n"
                    "entry = {'args':args, 'config':cfg, 'owned':str(owned), "
                    "'provider':json.loads(projected.read_text()) "
                    "if projected.exists() else {}, "
                    "'raw_provider':projected.read_text() "
                    "if projected.exists() else '', "
                    "'auth':json.loads(os.environ.get('OPENCODE_AUTH_CONTENT', '{}')), "
                    "'bindings':[k for k in os.environ "
                    "if k.startswith('LITAI_REDACTION_SECRET_')]}\n"
                    "with capture.open('a', encoding='utf-8') as f: "
                    "f.write(json.dumps(entry)+'\\n')\n"
                    "if args == ['run', '--help']:\n"
                    f" print({help_output('v1').decode()!r})\n"
                    "elif args == ['--pure', 'debug', 'config']:\n"
                    " print(json.dumps(cfg))\n"
                    f"else:\n print({'CONTROLLED_FAILURE ' + secret!r}, "
                    "file=sys.stderr)\n"
                    " sys.exit(1)\n",
                    encoding="utf-8",
                )
                actual_run = cli._run_bounded
                configure_python_cli_alias(root, "opencode", environment)

                def external(
                    command, *, actual_run=actual_run, double=double, **kwargs
                ):
                    self.assertEqual(command[0], "opencode")
                    self.assertEqual(
                        kwargs["selection"].executable,
                        str(Path(sys.executable).resolve()),
                    )
                    return actual_run([command[0], str(double), *command[1:]], **kwargs)

                diagnostics = io.StringIO()
                log = root / "operation.jsonl"
                with (
                    mock.patch.object(cli.shutil, "which", return_value=sys.executable),
                    mock.patch.object(cli, "_run_bounded", side_effect=external),
                    mock.patch.object(
                        cli,
                        "opencode_managed_configuration_roots",
                        return_value=(root / "absent", None),
                    ),
                    verbose_diagnostics(True, stream=diagnostics),
                    operation_log(log),
                ):
                    with self.assertRaises(cli.CodingCliError) as raised:
                        cli.CodingCliTaskRunner(environment=environment).run_json_task(
                            "FRAMEWORK_TASK"
                        )
                calls = [json.loads(line) for line in captures.read_text().splitlines()]
                accepted = mode in {
                    "file",
                    "saved",
                    "environment",
                    "literal-key",
                    "bundled-sdk",
                }
                self.assertEqual(len(calls), 3 if accepted else 1)
                self.assertEqual(
                    raised.exception.code,
                    "coding_cli.task_failed"
                    if accepted
                    else "coding_cli.model_required"
                    if mode == "missing-model"
                    else "coding_cli.configuration_unsupported",
                )
                self.assertNotIn(secret, str(raised.exception))
                self.assertNotIn(secret, diagnostics.getvalue())
                self.assertNotIn(secret, log.read_text())
                for call in calls:
                    self.assertFalse(call["bindings"])
                    self.assertFalse(Path(call["owned"]).exists())
                    self.assertNotIn("AMBIENT_INSTRUCTION", json.dumps(call))
                    self.assertNotIn("NEVER_IMPORT", json.dumps(call))
                    self.assertNotIn("NEVER_EXECUTE", json.dumps(call))
                if accepted:
                    self.assertEqual(calls[-1]["config"]["model"], "openai/example")
                    self.assertEqual(
                        calls[-1]["args"][calls[-1]["args"].index("--title") + 1],
                        "literate-ai",
                    )
                    if mode == "file":
                        self.assertEqual(
                            calls[-1]["provider"]["provider"]["openai"]["options"][
                                "apiKey"
                            ],
                            "tiny",
                        )
                    elif mode == "literal-key":
                        self.assertEqual(
                            calls[-1]["provider"]["provider"]["openai"]["options"][
                                "apiKey"
                            ],
                            secret,
                        )
                        self.assertNotIn("{file:", calls[-1]["raw_provider"])
                    elif mode == "saved":
                        self.assertEqual(
                            calls[-1]["auth"],
                            {"openai": {"type": "api", "key": "tiny"}},
                        )
                self.assertEqual(
                    originals,
                    {p: p.read_bytes() for p in home.rglob("*") if p.is_file()},
                )

    def test_generation_and_json_tasks_use_the_selected_interface(self):
        for interface in ("v1", "v2"):
            for task in (False, True):
                with (
                    self.subTest(interface=interface, json_task=task),
                    tempfile.TemporaryDirectory() as raw,
                ):
                    root = Path(raw)
                    calls = []
                    value = replace(
                        recipe(flavor("cpp")), models=(("opencode", "openai/example"),)
                    )

                    def execute(
                        command,
                        *,
                        calls=calls,
                        interface=interface,
                        root=root,
                        task=task,
                        value=value,
                        **kwargs,
                    ):
                        env = kwargs["environment"]
                        workspace = Path(kwargs["cwd"])
                        calls.append((command, dict(env), workspace))
                        owned = Path(env["OPENCODE_CONFIG_DIR"])
                        for key in (
                            "XDG_CONFIG_HOME",
                            "XDG_DATA_HOME",
                            "XDG_STATE_HOME",
                            "XDG_CACHE_HOME",
                            "OPENCODE_DB",
                            "TMPDIR",
                            "TMP",
                            "TEMP",
                        ):
                            self.assertTrue(Path(env[key]).is_relative_to(owned), key)
                        if command[1:] == ["run", "--help"]:
                            self.assertNotIn("OPENAI_API_KEY", env)
                            self.assertNotIn("UNRELATED_SECRET", env)
                            return result(help_output(interface))
                        if command[1:] == ["--pure", "debug", "config"]:
                            self.assertNotIn("OPENAI_API_KEY", env)
                            self.assertNotIn("OPENCODE_AUTH_CONTENT", env)
                            self.assertFalse(kwargs["trace_output"])
                            return result(env["OPENCODE_CONFIG_CONTENT"].encode())
                        if interface == "v2":
                            owned = Path(env["OPENCODE_CONFIG_DIR"])
                            for key in (
                                "XDG_CONFIG_HOME",
                                "XDG_DATA_HOME",
                                "XDG_STATE_HOME",
                                "XDG_CACHE_HOME",
                                "OPENCODE_DB",
                                "TMPDIR",
                                "TMP",
                                "TEMP",
                            ):
                                self.assertTrue(
                                    Path(env[key]).is_relative_to(owned), key
                                )
                        if command[1:3] == ["debug", "config"]:
                            self.assertNotIn("OPENAI_API_KEY", env)
                            return result(config_output(env))
                        self.assertEqual(env["OPENAI_API_KEY"], "test-key")
                        self.assertNotIn("OPENCODE_SERVER", env)
                        self.assertNotIn("UNRELATED_SECRET", env)
                        self.assertNotEqual(workspace, root / "candidate")
                        if task:
                            (workspace / ".literate-ai-task-response.json").write_text(
                                '{"ok":true}'
                            )
                        else:
                            (workspace / "source").mkdir()
                            (workspace / "source/main.cpp").write_text(
                                "int main() { return 0; }\n"
                            )
                            write_generated_test_suite(workspace, value)
                        return result()

                    with (
                        mock.patch.object(
                            cli.shutil, "which", return_value=sys.executable
                        ),
                        mock.patch.object(cli, "_run_bounded", side_effect=execute),
                        mock.patch.object(
                            cli,
                            "opencode_managed_configuration_roots",
                            return_value=(root / "absent", None),
                        ),
                    ):
                        environment = {
                            "CODING_CLI": "opencode",
                            "PATH": "/tools",
                            "OPENAI_API_KEY": "test-key",
                            "UNRELATED_SECRET": "private",
                            "OPENCODE_SERVER": "http://ambient.invalid",
                            "OPENCODE_TEST_HOME": "/ambient/home",
                            "OPENCODE_DB": "/ambient/credentials.db",
                            "XDG_DATA_HOME": "/ambient/data",
                            "XDG_STATE_HOME": "/ambient/state",
                            "XDG_CACHE_HOME": "/ambient/cache",
                        }
                        if task:
                            actual = cli.CodingCliTaskRunner(
                                environment=environment
                            ).run_json_task("Return JSON", model="openai/example")
                            self.assertEqual(actual.response, {"ok": True})
                        else:
                            actual = cli.CodingCliSourceGenerator(
                                environment=environment
                            ).generate(value, output_root=root / "candidate")
                            self.assertIn("source/main.cpp", actual.files)
                    command, env, workspace = calls[-1]
                    if task:
                        self.assertEqual(command[-3:-1], ["--model", "openai/example"])
                    if interface == "v1":
                        self.assertEqual(command[1:3], ["--pure", "run"])
                        self.assertEqual(
                            command[command.index("--dir") + 1], str(workspace)
                        )
                        self.assertNotIn("--standalone", command)
                        self.assertEqual(
                            json.loads(env["OPENCODE_CONFIG_CONTENT"])["permission"][
                                "*"
                            ],
                            "deny",
                        )
                        self.assertEqual(len(calls), 3)
                    else:
                        self.assertEqual(command[1:3], ["run", "--standalone"])
                        self.assertNotIn("--pure", command)
                        self.assertNotIn("--dir", command)
                        self.assertEqual(
                            command[command.index("--log-level") + 1], "error"
                        )
                        self.assertEqual(
                            env["OPENCODE_TEST_HOME"], env["OPENCODE_CONFIG_DIR"]
                        )
                        native = json.loads(env["OPENCODE_CONFIG_CONTENT"])
                        self.assertEqual(
                            native["permissions"][0],
                            {"action": "*", "resource": "*", "effect": "deny"},
                        )
                        self.assertIn(
                            {
                                "action": "external_directory",
                                "resource": "*",
                                "effect": "deny",
                            },
                            native["permissions"],
                        )
                        self.assertEqual(
                            {p["action"] for p in native["policies"]},
                            {"plugin.use", "skill.use", "mcp.use"},
                        )
                        self.assertEqual(len(calls), 3)
                    self.assertFalse(Path(env["OPENCODE_CONFIG_DIR"]).exists())

    def test_missing_or_failed_help_never_reaches_a_prompt(self):
        for output, status in (
            (b"--pure --dir --agent --format", 0),
            (b"  --agent\n  --format\n", 0),
            (help_output("v2"), 1),
        ):
            with (
                self.subTest(output=output, status=status),
            ):
                with (
                    mock.patch.object(cli.shutil, "which", return_value=sys.executable),
                    mock.patch.object(
                        cli, "_run_bounded", return_value=result(output, status=status)
                    ) as run,
                ):
                    runner = cli.CodingCliTaskRunner(
                        environment={"CODING_CLI": "opencode"}
                    )
                    with self.assertRaises(cli.CodingCliError) as raised:
                        runner.run_json_task("Do not send this prompt")
                    self.assertEqual(raised.exception.code, "coding_cli.incompatible")
                    self.assertEqual(run.call_count, 1)

    def test_v2_refuses_ambient_or_malformed_configuration_before_prompt(self):
        for change in ("ambient", "permission", "invalid", "status"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)

                def execute(command, *, change=change, **kwargs):
                    if command[1:] == ["run", "--help"]:
                        return result(help_output("v2"))
                    self.assertEqual(command[1:3], ["debug", "config"])
                    entries = json.loads(config_output(kwargs["environment"]))
                    if change == "ambient":
                        entries.insert(
                            0,
                            {
                                "type": "document",
                                "path": "/ambient/opencode.json",
                                "info": {},
                            },
                        )
                    elif change == "permission":
                        entries[-1]["info"]["permissions"][0]["effect"] = "allow"
                    return result(
                        b"secret not JSON"
                        if change == "invalid"
                        else json.dumps(entries).encode(),
                        status=1 if change == "status" else 0,
                    )

                with (
                    mock.patch.object(cli.shutil, "which", return_value=sys.executable),
                    mock.patch.object(cli, "_run_bounded", side_effect=execute) as run,
                    mock.patch.object(
                        cli,
                        "opencode_managed_configuration_roots",
                        return_value=(root / "absent", None),
                    ),
                ):
                    with self.assertRaises(cli.CodingCliError) as raised:
                        cli.CodingCliTaskRunner(
                            environment={
                                "CODING_CLI": "opencode",
                                "OPENAI_API_KEY": "test-key",
                            }
                        ).run_json_task("Do not send", model="openai/example")
                    self.assertEqual(raised.exception.code, "coding_cli.incompatible")
                    self.assertNotIn("secret", str(raised.exception))
                    self.assertEqual(run.call_count, 2)

    def test_v2_binds_only_the_selected_api_provider_through_a_private_key_file(self):
        """D81: V2 receives exactly the selected provider; the key stays in a file."""
        secret = "nv-secret-0123456789abcdef"
        for change in (
            "none",
            "extra-provider",
            "not-redacted",
            "wrong-key-file",
            "keys-junction",
            # NT deliberately skips the POSIX mode check (private-root ACLs).
            *(("key-mode",) if os.name != "nt" else ()),
            "other-reference",
            "extra-model",
            "directory-first",
            "missing-allow",
            "wrong-allow",
            "no-closure",
        ):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                operator = root / "operator"
                (operator / "opencode").mkdir(parents=True)
                (operator / "key.txt").write_text(secret + "\n")
                (operator / "opencode" / "opencode.json").write_text(
                    json.dumps(
                        {
                            "provider": {
                                "example-inference": {
                                    "npm": "@ai-sdk/openai-compatible",
                                    "options": {
                                        "baseURL": "https://inference.invalid/v1",
                                        "apiKey": "{file:"
                                        + str(operator / "key.txt")
                                        + "}",
                                    },
                                    "models": {"chosen": {}, "other": {}},
                                },
                                "unrelated": {"options": {"apiKey": "x"}},
                            }
                        }
                    )
                )
                seen = {}

                def execute(command, *, change=change, seen=seen, **kwargs):
                    env = kwargs["environment"]
                    if command[1:] == ["run", "--help"]:
                        return result(help_output("v2"))
                    if command[1:3] == ["debug", "config"]:
                        entries = json.loads(config_output(env))
                        providers = entries[0]["info"]["providers"]
                        if change == "extra-provider":
                            providers["openai"] = {}
                        elif change == "not-redacted":
                            # Only the exact native redaction marker is accepted.
                            providers["example-inference"]["settings"]["apiKey"] = (
                                "nv-wrong-0123456789abcdef"
                            )
                        owned = Path(env["OPENCODE_CONFIG_DIR"])
                        key = owned / "keys" / "selected.key"
                        if change == "wrong-key-file":
                            key.write_text("nv-wrong-0123456789abcdef")
                        elif change == "keys-junction":
                            # The same key file, reached through a linked keys
                            # directory (an unprivileged junction on NT).
                            moved = owned / "elsewhere-keys"
                            key.parent.rename(moved)
                            if os.name == "nt":
                                from tests.support.fixtures_test_component_resolution_audit_store import (  # noqa: E501
                                    create_windows_junction,
                                )

                                create_windows_junction(key.parent, moved)
                            else:
                                key.parent.symlink_to(moved, target_is_directory=True)
                        elif change == "key-mode":
                            key.chmod(0o644)
                        elif change == "other-reference":
                            other = owned / "other.key"
                            other.write_text(secret)
                            other.chmod(0o600)
                            document = owned / "opencode.json"
                            document.write_text(
                                document.read_text().replace(str(key), str(other))
                            )
                        elif change == "extra-model":
                            providers["example-inference"]["models"]["other"] = {}
                        elif change == "directory-first":
                            entries[:2] = entries[1::-1]
                        elif change == "missing-allow":
                            entries[0]["info"]["policies"].pop()
                        elif change == "wrong-allow":
                            entries[0]["info"]["policies"][1]["resource"] = "*"
                        elif change == "no-closure":
                            del entries[0]["info"]["policies"]
                        return result(json.dumps(entries).encode())
                    owned = Path(env["OPENCODE_CONFIG_DIR"])
                    document = owned / "opencode.json"
                    key = owned / "keys" / "selected.key"
                    seen.update(
                        command=list(command),
                        environment=dict(env),
                        document=json.loads(document.read_text()),
                        key=key.read_text(),
                        modes=(
                            document.stat().st_mode & 0o777,
                            key.stat().st_mode & 0o777,
                        ),
                        key_path=str(key),
                    )
                    (
                        Path(kwargs["cwd"]) / ".literate-ai-task-response.json"
                    ).write_text('{"ok":true}')
                    return result()

                with (
                    mock.patch.object(cli.shutil, "which", return_value=sys.executable),
                    mock.patch.object(cli, "_run_bounded", side_effect=execute),
                    mock.patch.object(
                        cli,
                        "opencode_managed_configuration_roots",
                        return_value=(root / "absent", None),
                    ),
                ):
                    runner = cli.CodingCliTaskRunner(
                        environment={
                            "CODING_CLI": "opencode",
                            "XDG_CONFIG_HOME": str(operator),
                        }
                    )
                    if change != "none":
                        with self.assertRaises(cli.CodingCliError) as raised:
                            runner.run_json_task(
                                "Do not send", model="example-inference/chosen"
                            )
                        self.assertEqual(
                            raised.exception.code, "coding_cli.incompatible"
                        )
                        self.assertNotIn(secret, str(raised.exception))
                        self.assertEqual(seen, {})
                        continue
                    actual = runner.run_json_task(
                        "Send", model="example-inference/chosen"
                    )
                self.assertEqual(actual.response, {"ok": True})
                if os.name != "nt":  # NT relies on the private root's ACL
                    self.assertEqual(seen["modes"], (0o600, 0o600))
                self.assertEqual(seen["key"], secret)
                self.assertEqual(
                    seen["document"],
                    {
                        "enabled_providers": ["example-inference"],
                        "provider": {
                            "example-inference": {
                                "npm": "@ai-sdk/openai-compatible",
                                "options": {
                                    "baseURL": "https://inference.invalid/v1",
                                    "apiKey": "{file:" + seen["key_path"] + "}",
                                },
                                "models": {"chosen": {}},
                            }
                        },
                    },
                )
                self.assertEqual(
                    seen["command"][-3:-1], ["--model", "example-inference/chosen"]
                )
                self.assertNotIn(secret, " ".join(seen["command"]))
                self.assertFalse(any(secret in v for v in seen["environment"].values()))
                self.assertEqual(
                    seen["environment"]["OPENCODE_CONFIG_CONTENT"],
                    cli._OPENCODE_V2_CONFIG_CONTENT,
                )

    def test_v2_binds_each_supported_api_key_route_and_refuses_refresh(self):
        """D81: configured, provider-keyed saved and declared-env API keys bind
        through the same private file; a refreshing login is a typed refusal."""
        secret = "nv-secret-0123456789abcdef"
        for route in ("configured", "saved", "environment", "refresh", "unicode"):
            with self.subTest(route=route), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                operator = root / "operator"
                (operator / "config" / "opencode").mkdir(parents=True)
                (operator / "data" / "opencode").mkdir(parents=True)
                provider = {
                    "npm": "@ai-sdk/openai-compatible",
                    "options": {"baseURL": "https://inference.invalid/v1"},
                    "models": {"chosen": {}},
                }
                environment = {
                    "CODING_CLI": "opencode",
                    "XDG_CONFIG_HOME": str(operator / "config"),
                    "XDG_DATA_HOME": str(operator / "data"),
                }
                if route in {"configured", "unicode"}:
                    provider["options"]["apiKey"] = secret
                elif route == "environment":
                    provider["env"] = ["OPENAI_API_KEY"]
                    environment["OPENAI_API_KEY"] = secret
                else:
                    login = (
                        {"type": "api", "key": secret}
                        if route == "saved"
                        else {"type": "oauth", "refresh": secret, "access": "a"}
                    )
                    (operator / "data" / "opencode" / "auth.json").write_text(
                        json.dumps({"example-inference": login})
                    )
                (operator / "config" / "opencode" / "opencode.json").write_text(
                    json.dumps({"provider": {"example-inference": provider}})
                )
                seen = {}

                def execute(command, *, seen=seen, **kwargs):
                    env = kwargs["environment"]
                    if command[1:] == ["run", "--help"]:
                        return result(help_output("v2"))
                    if command[1:3] == ["debug", "config"]:
                        return result(config_output(env))
                    owned = Path(env["OPENCODE_CONFIG_DIR"])
                    seen.update(
                        key_dir=str(owned),
                        command=" ".join(command),
                        document=(owned / "opencode.json").read_text(),
                        key=(owned / "keys" / "selected.key").read_text(),
                    )
                    (
                        Path(kwargs["cwd"]) / ".literate-ai-task-response.json"
                    ).write_text('{"ok":true}')
                    return result()

                scratch = root / "用户"
                scratch.mkdir()
                with (
                    mock.patch.object(
                        tempfile,
                        "tempdir",
                        str(scratch) if route == "unicode" else tempfile.tempdir,
                    ),
                    mock.patch.object(cli.shutil, "which", return_value=sys.executable),
                    mock.patch.object(cli, "_run_bounded", side_effect=execute),
                    mock.patch.object(
                        cli,
                        "opencode_managed_configuration_roots",
                        return_value=(root / "absent", None),
                    ),
                ):
                    runner = cli.CodingCliTaskRunner(environment=environment)
                    if route == "refresh":
                        with self.assertRaises(cli.CodingCliError) as raised:
                            runner.run_json_task(
                                "Do not send", model="example-inference/chosen"
                            )
                        self.assertEqual(
                            raised.exception.code,
                            "coding_cli.configuration_unsupported",
                        )
                        self.assertNotIn(secret, str(raised.exception))
                        self.assertEqual(seen, {})
                        continue
                    actual = runner.run_json_task(
                        "Send", model="example-inference/chosen"
                    )
                self.assertEqual(actual.response, {"ok": True})
                self.assertEqual(seen["key"], secret)
                self.assertNotIn(secret, seen["document"])
                self.assertNotIn(secret, seen["command"])
                self.assertIn("{file:", seen["document"])
                if route == "unicode":
                    self.assertIn("用户", seen["key_dir"])
                    self.assertIn("{file:" + seen["key_dir"], seen["document"])

    def test_v2_key_reference_is_a_literal_forward_slash_path(self):
        """D81: Windows paths become forward-slash references needing no escape."""
        self.assertEqual(
            cli._opencode_file_reference(
                PureWindowsPath(
                    r"C:\Users\runner\AppData\Local\Temp\k\keys\selected.key"
                )
            ),
            "{file:C:/Users/runner/AppData/Local/Temp/k/keys/selected.key}",
        )
        self.assertEqual(
            cli._opencode_file_reference(PurePosixPath("/tmp/k/keys/selected.key")),
            "{file:/tmp/k/keys/selected.key}",
        )
        # Unicode TEMP/profile paths stay literal (no \\u escapes in the reference).
        self.assertEqual(
            cli._opencode_file_reference(
                PureWindowsPath("C:/Users/用户/AppData/Local/Temp/k/keys/selected.key")
            ),
            "{file:C:/Users/用户/AppData/Local/Temp/k/keys/selected.key}",
        )
        self.assertEqual(
            cli._opencode_file_reference(
                PurePosixPath("/home/用户/k/keys/selected.key")
            ),
            "{file:/home/用户/k/keys/selected.key}",
        )
        for unsafe in (
            PurePosixPath("relative/selected.key"),
            PurePosixPath('/tmp/a"b/selected.key'),
            PurePosixPath("/tmp/a}b/selected.key"),
            PurePosixPath("/tmp/a\\b/selected.key"),
        ):
            with self.subTest(path=str(unsafe)), self.assertRaises(cli.CodingCliError):
                cli._opencode_file_reference(unsafe)

    def test_v2_refuses_system_or_mdm_configuration(self):
        for kind in ("system", "machine-mdm", "user-mdm"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                managed, preferences = root / "system", root / "preferences"
                if kind == "system":
                    managed.mkdir()
                else:
                    target = preferences / ("user" if kind == "user-mdm" else "")
                    target.mkdir(parents=True)
                    (target / "ai.opencode.managed.plist").write_text("managed")
                with (
                    mock.patch.object(
                        cli,
                        "opencode_managed_configuration_roots",
                        return_value=(managed, preferences),
                    ),
                    mock.patch.object(cli, "_run_bounded") as run,
                ):
                    with self.assertRaises(cli.CodingCliError):
                        cli._configure_opencode_interface({}, "v2", mock.Mock(), root)
                    run.assert_not_called()

    def test_probe_detects_executable_drift_even_when_help_succeeds(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            executable = root / "opencode"
            executable.write_text("before")
            executable.chmod(0o755)
            selection = cli._pin_coding_cli("opencode", str(executable))

            def execute(*args, **kwargs):
                executable.write_text("after")
                return result(help_output("v2"))

            with mock.patch.object(cli, "_run_bounded", side_effect=execute):
                with self.assertRaises(cli.CodingCliError) as raised:
                    cli._require_coding_cli_compatible(
                        selection, workspace=root, environment={}
                    )
            self.assertEqual(raised.exception.code, "coding_cli.executable_drift")
