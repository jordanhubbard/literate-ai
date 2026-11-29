"""Qualify native SSH materialization of declared accepted-source caches.

Run with the installed wheel's interpreter (``python -I``) from outside the
checkout. The harness admits retained source locally through the public CLI,
then builds from accepted source on one configured POSIX SSH worker. The worker
receives the exact framework distribution in a fresh harness-owned directory
under its configured workspace; nothing else on the worker is created, read,
changed or removed. Any existing path at the owned location is a refusal.
"""

from __future__ import annotations

import argparse
import json
import runpy
import shlex
import subprocess
import sys
import tarfile
import tempfile
import uuid
from pathlib import Path

import literate_ai
from literate_ai.adapters.execution_dispatch import load_execution_worker_catalog
from literate_ai.adapters.standard_lifecycle_binding import (
    observe_installed_framework_distribution,
)
from literate_ai.adapters.user_assets import resolve_worker_config_path
from literate_ai.contracts import ExecutionWorkerKind
from literate_ai.remote_worker_bootstrap import export_worker_wheelhouse

POSIX_FAMILIES = frozenset({"linux", "freebsd", "macos"})
OWNED_PREFIX = "litai-cache-ssh-"
SSH_OPTIONS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=15")
REMOTE_PROBE = (
    "import json,platform,sys,sysconfig;"
    "print(json.dumps({'version':'%d.%d'%sys.version_info[:2],"
    "'implementation':sys.implementation.name,"
    "'platform':sysconfig.get_platform(),'machine':platform.machine(),"
    "'libc':platform.libc_ver()}))"
)


class OwnershipRefusal(RuntimeError):
    """The worker location is not exclusively owned by this harness run."""


def remote_owned_path(workspace: str, name: str) -> str:
    """Return one direct child of the configured workspace, never elsewhere."""

    if (
        not name.startswith(OWNED_PREFIX)
        or "/" in name
        or name in {".", ".."}
        or not workspace
        or "\n" in workspace
    ):
        raise OwnershipRefusal("harness-owned worker directory name is unsafe")
    return f"{workspace.rstrip('/')}/{name}"


def shell_path(value: str) -> str:
    """Quote one worker path while expanding only a leading ``~/``."""

    if value.startswith("~/"):
        return '"$HOME"/' + shlex.quote(value.removeprefix("~/"))
    return shlex.quote(value)


def claim_command(workspace: str, owned: str, token: str) -> str:
    """Create the owned directory only when the workspace exists and it does not."""

    return "; ".join(
        (
            "set -eu",
            f"workspace={shell_path(workspace)}",
            f"owned={shell_path(owned)}",
            'if [ ! -d "$workspace" ] || [ -L "$workspace" ]; then '
            "echo 'configured worker workspace is unavailable' >&2; exit 3; fi",
            'if [ -e "$owned" ] || [ -L "$owned" ]; then '
            "echo 'owned harness directory already exists' >&2; exit 4; fi",
            'mkdir -m 700 -- "$owned"',
            f'printf %s {shlex.quote(token)} > "$owned/.litai-harness-owner"',
            'cd "$owned" && pwd -P',
        )
    )


def release_command(owned: str, token: str) -> str:
    """Remove the owned directory only when it still carries this run's token."""

    return "; ".join(
        (
            "set -eu",
            f"owned={shell_path(owned)}",
            'if [ -L "$owned" ] || [ ! -d "$owned" ]; then exit 0; fi',
            'if [ "$(cat -- "$owned/.litai-harness-owner" 2>/dev/null || true)" != '
            f"{shlex.quote(token)} ]; then "
            "echo 'owned harness directory changed ownership' >&2; exit 5; fi",
            'chmod -R u+w -- "$owned"',
            'rm -rf -- "$owned"',
        )
    )


def wheelhouse_target(probe: dict) -> dict[str, str | None]:
    """Translate the worker interpreter into exact pip resolution arguments."""

    version = str(probe["version"])
    if probe.get("implementation") != "cpython":
        raise RuntimeError("SSH worker must provide CPython for the wheelhouse")
    machine = str(probe["machine"])
    platform = None
    libc = probe.get("libc") or ["", ""]
    if str(probe["platform"]).startswith("linux"):
        if libc[0] != "glibc" or not libc[1]:
            raise RuntimeError("Linux SSH worker must report a glibc version")
        major, minor = libc[1].split(".")[:2]
        if major != "2":
            raise RuntimeError("Linux SSH worker reports an unsupported glibc")
        platform = f"manylinux_2_{int(minor)}_{machine}"
    else:
        platform = str(probe["platform"]).replace("-", "_").replace(".", "_")
    digits = version.replace(".", "")
    return {
        "platform": platform,
        "python_version": version,
        "implementation": "cp",
        "abi": f"cp{digits}",
    }


class Worker:
    """Harness-owned SSH helper; lifecycle dispatch still uses the CLI owner."""

    def __init__(self, endpoint: str, log: Path) -> None:
        self.endpoint = endpoint
        self.log = log

    def _record(self, label: str, completed) -> None:
        with self.log.open("a", encoding="utf-8") as stream:
            stream.write(
                json.dumps(
                    {
                        "step": label,
                        "returncode": completed.returncode,
                        "stdout": completed.stdout[-4000:],
                        "stderr": completed.stderr[-4000:],
                    },
                    sort_keys=True,
                )
                + "\n"
            )

    def run(self, label: str, command: str, *, timeout: int = 600) -> str:
        completed = subprocess.run(
            ("ssh", *SSH_OPTIONS, self.endpoint, command),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        self._record(label, completed)
        if completed.returncode in {3, 4, 5} and label in {"claim", "release"}:
            raise OwnershipRefusal(completed.stderr.strip() or label)
        if completed.returncode != 0:
            raise RuntimeError(f"SSH step {label} failed: {completed.stderr[-2000:]}")
        return completed.stdout

    def upload(self, label: str, local: Path, remote: str) -> None:
        completed = subprocess.run(
            ("scp", "-q", *SSH_OPTIONS, str(local), f"{self.endpoint}:{remote}"),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
            check=False,
        )
        self._record(label, completed)
        if completed.returncode != 0:
            raise RuntimeError(f"SSH upload {label} failed: {completed.stderr}")


def bootstrap_worker(
    worker: Worker,
    owned: str,
    wheel: Path,
    distribution: str,
    staging: Path,
) -> tuple[str, dict]:
    """Install the exact distribution closure inside the owned directory."""

    probe = json.loads(
        worker.run("probe", f"python3 -I -c {shlex.quote(REMOTE_PROBE)}").strip()
    )
    target = wheelhouse_target(probe)
    wheelhouse = staging / "wheelhouse"
    manifest, closure = export_worker_wheelhouse(
        wheel,
        wheelhouse,
        framework_distribution_identity=distribution,
        **target,
    )
    archive = staging / "wheelhouse.tar"
    with tarfile.open(archive, "w") as bundle:
        bundle.add(wheelhouse, arcname="wheelhouse")
    bootstrap = Path(literate_ai.__file__).with_name("remote_worker_bootstrap.py")
    worker.upload("upload-wheelhouse", archive, f"{owned}/wheelhouse.tar")
    worker.upload("upload-bootstrap", bootstrap, f"{owned}/bootstrap.py")
    remote_manifest = f"{owned}/wheelhouse/{manifest.relative_to(wheelhouse)}"
    installed = json.loads(
        worker.run(
            "bootstrap",
            "; ".join(
                (
                    "set -eu",
                    f"cd {shell_path(owned)}",
                    "tar -xf wheelhouse.tar",
                    "python3 -I bootstrap.py --wheelhouse wheelhouse "
                    f"--manifest {shell_path(remote_manifest)} "
                    f"--closure-identity {shlex.quote(closure)} "
                    f"--distribution-identity {shlex.quote(distribution)} "
                    '--install-root "$PWD/runtime"',
                )
            ),
            timeout=1800,
        )
        .strip()
        .splitlines()[-1]
    )
    if (
        not installed.get("ok")
        or installed.get("distribution_identity") != distribution
        or installed.get("dependency_closure_identity") != closure
    ):
        raise RuntimeError("SSH worker bootstrap did not install the exact closure")
    return str(installed["launcher"]), {
        "probe": probe,
        "target": target,
        "dependency_closure_identity": closure,
    }


def derived_catalog(selected, *, workspace: str, launcher: str, path: Path) -> Path:
    """Bind the configured worker to the owned workspace and exact receiver."""

    value = selected.to_dict()
    value.update(workspace=workspace, lifecycle_executable=launcher)
    path.write_text(
        json.dumps(
            {
                "schema": "urn:literate-ai:schema:v1:execution-worker-catalog",
                "workers": [value],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    catalog = load_execution_worker_catalog(path)
    if catalog.worker(selected.worker_id).workspace != workspace:
        raise RuntimeError("derived worker catalog lost the owned workspace")
    return path


def scenario(
    root: Path,
    *,
    declared: bool,
    helpers: dict,
    author_fixture,
    worker_id: str,
    catalog: Path,
) -> dict:
    """Admit locally, then build each exact revision on the SSH worker."""

    invoke, inventory = helpers["invoke"], helpers["inventory"]
    project, store, context, cache = helpers["initialize"](root, declared=declared)
    component = (
        context.framework_path(helpers["COMPONENT"])
        .relative_to(context.root)
        .as_posix()
    )
    if declared:
        # Git ignores the declared cache and an unrelated operator directory;
        # only the declared cache may cross the authenticated projection.
        subprocess.run(("git", "init", "-q", str(project)), check=True)
        ignored = context.framework_path(helpers["DECLARED_CACHE"])
        (project / ".gitignore").write_text(
            f"{ignored.relative_to(project).as_posix()}/\nprivate-ignored/\n",
            encoding="utf-8",
        )
        private = project / "private-ignored"
        private.mkdir()
        (private / "operator.txt").write_text("not transport input", encoding="utf-8")
    source = root / "retained"
    author_fixture(project, source, component_path=component)
    identities: list[str] = []
    previous: dict[str, str] = {}
    for revision in range(2):
        if revision:
            with (source / "main.py").open("a", encoding="utf-8") as stream:
                stream.write("\n# independently admitted second retained revision\n")
        published = helpers["admit"](project, component, source)
        if published[0] in identities:
            raise RuntimeError("admission repeated a publication")
        identities.extend(published)
        current = inventory(cache)
        if not current or any(current.get(k) != v for k, v in previous.items()):
            raise RuntimeError("successive admission changed historical cache bytes")
        previous = current
    remote = ("--worker", worker_id, "--worker-config", str(catalog))
    receipt = project / store.read().definition.test_receipt
    committed = receipt.read_bytes()
    refusals = {
        "ambiguous": invoke(
            project,
            "build",
            component,
            "--from-accepted-source",
            *remote,
            error="execution.accepted_source_provider_ambiguous",
        )["error"]["code"],
        "absent": invoke(
            project,
            "build",
            component,
            "--from-accepted-source",
            "--source-cache-entry",
            "sha256:" + "0" * 64,
            *remote,
            error="source-cache.entry-not-found",
        )["error"]["code"],
    }
    if receipt.read_bytes() != committed:
        raise RuntimeError("refused SSH continuation changed the receipt")
    builds = []
    for index in (1, 0):
        built = invoke(
            project,
            "build",
            component,
            "--from-accepted-source",
            "--source-cache-entry",
            identities[index],
            *remote,
        )["result"]
        dispatch = built.get("dispatch") or {}
        if (
            not built["passed"]
            or built.get("worker", {}).get("worker_id", worker_id) != worker_id
            or not dispatch
        ):
            raise RuntimeError(f"SSH accepted-source build failed: {built}")
        builds.append(
            {
                "entry": identities[index],
                "artifact_identity": built["artifact_identity"],
                "dispatch_status": dispatch.get("status"),
            }
        )
        if inventory(cache) != previous:
            raise RuntimeError("SSH materialization changed controller cache bytes")
    if declared and not (project / "private-ignored/operator.txt").is_file():
        raise RuntimeError("SSH materialization changed unrelated operator files")
    return {
        "admissions": len(identities),
        "remote_builds": builds,
        "refusals": refusals,
        "controller_cache_unchanged": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("distribution")
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--worker", required=True)
    parser.add_argument(
        "--worker-config",
        type=Path,
        help="private worker catalog (default: the declared user worker catalog)",
    )
    parser.add_argument(
        "--scenario",
        action="append",
        choices=("default", "project-relative"),
        help="select a diagnostic subset (default: both)",
    )
    parser.add_argument(
        "--keep-remote",
        action="store_true",
        help="retain the owned worker directory for inspection",
    )
    args = parser.parse_args(argv)
    repository = Path(__file__).resolve().parents[1]
    if Path(literate_ai.__file__).resolve().is_relative_to(repository):
        raise RuntimeError("SSH materialization imported the source checkout")
    observed = observe_installed_framework_distribution()
    if observed.identity.uri != args.distribution:
        raise RuntimeError("installed distribution differs from the expected wheel")
    # The declared user-path owner selects the catalog; LITAI_WORKER_CONFIG or
    # an explicit path overrides it exactly as `litai build --worker` does.
    selected = load_execution_worker_catalog(
        resolve_worker_config_path(explicit=args.worker_config)
    ).worker(args.worker)
    family = selected.requirements.os_family
    if (
        selected.kind is not ExecutionWorkerKind.SSH
        or selected.workspace is None
        or family not in POSIX_FAMILIES
    ):
        raise RuntimeError("SSH materialization requires a configured POSIX worker")
    helpers = runpy.run_path(
        str(Path(__file__).with_name("installed_cache_continuation_smoke.py"))
    )
    sys.path.insert(0, str(repository))
    try:
        from tests.support.fixtures_retained_native import (
            author_retained_native_fixture,
        )
    finally:
        del sys.path[0]
    root = args.root.resolve()
    root.mkdir()
    log = root / "ssh-steps.jsonl"
    token = uuid.uuid4().hex
    name = f"{OWNED_PREFIX}{token[:12]}"
    owned = remote_owned_path(selected.workspace, name)
    worker = Worker(selected.endpoint, log)
    claimed = False
    results: dict[str, object] = {}
    try:
        physical = worker.run(
            "claim", claim_command(selected.workspace, owned, token)
        ).strip()
        claimed = True
        with tempfile.TemporaryDirectory(dir=root, prefix="stage-") as staging:
            launcher, bootstrap = bootstrap_worker(
                worker, owned, args.wheel, args.distribution, Path(staging)
            )
        catalog = derived_catalog(
            selected,
            workspace=f"{physical}/ws",
            launcher=launcher,
            path=root / "workers.json",
        )
        for scenario_name in args.scenario or ("default", "project-relative"):
            results[scenario_name] = scenario(
                root / scenario_name,
                declared=scenario_name == "project-relative",
                helpers=helpers,
                author_fixture=author_retained_native_fixture,
                worker_id=selected.worker_id,
                catalog=catalog,
            )
    finally:
        if claimed and not args.keep_remote:
            worker.run("release", release_command(owned, token))
    if observe_installed_framework_distribution().identity != observed.identity:
        raise RuntimeError("SSH materialization changed the framework distribution")
    print(
        json.dumps(
            {
                "distribution": observed.identity.uri,
                "worker_id": selected.worker_id,
                "os_family": family,
                "owned_directory": owned,
                "remote_retained": bool(args.keep_remote),
                "bootstrap": bootstrap,
                "scenarios": results,
                "controller_platform": sys.platform,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
