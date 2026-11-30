"""A local TLS stand-in for the GitHub Actions API and its artifact blob host."""

from __future__ import annotations

import ipaddress
import json
import ssl
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _certificate(directory: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert, private = directory / "cert.pem", directory / "key.pem"
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert, private


class FakeGitHub:
    """Serves ``state`` (run, jobs, artifacts, blobs) over real TLS on 127.0.0.1.

    Also serves the evidence CAS protocol (PUT/GET under ``/evidence``), so one
    server can stand in for the separate evidence store.
    """

    def __init__(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        cert, private = _certificate(Path(self._directory.name))
        self.cert = cert
        self.client_context = ssl.create_default_context(cafile=str(cert))
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, private)
        self.state: dict = {
            "run": {},
            "jobs": [],
            "artifacts": [],
            "blobs": {},
            "objects": {},
            "requests": [],
            "releases": {},
            "assets": {},
        }
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _send(self, status, body=b"", headers=()):
                self.send_response(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_POST(self):
                state = owner.state
                path = urlsplit(self.path)
                state["requests"].append(("POST", self.path))
                if self.headers.get("Authorization") != "Bearer test-token":
                    return self._send(401)
                content = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                parts = path.path.strip("/").split("/")
                releases = state.setdefault("releases", {})
                assets = state.setdefault("assets", {})
                if parts[3:] == ["actions", "runners", "generate-jitconfig"]:
                    # Repository JIT runner minting (state key "runners").
                    if state.get("jit_status", 201) != 201:
                        return self._send(state["jit_status"], b'{"secret":"leak"}')
                    value = json.loads(content)
                    runners = state.setdefault("runners", {})
                    if any(r["name"] == value["name"] for r in runners.values()):
                        return self._send(409)
                    identity = state.get("next_runner_id", 4242) + len(runners)
                    runner = {
                        "id": identity,
                        "name": state.get("jit_runner_name", value["name"]),
                        "labels": [{"name": label} for label in value["labels"]],
                        "runner_group_id": value["runner_group_id"],
                    }
                    runners[identity] = runner
                    state.setdefault("jit_requests", []).append(value)
                    if state.get("jit_drop_connection"):
                        # Registered, then the connection drops: no answer.
                        self.close_connection = True
                        self.wfile.flush()
                        self.connection.shutdown(2)
                        return None
                    answered = {
                        k: v
                        for k, v in runner.items()
                        if k not in state.get("jit_omit", ())
                    }
                    return self._send(
                        201,
                        json.dumps(
                            {
                                "runner": answered,
                                "encoded_jit_config": state.get(
                                    "jit_config", "JIT-SECRET-CONFIG"
                                ),
                            }
                        ).encode(),
                        [("Content-Type", "application/json")],
                    )
                if parts[3:] == ["releases"]:
                    value = json.loads(content)
                    if value["tag_name"] in releases:
                        return self._send(422)
                    release = {
                        "id": 9000 + len(releases),
                        "tag_name": value["tag_name"],
                        "prerelease": value.get("prerelease", False),
                        "target_commitish": value.get("target_commitish"),
                    }
                    releases[value["tag_name"]] = release
                    return self._send(
                        201,
                        json.dumps(release).encode(),
                        [("Content-Type", "application/json")],
                    )
                if parts[3] == "releases" and parts[5:] == ["assets"]:
                    name = parse_qs(path.query)["name"][0]
                    release = int(parts[4])
                    if any(
                        a["release"] == release and a["name"] == name
                        for a in assets.values()
                    ):
                        return self._send(422)
                    identity = 70000 + len(assets)
                    assets[identity] = {
                        "id": identity,
                        "name": name,
                        "size": len(content),
                        "release": release,
                    }
                    state["blobs"][f"asset-{identity}"] = content
                    return self._send(
                        201, b"{}", [("Content-Type", "application/json")]
                    )
                return self._send(404)

            def do_DELETE(self):
                state = owner.state
                parts = urlsplit(self.path).path.strip("/").split("/")
                state["requests"].append(("DELETE", self.path))
                if self.headers.get("Authorization") != "Bearer test-token":
                    return self._send(401)
                if parts[3:5] == ["actions", "runners"] and len(parts) == 6:
                    if state.get("delete_status"):
                        return self._send(state["delete_status"])
                    removed = state.setdefault("runners", {}).pop(int(parts[5]), None)
                    return self._send(404 if removed is None else 204)
                return self._send(404)

            def do_PUT(self):
                owner.state["requests"].append(("PUT", self.path))
                content = self.rfile.read(int(self.headers["Content-Length"]))
                if self.headers.get("If-None-Match") != "*":
                    return self._send(400)
                if self.path in owner.state["objects"]:
                    return self._send(412)
                owner.state["objects"][self.path] = (
                    content,
                    self.headers["Content-Type"],
                )
                return self._send(201)

            def do_GET(self):
                state = owner.state
                path = urlsplit(self.path).path
                state["requests"].append(("GET", self.path, dict(self.headers)))
                if path in state["objects"]:
                    content, media_type = state["objects"][path]
                    return self._send(200, content, [("Content-Type", media_type)])
                if path.startswith("/evidence/"):
                    return self._send(404)
                if path == "/redirect-again":
                    return self._send(302, headers=[("Location", "/blob/x")])
                if path.startswith("/blob/"):
                    blob = state["blobs"].get(path.removeprefix("/blob/"))
                    if blob is None:
                        return self._send(404)
                    return self._send(200, blob)
                parts = path.strip("/").split("/")
                if parts[3:4] == ["contents"]:
                    ref = parse_qs(urlsplit(self.path).query).get("ref", [""])[0]
                    entry = state.get("contents", {}).get(("/".join(parts[4:]), ref))
                    if entry is None:
                        return self._send(404, b"{}")
                    return self._send(
                        200,
                        json.dumps(entry).encode(),
                        [("Content-Type", "application/json")],
                    )
                releases = state.setdefault("releases", {})
                assets = state.setdefault("assets", {})
                if parts[3:5] == ["releases", "tags"]:
                    release = releases.get(parts[5])
                    if release is None:
                        return self._send(404, b"{}")
                    return self._send(
                        200,
                        json.dumps(release).encode(),
                        [("Content-Type", "application/json")],
                    )
                if parts[3:5] == ["releases", "assets"]:
                    # The asset API answers either a direct 200 or one redirect.
                    if state.get("asset_mode") == "direct":
                        return self._send(200, state["blobs"][f"asset-{parts[5]}"])
                    if state.get("asset_mode") == "chain":
                        return self._send(
                            302,
                            headers=[("Location", f"{owner.origin}/redirect-again")],
                        )
                    return self._send(
                        302,
                        headers=[("Location", f"{owner.origin}/blob/asset-{parts[5]}")],
                    )
                if (
                    parts[3] == "releases" and parts[5:] == ["assets"]
                    if len(parts) > 5
                    else False
                ):
                    page = int(parse_qs(urlsplit(self.path).query)["page"][0])
                    listed = [
                        {k: v for k, v in a.items() if k != "release"}
                        for a in assets.values()
                        if a["release"] == int(parts[4])
                    ]
                    batch = listed[(page - 1) * 100 : page * 100]
                    return self._send(
                        200,
                        json.dumps(batch).encode(),
                        [("Content-Type", "application/json")],
                    )
                # repos/o/r/pulls/N and repos/o/r/git/commits/SHA (a pull
                # request's current state and its merge commit's parents).
                if parts[3:4] == ["pulls"] and len(parts) == 5:
                    pull = state.get("pulls", {}).get(parts[4])
                    if pull is None:
                        return self._send(404, b"{}")
                    return self._json(pull)
                if parts[3:5] == ["git", "commits"] and len(parts) == 6:
                    commit = state.get("commits", {}).get(parts[5])
                    if commit is None:
                        return self._send(404, b"{}")
                    return self._json(commit)
                # repos/o/r/actions/...
                tail = parts[4:]
                if tail[:1] == ["runners"] and len(tail) == 2:
                    if self.headers.get("Authorization") != "Bearer test-token":
                        return self._send(401)
                    runner = state.setdefault("runners", {}).get(int(tail[1]))
                    if runner is None:
                        return self._send(404, b"{}")
                    return self._json(runner)
                run = state["run"]
                if tail[:1] == ["runs"] and tail[2:3] == ["attempts"]:
                    if len(tail) == 4:
                        return self._json(run)
                    if tail[4:] == ["jobs"]:
                        return self._json(
                            {"total_count": len(state["jobs"]), "jobs": state["jobs"]}
                        )
                if tail[:1] == ["runs"] and tail[2:] == ["artifacts"]:
                    return self._json(
                        {
                            "total_count": len(state["artifacts"]),
                            "artifacts": state["artifacts"],
                        }
                    )
                if tail[:1] == ["artifacts"] and tail[2:] == ["zip"]:
                    if self.headers.get("Authorization") != "Bearer test-token":
                        return self._send(401)
                    return self._send(
                        302,
                        headers=[("Location", f"{owner.origin}/blob/{tail[1]}")],
                    )
                return self._send(404)

            def _json(self, value):
                # A public repository's reads need no credential.
                if self.headers.get(
                    "Authorization"
                ) != "Bearer test-token" and not owner.state.get("public"):
                    return self._send(401)
                return self._send(
                    200,
                    json.dumps(value).encode(),
                    [("Content-Type", "application/json")],
                )

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = server_context.wrap_socket(
            self.server.socket, server_side=True
        )
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"https://127.0.0.1:{self.server.server_port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._directory.cleanup()
