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
from urllib.parse import urlsplit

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
                state["requests"].append(("GET", self.path))
                if path in state["objects"]:
                    content, media_type = state["objects"][path]
                    return self._send(200, content, [("Content-Type", media_type)])
                if path.startswith("/evidence/"):
                    return self._send(404)
                if path.startswith("/blob/"):
                    blob = state["blobs"].get(path.removeprefix("/blob/"))
                    if blob is None:
                        return self._send(404)
                    return self._send(200, blob)
                parts = path.strip("/").split("/")
                # repos/o/r/actions/...
                tail = parts[4:]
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
                if self.headers.get("Authorization") != "Bearer test-token":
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
