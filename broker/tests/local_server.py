import datetime
import functools
import gzip
import ssl
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread


@functools.lru_cache(maxsize=1)
def self_signed_localhost_cert() -> tuple[Path, Path]:
    """A fresh self-signed certificate for DNS:localhost, made once per test
    session. Generated rather than committed: a committed test certificate
    expires and silently breaks the HTTPS tests for everyone."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    directory = Path(tempfile.mkdtemp(prefix="broker-test-cert-"))
    cert_path, key_path = directory / "localhost-cert.pem", directory / "localhost-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


class LocalHandler(BaseHTTPRequestHandler):
    """Tiny real-TCP target. Routes:
    /          200 text
    /host      200, echoes the Host header it received
    /redirect  302 to the cloud metadata address
    /gzip      200 with Content-Encoding: gzip
    /big       200, 10,000-byte body
    """

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/host":
            self._send(200, (self.headers.get("Host") or "").encode(),
                       [("Content-Type", "text/plain")])
        elif path == "/redirect":
            self._send(302, b"", [("Location", "http://169.254.169.254/latest/meta-data/")])
        elif path == "/gzip":
            self._send(200, gzip.compress(b"hello"), [("Content-Encoding", "gzip")])
        elif path == "/big":
            self._send(200, b"x" * 10_000, [("Content-Type", "text/plain")])
        else:
            self._send(200, b"Hello from the real TCP server!",
                       [("Content-Type", "text/plain")])

    def log_message(self, format, *args):
        pass


def start_server(use_https=False):
    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
    protocol = "http"

    if use_https:
        cert_path, key_path = self_signed_localhost_cert()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        protocol = "https"

    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, thread, f"{protocol}://localhost:{port}"


def stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join()
