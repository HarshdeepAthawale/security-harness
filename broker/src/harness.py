"""Build a KernelBroker for one harness run.

    from broker.src.harness import build_kernel_broker

    broker = build_kernel_broker(
        origin="http://127.0.0.1:8888",
        bearer_tokens={"user_A": token_a, "user_B": token_b},
        allowed_path_prefixes=("/workshop/api/shop/orders",),
        ledger_dir=Path("crapi/broker-ledger"),
        probe_path="/", probe_marker="crAPI",
        allow_loopback=True,
    )
    try:
        orchestrator.run(contract, budget, broker, judge, brains, identities=[...])
    finally:
        broker.close()

Tokens are handed straight to the broker's CredentialStore, bound to the one
origin. They are never written to disk or the environment. The readiness probe
is sent as a separate anonymous identity, so the contract must list
PROBE_IDENTITY in `identities`.
"""
from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .credentials import Credential
from .dns_guard import DNSGuard
from .kernel_broker import IdentityProbe, KernelBroker
from .ledger import Ledger
from .scope import PROBE_PACK, ScopePolicy
from .service import BrokerService

PROBE_IDENTITY = "anonymous_probe"


def ensure_signing_key(path: Path) -> Path:
    """Create an Ed25519 ledger signing key at `path` if there isn't one."""
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        path.write_bytes(key)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    return path


def build_kernel_broker(
    *,
    origin: str,
    bearer_tokens: dict[str, str],
    allowed_path_prefixes: tuple[str, ...],
    ledger_dir: Path,
    probe_path: str,
    probe_marker: str,
    probe_status: int = 200,
    packs: frozenset[str] = frozenset({"idor-bola"}),
    methods: frozenset[str] = frozenset({"GET"}),
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> KernelBroker:
    ledger_dir = Path(ledger_dir)
    key_path = ensure_signing_key(ledger_dir / "ledger_signing.key")
    insecure = origin.startswith("http://")

    def factory() -> BrokerService:
        credentials = {
            label: Credential.bearer(token, [origin], allow_insecure=insecure)
            for label, token in bearer_tokens.items()
        }
        credentials[PROBE_IDENTITY] = Credential.anonymous()
        scope = ScopePolicy(
            base_url=origin,
            allowed_methods=frozenset(methods),
            allowed_path_prefixes=tuple(allowed_path_prefixes),
            allowed_packs=frozenset(packs) | {PROBE_PACK},
            allowed_identities=frozenset(credentials),
            identity_probe_paths=frozenset({probe_path}),
        )
        return BrokerService(
            scope,
            credentials,
            Ledger(ledger_dir / "ledger.jsonl", key_path),
            guard=DNSGuard(allow_loopback=allow_loopback, allow_private=allow_private),
        )

    return KernelBroker(
        factory,
        identity_probe=IdentityProbe(
            identity=PROBE_IDENTITY,
            path=probe_path,
            pack=PROBE_PACK,
            marker=probe_marker,
            expected_status=probe_status,
        ),
    )
