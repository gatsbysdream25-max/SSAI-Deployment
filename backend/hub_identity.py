"""This hub's permanent identity, so a machine that reports here can find it again after its address changes (2026-12-09).

Lab test, 2026-12-09: a hub VM and a node VM worked together until the lab's DHCP gave the hub a new address. The node only
knew the old address, nothing could tell it the new one, and the only way back was a new enrollment code.

Now every hub has an Ed25519 key pair, made once and kept in instance/hub_identity.key (owner-only). From it:
    hub_id       the first 16 bytes of SHA-256 over the public key, in hex: a short, stable name for THIS hub
    public_key   the raw public key, base64; a node saves it when it enrols (SSAI_HUB_PUBKEY) and pins it

A node that is looking for its hub asks a candidate address to sign a fresh random challenge (POST /api/hub/prove), and
sends its credential there only if the signature checks out against the pinned key. So a machine that merely claims to be
the hub (it can copy the hub_id from a beacon or from /health, both public) never gets a node's credential.

The signed text is "ssai-hub-proof/1\\0" + the challenge, so the hub cannot be made to sign anything else with this key.
"""
from __future__ import annotations

import base64
import hashlib
import os
import threading

PROOF_PREFIX = b"ssai-hub-proof/1\0"
_LOCK = threading.Lock()
_CACHE: dict = {}


def key_path() -> str:
    if os.environ.get("SSAI_HUB_KEY_PATH"):                       # tests
        return os.environ["SSAI_HUB_KEY_PATH"]
    import ssai_config
    return os.path.join(ssai_config.INSTANCE_DIR, "hub_identity.key")


def hub_id_of(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:32]


def _load_or_create(path: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    try:
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        pass
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:                                       # made by another process a moment ago: use that one
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
        f.flush()
        os.fsync(f.fileno())
    return key


def _key():
    path = key_path()
    with _LOCK:
        if _CACHE.get("path") != path:
            _CACHE.clear()
            _CACHE["key"], _CACHE["path"] = _load_or_create(path), path
        return _CACHE["key"]


def public_raw() -> bytes:
    from cryptography.hazmat.primitives import serialization
    return _key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def identity() -> dict:
    """{'hub_id': ..., 'public_key': ...}: both public, safe to show anyone."""
    raw = public_raw()
    return {"hub_id": hub_id_of(raw), "public_key": base64.b64encode(raw).decode()}


def safe_identity() -> dict:
    """identity(), or {} when the key cannot be read or made (a read-only folder): never breaks the page that asks."""
    try:
        return identity()
    except Exception:                                             # noqa: BLE001
        return {}


def prove(challenge: bytes) -> str:
    """Sign PROOF_PREFIX + challenge; returns the signature in base64."""
    return base64.b64encode(_key().sign(PROOF_PREFIX + challenge)).decode()


def verify(public_key_b64: str, challenge: bytes, signature_b64: str) -> bool:
    """True when signature_b64 is this public key's signature over PROOF_PREFIX + challenge. Never raises."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
        pub.verify(base64.b64decode(signature_b64, validate=True), PROOF_PREFIX + challenge)
        return True
    except Exception:                                             # noqa: BLE001 -- bad key, bad base64, bad signature
        return False
