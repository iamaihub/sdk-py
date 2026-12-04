"""
chat-crypto — portable public-job chat encryption for the DAI Python SDK.

Public compute jobs are raced by miners the requester doesn't control, so the on-chain
record of the prompt/reply is sealed to the requester:

    v1  X25519 -> HKDF-SHA256 -> AES-256-GCM
    v2  X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM

Byte-identical to the node reference (dai-miner ``src/security/chat-crypto.js``).
v2 is written only when the caller passes the recipient's ML-KEM-768 public key.
See CHAT-CRYPTO.md for the wire format.

Requires: pip install cryptography. v2 needs cryptography>=46.
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict, Optional, Union

_SEAL_INFO = b"dai-chat-seal-v1"
_SEAL_INFO_V2 = b"dai-chat-seal-v2"
_SCALAR_INFO = b"dai-x25519-v1"
_MLKEM_INFO = b"dai-mlkem768-v1"


def _import_crypto():
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.hashes import SHA256
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
        )
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "Install 'cryptography' to use chat encryption: pip install cryptography"
        ) from exc
    return (
        X25519PrivateKey,
        X25519PublicKey,
        AESGCM,
        SHA256,
        HKDF,
        Encoding,
        PublicFormat,
    )


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _b64d(s: str) -> bytes:
    return base64.b64decode(s)


def _derive_key(shared: bytes, recipient_pub: bytes, epk: bytes) -> bytes:
    _, _, _, SHA256, HKDF, _, _ = _import_crypto()
    return HKDF(
        algorithm=SHA256(), length=32, salt=recipient_pub + epk, info=_SEAL_INFO
    ).derive(shared)


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    _, _, _, SHA256, HKDF, _, _ = _import_crypto()
    return HKDF(algorithm=SHA256(), length=length, salt=salt, info=info).derive(ikm)


def _mlkem():
    """ML-KEM-768 from cryptography >= 46. v1 seals do not need this."""
    try:
        from cryptography.hazmat.primitives.asymmetric.mlkem import (
            MLKEM768PrivateKey,
            MLKEM768PublicKey,
        )
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "Hybrid (v2) chat seals need cryptography>=46. "
            "Install it with: pip install 'cryptography>=46'"
        ) from exc
    return MLKEM768PrivateKey, MLKEM768PublicKey


def _derive_key_v2(x_shared, kem_ss, recipient_pub, epk, mlkem_pub, kem_ct) -> bytes:
    return _hkdf(
        x_shared + kem_ss,
        recipient_pub + epk + mlkem_pub + kem_ct,
        _SEAL_INFO_V2,
        32,
    )


def derive_encryption_keypair(stable_secret: Union[str, bytes]) -> Dict[str, str]:
    """Deterministically derive the wallet's X25519 keypair from a stable secret (its
    ed25519 signing private key PEM), matching the node. Returns raw 32-byte keys b64."""
    X25519PrivateKey, _, _, SHA256, HKDF, Encoding, PublicFormat = _import_crypto()
    ikm = stable_secret.encode() if isinstance(stable_secret, str) else stable_secret
    scalar = HKDF(algorithm=SHA256(), length=32, salt=b"", info=_SCALAR_INFO).derive(ikm)
    priv = X25519PrivateKey.from_private_bytes(scalar)
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    out: Dict[str, str] = {"publicKeyB64": _b64e(pub), "privateKeyB64": _b64e(scalar)}
    try:
        MLKEM768PrivateKey, _ = _mlkem()
    except ImportError:
        return out
    seed = _hkdf(ikm, b"", _MLKEM_INFO, 64)
    mlkem_priv = MLKEM768PrivateKey.from_seed_bytes(seed)
    out["mlkemPublicKeyB64"] = _b64e(mlkem_priv.public_key().public_bytes_raw())
    out["mlkemSeedB64"] = _b64e(seed)
    return out


def seal(
    recipient_pub_b64: str,
    plaintext: Union[str, bytes],
    mlkem_pub_b64: Optional[str] = None,
) -> Dict[str, Any]:
    """Seal a plaintext to a recipient's raw X25519 public key (base64).

    Pass the raw ML-KEM-768 public key to write a v2 envelope. Omit it for v1.
    """
    X25519PrivateKey, X25519PublicKey, AESGCM, _, _, Encoding, PublicFormat = (
        _import_crypto()
    )
    recipient_pub_raw = _b64d(recipient_pub_b64)
    if len(recipient_pub_raw) != 32:
        raise ValueError("recipient X25519 pubkey must be 32 bytes")
    esk = X25519PrivateKey.generate()
    epk = esk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = esk.exchange(X25519PublicKey.from_public_bytes(recipient_pub_raw))
    pt = plaintext.encode() if isinstance(plaintext, str) else plaintext
    if not mlkem_pub_b64:
        key = _derive_key(shared, recipient_pub_raw, epk)
        iv = os.urandom(12)
        ct = AESGCM(key).encrypt(iv, pt, None)  # ciphertext || 16-byte tag
        return {
            "v": 1,
            "alg": "x25519-hkdf-sha256-aes256gcm",
            "epk": _b64e(epk),
            "iv": _b64e(iv),
            "ct": _b64e(ct),
        }

    mlkem_pub = _b64d(mlkem_pub_b64)
    if len(mlkem_pub) != 1184:
        raise ValueError("recipient ML-KEM-768 pubkey must be 1184 bytes")
    _, MLKEM768PublicKey = _mlkem()
    # cryptography returns (shared_secret, ciphertext), not the other way around.
    kem_ss, kem_ct = MLKEM768PublicKey.from_public_bytes(mlkem_pub).encapsulate()
    if len(kem_ct) != 1088 or len(kem_ss) != 32:
        raise ValueError("ML-KEM-768 encapsulation failed")
    key = _derive_key_v2(shared, kem_ss, recipient_pub_raw, epk, mlkem_pub, kem_ct)
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, pt, None)
    return {
        "v": 2,
        "alg": "x25519-mlkem768-hkdf-sha256-aes256gcm",
        "epk": _b64e(epk),
        "kem": _b64e(kem_ct),
        "iv": _b64e(iv),
        "ct": _b64e(ct),
    }


def _read_open_key(private_scalar_b64, mlkem_seed_b64):
    if isinstance(private_scalar_b64, dict):
        return private_scalar_b64.get("privateKeyB64"), private_scalar_b64.get("mlkemSeedB64") or mlkem_seed_b64
    return private_scalar_b64, mlkem_seed_b64


def unseal(envelope: Dict[str, Any], private_scalar_b64, mlkem_seed_b64: Optional[str] = None) -> str:
    """Open an envelope with the recipient's raw X25519 private scalar (base64).
    (Named ``unseal`` to avoid shadowing the builtin ``open``; equals JS ``open``.)"""
    X25519PrivateKey, X25519PublicKey, AESGCM, _, _, Encoding, PublicFormat = (
        _import_crypto()
    )
    if not envelope or envelope.get("v") not in (1, 2):
        raise ValueError("unsupported chat-crypto envelope")
    scalar_b64, seed_b64 = _read_open_key(private_scalar_b64, mlkem_seed_b64)
    priv = X25519PrivateKey.from_private_bytes(_b64d(scalar_b64))
    recipient_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    epk = _b64d(envelope["epk"])
    shared = priv.exchange(X25519PublicKey.from_public_bytes(epk))
    if envelope.get("v") == 1:
        key = _derive_key(shared, recipient_pub, epk)
    else:
        if not seed_b64:
            raise ValueError("v2 envelope needs the ML-KEM-768 seed")
        seed = _b64d(seed_b64)
        if len(seed) != 64:
            raise ValueError("ML-KEM-768 seed must be 64 bytes")
        kem_ct = _b64d(envelope.get("kem") or "")
        if len(kem_ct) != 1088:
            raise ValueError("bad chat-crypto envelope")
        MLKEM768PrivateKey, _ = _mlkem()
        mlkem_priv = MLKEM768PrivateKey.from_seed_bytes(seed)
        mlkem_pub = mlkem_priv.public_key().public_bytes_raw()
        kem_ss = mlkem_priv.decapsulate(kem_ct)
        key = _derive_key_v2(shared, kem_ss, recipient_pub, epk, mlkem_pub, kem_ct)
    pt = AESGCM(key).decrypt(_b64d(envelope["iv"]), _b64d(envelope["ct"]), None)
    return pt.decode()


def seal_json(recipient_pub_b64: str, obj: Any, mlkem_pub_b64: Optional[str] = None) -> Dict[str, Any]:
    return seal(recipient_pub_b64, json.dumps(obj, separators=(",", ":")), mlkem_pub_b64)


def unseal_json(envelope: Dict[str, Any], private_scalar_b64, mlkem_seed_b64: Optional[str] = None) -> Any:
    return json.loads(unseal(envelope, private_scalar_b64, mlkem_seed_b64))


def is_envelope(x: Any) -> bool:
    if not isinstance(x, dict) or not isinstance(x.get("epk"), str) or not isinstance(x.get("ct"), str):
        return False
    if x.get("v") == 1:
        return True
    return x.get("v") == 2 and isinstance(x.get("kem"), str)
