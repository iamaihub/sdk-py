"""
DAI signing and transaction utilities.

Requires: pip install cryptography
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import math
import time
from dataclasses import dataclass
from typing import Any, Optional


@dataclass
class DAITxData:
    """A DAI transaction, unsigned or signed."""

    from_addr: str
    to: str
    amount: int          # μDAI (1 DAI = 1_000_000_000)
    fee: int
    nonce: int
    timestamp: int       # milliseconds since epoch
    memo: str
    tx_hash: Optional[str] = None
    signature: Optional[str] = None
    signing_public_key: Optional[str] = None
    currency: Optional[str] = None   # asset ticker; None/omitted for DAI
    # Raw ML-DSA-65 public key, base64 (1952 bytes). Present on hybrid spends.
    mldsa_public_key: Optional[str] = None
    # Raw ML-DSA-65 signature, base64 (3309 bytes), over the same tx hash.
    mldsa_signature: Optional[str] = None
    # OpenAPI 3 instruction. None leaves the historical hash unchanged.
    openapi: Optional[dict] = None

    def to_dict(self) -> dict:
        d: dict = {
            "from":      self.from_addr,
            "to":        self.to,
            "amount":    self.amount,
            "fee":       self.fee,
            "nonce":     self.nonce,
            "timestamp": self.timestamp,
            "memo":      self.memo,
        }
        if self.openapi is not None:
            d["openapi"] = self.openapi
        if self.currency and self.currency != "DAI":
            d["currency"] = self.currency
        if self.tx_hash:
            d["txHash"] = self.tx_hash
        if self.signature:
            d["signature"] = self.signature
        if self.signing_public_key:
            d["signingPublicKey"] = self.signing_public_key
        if self.mldsa_public_key:
            d["mldsaPublicKey"] = self.mldsa_public_key
        if self.mldsa_signature:
            d["mldsaSignature"] = self.mldsa_signature
        return d


# ── Crypto helpers ────────────────────────────────────────────────────────────

def _import_crypto():  # type: ignore[return]
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
            load_pem_private_key,
        )
        return Ed25519PrivateKey, Encoding, PrivateFormat, PublicFormat, NoEncryption, load_pem_private_key
    except ImportError:
        raise ImportError(
            "Install 'cryptography' to use signing utilities: pip install cryptography"
        )


def derive_address_from_signing_key(signing_public_key: str) -> str:
    """Derive the canonical dai address bound to an ed25519 SPKI PEM public key."""
    digest = hashlib.sha256(signing_public_key.encode()).hexdigest()
    return "dai" + digest[:40]


def generate_key_pair() -> tuple[str, str, str]:
    """Generate a new Ed25519 key pair.

    Returns
    -------
    (signing_private_key_pem, signing_public_key_pem, address)
        PEM-encoded keys plus the canonical address derived from the public key.
    """
    Ed25519PrivateKey, Encoding, PrivateFormat, PublicFormat, NoEncryption, _ = _import_crypto()
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    pub_pem  = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return priv_pem, pub_pem, derive_address_from_signing_key(pub_pem)


def sign_data(message: str, private_key_pem: str) -> str:
    """Sign *message* with an Ed25519 private key.

    Returns the base64-encoded signature.
    """
    _, Encoding, PrivateFormat, PublicFormat, NoEncryption, load_pem_private_key = _import_crypto()
    priv = load_pem_private_key(private_key_pem.encode(), password=None)
    sig  = priv.sign(message.encode())  # type: ignore[attr-defined]
    return base64.b64encode(sig).decode()


def _mldsa_key():
    """ML-DSA-65 from cryptography >= 48. Ed25519-only cryptography cannot sign a spend."""
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    except ImportError as exc:
        raise ImportError(
            "Hybrid ML-DSA-65 signatures need cryptography>=48. "
            "Install it with: pip install 'cryptography>=48'"
        ) from exc
    return MLDSA65PrivateKey


def sign_hybrid(message: str, private_key_pem: str) -> dict:
    """Ed25519 signature plus ML-DSA-65 over the same UTF-8 message.

    The ML-DSA seed is HKDF-SHA256 of the Ed25519 seed (empty salt, info
    ``dai-mldsa65-v1``), the same derivation the node uses. ``mldsaPublicKey``
    is the raw 1952-byte key, base64. ``mldsaSignature`` is the raw 3309-byte
    signature, base64.
    """
    _, Encoding, PrivateFormat, _, NoEncryption, load_pem_private_key = _import_crypto()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    signature = sign_data(message, private_key_pem)
    priv = load_pem_private_key(private_key_pem.encode(), password=None)
    seed = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    if len(seed) != 32:
        raise ValueError("ed25519 private key has no 32-byte seed")
    xi = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"", info=b"dai-mldsa65-v1").derive(seed)
    mldsa = _mldsa_key().from_seed_bytes(xi)
    mldsa_sig = mldsa.sign(message.encode())
    mldsa_pk = mldsa.public_key().public_bytes_raw()
    if len(mldsa_pk) != 1952 or len(mldsa_sig) != 3309:
        raise RuntimeError("unexpected ML-DSA-65 size")
    return {
        "signature": signature,
        "mldsaSignature": base64.b64encode(mldsa_sig).decode(),
        "mldsaPublicKey": base64.b64encode(mldsa_pk).decode(),
    }


EMPTY_RECEIPT_HASH = hashlib.sha256(b"").hexdigest()


def _public_pem(private_key_pem: str) -> str:
    _, Encoding, _, PublicFormat, _, load_pem_private_key = _import_crypto()
    priv = load_pem_private_key(private_key_pem.encode(), password=None)
    return priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()  # type: ignore[attr-defined]


def feedback_sign_bytes(job_id: str, miner_address: str, requester_address: str, stars: int) -> tuple:
    """UTF-8 JSON the requester signs. ``step_id`` is not in these bytes.

    Stars 1 or 2 set penalty 5. Any other star sets penalty 0.
    """
    penalty = 5 if stars in (1, 2) else 0
    body = {
        "jobId": job_id,
        "minerAddress": miner_address,
        "requesterAddress": requester_address,
        "stars": stars,
        "penalty": penalty,
    }
    return json.dumps(body, separators=(",", ":")), penalty


def open_channel(state: dict, private_key_pem: str) -> dict:
    """Build a ``channel-open`` ledger transition.

    There is no HTTP open route. The requester signs the SHA-256 hex of the
    canonical state JSON, not the JSON. Open is seq 0, spent 0, and the empty
    receipt hash.
    """
    channel_id = state.get("channelId") or state.get("channel_id") or ""
    cap = state.get("cap")
    provider = state.get("provider") or ""
    requester = state.get("requester") or ""
    subject = state.get("subject") or {}
    expires = state.get("expires")
    if not isinstance(channel_id, str) or len(channel_id) != 64 or any(c not in "0123456789abcdef" for c in channel_id):
        raise ValueError("channelId must be 64 hex characters")
    if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
        raise ValueError("cap must be an integer")
    if not isinstance(expires, int) or isinstance(expires, bool) or expires < 1:
        raise ValueError("expires must be an integer")
    if not (isinstance(provider, str) and provider.startswith("dai") and len(provider) == 43):
        raise ValueError("provider is not a dai address")
    if not (isinstance(requester, str) and requester.startswith("dai") and len(requester) == 43):
        raise ValueError("requester is not a dai address")
    if provider == requester:
        raise ValueError("provider and requester are the same")
    kind = subject.get("kind") if isinstance(subject, dict) else None
    sid = subject.get("id") if isinstance(subject, dict) else None
    if not kind or not sid:
        raise ValueError("subject is required")
    public_pem = _public_pem(private_key_pem)
    if derive_address_from_signing_key(public_pem) != requester:
        raise ValueError("requester does not match the signing key")
    body = {
        "v": 1,
        "channelId": channel_id,
        "seq": 0,
        "cap": cap,
        "spent": 0,
        "receiptHash": EMPTY_RECEIPT_HASH,
        "provider": provider,
        "requester": requester,
        "subject": {"kind": kind, "id": sid},
        "expires": expires,
    }
    canonical = json.dumps(body, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    signed = sign_hybrid(digest, private_key_pem)
    return {
        "type": "channel-open",
        **body,
        "signingPublicKey": public_pem,
        **signed,
    }


def create_signing_proof(wallet_address: str, private_key_pem: str) -> str:
    """Create the *proof* field required by ``POST /api/wallet/register-key``.

    The proof is a base64 Ed25519 signature of the wallet address string.
    """
    return sign_data(wallet_address, private_key_pem)


def create_rotation_proof(
    address: str,
    new_signing_public_key: str,
    existing_private_key_pem: str,
) -> str:
    """Create the rotation proof required to replace an existing registered key."""
    payload = json.dumps(
        {"action": "rotate-key", "address": address, "newSigningPublicKey": new_signing_public_key},
        separators=(",", ":"),
    )
    return sign_data(payload, existing_private_key_pem)


# ── Transaction helpers ───────────────────────────────────────────────────────

# On-chain asset decimals — mirror of the node's /api/assets registry.
ASSET_DECIMALS = {"DAI": 9, "aiGEL": 2, "aiKGS": 2, "aiAMD": 2, "aiETB": 2, "aiBTN": 2}


def decimals_of(currency: str | None) -> int:
    return ASSET_DECIMALS.get(currency or "DAI", 9)


_MAX_OPENAPI_BYTES = 8192
_MAX_DEPTH = 32
_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def _reject_unsafe(s: str, what: str) -> None:
    for ch in s:
        o = ord(ch)
        if o in (0x2028, 0x2029):
            raise ValueError(f"openapi {what} contains U+2028 or U+2029")
        if 0xD800 <= o <= 0xDFFF:
            raise ValueError(f"openapi {what} has an unpaired surrogate")


def canonicalize(value: Any, depth: int = 0) -> str:
    """Canonical JSON. Object keys sort by UTF-16 code unit, matching the node."""
    if depth > _MAX_DEPTH:
        raise ValueError("openapi document is too deep")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("openapi number must be finite")
        if value == int(value) and abs(value) <= 2**53 - 1:
            return str(int(value))
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, str):
        _reject_unsafe(value, "string")
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(v, depth + 1) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value, key=lambda s: str(s).encode("utf-16-be")):
            if not isinstance(key, str):
                raise ValueError("openapi key must be a string")
            _reject_unsafe(key, "key")
            parts.append(json.dumps(key, ensure_ascii=False) + ":" + canonicalize(value[key], depth + 1))
        return "{" + ",".join(parts) + "}"
    raise ValueError("openapi contains a non-JSON value")


def normalize_openapi_instruction(value: Any) -> Optional[dict]:
    """Validate an OpenAPI 3 instruction and return it with sorted keys.

    ``None`` and ``''`` mean the transfer carries no instruction. A JSON string
    is parsed. Exactly one path and one operation, with a non-empty operationId.
    Call arguments belong in the operation's ``x-request`` extension.
    """
    if value is None or value == "":
        return None
    doc = value
    if isinstance(value, str):
        try:
            doc = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError("openapi must be a JSON object") from exc
    if not isinstance(doc, dict):
        raise ValueError("openapi must be a JSON object")
    version = doc.get("openapi")
    if not isinstance(version, str) or len(version.split(".")) != 3 or not version.startswith("3."):
        raise ValueError("openapi version must be 3.x.y")
    major, minor, patch = version.split(".")
    if major != "3" or not minor.isdigit() or not patch.isdigit():
        raise ValueError("openapi version must be 3.x.y")
    info = doc.get("info")
    if not isinstance(info, dict):
        raise ValueError("openapi info is required")
    title = info.get("title")
    info_version = info.get("version")
    if not isinstance(title, str) or title.strip() == "":
        raise ValueError("openapi info.title is required")
    if not isinstance(info_version, str) or info_version.strip() == "":
        raise ValueError("openapi info.version is required")
    paths = doc.get("paths")
    if not isinstance(paths, dict) or len(paths) != 1:
        raise ValueError("openapi instruction must have exactly one path" if isinstance(paths, dict) else "openapi paths is required")
    item = next(iter(paths.values()))
    if not isinstance(item, dict):
        raise ValueError("openapi path item must be an object")
    ops = [k for k in item if k in _HTTP_METHODS]
    if len(ops) != 1:
        raise ValueError("openapi instruction must have exactly one operation")
    op = item[ops[0]]
    if not isinstance(op, dict):
        raise ValueError("openapi operation must be an object")
    operation_id = op.get("operationId")
    if not isinstance(operation_id, str) or operation_id.strip() == "":
        raise ValueError("openapi operationId is required")
    servers = doc.get("servers", None)
    if servers is not None:
        if not isinstance(servers, list):
            raise ValueError("openapi servers must be an array")
        for server in servers:
            if not isinstance(server, dict) or not isinstance(server.get("url"), str) or server.get("url") == "":
                raise ValueError("openapi servers entries must include a url")
    canonical = canonicalize(doc)
    if len(canonical.encode()) > _MAX_OPENAPI_BYTES:
        raise ValueError("openapi instruction exceeds 8192 bytes")
    return json.loads(canonical)


def compute_tx_hash(
    from_addr: str,
    to: str,
    amount: int,
    fee: int,
    nonce: int,
    timestamp: int,
    memo: str,
    currency: str | None = None,
    openapi: Any = None,
) -> str:
    """Return the SHA-256 hex digest of the canonical transaction payload.

    Must byte-for-byte match the node's ``JSON.stringify`` output (no whitespace).
    ``openapi`` joins after memo only when present. ``currency`` joins last, and
    only when non-DAI. A transfer with neither hashes exactly as before.
    """
    fields = {
        "from":      from_addr,
        "to":        to,
        "amount":    amount,
        "fee":       fee,
        "nonce":     nonce,
        "timestamp": timestamp,
        "memo":      memo,
    }
    payload = json.dumps(fields, separators=(",", ":"))
    instruction = normalize_openapi_instruction(openapi)
    if instruction is not None:
        payload = payload[:-1] + ',"openapi":' + canonicalize(instruction) + "}"
    if currency and currency != "DAI":
        payload = payload[:-1] + ',"currency":' + json.dumps(currency) + "}"
    return hashlib.sha256(payload.encode()).hexdigest()


def build_transfer(
    from_addr: str,
    to: str,
    amount_dai: float,
    nonce: int,
    fee: int = 0,
    memo: str = "",
    currency: str | None = None,
    openapi: Any = None,
) -> DAITxData:
    """Build an unsigned :class:`DAITxData`.

    Parameters
    ----------
    amount_dai:
        Amount in DISPLAY units of ``currency`` (DAI by default). Scaled by the
        asset's own decimals: DAI ×1e9 (μDAI), stablecoins ×100 (2dp raw units).
    currency:
        Asset ticker (aiGEL, aiKGS, …). Omit for DAI.
    openapi:
        OpenAPI 3 instruction (one path, one operation). Omit for a plain transfer.
    """
    cur       = currency if currency and currency != "DAI" else None
    instruction = normalize_openapi_instruction(openapi)
    amount    = round(amount_dai * 10 ** decimals_of(cur))
    timestamp = int(time.time() * 1000)
    tx_hash   = compute_tx_hash(from_addr, to, amount, fee, nonce, timestamp, memo, cur, instruction)
    return DAITxData(
        from_addr = from_addr,
        to        = to,
        amount    = amount,
        fee       = fee,
        currency  = cur,
        nonce     = nonce,
        timestamp = timestamp,
        memo      = memo,
        openapi   = instruction,
        tx_hash   = tx_hash,
    )


def sign_transaction(tx: DAITxData, private_key_pem: str) -> DAITxData:
    """Sign *tx* and return a new :class:`DAITxData` with ``signature`` and
    ``signing_public_key`` populated.

    Raises :class:`ValueError` if ``tx.tx_hash`` is not set (call
    :func:`build_transfer` first).
    """
    if not tx.tx_hash:
        raise ValueError("tx.tx_hash missing — call build_transfer() first")
    _, Encoding, PrivateFormat, PublicFormat, NoEncryption, load_pem_private_key = _import_crypto()
    priv    = load_pem_private_key(private_key_pem.encode(), password=None)
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()  # type: ignore[attr-defined]
    signed  = sign_hybrid(tx.tx_hash, private_key_pem)
    return dataclasses.replace(
        tx,
        signature          = signed["signature"],
        signing_public_key = pub_pem,
        mldsa_signature    = signed["mldsaSignature"],
        mldsa_public_key   = signed["mldsaPublicKey"],
    )


# ── Job fee payment ──────────────────────────────────────────────────────────

def compute_job_payment_hash(
    job_id: str,
    requester_address: str,
    miner_address: str,
    amount: int,
    nonce: int,
    currency: str | None = None,
) -> str:
    """Compute the canonical payment hash for a job fee.

    Binds the fee to one specific job + miner + amount + nonce, so a signature
    over it can't be replayed against a different job or a higher budget. Must
    byte-for-byte match the node's own ``computeJobPaymentHash`` — uses compact
    JSON separators (no whitespace), matching JavaScript's ``JSON.stringify``.
    """
    fields = {
        "jobId":            job_id,
        "requesterAddress": requester_address,
        "minerAddress":     miner_address,
        "amount":           amount,
        "nonce":            nonce,
    }
    # LOCKSTEP with the node: currency is the SIXTH key ONLY when non-DAI.
    if currency and currency != "DAI":
        fields["currency"] = currency
    payload = json.dumps(fields, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def sign_job_payment(
    job_id: str,
    requester_address: str,
    miner_address: str,
    amount: int,
    nonce: int,
    private_key_pem: str,
    currency: str | None = None,
) -> dict:
    """Sign a fee payment authorizing a fee-required job (skill execution, or a
    model/dataset compute job).

    The result goes in the ``paymentTx`` field of a ``POST /job`` request — the
    node verifies both signatures and debits the requester's balance before it
    will run the job at all.
    """
    tx_hash = compute_job_payment_hash(job_id, requester_address, miner_address, amount, nonce, currency)
    signed = sign_hybrid(tx_hash, private_key_pem)
    return {
        "txHash": tx_hash,
        "signature": signed["signature"],
        "mldsaSignature": signed["mldsaSignature"],
        "mldsaPublicKey": signed["mldsaPublicKey"],
    }
