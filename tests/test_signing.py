"""Tests for poh_sdk.signing utilities — no network required."""
import base64
import hashlib
import json
import pytest

cryptography = pytest.importorskip("cryptography")

from poh_sdk.signing import (
    generate_key_pair,
    derive_address_from_signing_key,
    sign_data,
    create_signing_proof,
    create_rotation_proof,
    compute_tx_hash,
    compute_job_payment_hash,
    sign_job_payment,
    sign_hybrid,
    build_transfer,
    sign_transaction,
    DAITxData,
    open_channel,
    feedback_sign_bytes,
    EMPTY_RECEIPT_HASH,
)


# ── generate_key_pair ─────────────────────────────────────────────────────────

def test_generate_key_pair_returns_pem_strings_and_address():
    priv_pem, pub_pem, address = generate_key_pair()
    assert "-----BEGIN PRIVATE KEY-----" in priv_pem
    assert "-----BEGIN PUBLIC KEY-----" in pub_pem
    assert address == derive_address_from_signing_key(pub_pem)
    assert address.startswith("dai") and len(address) == 43


def test_generate_key_pair_produces_different_keys_each_call():
    priv1, pub1, addr1 = generate_key_pair()
    priv2, pub2, addr2 = generate_key_pair()
    assert priv1 != priv2
    assert pub1 != pub2
    assert addr1 != addr2


# ── sign_data / create_signing_proof ──────────────────────────────────────────

def test_sign_data_returns_base64_string():
    priv_pem, _, _ = generate_key_pair()
    sig = sign_data("hello world", priv_pem)
    assert isinstance(sig, str)
    # Ed25519 sig = 64 bytes → standard base64 = 88 chars
    assert len(base64.b64decode(sig)) == 64


def test_sign_data_is_deterministic():
    priv_pem, _, _ = generate_key_pair()
    sig1 = sign_data("same message", priv_pem)
    sig2 = sign_data("same message", priv_pem)
    assert sig1 == sig2


def test_sign_data_differs_for_different_messages():
    priv_pem, _, _ = generate_key_pair()
    sig1 = sign_data("message-A", priv_pem)
    sig2 = sign_data("message-B", priv_pem)
    assert sig1 != sig2


def test_create_signing_proof_equals_sign_data_of_address():
    priv_pem, pub_pem, address = generate_key_pair()
    proof = create_signing_proof(address, priv_pem)
    direct = sign_data(address, priv_pem)
    assert proof == direct
    assert address == derive_address_from_signing_key(pub_pem)


def test_create_rotation_proof_is_deterministic():
    priv_pem, pub_pem, address = generate_key_pair()
    new_pub = pub_pem  # same key for test determinism
    p1 = create_rotation_proof(address, new_pub, priv_pem)
    p2 = create_rotation_proof(address, new_pub, priv_pem)
    assert p1 == p2


def test_sign_data_can_be_verified_with_public_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    priv_pem, pub_pem, _ = generate_key_pair()
    message = "verify me"
    sig_b64 = sign_data(message, priv_pem)
    sig_bytes = base64.b64decode(sig_b64)

    pub_key = load_pem_public_key(pub_pem.encode())
    # Should NOT raise — raises InvalidSignature on failure
    pub_key.verify(sig_bytes, message.encode())


# ── compute_tx_hash ───────────────────────────────────────────────────────────

def test_compute_tx_hash_returns_64_char_hex():
    h = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1700000000000, "")
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)


def test_compute_tx_hash_is_deterministic():
    args = ("daiA", "daiB", 5_000_000_000, 1000, 3, 1700000000000, "test")
    h1 = compute_tx_hash(*args)
    h2 = compute_tx_hash(*args)
    assert h1 == h2


def test_compute_tx_hash_differs_for_different_amounts():
    base = ("daiA", "daiB", 0, 0, 1, 1700000000000, "")
    h1 = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1700000000000, "")
    h2 = compute_tx_hash("daiA", "daiB", 2_000_000_000, 0, 1, 1700000000000, "")
    assert h1 != h2


def test_compute_tx_hash_matches_sha256_of_canonical_json():
    # Must use compact separators (no whitespace) — this must byte-for-byte match the
    # node's JSON.stringify() output, since the node recomputes and verifies this hash
    # server-side (see WalletManager.applyTransaction in miner/node).
    from_addr, to, amount, fee, nonce, timestamp, memo = "daiA", "daiB", 1_000_000_000, 0, 1, 1700000000000, ""
    canonical = json.dumps(
        {"from": from_addr, "to": to, "amount": amount, "fee": fee,
         "nonce": nonce, "timestamp": timestamp, "memo": memo},
        separators=(",", ":"),
    )
    expected = hashlib.sha256(canonical.encode()).hexdigest()
    assert compute_tx_hash(from_addr, to, amount, fee, nonce, timestamp, memo) == expected


def test_openapi_instruction_hashes_after_memo_with_sorted_keys():
    from poh_sdk.signing import normalize_openapi_instruction
    messy = {
        "servers": [{"url": "https://agent.example/v1"}],
        "openapi": "3.0.3",
        "info": {"version": "1", "title": "Bridge DAI"},
        "paths": {
            "/bridge": {
                "post": {
                    "x-request": {"hops": 2, "dryRun": False, "chain": "solana", "amount": "1.5"},
                    "operationId": "bridgeTransfer",
                }
            }
        },
    }
    digest = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1700000000000, "", None, messy)
    assert digest == "1756b59d80144cf624b07ab1f4b44361809bbdb44fa14a47a4043d1e0b194371"
    plain = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1700000000000, "")
    assert compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1700000000000, "", None, None) == plain
    assert digest != plain
    norm = normalize_openapi_instruction(messy)
    assert list(norm)[0] == "info"
    assert norm["paths"]["/bridge"]["post"]["operationId"] == "bridgeTransfer"


# ── build_transfer ────────────────────────────────────────────────────────────

def test_build_transfer_converts_dai_to_μdai():
    tx = build_transfer("daiA", "daiB", 1.5, 3)
    assert tx.amount == 1_500_000_000


def test_build_transfer_sets_all_fields():
    tx = build_transfer("daiA", "daiB", 0.001, 5, fee=100, memo="memo text")
    assert tx.from_addr == "daiA"
    assert tx.to == "daiB"
    assert tx.amount == 1_000_000
    assert tx.fee == 100
    assert tx.nonce == 5
    assert tx.memo == "memo text"
    assert isinstance(tx.timestamp, int) and tx.timestamp > 0
    assert isinstance(tx.tx_hash, str) and len(tx.tx_hash) == 64


def test_build_transfer_tx_hash_is_correct():
    tx = build_transfer("daiA", "daiB", 1.0, 1)
    expected = compute_tx_hash(tx.from_addr, tx.to, tx.amount, tx.fee, tx.nonce, tx.timestamp, tx.memo)
    assert tx.tx_hash == expected


# ── sign_transaction ──────────────────────────────────────────────────────────

def test_sign_transaction_fills_in_signature_and_public_key():
    priv_pem, pub_pem, _ = generate_key_pair()
    tx = build_transfer("daiA", "daiB", 2.0, 1)
    signed = sign_transaction(tx, priv_pem)
    assert signed.signature is not None and len(base64.b64decode(signed.signature)) == 64
    assert "-----BEGIN PUBLIC KEY-----" in (signed.signing_public_key or "")
    assert len(base64.b64decode(signed.mldsa_public_key)) == 1952
    assert len(base64.b64decode(signed.mldsa_signature)) == 3309
    assert signed.tx_hash == tx.tx_hash


def test_sign_transaction_raises_when_tx_hash_missing():
    priv_pem, _, _ = generate_key_pair()
    tx = DAITxData(from_addr="daiA", to="daiB", amount=1_000_000_000,
                   fee=0, nonce=1, timestamp=1700000000000, memo="")
    with pytest.raises(ValueError, match="tx.tx_hash missing"):
        sign_transaction(tx, priv_pem)


def test_sign_transaction_preserves_original_fields():
    priv_pem, _, _ = generate_key_pair()
    tx = build_transfer("daiA", "daiB", 3.0, 7, fee=500, memo="hello")
    signed = sign_transaction(tx, priv_pem)
    assert signed.from_addr == tx.from_addr
    assert signed.to == tx.to
    assert signed.amount == tx.amount
    assert signed.nonce == tx.nonce
    assert signed.memo == tx.memo


def test_sign_transaction_signature_verifies_with_matching_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    priv_pem, pub_pem, _ = generate_key_pair()
    tx = build_transfer("daiA", "daiB", 1.0, 1)
    signed = sign_transaction(tx, priv_pem)

    sig_bytes = base64.b64decode(signed.signature)
    pub_key = load_pem_public_key(pub_pem.encode())
    # Verifying the tx_hash bytes — should not raise
    pub_key.verify(sig_bytes, signed.tx_hash.encode())


def test_to_dict_includes_all_fields_when_signed():
    priv_pem, _, _ = generate_key_pair()
    tx = build_transfer("daiA", "daiB", 1.0, 1)
    signed = sign_transaction(tx, priv_pem)
    d = signed.to_dict()
    assert d["from"] == "daiA"
    assert d["to"] == "daiB"
    assert "txHash" in d
    assert "signature" in d
    assert "signingPublicKey" in d
    assert len(base64.b64decode(d["mldsaPublicKey"])) == 1952
    assert len(base64.b64decode(d["mldsaSignature"])) == 3309


# ── job payment ────────────────────────────────────────────────────────────────

def test_compute_job_payment_hash_returns_64_char_hex():
    h = compute_job_payment_hash("job-1", "daiA", "daiMiner", 500_000_000, 0)
    assert len(h) == 64
    int(h, 16)  # raises if not valid hex


def test_compute_job_payment_hash_is_deterministic():
    args = ("job-1", "daiA", "daiMiner", 500_000_000, 0)
    assert compute_job_payment_hash(*args) == compute_job_payment_hash(*args)


def test_compute_job_payment_hash_differs_for_different_amounts():
    h1 = compute_job_payment_hash("job-1", "daiA", "daiMiner", 500_000_000, 0)
    h2 = compute_job_payment_hash("job-1", "daiA", "daiMiner", 999_000_000, 0)
    assert h1 != h2


def test_compute_job_payment_hash_matches_node_reference_value():
    # Fixed value computed by the node's own algorithm — crypto.createHash('sha256')
    # .update(JSON.stringify({jobId,requesterAddress,minerAddress,amount,nonce}))
    # .digest('hex') — for these exact inputs. The node recomputes and verifies this
    # hash server-side, so any mismatch here means real jobs submitted by this SDK
    # would be rejected outright.
    h = compute_job_payment_hash("job-abc", "daiAlice", "daiMiner", 500_000_000, 3)
    assert h == "801deeac9ce07b1931954d9e50569f8c4521c1f934fcecb00e831f172bcd46aa"


def test_sign_job_payment_returns_tx_hash_and_signature():
    priv_pem, pub_pem, _ = generate_key_pair()
    proof = sign_job_payment("job-1", "daiA", "daiMiner", 500_000_000, 0, priv_pem)
    assert proof["txHash"] == compute_job_payment_hash("job-1", "daiA", "daiMiner", 500_000_000, 0)
    assert len(base64.b64decode(proof["signature"])) == 64
    assert len(base64.b64decode(proof["mldsaPublicKey"])) == 1952
    assert len(base64.b64decode(proof["mldsaSignature"])) == 3309

    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    pub_key = load_pem_public_key(pub_pem.encode())
    pub_key.verify(base64.b64decode(proof["signature"]), proof["txHash"].encode())


def test_mldsa_public_key_matches_node_and_verifies_node_signature():
    """Fixed Ed25519 key (32 bytes of 0x11). Public key matches the node, and a
    signature the node produced under that key verifies here."""
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    pem = '-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIBERERERERERERERERERERERERERERERERERERERERER\n-----END PRIVATE KEY-----\n'
    signed = sign_hybrid('dai-mldsa65-v1-interop', pem)
    assert signed["mldsaPublicKey"] == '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'
    pub = MLDSA65PublicKey.from_public_bytes(base64.b64decode(signed["mldsaPublicKey"]))
    pub.verify(base64.b64decode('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'), 'dai-mldsa65-v1-interop'.encode())


def test_open_channel_signs_the_state_hash():
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    priv, _, address = generate_key_pair()
    provider = "dai" + ("ab" * 20)
    opened = open_channel({
        "channelId": "cd" * 32,
        "cap": 1_000_000_000,
        "provider": provider,
        "requester": address,
        "subject": {"kind": "program", "id": "chess-1"},
        "expires": 500,
    }, priv)
    assert opened["type"] == "channel-open"
    assert opened["seq"] == 0
    assert opened["spent"] == 0
    assert opened["receiptHash"] == EMPTY_RECEIPT_HASH
    assert EMPTY_RECEIPT_HASH == hashlib.sha256(b"").hexdigest()
    state = {k: opened[k] for k in (
        "v", "channelId", "seq", "cap", "spent", "receiptHash",
        "provider", "requester", "subject", "expires",
    )}
    canonical = json.dumps(state, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    pub = load_pem_public_key(opened["signingPublicKey"].encode())
    pub.verify(base64.b64decode(opened["signature"]), digest.encode())
    with pytest.raises(Exception):
        pub.verify(base64.b64decode(opened["signature"]), canonical.encode())
    assert len(base64.b64decode(opened["mldsaPublicKey"])) == 1952
    assert len(base64.b64decode(opened["mldsaSignature"])) == 3309
    low, penalty = feedback_sign_bytes("j", "daiM", "daiR", 1)
    assert penalty == 5
    assert "stepId" not in low
    _, neutral = feedback_sign_bytes("j", "daiM", "daiR", 3)
    assert neutral == 0
