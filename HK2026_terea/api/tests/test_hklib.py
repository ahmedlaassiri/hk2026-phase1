"""Vérifie la bibliothèque de référence contre les vecteurs officiels du kit.

Depuis votre dossier d'équipe :  python -m pytest api/tests -q
Si le kit n'est pas à côté de votre dossier, indiquez HK_KIT_VECTORS=<kit>/KIT/test-vectors.
"""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import batch, hklib  # noqa: E402


def _vectors() -> Path:
    env = os.environ.get("HK_KIT_VECTORS")
    if env:
        return Path(env)
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT/test-vectors"):
            return candidate
    pytest.skip("KIT/test-vectors introuvable : définir HK_KIT_VECTORS")


def load(name: str) -> dict:
    return json.loads((_vectors() / name).read_text(encoding="utf-8"))


def test_canonicalization():
    v = load("canonicalization.json")
    assert hklib.canonical_json(v["input"]).decode("utf-8") == v["canonical_utf8"]


def test_pow():
    v = load("pow.json")
    for level, bits in (("valid_6_bits", 6), ("valid_8_bits", 8)):
        case = v[level]
        assert hklib.pow_digest(v["challenge"], v["payload_hash"], case["nonce"]).hex() == case["digest_hex"]
        assert hklib.pow_ok(v["challenge"], v["payload_hash"], case["nonce"], bits)


def test_merkle():
    v = load("merkle.json")
    leaves = hklib.merkle_leaves(v["events"])
    assert [leaf.hex() for leaf in leaves] == v["leaves_hex"]
    assert hklib.merkle_root(leaves) == v["root_hex"]
    proof = v["proof"]
    assert hklib.merkle_proof(leaves, proof["event_index"]) == proof["siblings"]
    assert hklib.verify_merkle_proof(proof["leaf_hex"], proof["siblings"], v["root_hex"])


def test_custody():
    v = load("custody.json")
    assert hklib.custody_hash(**v["fields"]) == v["current_hash"]


def test_ecdsa():
    v = load("ecdsa-valid.json")
    key = hklib.load_public_key(v["public_key_spki_der_b64"])
    logs = json.loads(bytes.fromhex(v["signed_bytes_hex"]).decode("utf-8"))
    signature = next(v[k] for k in v if "signature" in k and k.endswith("b64"))
    assert hklib.verify_signature(key, logs, signature)


def test_record_encoder_preserves_signed_bytes():
    vector = load("ecdsa-valid.json")
    signed_bytes = bytes.fromhex(vector["signed_bytes_hex"])
    records = json.loads(signed_bytes)
    assert b"[" + b",".join(batch.encode_record(record) for record in records) + b"]" == signed_bytes
    record = {"z": "é漢😀\n\t\b\\\"\u2028", "a": 200, "n": None, "b": True}
    assert batch.encode_record(record) == hklib.canonical_json(record)


def sample_batch():
    path = _vectors().parent / "sample-corpus" / "01-normal-batch.json"
    if not path.exists():
        pytest.skip("KIT/sample-corpus unavailable")
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("field,value", [
    ("status", True), ("status", 200.0), ("status", "200"), ("status", 600),
    ("src_ip", "x"), ("actor", "a\0b"), ("source_node", "é" * 65),
    ("free_text", "a" * 4097), ("timestamp", "2026-02-30T00:00:00Z"),
    ("timestamp", "2026-02-01"), ("event_type", "invalid"), ("extra", 0),
    ("source_type", None), ("log_id", "1234"),
])
def test_strict_event_validation(field, value):
    data = sample_batch()
    assert batch.valid_batch(data)
    data["logs"][0][field] = value
    assert not batch.valid_batch(data)


def test_preparation_preserves_input_and_pseudonyms():
    data = sample_batch()
    original = hklib.canonical_json(data)
    leaves = hklib.merkle_leaves(data["logs"])
    rows, archives, _ = batch.prepare_events(data, "test", {}, leaves)
    assert original == hklib.canonical_json(data)
    for raw, row, archive in zip(data["logs"], rows, archives, strict=True):
        for i, field in enumerate(("src_ip", "dst_ip", "subject_id", "actor"), start=5):
            assert row[i] == archive[field + "_pseudo"] == hklib.pseudonym("test", raw[field])
        assert archive["encrypted_content"] is None
