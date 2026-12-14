"""Validate signed batches and prepare records for durable ingestion."""

from __future__ import annotations

import base64
import hmac
import re
from collections import Counter, deque
from datetime import datetime
from functools import cache
from os import urandom
from uuid import UUID

import orjson
from pydantic_core import SchemaValidator, core_schema as cs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


UUID_TEXT = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)")
BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
HASH = re.compile(r"[0-9a-f]{64}")
BATCH_FIELDS = set("batch_id created_at source_module public_key payload_hash signature pow_challenge pow_nonce pow_difficulty logs".split())
EVENT_FIELDS = set("log_id timestamp source_type source_node src_ip dst_ip subject_id actor action status free_text event_type".split())
EVENT_TEXT_LIMITS = {
    "source_node": (1, 64), "src_ip": (2, 45), "dst_ip": (2, 45),
    "subject_id": (1, 128), "actor": (1, 128), "action": (1, 512),
    "free_text": (0, 4096),
}
EVENT_TYPES = ("normal", "ddos", "brute_force", "sqli", "secret_leak")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
PERSONAL_FIELDS = ("src_ip", "dst_ip", "subject_id", "actor", "free_text")


def timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise ValueError("invalid timestamp")
    return datetime.fromisoformat(value.upper().replace("Z", "+00:00"))


def text_field(value, minimum: int, maximum: int) -> bool:
    return (
        isinstance(value, str) and minimum <= len(value) <= maximum
        and "\0" not in value and (value.isascii() or not _SURROGATE.search(value))
    )


# A strict validator compiled once. Never coerce or replace signed values.
_EVENT_SCHEMA = {
    key: cs.str_schema(min_length=lo, max_length=hi, pattern=r"^[^\x00]*$")
    for key, (lo, hi) in EVENT_TEXT_LIMITS.items()
}
_EVENT_SCHEMA.update(
    log_id=cs.str_schema(pattern="^" + UUID_TEXT.pattern + "$"),
    timestamp=cs.str_schema(pattern="^" + TIMESTAMP.pattern + "$"),
    source_type=cs.literal_schema(["http", "ssh", "db"]),
    event_type=cs.literal_schema(list(EVENT_TYPES)),
    status=cs.int_schema(ge=0, le=599),
)
_EVENT_VALIDATOR = SchemaValidator(cs.list_schema(cs.typed_dict_schema(
    {k: cs.typed_dict_field(v, required=True) for k, v in _EVENT_SCHEMA.items()},
    extra_behavior="forbid",
)))


def valid_batch(batch) -> bool:
    if not isinstance(batch, dict) or batch.keys() != BATCH_FIELDS:
        return False
    if not isinstance(batch["logs"], list) or not 1 <= len(batch["logs"]) <= 500:
        return False
    limits = {"batch_id": (36, 36), "source_module": (1, 64), "public_key": (80, 1024),
              "payload_hash": (64, 64), "signature": (80, 256), "pow_challenge": (8, 128)}
    if not all(text_field(batch[key], *bounds) for key, bounds in limits.items()):
        return False
    if not (
        UUID_TEXT.fullmatch(batch["batch_id"])
        and HASH.fullmatch(batch["payload_hash"])
        and BASE64.fullmatch(batch["public_key"])
        and BASE64.fullmatch(batch["signature"])
        and type(batch["pow_nonce"]) is int and 0 <= batch["pow_nonce"] <= 2**63 - 1
        and type(batch["pow_difficulty"]) is int and batch["pow_difficulty"] in (6, 8)
    ):
        return False
    try:
        timestamp(batch["created_at"])
        if not _EVENT_VALIDATOR.isinstance_python(batch["logs"], strict=True):
            return False
        for value in {event["timestamp"] for event in batch["logs"]}:
            datetime.fromisoformat(value.upper())
    except ValueError:
        return False
    return True


class PowWindow:
    def __init__(self):
        self.batches = deque()
        self.total = 0

    def count(self, now: float, events: int = 0) -> int:
        while self.batches and self.batches[0][0] <= now - 1:
            _, expired = self.batches.popleft()
            self.total -= expired
        if events:
            self.batches.append((now, events))
            self.total += events
        return self.total


_SECRET_PATTERNS = (
    ("key", r"-----BEGIN [^-\n]*PRIVATE KEY-----(?s:.*?)(?:-----END [^-\n]*PRIVATE KEY-----|\Z)"),
    ("cookie", r"\b(?:set-cookie|cookie)\s*:\s*[^\r\n]+"),
    ("token", r"\bbearer\s+[^\s,;]+|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ("key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("password", r"""\b(?:pass(?:word|wd)?|pwd)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;&}]+)"""),
    ("key", r"""\b(?:api[-_ ]?key|private[-_ ]?key|client[-_ ]?secret|secret|access[-_ ]?key|x-api-key)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;&}]+)"""),
    ("token", r"""\b(?:access[-_ ]?token|refresh[-_ ]?token|token|authorization)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;&}]+)"""),
    ("cookie", r"""\b(?:session[-_]?id|session[-_]?cookie|cookie)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;&}]+)"""),
)
_SECRET_PATTERN = re.compile(
    "|".join(f"(?P<pattern{index}>{pattern})" for index, (_, pattern) in enumerate(_SECRET_PATTERNS)),
    re.IGNORECASE,
)
_SECRET_KINDS = {f"pattern{index}": kind for index, (kind, _) in enumerate(_SECRET_PATTERNS)}


def redact(value: str, counts: Counter) -> str:
    lowered = value.lower()
    if (
        ":" not in value and "=" not in value and "-----" not in value
        and "bearer" not in lowered and "akia" not in lowered and "asia" not in lowered and "eyj" not in lowered
    ):
        return value

    def replacement(match):
        kind = _SECRET_KINDS[match.lastgroup]
        counts[kind] += 1
        return f"[SECRET:{kind}]"

    return _SECRET_PATTERN.sub(replacement, value)


def seal(key: bytes, value: bytes, context: bytes) -> bytes:
    nonce = urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, value, context)


def unseal(key: bytes, value: bytes, context: bytes) -> bytes:
    return AESGCM(key).decrypt(value[:12], value[12:], context)


def event_context(batch_id, leaf_index) -> bytes:
    return f"hk2026:event:{batch_id}:{leaf_index}".encode()


def encode_record(record):
    """Canonical UTF-8 for records containing strings, integers, booleans and nulls."""
    return orjson.dumps(record, option=orjson.OPT_SORT_KEYS)


def prepare_events(batch, hmac_key, data_keys, leaves):
    batch_id = UUID(batch["batch_id"])
    batch_prefix = f"hk2026:event:{batch_id}:".encode("ascii")

    mac = hmac.new(hmac_key.encode(), digestmod="sha256")

    @cache
    def pseudonym(value):
        digest = mac.copy()
        digest.update(value.encode())
        return digest.hexdigest()[:16]

    @cache
    def event_time(value):
        return datetime.fromisoformat(value.upper())


    archives, rows = [], []
    redactions = Counter()
    encryptors = {subject: AESGCM(key) for subject, key in data_keys.items() if key is not None}
    nonces = urandom(12 * len(batch["logs"]))
    for index, event in enumerate(batch["logs"]):
        src, dst = pseudonym(event["src_ip"]), pseudonym(event["dst_ip"])
        subject, actor = pseudonym(event["subject_id"]), pseudonym(event["actor"])
        log_id = UUID(event["log_id"])
        archive = {
            "log_id": str(log_id), "timestamp": event["timestamp"],
            "source_type": event["source_type"], "status": event["status"], "event_type": event["event_type"],
            "leaf_index": index, "leaf_hash": leaves[index].hex(),
            "src_ip_pseudo": src, "dst_ip_pseudo": dst, "actor_pseudo": actor, "subject_id_pseudo": subject,
        }
        for field in ("source_node", "action"):
            value = redact(event[field], redactions)
            if (event["src_ip"] in value or event["dst_ip"] in value or
                    event["actor"] in value or event["subject_id"] in value):
                embedded = {event[identity] for identity in PERSONAL_FIELDS[:4] if event[identity] in value}
                for raw in sorted(embedded, key=len, reverse=True):
                    value = re.sub(r"(?<!\w)" + re.escape(raw) + r"(?!\w)", "[PERSONAL]", value)
            archive[field] = value
        personal = {field: redact(event[field], redactions) for field in PERSONAL_FIELDS}
        if event["event_type"] == "secret_leak":
            personal["free_text"] = "[REDACTED]"
        encryptor = encryptors.get(subject)
        if encryptor is not None:
            nonce = nonces[index * 12:(index + 1) * 12]
            encrypted = encryptor.encrypt(nonce, encode_record(personal), batch_prefix + str(index).encode("ascii"))
            archive["encrypted_content"] = base64.b64encode(nonce + encrypted).decode("ascii")
        else:
            archive["encrypted_content"] = None
        rows.append((log_id, batch_id, event_time(archive["timestamp"]),
                     archive["source_type"], archive["source_node"], src,
                     dst, subject, actor, archive["action"],
                     archive["status"], archive["event_type"], "[MASKED]", index, archive["leaf_hash"]))
        archives.append(archive)
    return rows, archives, redactions
