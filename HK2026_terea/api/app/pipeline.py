"""Commit accepted batches and retry archive replication independently of ingestion."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import zlib
from collections import OrderedDict
from datetime import datetime, timezone
from uuid import UUID

import orjson
import zstandard as zstd
from fastapi.responses import JSONResponse
from minio.error import S3Error
from psycopg.rows import dict_row

from . import batch, hklib

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
REJECTION_CODES = dict(structure=422, pow=429, hash=422, key=403, signature=403, clock=422, replay=409)
MAX_BATCH_BYTES = 32 * 1024 * 1024
LOGGER = logging.getLogger(__name__)


class ArchiveCache:
    """Bounded cache of sanitized immutable bytes. The SQL queue owns delivery."""
    def __init__(self, budget=128 * 1024 * 1024):
        self.items = OrderedDict()
        self.budget = budget
        self.used = 0

    def remember(self, identifier, body, manifest):
        size = len(body) + len(manifest)
        if size > self.budget or identifier in self.items:
            return
        while self.used + size > self.budget:
            _, (old_body, old_manifest) = self.items.popitem(last=False)
            self.used -= len(old_body) + len(old_manifest)
        self.items[identifier] = body, manifest
        self.used += size


def manifest_bytes(identifier, leaves, root, payload, expected):
    return batch.encode_record({
        "batch_id": str(identifier), "leaf_hashes": leaves,
        "merkle_root": root, "payload_hash": payload, "object_sha256": expected,
    })


def pow_difficulty(state, metrics, events=0):
    count = state.pow_window.count(time.monotonic(), events)
    difficulty = 8 if count > 20_000 else 6
    metrics.pow_window_events.set(count)
    metrics.pow_difficulty.set(difficulty)
    return difficulty


async def decay_pow(state, metrics):
    while True:
        pow_difficulty(state, metrics)
        await asyncio.sleep(0.2)


async def reject(request, envelope, cause, metrics):
    state = request.app.state
    identifier = envelope.get("batch_id")
    if not isinstance(identifier, str) or not batch.UUID_TEXT.fullmatch(identifier):
        identifier = None
    source = envelope.get("source_module")
    source = source if batch.text_field(source, 1, 64) else ""
    peer = request.client.host if request.client else ""
    sender = hklib.pseudonym(state.settings.hmac_key, f"{source}|{peer}")
    code = REJECTION_CODES[cause]
    async with state.db.connection() as conn:
        await conn.execute(
            "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s,%s,%s,%s)",
            (identifier, sender, cause, code),
        )
    metrics.batches.labels(result="rejected").inc()
    metrics.rejections.labels(cause=cause).inc()
    return JSONResponse({"detail": cause}, status_code=code)


async def receive(request, metrics):
    state = request.app.state
    body = bytearray()
    async for chunk in request.stream():
        if len(chunk) + len(body) > MAX_BATCH_BYTES:
            return await reject(request, {}, "structure", metrics)
        body.extend(chunk)
    started = time.perf_counter()
    try:
        envelope = orjson.loads(body)
    except (ValueError, RecursionError):
        envelope = None
    if not isinstance(envelope, dict):
        envelope = {}
    logs = envelope.get("logs")
    count = len(logs) if isinstance(logs, list) else 0
    metrics.logs_received.inc(count)
    difficulty = pow_difficulty(state, metrics, count)
    if not batch.valid_batch(envelope):
        return await reject(request, envelope, "structure", metrics)

    proof_valid = hklib.pow_ok(envelope["pow_challenge"], envelope["payload_hash"], envelope["pow_nonce"], difficulty)
    metrics.pow_validations.labels(result="accepted" if proof_valid else "rejected").inc()
    if not proof_valid:
        return await reject(request, envelope, "pow", metrics)
    event_bytes = [batch.encode_record(event) for event in logs]
    signed_bytes = b"[" + b",".join(event_bytes) + b"]"
    if hklib.sha256_hex(signed_bytes) != envelope["payload_hash"]:
        return await reject(request, envelope, "hash", metrics)
    try:
        fingerprint = hklib.key_fingerprint(envelope["public_key"])
    except ValueError:
        fingerprint = None
    if fingerprint != state.settings.generator_key_fingerprint or state.generator_key is None:
        return await reject(request, envelope, "key", metrics)
    if not hklib.verify_signature_bytes(state.generator_key, signed_bytes, envelope["signature"]):
        return await reject(request, envelope, "signature", metrics)
    created = batch.timestamp(envelope["created_at"])
    if abs((datetime.now(timezone.utc) - created).total_seconds()) >= 120:
        return await reject(request, envelope, "clock", metrics)
    leaves = [hashlib.sha256(event).digest() for event in event_bytes]
    async with state.ingestion_slots:
        accepted = await commit_batch(state, envelope, difficulty, leaves, metrics)
    if not accepted:
        return await reject(request, envelope, "replay", metrics)
    metrics.ingestion_seconds.observe(time.perf_counter() - started)
    metrics.logs_accepted.inc(count)
    metrics.batches.labels(result="accepted").inc()
    return JSONResponse({"batch_id": envelope["batch_id"], "accepted": count}, status_code=202)


async def load_subject_keys(conn, state, subjects):
    # In-flight writes can only retain ciphertext. A concurrent erasure destroys
    # the wrapping key row's value, and the conflict clause preserves its tombstone.
    cursor = await conn.execute(
        "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)"
        " ORDER BY subject_pseudo", (subjects,),
    )
    wrapped = dict(await cursor.fetchall())
    missing = [subject for subject in subjects if subject not in wrapped]
    if missing:
        keys = [batch.AESGCM.generate_key(bit_length=256) for _ in missing]
        values = [batch.seal(state.master_key, key, subject.encode()) for key, subject in zip(keys, missing)]
        await conn.execute(
            "INSERT INTO subject_keys(subject_pseudo, wrapped_key)"
            " SELECT * FROM unnest(%s::text[],%s::bytea[]) ORDER BY 1 ON CONFLICT DO NOTHING", (missing, values),
        )
        cursor = await conn.execute(
            "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)"
            " ORDER BY subject_pseudo", (missing,),
        )
        wrapped.update(await cursor.fetchall())
    return {subject: batch.unseal(state.master_key, value, subject.encode()) if value else None
            for subject, value in wrapped.items()}


async def commit_batch(state, envelope, difficulty, leaves, metrics):
    identifier = UUID(envelope["batch_id"])
    subjects = sorted({hklib.pseudonym(state.settings.hmac_key, subject) for subject in
                       {event["subject_id"] for event in envelope["logs"]}})
    root = hklib.merkle_root(leaves)
    async with state.db.connection() as conn:
        # Concurrent requests for this batch ID cannot both reach the write path.
        await conn.execute("SELECT pg_advisory_xact_lock(2026, hashtext(%s))", (str(identifier),))
        cursor = await conn.execute("SELECT 1 FROM custody WHERE batch_id=%s", (identifier,))
        if await cursor.fetchone():
            return False
        keys = await load_subject_keys(conn, state, subjects)
        rows, events, redactions = batch.prepare_events(envelope, state.settings.hmac_key, keys, leaves)
        archived = batch.encode_record({"batch_id": str(identifier), "logs": events})
        async with conn.cursor().copy(
            """COPY events (log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo,
               dst_ip_pseudo, subject_pseudo, actor_pseudo, action, status, event_type, content_masked,
               leaf_index, leaf_hash) FROM STDIN (FORMAT BINARY)"""
        ) as copy:
            copy.set_types(["uuid", "uuid", "timestamptz", "text", "text", "text", "text", "text", "text",
                            "text", "int4", "text", "text", "int4", "text"])
            for row in rows:
                await copy.write_row(row)
        # Only the chain append and queue insert must serialize across batch IDs.
        compressed = zstd.ZstdCompressor(level=1).compress(archived)
        object_hash = hklib.sha256_hex(archived)
        hashes = [leaf.hex() for leaf in leaves]
        await conn.execute("SELECT pg_advisory_xact_lock(2026001)")
        await conn.execute(
            """WITH new_batch AS (
                   SELECT %s::uuid AS id, %s::text AS original_id, %s::text AS source,
                          %s::text AS fingerprint, %s::text AS created, %s::integer AS count,
                          %s::text AS payload, %s::text AS root, %s::bigint AS nonce,
                          %s::integer AS difficulty, %s::text AS object_hash, %s::text[] AS leaves,
                          coalesce((SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1),
                                   repeat('0', 64)) AS parent
               ), appended AS (
                   INSERT INTO custody (batch_id, batch_id_original, source_module, key_fingerprint,
                       created_at, event_count, payload_hash, merkle_root, previous_hash, current_hash,
                       signature_valid, pow_nonce, pow_difficulty, object_sha256, leaf_hashes)
                   SELECT id, original_id, source, fingerprint, created, count, payload, root, parent,
                       encode(sha256(convert_to(concat_ws(':', parent, original_id, payload, root,
                           created, source, nonce, difficulty), 'UTF8')), 'hex'),
                       true, nonce, difficulty, object_hash, leaves
                   FROM new_batch RETURNING batch_id
               )
               INSERT INTO archive_jobs (batch_id, body) SELECT batch_id, %s FROM appended""",
            (identifier, envelope["batch_id"], envelope["source_module"], state.settings.generator_key_fingerprint,
             envelope["created_at"], len(rows), envelope["payload_hash"], root, envelope["pow_nonce"],
             difficulty, object_hash, hashes, compressed),
        )
    state.archive_cache.remember(identifier, archived, manifest_bytes(
        identifier, hashes, root, envelope["payload_hash"], object_hash))
    for kind, count in redactions.items():
        metrics.secret_redactions.labels(kind=kind).inc(count)
    return True


def archive_bytes(body):
    """Read queued bodies from both the original and compressed queue format."""
    if body.startswith(zstd.FRAME_HEADER):
        return zstd.ZstdDecompressor().decompress(body)
    return body if body.startswith(b"{") else zlib.decompress(body)


def archive_key(batch_id):
    return f"batches/{batch_id}.json"


def read_object(client, key, version_id=None):
    response = client.get_object(BUCKET, key, version_id=version_id)
    try:
        return response.read(), response.headers.get("x-amz-version-id")
    finally:
        response.close()
        response.release_conn()


def put_once(client, key, body, expected):
    try:
        result = client._put_object(BUCKET, key, body, {
            "Content-Type": "application/json", "If-None-Match": "*",
        })
        return result.version_id
    except S3Error as error:
        if error.code != "PreconditionFailed":
            raise
    stored, version = read_object(client, key)
    if hklib.sha256_hex(stored) != expected:
        raise ValueError("stored object does not match the custody hash")
    return version


def archive_job(client, node, job):
    key = archive_key(job["batch_id"])
    expected = job["object_sha256"]
    body, manifest = job["content"]
    if hklib.sha256_hex(body) != expected:
        raise ValueError("queued archive does not match the custody hash")
    version = put_once(client, key, body, expected)
    if node != "n1":
        put_once(client, f"{key}.manifest.json", manifest, hklib.sha256_hex(manifest))
    return {"key": key, "version_id": version, "sha256": expected,
            "replicated_at": datetime.now(timezone.utc).isoformat()}


def upload_group(client, node, jobs):
    """Keep each worker busy across a short group without waiting for the event loop."""
    results = []
    for job in jobs:
        try:
            results.append((job["batch_id"], archive_job(client, node, job)))
        except Exception as error:
            LOGGER.warning("Replication to %s failed (%s)", node, type(error).__name__)
            results.append((job["batch_id"], None))
            # Leave this worker's remaining jobs in the durable queue during an outage.
            break
    return results


async def replicate(state, node, metrics):
    # Cold stores write two objects per job (data and manifest).
    width = 4 if node == "n1" else 8
    while True:
        try:
            async with state.db.connection() as conn:
                async with conn.cursor(row_factory=dict_row, binary=True) as cursor:
                    await cursor.execute(
                        """SELECT j.batch_id, c.object_sha256
                           FROM archive_jobs j JOIN custody c USING (batch_id)
                           WHERE %s = ANY (j.pending) ORDER BY j.queued_at,j.batch_id LIMIT %s""", (node, width * 3),
                    )
                    jobs = await cursor.fetchall()
                    missing = []
                    for job in jobs:
                        job["content"] = state.archive_cache.items.get(job["batch_id"])
                        if job["content"] is None:
                            missing.append(job["batch_id"])
                    if missing:
                        await cursor.execute(
                            """SELECT j.batch_id, j.body, c.leaf_hashes, c.merkle_root,
                                      c.payload_hash, c.object_sha256
                               FROM archive_jobs j JOIN custody c USING (batch_id)
                               WHERE j.batch_id = ANY(%s)""", (missing,),
                        )
                        recovered = {}
                        for row in await cursor.fetchall():
                            identifier = row["batch_id"]
                            body = archive_bytes(row["body"])
                            manifest = manifest_bytes(identifier, row["leaf_hashes"], row["merkle_root"],
                                                      row["payload_hash"], row["object_sha256"])
                            recovered[identifier] = body, manifest
                            state.archive_cache.remember(identifier, body, manifest)
                        for job in jobs:
                            if job["content"] is None:
                                job["content"] = recovered[job["batch_id"]]
                pending = await conn.execute(
                    """SELECT count(*), coalesce(extract(epoch FROM now() - min(queued_at)), 0)
                       FROM archive_jobs WHERE %s = ANY(pending)""", (node,),
                )
                count, lag = await pending.fetchone()
                metrics.replication_pending.labels(node=node).set(count)
                metrics.replication_lag.labels(node=node).set(float(lag))
            completed = []
            groups = await asyncio.gather(*(
                asyncio.to_thread(upload_group, state.minio[node], node, jobs[i::width])
                for i in range(min(len(jobs), width))
            ))
            for group in groups:
                for identifier, outcome in group:
                    if outcome is None:
                        metrics.replication_writes.labels(node=node, result="failed").inc()
                    else:
                        completed.append((batch.encode_record({node: outcome}).decode(), identifier))
            if completed:
                identifiers = [identifier for _, identifier in completed]
                async with state.storage_updates, state.db.connection() as conn:
                    await conn.execute(
                        """UPDATE custody c SET storage=c.storage || v.info::jsonb
                           FROM unnest(%s::uuid[], %s::text[]) AS v(id,info)
                           WHERE c.batch_id=v.id""",
                        (identifiers, [info for info, _ in completed]),
                    )
                    await conn.execute(
                        "UPDATE archive_jobs SET pending=array_remove(pending,%s) WHERE batch_id=ANY(%s)",
                        (node, identifiers),
                    )
                    await conn.execute(
                        "DELETE FROM archive_jobs WHERE batch_id=ANY(%s) AND cardinality(pending)=0", (identifiers,),
                    )
                metrics.replication_writes.labels(node=node, result="ok").inc(len(completed))
            await asyncio.sleep(0.15 if not completed else 0)
        except Exception as error:
            LOGGER.warning("Replication queue unavailable (%s)", type(error).__name__)
            await asyncio.sleep(1)
