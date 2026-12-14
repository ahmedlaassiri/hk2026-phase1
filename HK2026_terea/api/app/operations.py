"""Archive integrity, forensic access, and privacy operations."""

from __future__ import annotations

import asyncio
import base64
import hmac
import io
import json
import time
from datetime import datetime, timezone
from uuid import UUID

from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from minio.error import S3Error
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from . import batch, hklib, pipeline

AUDIT_LOCK = 2026002
EXPORT_PER_MINUTE = 500


def utcnow():
    return datetime.now(timezone.utc)


def response(data, status=200):
    return JSONResponse(jsonable_encoder(data), status_code=status)


def authorized(provided, expected):
    return bool(expected) and hmac.compare_digest(provided.encode(), expected.encode())


def approved(request):
    settings = request.app.state.settings
    return authorized(request.headers.get("x-hk-approval-a", ""), settings.approval_a) and authorized(
        request.headers.get("x-hk-approval-b", ""), settings.approval_b
    )


def jury(request):
    return authorized(request.headers.get("authorization", ""), f"Bearer {request.app.state.settings.jury_token}") and bool(
        request.app.state.settings.jury_token
    )


def audit_hash(previous, at, action, role, case_id, reason, result, details):
    entry = [at.astimezone(timezone.utc).isoformat(), action, role, case_id, reason, result, details]
    return hklib.sha256_hex(previous.encode() + hklib.canonical_json(entry))


async def append_audit(conn, action, result, details, role=None, case_id=None, reason=None):
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK,))
    cursor = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    head = await cursor.fetchone()
    previous = head[0] if head else hklib.GENESIS_HASH
    at = utcnow()
    current = audit_hash(previous, at, action, role, case_id, reason, result, details)
    await conn.execute(
        """INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (at, action, role, case_id, reason, result, Jsonb(details), previous, current),
    )


async def chain_status(state, metrics):
    async with state.db.connection() as conn:
        custody = await conn.execute(
            """SELECT previous_hash, coalesce(batch_id_original,batch_id::text), payload_hash,
                      merkle_root, created_at, source_module, pow_nonce, pow_difficulty, current_hash
               FROM custody ORDER BY seq"""
        )
        previous = hklib.GENESIS_HASH
        custody_valid = True
        async for row in custody:
            if row[0] != previous or hklib.custody_hash(*row[:-1]) != row[-1]:
                custody_valid = False
                break
            previous = row[-1]
        audit = await conn.execute(
            """SELECT previous_hash,at,action,role,case_id,reason,result,details,current_hash
               FROM audit_log ORDER BY seq"""
        )
        previous = hklib.GENESIS_HASH
        audit_valid = True
        async for row in audit:
            if row[0] != previous or audit_hash(*row[:-1]) != row[-1]:
                audit_valid = False
                break
            previous = row[-1]
    state.custody_valid = custody_valid
    metrics.chain_valid.labels(chain="custody").set(int(custody_valid))
    metrics.chain_valid.labels(chain="audit").set(int(audit_valid))


async def timestamped_status(state):
    async with state.db.connection() as conn:
        cursor = await conn.execute(
            """SELECT count(*), count(*) FILTER (WHERE status='open'), count(*) FILTER (WHERE status='restored')
               FROM integrity_incidents"""
        )
        total, active, restored = await cursor.fetchone()
    return {
        "last_verification": state.last_verification,
        "incidents": total, "open_incidents": active, "restorations": restored,
        "chain_valid": state.custody_valid,
    }


async def inspect_archive(state, metrics, row):
    identifier, expected, storage = row
    key = pipeline.archive_key(identifier)
    found = None
    try:
        body, _ = await asyncio.to_thread(pipeline.read_object, state.minio["n1"], key)
        found = hklib.sha256_hex(body)
    except S3Error as error:
        if error.code not in ("NoSuchKey", "NoSuchObject"):
            raise
    metrics.integrity_objects_verified.inc()
    if found == expected:
        return identifier
    async with state.db.connection() as conn:
        cursor = await conn.execute(
            "SELECT id FROM integrity_incidents WHERE batch_id=%s AND node='n1' AND status='open'",
            (identifier,),
        )
        existing = await cursor.fetchone()
        if existing:
            incident = existing[0]
        else:
            cursor = await conn.execute(
                """INSERT INTO integrity_incidents (batch_id,node,object_key,expected_sha256,found_sha256)
                   VALUES (%s,'n1',%s,%s,%s) RETURNING id""", (identifier, key, expected, found),
            )
            incident = (await cursor.fetchone())[0]
            await append_audit(conn, "integrity_incident", "success", {"batch_id": str(identifier), "node": "n1"})
        await conn.execute("UPDATE custody SET integrity_status='corrupt',last_verified_at=now() WHERE batch_id=%s",
                           (identifier,))
    if not existing:
        metrics.integrity_incidents.inc()
        metrics.audit_entries.labels(action="integrity_incident", result="success").inc()
    if "n2" not in storage:
        return
    body, _ = await asyncio.to_thread(
        pipeline.read_object, state.minio["n2"], key, storage["n2"].get("version_id")
    )
    if hklib.sha256_hex(body) != expected:
        return
    result = await asyncio.to_thread(
        state.minio["n1"].put_object, pipeline.BUCKET, key, io.BytesIO(body), len(body),
        content_type="application/json",
    )
    repaired, _ = await asyncio.to_thread(pipeline.read_object, state.minio["n1"], key)
    if hklib.sha256_hex(repaired) != expected:
        return
    async with state.db.connection() as conn:
        await conn.execute(
            "UPDATE integrity_incidents SET status='restored',resolved_at=now() WHERE id=%s", (incident,),
        )
        await conn.execute(
            """UPDATE custody SET integrity_status='restored',last_verified_at=now(),storage=storage || %s
               WHERE batch_id=%s""",
            (Jsonb({"n1": {"key": key, "version_id": result.version_id, "sha256": expected}}), identifier),
        )
        await append_audit(conn, "restore", "success", {"batch_id": str(identifier), "source": "n2", "target": "n1"})
    metrics.restorations.labels(source="n2", target="n1").inc()
    metrics.audit_entries.labels(action="restore", result="success").inc()


async def verify_archives(state, metrics):
    async with state.integrity_lock:
        started = time.monotonic()
        async with state.db.connection() as conn:
            cursor = await conn.execute(
                """SELECT batch_id,object_sha256,storage FROM custody
                   WHERE jsonb_exists(storage,'n1')
                   ORDER BY (received_at >= now() - interval '60 seconds') DESC,
                            last_verified_at ASC NULLS FIRST, seq LIMIT 128"""
            )
            entries = await cursor.fetchall()
        healthy = []
        for start in range(0, len(entries), 16):
            if start and time.monotonic() - started >= 1.5:
                break
            results = await asyncio.gather(
                *(inspect_archive(state, metrics, row) for row in entries[start:start + 16]), return_exceptions=True
            )
            for result in results:
                if isinstance(result, Exception):
                    pipeline.LOGGER.warning("Archive verification failed (%s)", type(result).__name__)
                elif result is not None:
                    healthy.append(result)
        if healthy:
            async with state.storage_updates, state.db.connection() as conn:
                await conn.execute(
                    """UPDATE custody SET last_verified_at=now(),
                       integrity_status=CASE WHEN integrity_status='restored' THEN 'restored' ELSE 'valid' END
                       WHERE batch_id=ANY(%s)""", (healthy,),
                )
        await chain_status(state, metrics)
        state.last_verification = utcnow()
        metrics.integrity_last_verification.set(state.last_verification.timestamp())
        metrics.integrity_verification_seconds.observe(time.monotonic() - started)


async def integrity_watch(state, metrics):
    while True:
        started = time.monotonic()
        try:
            await verify_archives(state, metrics)
        except Exception as error:
            pipeline.LOGGER.warning("Integrity pass failed (%s)", type(error).__name__)
        await asyncio.sleep(max(0.2, min(3, state.settings.integrity_interval_s) - (time.monotonic() - started)))


def node_usage(client):
    objects = list(client.list_objects(pipeline.BUCKET, prefix="batches/", recursive=True))
    return len(objects), sum(item.size or 0 for item in objects)


async def storage_status(state):
    async with state.db.connection() as conn:
        cursor = await conn.execute(
            "SELECT node, min(queued_at) FROM archive_jobs CROSS JOIN LATERAL unnest(pending) AS node GROUP BY node"
        )
        pending = dict(await cursor.fetchall())

    async def status(node):
        count = size = 0
        healthy = False
        try:
            count, size = await asyncio.to_thread(node_usage, state.minio[node])
            healthy = True
        except Exception as error:
            pipeline.LOGGER.warning("Archive status unavailable for %s (%s)", node, type(error).__name__)
        queued = pending.get(node)
        return node, {"healthy": healthy, "object_count": count, "size_bytes": size,
                      "replication_lag_seconds": (utcnow() - queued).total_seconds() if queued else 0,
                      "object_lock_mode": "COMPLIANCE" if node != "n1" else None}

    nodes = dict(await asyncio.gather(*(status(node) for node in pipeline.NODES)))
    return response({"timestamp": utcnow(), "nodes": nodes})


async def deny(state, metrics, cause, role=None, case_id=None):
    metrics.forensic_denials.labels(reason=cause).inc()
    metrics.forensic_access.labels(result="denied").inc()
    async with state.db.connection() as conn:
        await append_audit(conn, "forensic_denied", "denied", {"cause": cause}, role, case_id)
    metrics.audit_entries.labels(action="forensic_denied", result="denied").inc()
    return response({"detail": cause}, 429 if cause == "export" else 403)


async def archive_content(state, row):
    key = pipeline.archive_key(row["batch_id"])
    for node in ("n2", "n3", "n1"):
        if node not in row["storage"]:
            continue
        try:
            version_id = row["storage"][node].get("version_id")
            data, _ = await asyncio.to_thread(pipeline.read_object, state.minio[node], key, version_id)
            if hklib.sha256_hex(data) == row["object_sha256"]:
                return json.loads(data)["logs"][row["leaf_index"]]["encrypted_content"]
        except Exception as error:
            pipeline.LOGGER.warning("Forensic read failed from %s (%s)", node, type(error).__name__)
    async with state.db.connection() as conn:
        cursor = await conn.execute("SELECT body FROM archive_jobs WHERE batch_id=%s", (row["batch_id"],))
        queued = await cursor.fetchone()
    if queued:
        data = pipeline.archive_bytes(queued[0])
        if hklib.sha256_hex(data) == row["object_sha256"]:
            return json.loads(data)["logs"][row["leaf_index"]]["encrypted_content"]
    raise LookupError("archive unavailable")


async def search(request, metrics):
    state = request.app.state
    if request.headers.get("x-hk-role") != "investigator":
        return await deny(state, metrics, "role")
    case = request.headers.get("x-hk-case-id", "").strip()
    if not case:
        return await deny(state, metrics, "case", "investigator")
    case_id = hklib.pseudonym(state.settings.hmac_key, case)
    reason = request.headers.get("x-hk-reason", "").strip()
    if not 20 <= len(reason) <= 300:
        return await deny(state, metrics, "reason", "investigator", case_id)
    params = request.query_params
    query = params.get("q", "").strip()
    try:
        limit = int(params.get("limit", params.get("page_size", "100")))
        offset = int(params.get("offset", str((int(params.get("page", "1")) - 1) * limit)))
    except ValueError:
        return response({"detail": "pagination"}, 422)
    if not 1 <= limit <= 100 or not 0 <= offset < EXPORT_PER_MINUTE:
        return await deny(state, metrics, "export", "investigator", case_id)
    if not query or not batch.text_field(query, 1, 64):
        return response({"detail": "q"}, 422)
    requested = request.headers.get("x-hk-approval-a") is not None or request.headers.get("x-hk-approval-b") is not None
    decrypt = approved(request)
    if requested and not decrypt:
        await deny(state, metrics, "approval", "investigator", case_id)
    identifier = UUID(query) if batch.UUID_TEXT.fullmatch(query) else None
    async with state.db.connection() as conn:
        async with conn.cursor(row_factory=dict_row) as cursor:
            # Keep predicates local to the indexed events table. An OR across
            # the two tables otherwise forces a scan of the entire Hot window.
            matches = []
            if batch.HASH.fullmatch(query):
                await cursor.execute(
                    """SELECT batch_id FROM custody
                       WHERE payload_hash=%s OR merkle_root=%s OR object_sha256=%s""",
                    (query, query, query),
                )
                matches = [item["batch_id"] for item in await cursor.fetchall()]
            await cursor.execute(
                """WITH candidates AS MATERIALIZED (
                       SELECT log_id,batch_id,subject_pseudo,content_masked,leaf_index,leaf_hash,received_at
                       FROM events
                       WHERE log_id=%s OR batch_id=%s OR src_ip_pseudo=%s OR dst_ip_pseudo=%s
                          OR leaf_hash=%s OR batch_id=ANY(%s::uuid[])
                   ), page AS MATERIALIZED (
                       SELECT * FROM candidates
                       ORDER BY received_at DESC,batch_id,leaf_index LIMIT %s OFFSET %s
                   )
                   SELECT e.log_id,e.batch_id,e.subject_pseudo,e.content_masked,e.leaf_index,e.leaf_hash,
                          c.storage,c.source_module,c.received_at,c.merkle_root,c.leaf_hashes,c.signature_valid,
                          c.integrity_status,c.object_sha256
                   FROM page e JOIN custody c ON e.batch_id=c.batch_id
                   ORDER BY e.received_at DESC,e.batch_id,e.leaf_index""",
                (identifier, identifier, query, query, query, matches, limit, offset),
            )
            rows = await cursor.fetchall()
        # The audit lock also makes the rolling export allowance atomic.
        await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK,))
        cursor = await conn.execute(
            """SELECT coalesce(sum((details->>'count')::integer),0) FROM audit_log
               WHERE action IN ('forensic_search','export') AND result='allowed'
                 AND at > now() - interval '1 minute'"""
        )
        used = (await cursor.fetchone())[0]
        too_many = used + len(rows) > EXPORT_PER_MINUTE
        action = "export" if decrypt else "forensic_search"
        if not too_many:
            await append_audit(conn, action, "allowed", {"count": len(rows), "decrypted": decrypt},
                               "investigator", case_id, hklib.pseudonym(state.settings.hmac_key, reason))
    if too_many:
        return await deny(state, metrics, "export", "investigator", case_id)
    metrics.audit_entries.labels(action=action, result="allowed").inc()
    metrics.forensic_access.labels(result="allowed").inc()
    proofs = []
    for row in rows:
        content = row["content_masked"]
        if decrypt:
            try:
                encoded = await archive_content(state, row)
                async with state.db.connection() as conn:
                    cursor = await conn.execute("SELECT wrapped_key FROM subject_keys WHERE subject_pseudo=%s FOR SHARE",
                                                (row["subject_pseudo"],))
                    key = await cursor.fetchone()
                    if key and key[0] and encoded:
                        plain_key = batch.unseal(state.master_key, key[0], row["subject_pseudo"].encode())
                        content = batch.unseal(plain_key, base64.b64decode(encoded),
                                               batch.event_context(row["batch_id"], row["leaf_index"])).decode()
                    elif key and not key[0]:
                        content = "[ERASED]"
            except LookupError:
                return response({"detail": "archive unavailable"}, 503)
        leaves = [bytes.fromhex(leaf) for leaf in row["leaf_hashes"]]
        siblings = hklib.merkle_proof(leaves, row["leaf_index"])
        proofs.append({
            "query": query, "log": {"log_id": row["log_id"], "content": content},
            "merkle_proof": {"leaf_hash": row["leaf_hash"], "siblings": siblings, "root": row["merkle_root"],
                             "valid": hklib.verify_merkle_proof(row["leaf_hash"], siblings, row["merkle_root"])},
            "custody": {key: row[key] for key in ("batch_id", "source_module", "received_at", "signature_valid", "integrity_status")}
                       | {"storage_nodes": sorted(row["storage"]), "chain_valid": state.custody_valid},
        })
    result = {"query": query, "results": proofs, "limit": limit, "offset": offset}
    if proofs:
        result.update(proofs[0])
    return response(result)


async def erase(request, subject_id, metrics):
    state = request.app.state
    subject = hklib.pseudonym(state.settings.hmac_key, subject_id)
    allowed = jury(request) and approved(request)
    async with state.db.connection() as conn:
        if allowed:
            cursor = await conn.execute(
                """INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at) VALUES (%s,NULL,now())
                   ON CONFLICT (subject_pseudo) DO UPDATE SET wrapped_key=NULL,
                   destroyed_at=coalesce(subject_keys.destroyed_at, excluded.destroyed_at)
                   RETURNING destroyed_at""", (subject,),
            )
            destroyed_at = (await cursor.fetchone())[0]
        outcome = "success" if allowed else "denied"
        await append_audit(conn, "erase", outcome, {"key_reference": subject})
    metrics.audit_entries.labels(action="erase", result=outcome).inc()
    metrics.privacy_erasure.labels(result="success" if allowed else "failed").inc()
    if not allowed:
        return response({"detail": "approval"}, 403)
    return response({"erased": True, "destroyed_at": destroyed_at, "key_reference": subject})


async def privacy_status(state, subject_id):
    subject = hklib.pseudonym(state.settings.hmac_key, subject_id)
    async with state.db.connection() as conn:
        cursor = await conn.execute("SELECT destroyed_at FROM subject_keys WHERE subject_pseudo=%s", (subject,))
        row = await cursor.fetchone()
    return response({"erased": bool(row and row[0]), "destroyed_at": row[0] if row else None})


async def audit_access(request, metrics):
    state = request.app.state
    if request.headers.get("x-hk-role") != "investigator":
        return await deny(state, metrics, "role")
    params = request.query_params
    try:
        limit = int(params.get("limit", "100"))
        offset = int(params.get("offset", "0"))
    except ValueError:
        return response({"detail": "pagination"}, 422)
    if not 1 <= limit <= 100 or not 0 <= offset <= 2**31 - 1:
        return response({"detail": "pagination"}, 422)
    action = params.get("action")
    result = params.get("result")
    case = params.get("case_id")
    case_id = hklib.pseudonym(state.settings.hmac_key, case) if case else None
    async with state.db.connection() as conn:
        async with conn.cursor(row_factory=dict_row) as cursor:
            await cursor.execute(
                """SELECT * FROM audit_log WHERE (%s::text IS NULL OR action=%s)
                     AND (%s::text IS NULL OR result=%s) AND (%s::text IS NULL OR case_id=%s)
                   ORDER BY seq DESC LIMIT %s OFFSET %s""",
                (action, action, result, result, case_id, case_id, limit, offset),
            )
            entries = await cursor.fetchall()
        await append_audit(conn, "audit_access", "allowed", {"count": len(entries)}, "investigator")
    metrics.audit_entries.labels(action="audit_access", result="allowed").inc()
    return response({"entries": entries, "limit": limit, "offset": offset})
