"""FastAPI entry point and Prometheus metrics for Chronique de confiance."""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from prometheus_client.core import CounterMetricFamily, REGISTRY
from psycopg_pool import AsyncConnectionPool
from urllib3 import PoolManager, Timeout

from . import batch, hklib, operations, pipeline

BUCKET = "logs"
NODES = ("n1", "n2", "n3")


class NetworkCollector:
    """Read kernel counters in the API network namespace, excluding loopback."""

    def collect(self):
        project = os.getenv("HK_OBS_PROJECT")
        service = os.getenv("HK_OBS_SERVICE")
        if not project or not service:
            return
        family = CounterMetricFamily(
            "hk_network_receive_bytes", "Incoming bytes from /proc/net/dev",
            labels=["container_label_com_docker_compose_project", "service", "interface"],
        )
        try:
            with open("/proc/net/dev", encoding="ascii") as interfaces:
                for line in interfaces:
                    name, sep, fields = line.partition(":")
                    if sep and name.strip() != "lo":
                        family.add_metric([project, service, name.strip()], int(fields.split()[0]))
        except (OSError, ValueError, IndexError):
            return
        yield family


REGISTRY.register(NetworkCollector())


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


# --- les 14 métriques obligatoires (noms exacts, ne pas renommer) ----------------

class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- métriques de tableau de bord (contracts/metrics-dashboard.txt) ---------------
    # Alimentées par le socle :
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    # À ALIMENTER par l'équipe :
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    # Tableau de bord : les compteurs démarrent à 0. hk_chain_valid n'est PAS initialisé :
    # tant que l'équipe ne le calcule pas, Grafana affiche « pas de mesure » plutôt qu'un faux 1.
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="500")
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=10, open=False)
    await app.state.db.open(wait=False)
    state = app.state
    state.pow_window = batch.PowWindow()
    state.archive_cache = pipeline.ArchiveCache()
    # Independent of host CPU enumeration. Leave capacity for health and integrity reads.
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=40))
    state.ingestion_slots = asyncio.Semaphore(4)
    state.generator_key = None
    try:
        if hklib.key_fingerprint(settings.generator_public_key_b64) == settings.generator_key_fingerprint:
            state.generator_key = hklib.load_public_key(settings.generator_public_key_b64)
    except ValueError:
        pass
    if not settings.hmac_key or not settings.master_key:
        await state.db.close()
        raise RuntimeError("HK_HMAC_KEY and HK_MASTER_KEY are required")
    state.master_key = hashlib.sha256(settings.master_key.encode()).digest()
    state.integrity_lock = asyncio.Lock()
    # Only the multi-row metadata updates overlap, never hold this during object I/O.
    state.storage_updates = asyncio.Lock()
    state.last_verification = None
    state.custody_valid = False
    state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password,
                    secure=False, http_client=PoolManager(maxsize=16, timeout=Timeout(connect=1, read=2), retries=False))
        for node in NODES
    }
    _init_label_sets()
    # The jury compares the exported total with the durable rejection ledger.
    async with state.db.connection(timeout=30) as conn:
        rejections = await conn.execute("SELECT cause, count(*) FROM rejections GROUP BY cause")
        for cause, count in await rejections.fetchall():
            metrics.rejections.labels(cause=cause).inc(count)
    watchers = [
        asyncio.create_task(storage_watch(app)), asyncio.create_task(db_watch(app)),
        asyncio.create_task(pipeline.decay_pow(state, metrics)),
        asyncio.create_task(operations.integrity_watch(state, metrics)),
        *(asyncio.create_task(pipeline.replicate(state, node, metrics)) for node in NODES),
    ]
    try:
        yield
    finally:
        for watcher in watchers:
            watcher.cancel()
        await asyncio.gather(*watchers, return_exceptions=True)
        await state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    return await pipeline.receive(request, metrics)


@app.get("/storage/status")
async def storage_status(request: Request):
    return await operations.storage_status(request.app.state)


@app.get("/integrity/status")
async def integrity_status(request: Request):
    return await operations.timestamped_status(request.app.state)


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    if not operations.jury(request):
        return operations.response({"detail": "authorization"}, 403)
    state = request.app.state
    if state.integrity_lock.locked():
        status = await operations.timestamped_status(state)
        return operations.response(status | {"in_progress": True})
    await operations.verify_archives(state, metrics)
    return await operations.timestamped_status(state)


@app.get("/forensics/search")
async def forensics_search(request: Request):
    return await operations.search(request, metrics)


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    return await operations.erase(request, subject_id, metrics)


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    return await operations.privacy_status(request.app.state, subject_id)


@app.get("/audit/access")
async def audit_access(request: Request):
    return await operations.audit_access(request, metrics)
