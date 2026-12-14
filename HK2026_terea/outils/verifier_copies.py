"""Verify an isolated load test from within the API container, after the queue drains."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from hashlib import sha256
import json
import sys

import psycopg

from app.hklib import merkle_root
from app.init_storage import HOSTS, client
from app.main import Settings
from app.pipeline import read_object


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(row, clients):
    identifier, stores, expected, count, start, root, payload, actual = row
    require(count == actual and set(stores) == set(clients), "Lignes ou copies manquantes")
    delays = []
    for node, info in stores.items():
        require(info.get("version_id"), "Version absente")
        body, version = read_object(clients[node], info["key"], info["version_id"])
        require(version == info["version_id"] and sha256(body).hexdigest() == expected,
                "Version ou empreinte incorrecte")
        if node != "n1":
            manifest = json.loads(read_object(clients[node], info["key"] + ".manifest.json")[0])
            require(manifest["batch_id"] == str(identifier) and manifest["payload_hash"] == payload
                    and manifest["merkle_root"] == root and manifest["object_sha256"] == expected,
                    "Manifeste incohérent")
            leaves = [bytes.fromhex(value) for value in manifest["leaf_hashes"]]
            require(len(leaves) == count and merkle_root(leaves) == root, "Arbre de Merkle incorrect")
        delays.append((datetime.fromisoformat(info["replicated_at"]) - start).total_seconds())
    require(min(delays) >= 0, "Horodatage incohérent")
    return max(delays)


def main():
    with psycopg.connect(Settings().db_dsn) as conn:
        rows = conn.execute("""
            SELECT batch_id, storage, object_sha256, event_count, received_at, merkle_root, payload_hash,
                   (SELECT count(*) FROM events e WHERE e.batch_id=c.batch_id)
            FROM custody c ORDER BY seq
        """).fetchall()
        require(not conn.execute("SELECT 1 FROM archive_jobs LIMIT 1").fetchone(), "File non vide")
    require(rows, "Aucun lot à vérifier")
    clients = {node: client(host) for node, host in HOSTS.items()}
    with ThreadPoolExecutor(max_workers=8) as pool:
        times = list(pool.map(lambda row: verify(row, clients), rows))
    result = {"batches": len(rows), "events": sum(row[3] for row in rows),
              "versions": 3 * len(rows), "manifests": 2 * len(rows),
              "max_seconds": max(times), "late_batches": sum(t >= 5 for t in times)}
    print(json.dumps(result, indent=2))
    return int(result["late_batches"] > 0)


if __name__ == "__main__":
    sys.exit(main())
