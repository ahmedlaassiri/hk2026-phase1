"""Read the provisioned dashboards and count actual samples over the last ten minutes."""
import json
import math
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:" + os.environ.get("HK_GRAFANA_PORT", "19300")


def fetch(path, data=None):
    request = Request(BASE + path, data=json.dumps(data).encode() if data else None,
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=20) as response:
        return json.load(response)


def count_samples(target, start, end):
    if "expr" in target:
        params = urlencode({"query": target["expr"].replace("$__range", "10m"),
                            "start": start, "end": end, "step": 3})
        data = fetch("/api/datasources/proxy/uid/hk-prometheus/api/v1/query_range?" + params)
        return sum(math.isfinite(float(value)) for series in data["data"]["result"]
                   for _, value in series["values"])
    if "rawSql" in target:
        source = {"type": "grafana-postgresql-datasource", "uid": "hk-hot"}
        query = dict(target, refId="A", datasource=source, format="table")
        data = fetch("/api/ds/query", {"from": str(start * 1000), "to": str(end * 1000),
                                       "queries": [query]})
        return sum(value is not None for frame in data["results"]["A"]["frames"]
                   for column in frame["data"]["values"] for value in column)
    raise ValueError("Source de données inconnue")


def main():
    end = int(time.time())
    start = end - 600
    samples = {}
    dashboards = sorted((ROOT / "monitoring/grafana/jury").glob("*.json"))
    if len(dashboards) != 7:
        raise RuntimeError("Sept tableaux de bord attendus")
    for path in dashboards:
        expected = json.loads(path.read_text(encoding="utf-8"))
        live = fetch("/api/dashboards/uid/" + expected["uid"])["dashboard"]
        panels = {panel["id"]: panel for panel in live["panels"]}
        for panel in expected["panels"]:
            actual = panels[panel["id"]]
            targets = {t["refId"]: t for t in actual.get("targets", [])}
            for original in panel.get("targets", []):
                target = targets[original["refId"]]
                for key in ("expr", "rawSql"):
                    if target.get(key) != original.get(key):
                        raise ValueError(f"Requête modifiée dans {path.name}")
                label = f'{path.name} / {panel["title"]} / {target["refId"]}'
                samples[label] = count_samples(target, start, end)
    print(json.dumps({"start": start, "end": end, "samples": samples}, ensure_ascii=False, indent=2))
    return 0 if samples and all(samples.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
