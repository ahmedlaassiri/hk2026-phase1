"""Rehearse a volume reset twice using a dedicated throwaway Compose project."""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def main():
    project = "hk2026-terea-exercice-" + uuid.uuid4().hex
    env = dict(os.environ, HK_PUBLIC_PORT="127.0.0.1:0", HK_GRAFANA_PORT="127.0.0.1:0")
    cmd = ["docker", "compose", "-f", "docker-compose.yml", "-p", project]

    def compose(*args):
        return subprocess.check_output([*cmd, *args], env=env, cwd=ROOT, text=True)

    def sql(statement):
        return compose("exec", "-T", "hot", "sh", "-c",
                       'exec psql -XAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"',
                       "psql", statement).strip()

    config = json.loads(compose("config", "--format", "json"))
    if config["name"] != project or any(
        vol.get("external") or not vol["name"].startswith(project + "_")
        for vol in config["volumes"].values()
    ):
        raise RuntimeError("Les volumes ne sont pas isolés.")
    print("Projet jetable", project, flush=True)
    compose("build", "--pull=false")
    for cycle in (1, 2):
        start = time.monotonic()
        try:
            compose("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "240")
            result = compose("exec", "-T", "api", "python", "-c",
                             "import urllib.request; print(urllib.request.urlopen("
                             "'http://127.0.0.1:8080/health', timeout=5).read().decode())")
            body = json.loads(result)
            if body["status"] != "healthy" or any(
                body["dependencies"][node]["status"] != "healthy" for node in ("hot", "n1", "n2", "n3")
            ):
                raise RuntimeError("Dépendance indisponible")
            if sql("SELECT to_regclass('public.reset_marker') IS NULL") != "t":
                raise RuntimeError("Le marqueur de l’exercice existe toujours")
            if sql("SELECT count(*) FROM custody") != "0":
                raise RuntimeError("La garde contient des lots")
            if cycle == 1:
                sql("CREATE TABLE public.reset_marker(id integer)")
                if sql("SELECT to_regclass('public.reset_marker') IS NOT NULL") != "t":
                    raise RuntimeError("Impossible de créer le marqueur")
            print(f"Cycle {cycle} healthy en {time.monotonic()-start:.1f} s, garde vide", flush=True)
        finally:
            compose("down", "-v")
    print("PASS — le marqueur du premier cycle a disparu après la réinitialisation.")


if __name__ == "__main__":
    main()
