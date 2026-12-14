"""Module 6 command line: sync the twin graph from the Module 5 snapshot, or query it."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .builder import Zones, build, load_snapshot
from .export import write_graph_snapshot
from .vulns import attach_vulnerabilities

HERE = Path(__file__).resolve().parents[1]


def _env() -> dict:
    """Settings from the environment, falling back to twin-graph/.env (never printed)."""
    values = {}
    env_file = HERE / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    values.update({k: v for k, v in os.environ.items() if k.startswith("NEO4J_")})
    return values


def _driver():
    from .store import connect, init_schema

    try:
        import neo4j  # noqa: F401
    except ModuleNotFoundError:
        sys.exit("the neo4j driver is not installed: run with twin-graph/.venv/bin/python, "
                 "or use --snapshot-only to write the JSON without Neo4j")
    env = _env()
    password = env.get("NEO4J_PASSWORD")
    if not password:
        sys.exit("NEO4J_PASSWORD is not set (put it in twin-graph/.env, see scripts/make_env.py)")
    driver = connect(env.get("NEO4J_URI", "bolt://127.0.0.1:7687"), env.get("NEO4J_USER", "neo4j"), password)
    init_schema(driver, env.get("NEO4J_DATABASE", "neo4j"))
    return driver, env.get("NEO4J_DATABASE", "neo4j")


def _sync_once(args, driver, database) -> dict:
    model = build(load_snapshot(args.module5), Zones.load(args.zones), include_expired=args.include_expired)
    vulns = Path(args.vulns)
    attach_vulnerabilities(model, json.loads(vulns.read_text(encoding="utf-8")) if vulns.exists() else None)
    result = {"watermark": model.meta["source_change_watermark"]}
    # The JSON file is the contract for Module 7+, so write it first: a Neo4j failure must not
    # leave the next module reading an old snapshot.
    document = write_graph_snapshot(model, args.out)
    result["snapshot"] = {"path": str(args.out), "snapshot_id": document["snapshot_id"],
                          "assets": len(document["assets"]), "services": len(document["services"]),
                          "observed_edges": len(document["observed_edges"]),
                          "attempted_edges": len(document["attempted_edges"]),
                          "vulnerability_layer": document["vulnerability_layer"]["status"],
                          "vulnerabilities": len(document["vulnerabilities"])}
    if driver is not None:
        from .store import sync

        result["neo4j"] = sync(driver, model, database, force=args.force)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Module 6: security twin graph")
    sub = parser.add_subparsers(dest="command", required=True)

    sync_parser = sub.add_parser("sync", help="build the graph from the Module 5 snapshot")
    sync_parser.add_argument("--module5", default=str(HERE.parent / "asset-discovery/data/snapshot.json"))
    sync_parser.add_argument("--zones", default=str(HERE / "config/zones.json"))
    sync_parser.add_argument("--vulns", default=str(HERE.parent / "vuln-enrichment/data/vulnerability_evidence.json"),
                             help="Module 7 output; attached only if it matches this topology")
    sync_parser.add_argument("--out", default=str(HERE / "data/graph_snapshot.json"))
    sync_parser.add_argument("--include-expired", action="store_true",
                             help="keep expired devices in G_t (for replaying old captures)")
    sync_parser.add_argument("--snapshot-only", action="store_true", help="write the JSON, skip Neo4j")
    sync_parser.add_argument("--force", action="store_true", help="re-apply even if nothing changed")
    sync_parser.add_argument("--follow", type=float, metavar="SECONDS",
                             help="keep syncing every SECONDS until Ctrl+C")

    query_parser = sub.add_parser("query", help="ask the graph a question")
    query_parser.add_argument("name", nargs="?", help="query name; omit to list them")
    query_parser.add_argument("--param", action="append", default=[], metavar="KEY=VALUE")

    args = parser.parse_args(argv)
    if args.command == "query":
        from .queries import QUERIES, run_query

        if not args.name:
            for name, (description, _) in QUERIES.items():
                print(f"{name:10} {description}")
            return 0
        if args.name not in QUERIES:
            parser.error(f"unknown query {args.name!r}; run 'query' to list them")
        driver, database = _driver()
        try:
            params = dict(item.split("=", 1) for item in args.param)
            for row in run_query(driver, args.name, params, database):
                print(json.dumps(row, sort_keys=True, default=str))
        finally:
            driver.close()
        return 0

    if args.follow is not None and args.follow <= 0:
        parser.error("--follow needs a positive number of seconds")
    driver, database = (None, None) if args.snapshot_only else _driver()
    try:
        while True:
            print(json.dumps(_sync_once(args, driver, database), sort_keys=True), flush=True)
            if args.follow is None:
                return 0
            time.sleep(args.follow)
    except KeyboardInterrupt:
        return 0
    finally:
        if driver is not None:
            driver.close()


if __name__ == "__main__":
    raise SystemExit(main())
