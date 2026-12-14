"""Read-only exports for Module 6 and simple inspection."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from .db import SCHEMA_VERSION, connect_state


def _json(value, default=None):
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return default


def _rows(con, table: str) -> list[dict]:
    return [dict(row) for row in con.execute(f"SELECT * FROM {table}").fetchall()]


def _change_rows(con, after: int | None = None, limit: int | None = None) -> list[dict]:
    rows = _rows(con, "changes")
    rows.sort(key=lambda row: row["change_id"])
    versions = {}
    for row in rows:
        key = (row["entity_type"], row["entity_id"])
        versions[key] = versions.get(key, 0) + 1
        if row.get("processed_at_us") is None:
            row["processed_at_us"] = row["observed_at_us"]
        if row.get("entity_version") is None:
            row["entity_version"] = versions[key]
    if after is not None:
        rows = [row for row in rows if row["change_id"] > after]
    return rows if limit is None else rows[:limit]


def _iter(con, sql: str):
    return (dict(row) for row in con.execute(sql))  # a cursor, so rows stream instead of loading at once


def _event(row: dict) -> dict:
    # The raw record stays in Module 4 under event_id (provenance says where); copying its data here
    # roughly doubled the snapshot, and no consumer reads it.
    row.pop("data_json")
    row["provenance"] = _json(row.pop("provenance_json"), {})
    row["quality_flags"] = _json(row.pop("quality_flags_json"), [])
    return row


def _evidence(row: dict) -> dict:
    row["claim"] = _json(row.pop("claim_json"), {})
    return row


def _software(row: dict) -> dict:
    row["port"] = None if row["port"] == -1 else row["port"]
    row["name"] = row["name"] or None
    row["version"] = _json(row.pop("version_json"), None)
    row["unparsed_version"] = row.pop("raw_version") or None
    return row


def _sections(con) -> dict:
    """Every snapshot section; list sections are lazy iterators. Call inside one read transaction."""
    stored_version = con.execute("PRAGMA user_version").fetchone()[0]
    return {
        "schema_version": stored_version or SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "cursor": [dict(row) for row in con.execute("SELECT consumer,sequence FROM cursor")],
        "change_watermark": con.execute("SELECT COALESCE(MAX(change_id),0) FROM changes").fetchone()[0],
        "assets": _iter(con, "SELECT * FROM assets"),
        "addresses": _iter(con, "SELECT * FROM addresses"),
        "services": _iter(con, "SELECT * FROM services"),
        "software": map(_software, _iter(con, "SELECT * FROM software_claims")),
        "os": _iter(con, "SELECT * FROM os_claims"),
        "interactions": _iter(con, "SELECT * FROM interactions"),
        "evidence": map(_evidence, _iter(con, "SELECT * FROM evidence")),
        "events": map(_event, _iter(con, "SELECT * FROM events")),
        "changes": _iter(con, "SELECT * FROM changes ORDER BY change_id"),
    }


def _read(state_path: str, use):
    con = connect_state(state_path, read_only=True)
    try:
        con.execute("BEGIN")  # one read transaction: every row and the watermark describe one state
        return use(_sections(con))
    finally:
        if con.in_transaction:
            con.rollback()
        con.close()


def snapshot(state_path: str) -> dict:
    return _read(state_path, lambda sections: {
        key: value if isinstance(value, (int, str, list)) else list(value) for key, value in sections.items()})


def changes(state_path: str, after: int = 0, limit: int = 500) -> list[dict]:
    con = connect_state(state_path, read_only=True)
    try:
        rows = _change_rows(con, after, limit)
        for row in rows:
            row["payload"] = _json(row.pop("payload_json"), {})
        return rows
    finally:
        con.close()


def write_snapshot(state_path: str, output_path: str) -> None:
    """Stream the snapshot to disk one row per line: memory stays flat however big the capture."""
    def write(sections: dict) -> None:
        with open(tmp, "w", encoding="utf-8") as handle:
            for n, key in enumerate(sorted(sections)):
                value = sections[key]
                handle.write(("{" if n == 0 else ",\n") + json.dumps(key) + ": ")
                if isinstance(value, (int, str)):
                    handle.write(json.dumps(value))
                    continue
                handle.write("[")
                for m, row in enumerate(value):
                    handle.write(("\n" if m == 0 else ",\n") + json.dumps(row, sort_keys=True))
                handle.write("\n]")
            handle.write("}\n")

    tmp = f"{output_path}.tmp"  # write then rename, so a reader (Module 6) never sees a half-written file
    _read(state_path, write)
    os.replace(tmp, output_path)
