"""Edge weight vector W(e) = (proto, freq, lat, vol) from NOTLINE Eq. 2."""

from __future__ import annotations

HOUR_US = 3_600 * 1_000_000


def _total(values: list) -> int | None:
    known = [value for value in values if value is not None]
    return sum(known) if known else None


def _bytes(row: dict) -> int:
    return (row.get("orig_bytes") or 0) + (row.get("resp_bytes") or 0)


def representatives(sightings: list[dict]) -> list[dict]:
    """One row per real flow: sightings that share a communication_id are one flow
    seen by several probes, so only the sighting with the most bytes counts."""
    groups: dict[str, dict] = {}
    for row in sorted(sightings, key=lambda r: r["interaction_id"]):
        key = row.get("communication_id") or row["interaction_id"]
        best = groups.get(key)
        if best is None or _bytes(row) > _bytes(best):
            groups[key] = row
    return [groups[key] for key in sorted(groups)]


def edge_weights(sightings: list[dict]) -> dict:
    """Aggregate the sightings of one directed edge into its weight vector.

    ``flows_per_hour`` divides by the edge's own active window (first to last seen,
    at least one hour), so old captures do not dilute a link's rate. ``latency_us`` is the mean
    TCP handshake round trip of the flows where the probe saw the handshake, else null.
    """
    flows = representatives(sightings)
    protocols = sorted({p for row in flows for p in (row.get("protocol") or "").split(",") if p})
    durations = [row["duration_us"] for row in flows if row.get("duration_us") is not None]
    rtts = [row["rtt_us"] for row in flows if row.get("rtt_us") is not None]
    orig = _total([row.get("orig_bytes") for row in flows])
    resp = _total([row.get("resp_bytes") for row in flows])
    first = min(row["observed_at_us"] for row in sightings)
    last = max(row["observed_at_us"] for row in sightings)
    hours = max(last - first, HOUR_US) / HOUR_US
    return {
        "protocol": ",".join(protocols) or None,
        "flows": len(flows),
        "sightings": len(sightings),
        "flows_per_hour": round(len(flows) / hours, 6),
        "latency_us": round(sum(rtts) / len(rtts)) if rtts else None,
        "bytes_orig": orig,
        "bytes_resp": resp,
        "bytes_total": None if orig is None and resp is None else (orig or 0) + (resp or 0),
        "pkts_orig": _total([row.get("orig_pkts") for row in flows]),
        "pkts_resp": _total([row.get("resp_pkts") for row in flows]),
        "avg_duration_us": round(sum(durations) / len(durations)) if durations else None,
        "first_seen_us": first,
        "last_seen_us": last,
    }
