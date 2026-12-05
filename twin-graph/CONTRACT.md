# Module 6 contract: security twin graph

Module 6 turns the Module 5 snapshot into the NOTLINE security twin G_t, a dynamic
attributed multidigraph (paper §5.1). It stores G_t in Neo4j and writes a `GraphSnapshot`
JSON file for Modules 7, 8 and 9.

## Input

Only `asset-discovery/data/snapshot.json`, as defined by `asset-discovery/CONTRACT.md`.
Module 6 never imports Module 5 code and never opens Module 4. Following Module 5's
synchronization rule, it always rebuilds from the complete snapshot. The `changes` list is
used only to recover evidence links and `identity_merged` redirects.

## Build (pure, `graph/builder.py`)

The same snapshot always gives the same graph. The rules:

- **Assets** carry S(v) = (ID, CPE, V, τ_last): `macs`, `ips` (proven addresses only),
  `requested_ips` (kept apart), `hostnames`, `cpe` (empty until Module 7), `vulnerabilities`
  (reserved), and `tau_last` (the last conversation, service answer or software event; DHCP is
  never activity).
- **Lifecycle comes from Module 5.** Module 6 runs no clock of its own. `active` and `dormant`
  assets are in G_t, and dormant ones have `ghost=true` (§5.2). `expired` assets are kept
  as history with `in_graph=false` (§5.4). `--include-expired` puts them back, for replaying old
  captures.
- **COMMUNICATES_WITH** is one directed edge per (source asset, target asset, target port,
  transport), built from answered interactions only. Sightings that share a `communication_id`
  are one flow, and only the sighting with the most bytes counts. The weights are W(e):
  `protocol`, `flows`, `flows_per_hour` (flows divided by the edge's own first-to-last-seen window, at least one hour),
  `latency_us` (always null, because Zeek gives no RTT), `bytes_*`, `pkts_*`, `avg_duration_us`,
  first/last seen, probes and `evidence_ids`.
- **ATTEMPTED** goes from an asset to an `Endpoint`. It is used for connections that got no
  answer and whose target IP is usable. It is never part of the simulation graph.
- **Services** carry `product`/`version` only when exactly one server software claim proves
  them. Otherwise they are null. Conflicting claims raise a `conflicting_software` flag.
- **Relayed software** is left out. A reverse proxy passes the client's User-Agent to the
  backend and the backend's X-Powered-By back to the client, so Zeek sees those headers on the
  proxy too. A client claim also held by an asset that talks to this one, or an
  application-server claim also held by an asset this one talks to, is not this asset's
  software. It gets no node and raises a `relayed_software` flag naming the real host
  (`from_asset_id`). Server banners are kept: proxies replace them.
- **Zones** come from `config/zones.json`, using proven IPs only (`IN_ZONE`).
- **MAY_BE_SAME** (`inferred=true`) links a MAC device that only *requested* an IP to the device
  seen using that IP. It is shown, never merged, and left out of the simulation graph.
- `evidence_ids` on every node and edge are Module 4 `event_id`s.

## Neo4j (`graph/store.py`)

Each sync is one write transaction. It upserts by stable id (unique constraints on every
node key), then soft-removes anything this build no longer contains (`removed_at`,
`removed_reason`, which is `merged_into:<id>` or `gone`), then appends a `GraphVersion`, then
updates `SyncState`. Nothing is ever deleted.

The sync is skipped when the snapshot content is unchanged. An older Module 5 watermark is
ignored. A failure rolls back everything, including `SyncState`.

Relationship types: `RUNS_SERVICE`, `RUNS_SOFTWARE`, `HAS_SOFTWARE`, `IN_ZONE`,
`COMMUNICATES_WITH`, `ATTEMPTED`, `MAY_BE_SAME`. The names `Vulnerability` and `AFFECTED_BY`
are reserved for Module 7.

## Output: `data/graph_snapshot.json`

The file is written atomically after every sync. It contains `snapshot_id` (a content hash),
`source_change_watermark`, the capture window, `lifecycle_policy`, `assets`, `services` (in
Module 7's input shape: `service_id`, `asset_id`, `transport`, `port`, `application_protocol`,
`product`, `version`, `evidence_ids`), `software`, `zones`, `observed_edges` (the simulation
graph), `attempted_edges`, `inferred_edges` and `uncertainty_flags`. It includes only elements
that are in G_t.

`graph.export.to_networkx(document)` returns a `MultiDiGraph`: asset nodes (with their services
as attributes) and observed edges keyed by `edge_id`.
