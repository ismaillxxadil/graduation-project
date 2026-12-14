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
  `latency_us` (mean TCP handshake round trip over the flows whose handshake the probe saw, null if none), `bytes_*`, `pkts_*`, `avg_duration_us`,
  first/last seen, probes and `evidence_ids`. `login_evidence_ids` lists Module 5's `login` evidence
  (an accepted NTLM/SSH login) on that source→target:port; empty when none was seen.
- **ATTEMPTED** goes from an asset to an `Endpoint`. It is used for connections that got no
  answer and whose target IP is usable. It carries the target `ip`. It is never part of the simulation graph.
- **Software** claims carry `current`. A claim last seen before the newest claim in its slot
  (one server layer on one port, or one named program on an asset) was first seen was replaced
  by an upgrade or reinstall: it stays as history with `current: false`.
- **Services** carry `product`/`version` only when exactly one current server software claim
  proves them. Otherwise they are null. Different current claims raise a `conflicting_software`
  flag.
- **Relayed software** is left out. A reverse proxy passes the client's User-Agent to the
  backend and the backend's X-Powered-By back to the client, so Zeek sees those headers on the
  proxy too. A client claim also held by an asset that talks to this one, or an
  application-server claim also held by an asset this one talks to, is not this asset's
  software. It gets no node and raises a `relayed_software` flag naming the real host
  (`from_asset_id`). Server banners are kept: proxies replace them. Only web hops (`http`/`ssl`
  flows that got a response) count as relaying: hosts sharing an identical apt User-Agent but
  talking SMB/SSH/FTP keep their own claims.
- **OS** (§4.2 passive fingerprinting) comes from Module 5's `os` claims. Each asset gets `os`
  (`Linux`, `Windows`, `macOS`, ... or `unknown`), `os_flavor`, `os_basis` and
  `os_evidence_ids`. The best claim wins: text that names the OS (`stated`), then an exact
  specific p0f match, then a generic one, then a fuzzy one; at the same rank a flavor with a version
  number beats a bare one (`7` over an unversioned `Windows`), then newest first. `os_flavor` (a version
  or distro) is set only for stated and specific matches. `os_basis` is `<method>:<match>`, or
  `unmatched_fingerprint` (fingerprints seen, none known) or `none` (no TCP handshake or OS text
  seen). OS text from a relayed software claim and p0f's tool class (`!`, e.g. a scanner) are
  ignored. Two different OS names at generic rank or better raise a `conflicting_os` flag; the
  best claim is still used. The graph never derives an OS CPE (that is Module 7's job).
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
`COMMUNICATES_WITH`, `ATTEMPTED`, `MAY_BE_SAME`, `AFFECTED_BY` (`Service` → `Vulnerability`).

The sync is also re-applied when the attached Module 7 file changes (its `generated_at`).

## V(v): Module 7's vulnerabilities (`graph/vulns.py`)

`sync --vulns` (default `vuln-enrichment/data/vulnerability_evidence.json`) attaches Module 7's
output, but **only** when its `input_snapshot_id` equals this build's `snapshot_id`. Otherwise
`vulnerability_layer.status` is `stale` (or `missing`) and no CVE is attached. Pipeline order:
`sync` → Module 7 → `sync` again.

- Neo4j: one `Vulnerability {cve, url, cvss_*}` node per CVE, and
  `(:Service)-[:AFFECTED_BY {applicable, assumption, cpe, matched, source, kb_fetched_at, evidence_ids}]->(:Vulnerability)`.
  Inventory-only software (no Service node) appears only in the JSON.
- JSON: `vulnerabilities` (Module 7 records, unchanged), `vulnerability_layer` (`status`,
  `generated_at`, `kb`, `targets`), and `assets[].vulnerabilities` / `assets[].cpe` filled
  (`assets[].vulnerabilities` leaves out records with an `assumption`; they stay in `vulnerabilities`).
  The V layer is added after `snapshot_id` is computed, so attaching it never changes the id.

## Output: `data/graph_snapshot.json`

The file is written atomically after every sync. It contains `snapshot_id` (a content hash),
`source_change_watermark`, the capture window, `lifecycle_policy`, `assets`, `services` (in
Module 7's input shape: `service_id`, `asset_id`, `transport`, `port`, `application_protocol`,
`product`, `version`, `evidence_ids`), `software`, `zones`, `observed_edges` (the simulation
graph), `attempted_edges`, `inferred_edges` and `uncertainty_flags`. It includes only elements
that are in G_t.

`graph.export.to_networkx(document)` returns a `MultiDiGraph`: asset nodes (with their services
as attributes) and observed edges keyed by `edge_id`.
