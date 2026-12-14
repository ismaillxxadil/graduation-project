# Module 5 Stage 3 contract

Module 5 consumes only the Observation v1 interface documented by
`log-ingestion/CONTRACT.md`. It does not import Module 4 code.

## Input

The reader opens `observations` using SQLite `mode=ro`, requires the documented
columns, and selects rows with `sequence > cursor ORDER BY sequence`. The
Module 4 database and its WAL files are never written by Module 5.

Supported event types:

| Event type | What Module 5 takes from it |
|---|---|
| `network_connection` | endpoints, services, interactions and edge weights |
| `dhcp_observation` | MAC identity, assigned/requested addresses, the hostname the client sends |
| `arp_observation` | MAC identity and a `link_bound` address: the sender states its own MAC and IP; it also keeps a host that opens no connection seen (NotLine 4.1, 5.2) |
| `software_observation` | software claims (server, application server, client) |
| `service_observation` | a service Zeek confirmed by protocol analysis (known_services) |
| `protocol_observation` | hostnames: DNS `A`/`AAAA` answers, mDNS announcements (self-declared when the announced address is the sender's) and NTLM client/server names. SSDP NOTIFY: the device's software and OS from `SERVER` (`OS/version UPnP/x product/version`) and an `announced` `upnp` service on the `LOCATION` port. mDNS rows in `dns.log` are skipped (their `query` is a record name, not the question). Other protocols are processed with no state change |

Every accepted source row is copied to `events`, including its normalized data,
quality flags, and provenance. The exported snapshot leaves out each event's
normalized `data` (it stays in the state database and in Module 4 under the same
`event_id`); everything else, including `provenance`, is exported. Unsupported rows are retained with an explicit
`unsupported` disposition; malformed JSON is retained with an explicit `failed`
disposition.

## State

- `assets` uses a deterministic `mac:<address>` key when DHCP or ARP supplies a MAC;
  otherwise it uses `ip:<address>` and marks the identity `provisional`. The
  scope is `internal` (private address space), `external`, or `unscoped`; no
  network range is built in.
- `addresses` records `assigned`, `link_bound` (ARP), `requested`, `source_observed`,
  `responder_observed`, or `software_observed` explicitly. A requested address
  is never treated as an assignment. Traffic seen after an `assigned` or
  `link_bound` address belongs to that MAC's asset. Limit: a proxy-ARP router
  would bind other hosts' IPs to its own MAC.
- `names` keeps every hostname seen for an IP, with `self_declared` true when the
  host named itself (DHCP hostname, NTLM) and false for a DNS answer. Names are
  lower-cased and never create assets. `addresses.hostname` is the best one: a
  self-declared name first, then the newest; a name learned before its address
  appears is applied when the address appears.
- `services` requires responder or successful-connection evidence, a
  known_services confirmation, or the device's own SSDP announcement. `state` only gets stronger
  (`announced` < `response_observed` < `protocol_observed` < `confirmed`; `announced`:
  only the device stated it, in SSDP `LOCATION`) and `protocol`
  accumulates every protocol seen on the port (comma-separated, sorted); software
  observations attach to one compatible existing service and otherwise remain
  software claims. A port by itself never creates a service. An FTP data channel (Zeek
  service `ftp-data` alone) is a one-off port the control session opened, so it is never a service.
- `software_claims` preserves name, raw version, structured version, Zeek role,
  and attribution (`server_fingerprint`, `application_server_observation`, or
  `client_observation`). A client User-Agent that names its host program (`App svchost.exe`) comes
  from an embedded Windows HTTP library with a fixed "compatible; MSIE 6.0" string, not from a
  browser: its role is `unknown`, so it never becomes client software.
- `os_claims` keeps every OS observation of an asset, one row per
  (asset, address, method, observation). `method` is `tcp_syn` (the client SYN
  from conn.log `orig_syn`), `tcp_synack` (the server reply from `resp_syn`) or
  `software` (OS text in a software name or version, linked by
  `source_claim_id` to its software claim). TCP fingerprints are matched
  passively against the p0f v3 database (`discovery/p0f.fp`, shipped unchanged,
  LGPL, (c) Michal Zalewski). `match` is `stated` (text), `specific` or
  `generic` (exact p0f match), `fuzzy` (lost DF or odd TTL), or `none` (an
  unmatched fingerprint is kept, so "unknown" stays explainable). Module 5 does
  not choose one OS per asset; that is Module 6's job. Stated text is turned into a release
  where a table allows it: Windows NT and CryptoAPI versions (`6.1` → `7`, `10.0` → `10`, which also
  covers Server 2016+), and APT's own build (`1.2.x` → Ubuntu 16.04, Debian stable likewise; LTS only).
  The lab's `NTLM::OS` software rows ("Windows NT 6.1.7601", from every NTLM challenge) are read this way.
- `interactions` retain one row per source event, including target-only
  connections, with the edge weights `orig_bytes`, `resp_bytes`, `orig_pkts`,
  `resp_pkts`, `duration_us`, and `rtt_us` (the TCP handshake round trip) copied
  from Zeek (null when Zeek omits them).
  `communication_id` groups only strongly correlated cross-probe
  sightings; the source event and evidence remain separate.
- `evidence`, `events`, and `changes` preserve the source link and provenance.
  Evidence kind `login` records a login the server accepted (ntlm.log `success`, ssh.log
  `auth_success` = true): `{protocol, source_ip, target_ip, target_port}`. A failed or unknown
  login is no login.
- `changes` also exposes `processed_at_us` and an `entity_version`. The complete
  snapshot keeps serialized `payload_json`; the incremental helper exposes a
  decoded `payload` as well.

Confirmed DHCP assignments can merge a provisional IP asset into a MAC-backed
asset when the scope and observation times are compatible. If the IP asset
already has service, software, or interaction state from before the ACK (for
example Module 5 started on a running network), it is merged only when it was
still active within one hour of the ACK and no other MAC has been linked to
that IP. Ambiguous reuse is kept separate and recorded as an identity conflict.
Whatever the merge outcome, traffic observed at or after an ACK is attributed
to the MAC asset that holds the assignment, so a split never grows.

The state is schema v8. It is derived from Module 4 alone, so an older state
database is refused, not migrated: move it aside and Module 5 rebuilds it.

All state writes for a batch and the cursor update are committed together.
The deterministic source-event and semantic keys make a replay harmless for
the same Module 4 sequence. Cross-probe correlation is deliberately limited to
matching endpoint tuples from different probes within 100 ms.

## Lifecycle

Lifecycle is separate from identity and address association. An explicit
`discovery.engine.maintain()` pass evaluates the newest interaction, service,
or software observation time for each asset. The default thresholds are one
hour without activity for `active -> dormant` and 24 hours for
`dormant -> expired`; both are configurable. An asset with only DHCP evidence
starts dormant because a lease is not proof that the device is online. DHCP
never makes an asset active, but the newest DHCP message (or an unexpired lease
from `lease_seconds`) keeps a quiet asset dormant instead of expired. The CLI
runs maintenance after every processing run (`--no-maintain` skips it) and
`--follow SECONDS` repeats process, maintain and snapshot. A
target-only connection has no destination asset and therefore cannot make a
destination active. Maintenance never deletes evidence or moves historical
`first_seen_us`/`last_seen_us` values, and a late observation is evaluated by
its observation timestamp rather than its ingestion time. Repeated maintenance
with no state transition emits no new change.

Maintenance transitions are represented by a synthetic `events` row with
`event_type=lifecycle_maintenance` and a corresponding `asset` change whose
action is `lifecycle_changed`. These are Module 5 provenance records and do
not advance the Module 4 cursor.

## Export

`discovery.export.snapshot()` returns a JSON-compatible complete snapshot.
`write_snapshot()` (the `--snapshot` file) streams the same content to disk one row per line, so
memory stays flat on large captures; the file is plain JSON and is replaced atomically.
`discovery.export.changes()` returns ordered rows after a `change_id`. Both
exports read Module 5 state read-only.

Each snapshot also contains `change_watermark`, the greatest `change_id`
included in that same snapshot, or `0` when there are no changes. The snapshot
is read inside one SQLite read transaction, so every exported row and the
watermark describe one committed state. The watermark is append-only and
monotonic; the producer cursor is exported separately as `cursor`.

### Module 6 synchronization

Module 6 must bootstrap or reconcile its graph from the complete snapshot. It
persists `change_watermark` only after the graph synchronization succeeds. If a
later snapshot has a greater watermark, Module 6 reads that complete snapshot,
reconciles stable identities, changed rows, removed rows, merged identities,
and expired lifecycle states, then commits the new watermark. Repeating the
same snapshot is idempotent and restart-safe.

The compact `changes` array and `discovery.export.changes()` helper are
optional indicators for diagnostics or deciding that a refresh is needed.
They are not an independent event-sourcing stream and must not be used to
reconstruct Module 5 state from an empty consumer.

The snapshot is current state, not a historical point-in-time view. It contains
stable assets, scoped addresses, supported services, software claims, OS
claims (`os`), evidence
and source events, raw sensor interaction sightings, their `communication_id`
groupings, and ordered changes. An `identity_merged` change has
`from_asset_id` and `to_asset_id` in its payload; an independent consumer
removes or redirects the former to the latter. The same change stream carries
identity conflicts and lifecycle transitions, so a consumer can apply
corrections without opening Module 4 or importing Module 5.
