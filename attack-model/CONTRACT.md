# Module 8 contract: feasible attack actions and attacker state

Module 8 implements the attack model of NOTLINE §6.1. An intrusion is a sequence of actions;
the attacker state is the access rights the actor holds. Each action has prerequisites on G_t,
and on success it gives control of a node. Module 8 lists every action that is feasible in G_t,
and Module 9 samples from them (Algorithm 1). Module 8 does no sampling.

Module 8 is a pure, rule-based step in the style of MulVAL, with CyberBattleSim-style
privilege, precondition and outcome. It shares no code with any other module.

## Input

- **`twin-graph/data/graph_snapshot.json`** (Module 6). It must have
  `vulnerability_layer.status == "attached"`, which means Module 7's CVEs belong to this exact
  topology. Otherwise Module 8 exits 1. Fields read:
  - `assets`: `asset_id`, `ips`, `hostnames`, `zones`, `ghost`;
  - `services`;
  - `observed_edges`, `attempted_edges` (`ip`, `port`);
  - `vulnerabilities`;
  - `vulnerability_layer.targets`.
- **`config/model.json`.** It holds the scenario and every assumption, as data.
  - `scenario`:
    - `entry`: selectors. A selector is an `asset_id`, an IP, a hostname, or `zone:<name>`.
    - `entry_privilege`.
    - `targets`: selectors.
  - `auth_protocols`, `credential_probability`, `possible_factor` (worst case only).
  - `priv_level` (per service protocol), `os_priv_level` (per Module 6 `os`), `priv_level_default`,
    `zone_priv_level`.
  - `zone_noise`.
  - `assumptions`: copied into the output.

  A selector that matches no asset exits 1.

## Attacker state

`state = {"privileges": {asset_id: "user" | "root"}, "known": [asset_id]}`. The privilege order
is `none < user < root`. The state is monotonic: privileges only rise.

- An action is **applicable** when every `privilege` prerequisite holds:
  `state.privileges[asset] >= at_least`. A `reach` prerequisite is a fact of G_t. It holds by
  construction and is given as evidence.
- **Applying** an action sets each effect's privilege to the maximum of the old and the new value.
- `known` is the set of controlled assets plus the targets of actions whose source they control.

## Rules

**Reach(src → dst:port)** is the network prerequisite, with three evidence levels:

1. `observed`: an observed conversation src→dst on that port and transport.
2. `zone_peer` (assumed): another asset in src's zone has an observed conversation to dst:port.
   Firewalls filter per subnet.
3. `same_zone` (assumed): src and dst share a zone.

An unanswered `attempted_edges` row from src to dst's IP and port cancels the assumed levels.

**A CVE can give control** only when it is `verified` and has a High confidentiality or
integrity impact (CVSS v2: Complete). An availability-only CVE (DoS) never gives control.

**Worst case (`--worst-case`).** Module 7 also writes `possible` CVEs: a product seen without a
version (`assumption: unknown_version`), or a runtime inferred from the framework
(`inferred_platform:Express` → Node.js). By default Module 8 ignores them (`possible_only`). With
`--worst-case` they count like verified ones, with three labels kept:

- the CVE row in `cves` carries its `assumption`;
- its probability is the exploitability times `possible_factor` (assumed 0.5, because its presence is not proven);
- `probability_basis` reads `cvss_exploitability:<cve>*possible_factor:<assumption>`.

The run writes `data/attack_model.worst_case.json` with `mode: "worst_case"`, so it never replaces the
observed model. It answers "what could happen if the unseen versions are vulnerable", not "what can happen".

| kind | prerequisites | effect | assumed_probability |
|---|---|---|---|
| `exploit_remote` | `user` on src; Reach(src→dst:port); the service has a control CVE with AV `network` (or `adjacent` within one zone), PR `none`, no user interaction | `user` on dst | best CVE's exploitability |
| `exploit_local` | `user` on dst; a control CVE on one of dst's services with AV `local`, PR `none`/`low` | `root` on dst | best CVE's exploitability |
| `valid_account` | `user` on src; an **observed** conversation src→dst on an auth protocol whose login the server **accepted** (Module 6 `login_evidence_ids`: NTLM `success`, SSH `auth_success`) | `user` on dst | `credential_probability` |
| `exploit_client` | `user` on the server src; the victim dst opened an **observed** conversation dst→src on a service whose protocols include the client's (`http`, `ssh`); the victim's client software (Module 7 `source: client_software`) has a control CVE with AV `network`, PR `none` and user interaction | `user` on dst | best CVE's exploitability (UI:R lowers it), basis ends `*assumed:user_interaction` |

**OS CVEs** (Module 7 `source: os_fingerprint`) are always `possible` (the patch level is never on
the wire), so they count only with `--worst-case`. A local one gives one `exploit_local` per asset
(`service_id` `<asset_id>:os`, `port` null). A remote one is added to each service of that asset whose
protocols meet `os_protocols` (SMB, RPC, RDP, Kerberos, LDAP, ...).

**Probability.** `assumed_probability` is the CVSS exploitability sub-score, scaled to (0, 1]
by its maximum:

- v3.x: `8.22·AV·AC·PR·UI / 3.887`.
- v4: the same v3.1 coefficients, with `AT:P` counted as `AC:H`.
- v2: `AV·AC·Au / (1.0·0.71·0.704)`.

This turns NotLine's "CVSS exploitability → P(vi→vj)" into a number. It is a ranking weight, not a
measured success rate.

**Action granularity.** There is one action per (kind, source, target, service). `cves` lists
every qualifying CVE, best first. `action_id` is a stable sha256 of the kind, source, target and
service.

## Output: `data/attack_model.json` (or `data/attack_model.worst_case.json`)

Written atomically. It contains:

- `schema_version` 1, `mode` (`observed` or `worst_case`), `generated_at`, `input_snapshot_id`.
- `scenario`: `entry` and `targets` as asset ids, plus `entry_privilege`.
- `privilege_levels`, `initial_state`.
- `assets[]`: `asset_id`, `label`, `zones`, `ghost`, `priv_level` (NotLine PrivLevel 1..5, for
  MaxPriv), `priv_level_basis`, and `noise` (Noise(v), for Stealth).
- `actions[]`: `action_id`, `kind`, `source`, `target`, `service_id`, `port`, `prerequisites`,
  `effects`, `assumed_probability`, `probability_basis`, `alpha`, `cves`, `evidence_ids`.
  - `alpha` is the observed edge's `flows_per_hour`, or 0 for assumed reach. It is the Stealth α(e).
- `excluded[]`: each service that yields no action, with `reason`. The reasons are
  `unresolved:<why>`, `lookup_failed:<why>`, `not_enriched`, `no_cve`, `possible_only`,
  `no_remote_cve` (with `blockers` counts) and `unreachable`. Nothing is dropped silently.
- `reachable`: the MulVAL fixed point. It is the highest privilege on each asset when every
  action succeeds.
- `targets_feasible`: `{asset_id: bool}`, true when a target can reach `user` or higher.
- `assumptions`.

## Known limits

- The effect of a remote exploit is always `user`. CVSS does not say which privilege an exploit gives.
- A remote CVE that needs PR `low`/`high` is only usable through `valid_account`. There is no
  per-service credential model.
- Credential theft is modelled only from observed logins the server accepted. Kerberos logins are not read.
- `exploit_client` assumes a user opens the attacker's content; that the attacker holds the server
  is the action's own prerequisite. The reach is the victim's outbound edge, so `alpha` is that edge's rate.
- An OS's remote CVE is assumed reachable through every `os_protocols` service; NVD does not say which port.
- PrivLevel is the highest of the service levels and the OS level (from Module 6's passive `os`).
  An `unknown` OS adds nothing, and an asset with neither gets `priv_level_default`. The levels are assumed.
- An unresolved service (no product or version) is a dead end in the observed model until Module 7
  gets an inventory for it. A service with a product but no version is used only in the labelled worst case.
- `possible_factor` is one assumed number for every unproven CVE; it is not calibrated.
