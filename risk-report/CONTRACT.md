# Module 10 contract: attack paths, risk scores and results

Module 10 reports what Modules 8 and 9 found, following NotLine §6–§9. It runs no attacks of its own.

**Simulated success is not a real intrusion.** Every probability is an assumption derived from CVSS
exploitability. A path is a hypothesis to verify (§9.2), not an observed attack.

The module uses only the Python standard library. It shares no code with other modules.

## Inputs (files only)

| File | Producer | Used for |
|---|---|---|
| `twin-graph/data/graph_snapshot.json` | Module 6 | `snapshot_id`, `capture_start_us`, `capture_end_us`, `assets[].first_seen_us` (readiness) |
| `attack-model/data/attack_model.json` (+ `.worst_case.json` if present) | Module 8 | actions, assets (`label`, `priv_level`), scenario, `targets_feasible`, `assumptions` |
| `monte-carlo/data/simulation.json` (+ `.worst_case.json` if present) | Module 9 | `results[]`, `parameters` |
| `risk-report/config/report.json` | config | `tau_ready`, `high_risk_path`, `max_candidates`, `criticality` overrides |

**Validation at the trust boundary.** A mode is rejected (exit 1) when any of these holds:

- either file has `schema_version` ≠ 1;
- the three snapshot ids are not all equal;
- the simulation's `input_model_generated_at` is not the model's `generated_at`.

Without these checks a report could mix two different graphs. The observed mode is required; the worst-case mode
is optional.

**Criticality** of an asset is Module 8's `priv_level` (1..5, NotLine PrivLevel), unless `config.criticality`
names the asset by `asset_id` or label. Every value carries its basis.

## Readiness gate (NotLine §7.2, §7.4)

- **D(t)** is the number of assets discovered by time t, taken from `first_seen_us`, with t in days from the first
  observation. The end point (capture end, N) is added.
- D(t) is fitted to the hypoexponential `D(t) = (α1 + α2) − (α1e^−β1t + α2e^−β2t)` (eq. 12). The β values come from a
  log grid from 1e‑4 to 1e4 per day; the α values come from non-negative least squares. A one-stage fit is allowed.
- **Completeness** is `C(t) = N / (α1 + α2)` (eq. 13), capped at 1.
- The status is:
  - `converged` when C ≥ `tau_ready`;
  - `unstable` otherwise, with a reason;
  - `insufficient_data` with fewer than 4 discoveries.
- **The remediation is prescriptive output**, so it is gated:
  - `computed` when converged;
  - `provisional` with `--allow-unready`;
  - otherwise `withheld`.

  The descriptive part of the report (rates, paths, heatmap) is always written.

## Output: `risk-report/data/risk_report.json` (atomic write) and `risk_report.md`

The top level holds `schema_version` 1, `generated_at`, `input_snapshot_id`, `readiness`, `thresholds`, `statement`,
`fix_first[]` and `modes[]`.

### `fix_first`

One row per host with proven (`verified`) CVEs: `asset_id`, `label`, `verified` (distinct CVEs), `known_exploited`,
`in_attack_model` (CVEs some observed Module 8 action uses) and `top`: the first 5 by Module 7's `priority`
(`cve`, `product`, `version`, `base_score`, `kev`, `attack_vector`, `user_interaction`, `in_attack_model`).
Hosts are sorted by known-exploited count, then attack-model count, then CVE count. The counts cover every CVE.

### `readiness`

`status`, `tau`, `discovered`, `observed_days`, `fit{alpha1, beta1, alpha2, beta2, r2, points, unit}`,
`estimated_total`, `completeness`, `last_discovery_age_h`, and `reason` (not converged only).

### Per mode

Each mode holds `mode`, `parameters` (Module 9: N, seed, L_max, failure rule), `assumptions` (Module 8's labels,
copied), `entry`, `targets[]` and `remediation`.

### Per target

| Field | Meaning |
|---|---|
| `feasible` | Module 8's closure: whether any chain of actions reaches the target |
| `strategies[]` | `success_rate` R_σ, `successes`, `iterations`, `ci95` (Wilson), `relative_half_width`, `mean_path_length`, `choke_points` |
| `headline` | The worst actor profile: the highest R, with ties broken by the CI upper bound. §6.1: "independently of the strategy, a successful intrusion points out a weakness". |
| `choke_points.structural` | Assets with P_t > 0.8 under **every** strategy that succeeds (Fig. 3, "regardless of entry point") |
| `heatmap[]` | Per asset: `criticality`, `traversal` P_t (share of successful paths through it) and `compromised` (share of all walks that take it), per strategy |
| `aggregate_risk` | Per strategy: Σ_v P(compromised v) · criticality(v), with the entry excluded |
| `path_ranking[]` | The top paths of every strategy, ranked by `share` of successful walks. Each has `high_risk` (share > `high_risk_path`, §9.2), `p_product` and `steps[]`. Each step gives `kind`, `source`, `target`, `port`, best `cve`, `cve_assumption`, `p` and `reach` evidence, which traces back to Module 8's `action_id`. |

With 0 successes, R = 0 and the Wilson upper bound (about 3.84/N) states what N walks can rule out.

### `remediation` (the what-if, §8.4 "Operational impact")

1. **Candidates.** The assets on attack paths, by highest P_t. With no success, the assets most often compromised
   are used instead. The entry and the targets are excluded, and at most `max_candidates` are kept.
2. **Hardening.** Hardening an asset removes every action whose effect grants it (the asset is patched and
   segmented). Module 9 is re-run through its CLI on that what-if model, with the same seed and L_max and with
   N = `--what-if-iterations`.
3. **`single[]`.** Each candidate alone, sorted by the success cut and then by the risk cut. Each entry gives
   `worst_success_rate` [before, after], `worst_aggregate_risk` [before, after] and the relative cuts.
4. **`combined[]`.** The top k singles hardened together, for k = 2..n.

## Reproducibility

Module 9 seeds per (seed, target, strategy). The same inputs and seed give the same report apart from `generated_at`.

## Known limits

- Module 9 keeps aggregates and its top 5 paths per strategy, not every trial's trace. The paths shown cover the
  most common successes, and their share says how much.
- Readiness uses wall-clock time from `first_seen_us`, so periods when the lab was off count as observation time.
- The hardening what-if removes whole assets from the attacker's reach. It does not model patching a single CVE.
- CVSS exploitability is a ranking weight, not a measured success probability. R compares exposures; it is not a
  forecast.
