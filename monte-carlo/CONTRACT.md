# Module 9 contract: Monte Carlo strategy-driven adversary simulation

Implements NotLine §6.2, Algorithm 1. It runs N independent walks for each scenario target
and each of the four strategies in §6.1. It uses only the Python standard library and shares
no code with other modules.

## Input

The only input is `attack-model/data/attack_model.json` (Module 8, `schema_version` 1). A worst-case model (`attack_model.worst_case.json`, `mode: "worst_case"`) is read the same way with `--model`; its labels pass through unchanged.

| Field used | Meaning in Algorithm 1 |
|---|---|
| `initial_state.privileges` | v_start, the entry state |
| `scenario.targets` | v_target. Every target is simulated separately. |
| `actions[]`: `prerequisites` (type `privilege`), `effects`, `assumed_probability`, `alpha`, `target`, `action_id` | the transitions v_i → v_j |
| `assets[]`: `priv_level`, `noise` | PrivLevel(v_j) and Noise(v_j) |

`reach` prerequisites are facts of G_t: Module 8 only emits an action when its reach holds.

The module exits with code 1 in three cases:

- the schema is unknown;
- `iterations < 1`;
- some asset has `noise <= 0`.

## Algorithm

A state is the attacker's privileges. Privileges only grow, as in Module 8.

1. A **neighbour** is the state reached by an applicable action that raises at least one
   privilege. This is `Adj(Current) \ Path`, because a monotonic state can never come back to a
   visited one.
2. **Utility** U_σ(v_i, v_j) depends on the strategy:

   | Strategy | U_σ(v_i, v_j) | NotLine |
   |---|---|---|
   | `maxprob` | p | eq. 6 |
   | `stealth` | α / Noise(v_j) | eq. 7 |
   | `maxpriv` | PrivLevel(v_j) · p | eq. 8 |
   | `random` | 1 | eq. 9 |

   Here p is `assumed_probability`, from CVSS exploitability, and α is the observed edge's
   `flows_per_hour`.
3. **Selection** draws the next action with P_select = U / ΣU (eq. 10). If ΣU = 0, the walk
   stops: no neighbour exists, or the strategy refuses all of them. For example, Stealth never
   takes a move that has no observed traffic.
4. **Success.** The selected action succeeds with probability p (§6.1: "the probability that a
   transition occurs depends on the strategy and the action success probability"). A failed action
   ends the intrusion. §6.1 leaves failure handling to the strategy, and this is the single policy
   used here.
5. A walk stops when the attacker holds `user` or more on the target, or after `lmax` actions.
   By default `lmax` is 2·|V|, which never cuts a walk short.

The random generator is seeded per (seed, target, strategy), so the same input gives the same output.

## Attack path

The attacker keeps every host it takes, so a walk can also take hosts that do not lead to the
target (detours). The **attack path** of a successful walk is the action that took the target,
plus, recursively, the earliest action that granted each privilege it required. Detours are
not on it. NotLine counts a choke point as an asset the actor is "forced to pivot through", so
P_t and the paths below count attack paths only. `compromised` still counts every host taken.

## Output: `data/simulation.json` (written atomically)

The file holds `schema_version` 1, `generated_at`, `input_snapshot_id`, `input_model_generated_at`,
`scenario`, `targets_feasible` (copied from Module 8) and `parameters`
(`iterations`, `lmax`, `seed`, `choke_point` 0.8, `failure`). It also holds `results[]`, one row
per (target, strategy):

| Field | Meaning |
|---|---|
| `success_rate`, `standard_error` | R_σ = SuccessCount / N, the return value of Algorithm 1, with its binomial standard error |
| `compromised` | per asset: the share of **all** walks that took control of it (where the attacker gets) |
| `traversal` | per asset: P_t, the share of successful walks whose **attack path** passes through it (Fig. 3) |
| `choke_points` | assets with P_t > 0.8, not counting the entry and the target (§8.4) |
| `distinct_paths` | how many different attack paths the successful walks used (all of them, not only the top 5) |
| `top_paths` | the 5 most common attack paths (`action_id`s) and their share of successes (§9.2, P(path)) |
| `mean_path_length` | the mean number of actions in an attack path |
| `runtime_s`, `paths_per_s` | throughput, as in Table 1 |

A target that Module 8 marks infeasible gets `success_rate` 0 and empty `traversal`. It is
still reported, so the result is never hidden.

## Known limits

- The simulation runs in one process. §6.3 runs it in parallel, and this one can be split over
  processes if N·L gets slow.
- There is one failure policy; per-strategy retry behaviour is not modelled.
- Probabilities are assumptions inherited from Module 8. CVSS is not a probability.
