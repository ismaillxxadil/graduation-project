# 5. Missing software versions, and a labelled worst case

## 1. The problem

NotLine finds a node's vulnerabilities by matching its software against a CVE database:
V(v) = M(CPE, KB) (§5, eq. 4). A CVE is only proven when the **version** is known, because each
CVE names a range of versions.

Passive capture cannot always see a version. In our lab, three services show none:

| Service | What the wire shows | Why there is no version |
|---|---|---|
| app1:3000 | `X-Powered-By: Express` | Express never puts its version in that header. |
| files1:445 | an SMB2/3 session | SMB2 and SMB3 carry no product or version text (only SMB1 did). |
| dhcp1:53 and :67 | DNS and DHCP answers | dnsmasq tells its version only to an active `version.bind` query, and we never send packets. |

Before this change, Module 7 marked these services `unresolved` and looked nothing up. Module 8
then treated them as dead ends. In the lab, the only way from the web server to the database runs
through app1, so the database could never be reached, whatever was running on app1.

NotLine's answer is "Unknown rather than Misclassified" (§9.1): never invent a version. That is
still the rule. But "unknown" should not mean "safe". This change keeps the normal model
unchanged and adds a separate, **labelled worst case** that asks: *what if the unseen versions are
vulnerable?*

## 2. What we changed

| Module | File | Change |
|---|---|---|
| 7 Vulnerability enrichment | `enrich/match.py` | New `affected_criteria()`: the NVD criteria that name our product as the vulnerable one, in any version. |
| 7 Vulnerability enrichment | `enrich/main.py` | A product without a version now gets `possible` CVE records, labelled `assumption: "unknown_version"`. A framework's runtime (Express → Node.js) gets `possible` records labelled `assumption: "inferred_platform:Express"`. |
| 7 Vulnerability enrichment | `config/products.json` | New `runs_on` entries, e.g. `"express": {"runs_on": ["node.js"]}`. This is data, not code. |
| 6 Twin graph | `graph/vulns.py`, `graph/export.py` | `AFFECTED_BY` edges carry `assumption`. An assumed CVE is kept in `vulnerabilities`, but left out of the asset's own list `assets[].vulnerabilities`. |
| 8 Attack model | `attack/rules.py`, `attack/main.py`, `config/model.json` | New `--worst-case` flag and `possible_factor` (0.5). The run writes its own file, `attack_model.worst_case.json`, with `mode: "worst_case"`. |
| 5 Asset discovery | `discovery/rules.py` | Client software no longer carries its own port (the DHCP client's port 68 is not a service). Found by the full test run. |
| 9 Monte Carlo | none | It already takes `--model` and `--out`. |

Each module's `CONTRACT.md` describes the new fields, and Modules 6, 7 and 8 have new tests.

## 3. How it works

### Step 1: Module 7 keeps every CVE that *could* apply, and says why

Module 7 now has three kinds of records:

| `applicable` | `assumption` | Meaning |
|---|---|---|
| `verified` | null | The observed version is inside the CVE's range. |
| `possible` | null | The version was seen, but something else is unknown (patch level, platform). This existed before. |
| `possible` | `unknown_version` | **New.** The product was seen with no version. Any version could be vulnerable. |
| `possible` | `inferred_platform:<framework>` | **New.** The runtime under a framework. It is never seen on the wire. |

For an unknown version, Module 7 keeps every CVE whose NVD configuration names the product as
**vulnerable**. A CVE where the product only appears as a platform (`vulnerable: false`, e.g. "a
library flaw when run on Node.js") is not the product's own flaw, so it is left out. The record's
CPE has `*` for the version: `cpe:2.3:a:openjsf:express:*:...`.

The target itself stays `unresolved` / `unknown_version`. Nothing pretends the version is known.

### Step 2: the runtime is inferred from the framework

Express is a Node.js library. If Express answers, a JavaScript runtime must be running under it.
`products.json` says so as data:

```json
"express": {"runs_on": ["node.js"]}
```

Module 7 then looks up Node.js and writes its CVEs on the **same service** (app1:3000), with
`product: "node.js"`, `version: null` and `assumption: "inferred_platform:Express"`. The same works
for any network: Koa and Fastify also map to Node.js, Flask and Django to Python, and Laravel to
PHP. Adding a framework means adding one line of JSON.

This is an inference, not an observation. The runtime could also be Bun or Deno. That is why it is
labelled, and why it is used only in the worst case.

### Step 3: Module 6 carries the label

Every `AFFECTED_BY` edge in Neo4j now has an `assumption` property. The asset's own list,
`assets[].vulnerabilities`, which is S(v).V in NotLine, keeps only CVEs found without an assumption.
Assumed CVEs stay visible in the full `vulnerabilities` list, so nothing is hidden, but they never
pass as facts.

### Step 4: Module 8 has two modes

| Mode | Command | Uses | Output |
|---|---|---|---|
| observed (default) | `python3 -m attack.main` | `verified` CVEs only | `data/attack_model.json` |
| worst case | `python3 -m attack.main --worst-case` | `verified` and `possible` | `data/attack_model.worst_case.json` |

In the worst case, a `possible` CVE goes through the same rules as a verified one: it needs network
reach, no privileges, no user interaction, and a high confidentiality or integrity impact. Its
probability is lower, and labelled:

```
assumed_probability = CVSS exploitability × possible_factor   (0.5, assumed)
probability_basis   = "cvss_exploitability:CVE-2014-3744*possible_factor:inferred_platform:Express"
```

Each CVE in the action's `cves` list keeps its `assumption`. The worst-case file never replaces the
observed one, so the normal result is always there to compare against.

### Why Express alone is not enough

We looked up Express's own CVEs in NVD. There are five, and none of them gives control of the host:

| CVE | Why it gives no control |
|---|---|
| CVE-2014-6393 | Needs a user to click (XSS) |
| CVE-2022-24999 | Availability only (denial of service) |
| CVE-2024-29041 | Needs a user to click |
| CVE-2024-43796 | Needs a user to click |
| CVE-2024-10491 | Low integrity impact only |

So "Express, version unknown" alone still adds no attack step. The step only appears once the
inferred runtime is considered: 62 of Node.js's CVEs are network-reachable, need no login or user,
and give control.

## 4. How to run and check it

Unit tests (no lab needed):

```bash
scripts/test-all.sh
```

The new tests are:

- `vuln-enrichment/tests/test_enrich.py`:
  - a banner with no version gives only `possible`, labelled records;
  - a platform-only mention is not counted;
  - a known Express version is `verified` while its runtime stays `possible`.
- `twin-graph/tests/test_builder.py`: assumed CVEs keep their label and stay out of the asset's own list.
- `attack-model/tests/test_rules.py`: the worst case uses the possible CVE, down-weighted and
  labelled, and makes the target feasible; the default mode does not.

The live pipeline, from the repository root:

```bash
(cd twin-graph && .venv/bin/python -m graph.main sync)
(cd vuln-enrichment && python3 -m enrich.main --offline)      # drop --offline to refresh NVD
(cd twin-graph && .venv/bin/python -m graph.main sync)        # attaches the CVEs
(cd attack-model && python3 -m attack.main && python3 -m attack.main --worst-case)
(cd monte-carlo && python3 -m simulation.main \
   && python3 -m simulation.main --model ../attack-model/data/attack_model.worst_case.json \
                                 --out data/simulation.worst_case.json)
```

To see the labelled edges in Neo4j:

```
MATCH (s:Service)-[r:AFFECTED_BY]->(v) RETURN r.assumption, count(*)
```

## 5. Results and limits

**Results** (lab run, 2026-12-12; all 168 unit tests pass):

| | Before | After |
|---|---|---|
| CVE records from Module 7 | 130 | 322 |
| ...of which `verified` | 122 | 122 (unchanged) |
| ...`possible`, `unknown_version` (Express) | 0 | 5 |
| ...`possible`, `inferred_platform:Express` (Node.js) | 0 | 187 |

| | Observed model | Worst case |
|---|---|---|
| Actions | 16 | 22 |
| Services with no action | 6 | 5 |
| app1 reachable | no | root |
| db1 (the target) feasible | **no** | **yes** |
| Monte Carlo R, MaxProb / Stealth / MaxPriv / Random | 0 / 0 / 0 / 0 | 0.031 / 0.059 / 0.031 / 0.023 |
| Choke points | none | app1, web1 |

The worst-case path is pc1 → web1 (verified nginx CVE) → app1 (inferred Node.js CVE) → db1. The
last step uses either a verified PostgreSQL CVE or the login app1 is seen making to PostgreSQL,
and then a `possible` PostgreSQL CVE gives root on db1.
In plain words: **if the hidden Node.js version is an old one, app1 is the door to the database,
and fixing or isolating app1 closes it.** The observed model cannot say this, because it never
looks past app1.

**Limits:**

- **The worst case ignores version ranges.** With no version, a CVE for Node.js 0.2.4 (2014) counts
  the same as one for Node.js 20. `possible_factor` lowers all of them equally. It is one assumed
  number, not calibrated.
- **The runtime is a guess.** Express could run on Bun or Deno. The `runs_on` table is short, and
  only frameworks that announce themselves (`X-Powered-By`, `Server`) trigger it.
- **files1 and dhcp1 stay dead ends.** Their *product* is unknown, not just the version, so there
  is nothing to look up. Naming them would need an active probe or a package inventory
  (`--inventory`), which NotLine's passive design does not use.
- **Unproven CVEs give no V(v).** Assumed CVEs never enter `assets[].vulnerabilities`, which is on
  purpose. The observed model stays exactly as NotLine defines it.
- **No version is guessed.** We did not infer versions from dates, other hosts or defaults. That
  would break "Unknown rather than Misclassified".

**Sources:**

- NotLine, Baiardi & Sammartino, J. Supercomputing 2026: §5 (eq. 4), §6.1, §9.1.
- NVD CVE API and CPE match criteria: https://nvd.nist.gov/developers/vulnerabilities
- Express `X-Powered-By` header: https://expressjs.com/en/advanced/best-practice-security.html
- dnsmasq version through `version.bind`: https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html
