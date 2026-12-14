# Module 7 contract: software identity and CVE enrichment

Module 7 computes NOTLINE Eq. 4, V(v) = M(CPE, KB_CVE). It attaches CVEs to the software
Module 6 discovered, and states for every match how sure it is. It shares no code with any
other module. It talks to them only through the files below.

## Input

- `twin-graph/data/graph_snapshot.json` (Module 6). Only `snapshot_id`, `assets[].asset_id/ips`
  and `services[]` (`service_id`, `asset_id`, `ip`, `port`, `product`, `version`,
  `evidence_ids`) are read.
- `--inventory` (optional): a JSON list of `{ip, port, product, version, ecosystem?, evidence_id?}`
  from a package list or SBOM, for example `apk info -v` or Syft. An entry on the same `ip:port`
  as a service overrides the banner version. Any other entry adds asset-level software (`target_id` `<asset_id>:<product>@<version>`).
- `config/products.json`: overrides only (see "CPE names" below).

## CPE names

A software name (e.g. `nginx`) becomes CPE `vendor:product` names through the **NVD CPE dictionary**
(Products API 2.0, `cpeMatchString=cpe:2.3:a:*:<name>`, cached like the CVEs):

1. Take the application (`a`) products whose product field equals the name, from any vendor. (Not
   `keywordSearch`: it also returns every CPE that only mentions the name, e.g. thousands of npm
   packages with `target_sw=node.js`.)
2. Group them through the dictionary's rename links (`deprecatedBy`), e.g.
   `igor_sysoev:nginx → nginx:nginx → f5:nginx`. Old CVEs use old names, so the whole group is queried.
3. Keep the largest group by number of CPE entries. That drops look-alikes (`roku:express` vs `openjsf:express`).
4. The current (non-deprecated) name comes first and is used for the target's `cpe`.

`config/products.json` overrides this per name. `use` pins the list (e.g. `apache` →
`apache:http_server`, which no name match can find), and `add` extends it where NVD has no rename
link (`f5:nginx_open_source`, an F5 product-line split). No resolved name gives `no_cpe_mapping`.

## Knowledge base (KB_CVE)

- **NVD** CVE API 2.0, one `virtualMatchString=cpe:2.3:a:<vendor>:<product>` query per prefix,
  paginated and rate-limited. 6 s between calls, or 0.6 s with `NVD_API_KEY`. A failed page is retried twice. Rejected CVEs are dropped.
  Each CVE keeps its NVD `configurations` and the CNA's own CVE 5 `affected` data.
- **OSV** `/v1/query`, used only for inventory entries that name an `ecosystem` (npm, PyPI, ...).
- Answers are cached in `data/kb/` and refetched after `--max-age-hours`. `--offline` uses the cache
  only. Refreshing the cache and re-running is the paper's "recompute V(v) when KB_CVE updates".
  The output records the `fetched_at` time of every cache entry it used.

## Matching rules

1. **No version, no match.** A service without a product or version is `unresolved`. It is never
   looked up.
2. NVD `configurations` are evaluated locally, with three-valued AND/OR/negate logic over
   `cpeMatch` entries. The entries are the exact version (version + update fields) and
   `versionStart/End Including/Excluding`. An exact version with update `*` means any update of
   that release (`9.9:*` covers `9.9p2`). Update `-` means the release with no update.
   - Our product with `vulnerable=true` → its version check.
   - A `vulnerable=false` entry (a platform such as an OS or hardware) → *unknown*.
     Passive capture cannot see it.
   - Another product's `vulnerable=true` entry → false.
   - Our product with **no version bound at all** (`openssh:*`) → *unknown*. It means NVD has not
     analysed the affected range; it is not proof that every version is vulnerable.
3. Version comparison works on numbers and letters (`9.9p1 < 9.9p2`, `1.0rc1 < 1.0.1`).
   **Precision depends on the evidence source.** A banner version without an update suffix may hide
   one (sshd announces `OpenSSH_9.9` while 9.9p2 is installed), so banner `9.9` stands for 9.9 or any
   9.9 update. A check is true only if it holds for all of them, false if for none, otherwise
   *unknown*. Inventory versions are exact.
4. **CNA fallback.** When the NVD configurations end *unknown*, the CNA's CVE 5 `affected` data is
   evaluated: upstream entries naming our product (not distro packages with `cpes`, not `rpm`/`deb`/`git`
   versions), with `version`, `lessThan`, `lessThanOrEqual`, `status` and `defaultStatus`. A
   definite answer replaces *unknown*, and the hit is listed in `matched` as `cna:<from>..<to>`.
5. `applicable`:
   - `verified`: the configuration is proven true from the observed version.
   - `possible`: it depends on something we cannot observe (platform, patch level, unanalysed range).
   - Ruled-out CVEs are not emitted.

   OSV results are `verified`, because OSV matched the exact package version.
6. A CVE match is not proof of exploitation. CVSS is a severity, **not** a success probability.
   `cvss` also carries how the flaw is reached, parsed from the vector, for Module 8's
   remote/local exploit rules (as in MulVAL's `vulProperty`): `attack_vector`
   (`network`/`adjacent`/`local`/`physical`), `privileges_required` (`none`/`low`/`high`; CVSS 2 `Au`
   mapped the same way) and `user_interaction` (true/false; null for CVSS 2).

## Output: `data/vulnerability_evidence.json`

Written atomically. It contains:

- `input_snapshot_id`
- `kb`: the cache entries used, with `fetched_at`, plus `stale_error` if a refresh failed and the old copy was used.
- `schema_version`: 2.
- `targets`: one row per service or inventory entry, with `cpe`, `cpe_products` (the resolved
  `vendor:product` names that were queried) and `status`:
  - `enriched`
  - `unresolved`, with `reason` `unknown_product`, `unknown_version` or `no_cpe_mapping`
  - `lookup_failed`, with the error

  Nothing is skipped silently. The exit code is 1 if any lookup failed.
- `vulnerabilities`: one VulnerabilityEvidence record per (target, CVE). Fields: `target_id`,
  `asset_id`, `ip`, `port`, `product`, `version`, `source` (`passive_banner` or
  `package_inventory`), `cpe`, `cve`, `applicable`, `matched` (the NVD criteria and CNA ranges that hit),
  `cvss`, `kb` (`source`, `url`, `fetched_at`) and `evidence_ids` (Module 4 event ids, plus the
  inventory id).

Module 6 attaches this file to the twin graph on its next `sync` (V(v) in S(v)). Module 8 reads
the CVEs from the graph snapshot, not from this file.

## Known limits

- NVD returns only CVEs that NVD has already analysed with CPE configurations. CVEs still in
  the NVD backlog are missed until NVD analyses them.
- Software Zeek never sees (e.g. PostgreSQL) needs `--inventory`.
- A software name that collides with a bigger, unrelated product resolves to the wrong one. Pin it with `use`.
