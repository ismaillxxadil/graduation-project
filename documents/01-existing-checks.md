# 1. Run the checks that had never been run

## 1. The problem

Two parts of the project had never been tested for real:

- **The Neo4j store tests (Module 6).** Four tests that write the twin graph into Neo4j were always
  skipped, because they wipe the database they connect to.
- **Module 7 online.** CVE lookups had only been replayed from the local cache (`--offline`), never
  fetched fresh from NVD.

The store tests also had a hole: none of them checked the CVE layer (`Vulnerability` nodes and
`AFFECTED_BY` links) that was added for Module 8.

There was also no single command that tests the whole project.

## 2. What we changed

| File | Change | Why |
|---|---|---|
| `twin-graph/tests/test_store.py` | New test `test_vulnerability_layer_is_stored_and_a_new_module7_run_resyncs` | Checks that CVEs reach Neo4j, and that a new Module 7 run re-syncs even if the network did not change. |
| `twin-graph/tests/helpers.py` | New helper `vuln_evidence()` | The builder tests and the store tests use the same fake Module 7 output instead of two copies. |
| `twin-graph/tests/test_builder.py` | Uses `vuln_evidence()` | Removes the duplicated fixture. |
| `scripts/test-all.sh` | New script | Runs every module's tests with one command. |

No program code changed. Only tests and a script were added.

## 3. How it works

**The Neo4j tests use a separate, throwaway database.** It runs on other ports (17474 and 17687),
so the real twin database (`notline-twin-neo4j`, ports 7474 and 7687) is never touched. The tests
only run when `NEO4J_TEST_WIPE_OK=1` is set. That flag is a deliberate "yes, you may wipe it".

**The new store test does three syncs:**

1. It syncs a small graph that has one CVE. Neo4j must then hold one `AFFECTED_BY` link to that CVE,
   with its CVSS score.
2. It syncs the same graph again. The result must be `unchanged`: nothing new is written.
3. It syncs the same network with a *newer* Module 7 result. The result must be `synced`: new CVE
   data is written even though the network itself did not change.

**Module 7 online** is the normal command with `--max-age-hours 0`, which treats every cached
answer as too old, so every lookup goes to NVD again.

**`scripts/test-all.sh`** goes into each module folder and runs its tests. It uses the module's own
`.venv` if there is one. At the end it prints `ALL PASSED`, or names the modules that failed.

## 4. How to run and check it

All unit tests (no lab and no network needed):

```bash
scripts/test-all.sh
```

Include the Neo4j store tests, using a throwaway database:

```bash
# start a throwaway Neo4j (wait about 30 s until it has started)
docker run -d --name neo4j-test -p 127.0.0.1:17474:7474 -p 127.0.0.1:17687:7687 \
  -e NEO4J_AUTH=neo4j/throwaway-test neo4j:2026.10.1-community
docker logs neo4j-test | grep Started

NEO4J_URI=bolt://127.0.0.1:17687 NEO4J_PASSWORD=throwaway-test NEO4J_TEST_WIPE_OK=1 scripts/test-all.sh

docker rm -f neo4j-test      # remove it afterwards
```

Never point `NEO4J_URI` at the real twin database: these tests delete everything in it.

Module 7 against live NVD, then the rest of the pipeline:

```bash
cd vuln-enrichment && python3 -m enrich.main --max-age-hours 0   # optional: export NVD_API_KEY=... (10x faster)
cd ../twin-graph   && .venv/bin/python -m graph.main sync
cd ../attack-model && python3 -m attack.main
cd ../monte-carlo  && python3 -m simulation.main
```

## 5. Results and limits

Measured on 2026-12-12:

| Check | Result |
|---|---|
| `scripts/test-all.sh` | 149 tests, all passed (5 Neo4j tests skipped without a database) |
| Same, with the throwaway Neo4j | All passed. The 5 Neo4j tests ran: the 4 old ones plus the new one. |
| Module 7 online, fresh from NVD | 130 CVEs: OpenSSH 9.0 has 40, PostgreSQL 15.4 has 57 and nginx 1.20.0 has 33. That is **exactly the same set** as the cached run, so the cache was still up to date. |
| Module 6 after the new Module 7 run | `synced`, with 130 `AFFECTED_BY` links in Neo4j. The network was the same, so this confirms on live data that new CVE data alone triggers a re-sync. |
| Modules 8 and 9 | Same result as before: 16 actions; db1 is still not reachable. |

**Limits:**

- The NVD answers will change over time, as new CVEs are published. "Same as the cache" is only
  true for today.
- Without an API key, NVD allows one request every 6 seconds. That is fine for this lab, but slow for
  a large network.
- These checks prove that the code works. They do not prove the CVE list is complete. That is
  compared against the lab's ground truth in Module 11.
