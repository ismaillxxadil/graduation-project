# 7. A full real-life run, scored against the truth and against NotLine

## 1. The problem

Every earlier document checked one part at a time. Nobody had yet run the whole project once, from
an empty database to the final risk report, the way a real deployment would, and then asked:

- Are the numbers it produces **right**? Check them against what is really on the network.
- Are they **real**, or did a script make them up?
- Would **NotLine** have produced something close?
- How does the project compare with NotLine on **accuracy**, **detection** and **wide use**?

NotLine answers the first question in §8.3 and §9. It compares its twin with Nmap + OpenVAS scans
(§8.1) and with an audit of 20 devices (§9.1). It also executes its top attack paths in a purple-team
exercise (§9.2). This document does the same for our project, as far as a lab allows.

## 2. What we changed

| File | Change |
|---|---|
| `scripts/evaluate.py` (new) | Collects the ground truth live from the containers. Grades every module output against it and writes `documents/results/evaluation.json`. |
| `asset-discovery/discovery/export.py` | **Bug fix found by this run.** Module 5 wrote `snapshot.json` in place. Module 6, reading it every 60 s, once read a half-written file and crashed. Module 5 now writes a temp file and renames it, as Modules 7 and 8 already did. |
| `asset-discovery/tests/test_pipeline.py` | One test reads the real Module 4 database, and it checked facts that were only true of the *old* capture (nginx 1.30.7, an unanswered DHCP request). It now checks properties that hold for any capture. |

The ground truth is used **only** by the evaluator. No module reads it.

## 3. How it works

**The run** (13 Dec 2026, 22:54 → 23:28 local time):

1. Old data was moved aside (into `*/data/pre-fullrun-20261213/`), not deleted. Module 4 started on an
   **empty** database that reads only this session's Zeek logs.
2. The lab was destroyed and redeployed (`start-lab.sh`), so discovery starts from zero, as on a
   new network.
3. Modules 4, 5 and 6 ran **live**, following the logs every 30–60 s.
4. The traffic generator ran its 30-minute workday (`scenarios/baseline.yaml`, seed 42). Four users
   browsed, used the API, searched, listed SMB shares, opened SSH and renewed DHCP, and twice tried
   a port the firewall blocks.
5. When the capture ended, one final pass ran Modules 4 → 10, in about 2.5 minutes.

**The ground truth** (`documents/results/truth.json`, `inventory_truth.json`) is read from inside
each container:

- IP addresses: `ip addr`;
- listening ports: `netstat`;
- OS: `/etc/os-release` and `uname`;
- DNS names: the DNS server's own records;
- installed versions: `network/inventory.py`.

The two SPAN probes are sensors, not part of the network, so they are left out. That leaves
**11 real nodes**.

**The authenticated audit.** NotLine compares its CVEs with OpenVAS. We run Module 7 on the *real
installed versions* (`audit_cves.json`), which is what an authenticated scanner would see. Then we
compare that with the CVEs the twin found passively.

**The §9.2 stand-in.** We do not run real exploits. Vulnerable services stay isolated, by project
rule. Instead, every step of the top attack paths gets two checks:

- Is the step **really reachable**? We run `nc -z` from the real source host.
- Is the CVE **really present**? We look it up in the audit.

## 4. How to run and check it

```bash
# full pipeline after a capture (paths as in the repo)
cd log-ingestion   && python3 -m logingest run --once
cd asset-discovery && python3 -m discovery.main --snapshot data/snapshot.json
cd twin-graph      && .venv/bin/python -m graph.main sync
cd vuln-enrichment && python3 -m enrich.main
cd twin-graph      && .venv/bin/python -m graph.main sync
cd attack-model    && python3 -m attack.main && python3 -m attack.main --worst-case
cd monte-carlo     && python3 -m simulation.main && \
    python3 -m simulation.main --model ../attack-model/data/attack_model.worst_case.json --out data/simulation.worst_case.json
cd risk-report     && python3 -m report.main

# grade it against the live lab
python3 scripts/evaluate.py          # writes documents/results/evaluation.json
bash scripts/test-all.sh             # 186 tests pass, 5 skipped (Neo4j store tests need a throwaway DB)
bash network/verify-lab.sh           # 45 passed, 0 failed
```

## 5. Results and limits

### 5.1 What was captured

| | Value |
|---|---|
| Capture length | 32 minutes (0.022 days) |
| Zeek events ingested | 1,127 (conn 373, SSDP 144, HTTP 132, software 131, DNS 104, ARP 72, SMB 74, PostgreSQL 27, …) |
| Traffic-generator actions | 80 (78 allowed + 2 blocked) |
| Twin | 16 assets, 10 services, 10 observed edges, 5 blocked (attempted) edges |
| CVEs attached to the twin | 124 verified + 200 "possible" (version not seen) |
| Attack model | 19 actions (observed mode), 24 (worst-case mode) |

### 5.2 Every score: what it means, and is it good?

"Good / bad" is judged against what a passive system *can* see. The column on the right is what
NotLine reports for the same measure.

**Detection: is everything on the network found?**

| Measure | Ours | Meaning | Verdict | NotLine |
|---|---|---|---|---|
| Node coverage | **11/11 (100%)** | Every real host became a twin asset, in a 32-minute capture. | Good | 99.93% after 7 days |
| Assets that are real | **16/16 (100%)** | No invented hosts. | Good | not reported |
| Extra assets per node | r1 → 5, dhcp1 → 2 | The router shows up once per interface, because each of its 5 gateway IPs answers on a different VLAN with no shared MAC. dhcp1 serves two VLANs. | Acceptable, known | not reported |
| Zeek saw the traffic | **166/166 (100%)**, 0 leaks | Every expected flow was logged by the right probe, and no blocked flow appeared behind the firewall. | Good | not reported |
| Allowed flows in the twin | **8/8 (100%)** | Every kind of connection that really happened is an edge. | Good | not reported |
| Blocked attempts in the twin | **2/2 (100%)**, 0 shown as working | The twin knows pc1 → db1:5432 and pc2 → app1:3000 are firewalled. | Good | not reported |
| Readiness C(t) | **0.989 ≥ τ = 0.95, converged**, R² = 0.87 | The discovery curve flattened: 16 of an estimated 16.2 assets. | Good | converged after 5 days, R² = 0.76 |

**Identification: is what the twin says about each host true?**

| Measure | Ours | Meaning | Verdict | NotLine |
|---|---|---|---|---|
| Hostnames | **7/7 correct**, 7 of 11 nodes named | Every name given is right. srv1, db1, dhcp1 and r1 never announced a name on the wire. | Good (precision), fair (coverage) | not reported |
| OS family | **6/6 correct, 0 wrong**; 5 nodes "unknown" | Hosts that never open a TCP connection to someone (servers only answer) give no SYN to fingerprint. | Good: unknown is not wrong, the same rule as NotLine §9.1 | 100% |
| OS version | **2/2 correct** (iot1, iot2: Linux 6.18, from mDNS/UPnP); 9 unknown | All 11 containers share one kernel, so a TCP fingerprint cannot tell versions apart. | Fair | 98% major version |
| Services (all listening) | recall 9/20 (45%), **precision 100%** | The misses are ports nobody used during the capture: router FRR consoles, NetBIOS 139, multicast SSDP/mDNS listeners, ephemeral UDP. | Expected for passive | — |
| Services (used by traffic) | **5/5 (100%)** | Every service that carried traffic is in the twin. | Good | — |
| Software versions | **3/6** (2 exact, 1 close: OpenSSH 9.0 vs 9.0p1); 0 wrong | Samba, dnsmasq and Express never put their version on the wire. | Fair: no wrong guesses, but half are blind | "1:1 CVE alignment" |

**CVEs: does the twin know the real vulnerabilities?**

| Measure | Ours | Meaning | Verdict | NotLine |
|---|---|---|---|---|
| CVE precision (passive vs audit) | **124/124 (100%)** | Every CVE the twin calls verified is really there. Zero false alarms. | Very good | "1:1" |
| CVE recall, all hosts | 124/204 (61%) | 80 real CVEs are on software whose version is not on the wire (samba, dnsmasq, Node.js, avahi). | Fair | "1:1" |
| CVE recall, hosts whose version was seen | 124/150 (83%) | Even on seen hosts some CVEs are missed: IoT avahi rides next to the UPnP banner but is never announced. | Good | — |
| "Possible" CVEs (worst-case only) | 13 of 200 real (6.5%) | The guess-by-product list is mostly noise. That is why it is labelled "possible" and used only in worst-case mode. | Works as designed | — |

**Attack analysis: are the paths real?**

| Measure | Ours | Meaning | Verdict | NotLine |
|---|---|---|---|---|
| Observed mode, pc1 → db1 | **R = 0** (95% CI 0 – 3.8e-05), not feasible | With only proven CVEs, no path reaches the database: the app tier's version is unknown, and the firewall blocks pc1 → db1. | Honest; matches the real firewall (`nc` pc1 → db1:5432 is refused) | — |
| Worst-case mode, pc1 → db1 | R = 8.5% (Stealth), 3.0% (MaxProb) | With "possible" CVEs allowed, the path is web1 → app1 → db1. | A hypothesis, not a measurement | — |
| Choke points | web1, app1 (all 4 strategies) | Every worst-case path goes through the web tier and the app tier, which is the real architecture. | Good | P_t > 0.8 |
| Path steps really reachable | **4/4** | Every hop was confirmed with `nc` from the real source host. | Good | 100% (purple team) |
| Path CVEs really present | **2/3** | nginx CVE-2021-23017 on web1: real. PostgreSQL CVE-2026-6464 on db1: real. **CVE-2014-3744 on app1: not real.** It came from an assumed old Node.js platform, while the true version is 18.18.2. app1 does have 7 *other* real unauthenticated network CVEs (e.g. CVE-2024-22019), but most only crash the service. | Mixed: the route is right, one exploit is wrong | 100% |
| Remediation | srv1 alone cuts observed aggregate risk by 39.6%; srv1 + files1 by 63.4%; + web1 by 100%. Worst case: hardening web1 drops R to 0. | A few patches remove most of the risk. | Good | 5 assets → 40% |
| Simulation speed | **21,795 walks/s on 1 core** (400,000 walks in 18.4 s) | Fast enough to rerun after every twin update. | Good (but see the limit below) | 8,264/s on 16 cores |

### 5.3 Are these real-life results?

**Real (measured, not made up):**

- the packets and the protocols;
- the software and its versions (real Alpine packages, real nginx, OpenSSH, PostgreSQL, Samba, Node.js);
- Zeek's logs;
- the CVE data (live from NVD and OSV);
- the firewall behaviour;
- the ground truth (read from the running hosts, and checked against the twin only afterwards);
- every detection and identification number above.

**Simulated or assumed:**

- **The users.** They are a scripted traffic generator, so their behaviour is regular. Real users are noisier and more varied.
- **The network.** It is 11 containers on one laptop, all running Alpine Linux on one WSL kernel. There is no Windows, no TLS and no real IoT firmware.
- **Every attack probability.** Each one is a CVSS weight, labelled "assumed" in every output. NotLine does the same: CVSS is not a measured success rate.
- **Exploitation.** We checked reachability and CVE presence; we did not run exploits.

So the **detection and accuracy results are real measurements on a small, clean network**. The **risk
numbers are model outputs**, which is true of NotLine too.

### 5.4 Is our project working well?

Yes, for what it claims. The whole pipeline ran from an empty database to a converged, gated risk
report with no manual help.

- **Detection is complete:** 11/11 nodes, 166/166 flows, 2/2 blocked attempts.
- **Every positive claim checked was true:** hostnames, OS labels, versions, the 124 verified CVEs, the edges.
  The one exception is a CVE inside the *labelled worst-case* assumption.
- **The run also found real problems:**
  1. The Module 5 / Module 6 file race. **Fixed.**
  2. A banner seen before Zeek confirms its service gets no link in Module 5's change log. This is
     harmless, because Module 6 still joins software to services by ip:port. **Open**, marked
     `shortcut:` in the test.
  3. Neo4j keeps the old database's watermark, so after a database reset the live sync logs
     `older_snapshot_ignored` until a `--force` sync. The JSON snapshot is unaffected. **Open.**
  4. The worst-case platform guess for Express (old Node.js) gave a false CVE. **Open**, and documented
     as an assumption.

The weak spot is **what passive sensing cannot see**: versions that never go on the wire
(Samba, dnsmasq, Express), and quiet servers' OS. Those blind spots cost the most CVE recall (61%).

### 5.5 Would NotLine produce data close to ours?

On **this** lab, probably yes for detection, and probably **not** better on versions. This is our
reasoning, not a measurement: NotLine's code is not published.

- **Coverage, edges and blocked attempts.** NotLine uses the same kind of passive input (SPAN + flow and
  protocol logs), so it should also reach about 100% on 11 nodes.
- **OS version.** NotLine reports 98%. On our lab every container shares one kernel, so its TCP/TLS
  fingerprints would see one Linux for all of them, just as ours did. Its 98% comes from a real
  department with many different machines.
- **Software versions and CVEs.** Samba, dnsmasq and Express do not reveal their versions in their
  traffic, so a passive tool cannot recover them. NotLine's "1:1 CVE alignment" would be hard to
  reach here without active or authenticated help.
- **Readiness.** It would converge much faster than 5 days here. A static 11-node lab is complete in
  minutes; NotLine's 5 days reflect laptops and phones coming and going.
- **Risk.** With the same CVSS-based weights and the same Algorithm 1, its success rates and
  choke points (web tier → app tier) should be very close to ours.

### 5.6 Comparison with NotLine

| | NotLine (paper) | Ours (this run) | Who is ahead |
|---|---|---|---|
| **Detection: node coverage** | 99.93%, large department, 42 days | 100%, 11 nodes, 32 min (95% lower bound 74%, because n = 11) | Equal in result; NotLine's sample is far larger |
| **Detection: traffic and edges** | not reported | 166/166 flows, 8/8 edges, 2/2 blocked | Ours is measured; theirs is not reported |
| **Accuracy: OS** | family 100%, major version 98% | family 6/6 labelled (0 wrong), version 2/2; 5 nodes unknown | NotLine (more labelled); ours makes no wrong labels |
| **Accuracy: CVEs** | "1:1" with OpenVAS | precision 100% (lower bound 97%), recall 61% | NotLine on recall, if its 1:1 holds; equal on precision |
| **Accuracy: attack paths** | 100% validated by real purple teaming | 4/4 hops reachable, 2/3 CVEs real (no exploitation) | NotLine (real exploitation, all valid) |
| **Encrypted traffic** | 85% TLS 1.3, still 98% classification | no TLS in the lab, not tested | NotLine |
| **Readiness gate** | C(t) converged after 5 days | C(t) = 0.989, converged in 32 min, gated report | Equal in method |
| **Speed** | 8,264 paths/s on 16 cores | 21,795 walks/s on 1 core | Not comparable: their graph is much bigger |
| **Wide use** | one university department; claims enterprise and OT | one 11-node Linux lab; the code has no lab hard-coding, stdlib only, works from any Zeek sensor | NotLine (tested on a real, varied network) |
| **Openness** | no code, no data | full code, 186 tests, every number reproducible from `documents/results/` | Ours |
| **Honesty of output** | single numbers | every probability labelled "assumed", CIs on every rate, "unknown" over a guess, separate observed and worst-case modes | Ours |

### 5.7 Overall quality

| Area | Score | Why |
|---|---|---|
| Detection | 19/20 | Complete on everything that sent traffic; small sample |
| Identification (names, OS, services, versions) | 14/20 | Never wrong, but often "unknown" where the wire is silent |
| Vulnerabilities | 15/20 | 100% precision, 61% recall |
| Attack and risk analysis | 16/20 | Correct route and choke points, honest observed-mode zero; one false CVE inside the worst-case assumption; no real exploitation |
| Engineering (runs end to end, tests, reproducible) | 18/20 | 186 tests, 45/45 lab checks, one race found and fixed; two small issues open |
| **Measured quality** | **82/100** | |

The reproduction score from document 06 (85/100 for how much of NotLine is built) rises to **87/100**:

- the readiness gate C(t) now **converges on a real capture** (§7–9: 17 → 19);
- the remaining gap is NotLine's large, varied, long-running network, and its TLS and purple-team evidence.

In short:

- **Strong:** finding everything; never saying something false.
- **Weak:** versions that are not on the wire.
- **Not yet proven:** scale, Windows, TLS, and real exploitation.

**Limits of this study.**

- There are 11 nodes and one 32-minute run, so every percentage has a wide confidence interval.
- The users and their traffic are scripted.
- The audit uses our own Module 7 on true versions, not OpenVAS.
- No exploit was run.
- The NotLine comparison uses the numbers in the paper, which we cannot rerun.
