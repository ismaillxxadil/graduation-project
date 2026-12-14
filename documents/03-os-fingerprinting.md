# 3. Passive OS fingerprinting

## 1. The problem

NotLine finds the operating system of each device **passively**, from the traffic alone (§4.2).
It reads the TCP fields the OS kernel sets (TTL, window size, MSS and the TCP options) and the
TLS fingerprints. The OS is then used in two places:

- **The state of a node**, S(v), which holds a CPE for the OS and its services (§5).
- **PrivLevel(v)**, the privilege value of a node from 1 to 5 that the MaxPriv strategy uses.
  NotLine infers it "from the OS and the role" (§6, eq. 8).

The paper reports that its OS family was 100% correct, and that devices it could not classify
were marked "Unknown" (§9).

Before this change, nothing in our pipeline looked at the OS. Module 8 set PrivLevel from the
services alone, and its assumptions said "no OS is observed".

## 2. What we changed

| Module | File | Change |
|---|---|---|
| Probes | `network/config/lab.zeek` | Writes the client's SYN (`orig_syn`) and the server's SYN-ACK (`resp_syn`) into `conn.log` as p0f-style text. It also loads Zeek's DHCP software script, so the client's DHCP vendor class (e.g. `udhcp 1.37.0`) reaches `software.log`. |
| Probes | `network/config/syn_test_pcap.py` (new) | Writes a small test capture with Linux, Windows, macOS and bare SYNs, to check the Zeek script offline. |
| 4 Log ingestion | `logingest/normalize.py` | Passes `orig_syn` and `resp_syn` through unchanged. |
| 5 Asset discovery | `discovery/osfp.py` (new), `discovery/p0f.fp` (new) | Matches each SYN against the p0f database, and reads OS names out of software text. |
| 5 Asset discovery | `discovery/db.py`, `engine.py`, `export.py` | A new table `os_claims`, which the snapshot exports as `os`. The state schema is now v7. |
| 6 Twin graph | `graph/builder.py` | Picks one OS per asset: `os`, `os_flavor`, `os_basis`, `os_evidence_ids`. Also adds a `conflicting_os` flag. |
| 8 Attack model | `attack/rules.py`, `config/model.json` | PrivLevel now uses the OS too (`os_priv_level`). |

Each module's `CONTRACT.md` describes the new fields, and every module has new tests.

## 3. How it works

### Why the SYN packet tells the OS

Every TCP connection starts with a SYN packet. The OS kernel fills it in, not the application,
and each OS family fills it in its own way:

| Field | Linux | Windows | macOS |
|---|---|---|---|
| Starting TTL | 64 | 128 | 64 |
| Window size | 64240 (= MSS × 44) | 64240 or 8192 | 65535 |
| Window scale | 7 | 8 | 6 |
| Option order | mss, sok, ts, nop, ws | mss, nop, ws, nop, nop, sok | mss, nop, ws, nop, nop, ts, sok, eol |

These values together are the OS fingerprint. The best-known tool that reads them is **p0f**
(Michal Zalewski). It ships a database of about 190 known fingerprints, and we use that
database as it is.

### Step 1: the probe writes the fingerprint (Zeek)

Zeek raises an event for every SYN and SYN-ACK it sees (`connection_SYN_packet`), and another
with the TCP options in wire order (`tcp_options`). The script joins the two into one line, in
the p0f format:

```
4:63:*:1460:64240,7:mss,sok,ts,nop,ws:df:*
│ │    │    │     │  │                  └─ quirks: df = "don't fragment" set
│ │    │    │     │  └─ option order
│ │    │    │     └─ window scale
│ │    │    └─ window size
│ │    └─ MSS
│ └─ TTL as seen (64 minus one router hop)
└─ IP version
```

Only the first SYN on each side of a connection is written: the client's in `orig_syn`, the
server's in `resp_syn`.

### Step 2: Module 5 matches it against p0f

`osfp.py` follows p0f's own matching rules:

1. The option order, IP version, MSS, window and window scale must match a signature.
2. The TTL must fit: the starting TTL minus at most 35 hops.
3. A **specific** signature (e.g. "Linux 3.11 and newer") beats a **generic** one
   (e.g. "Linux 2.2.x-3.x").
4. If the only difference is a lost "don't fragment" bit or a TTL out of range, the match is
   **fuzzy**: it is kept, but it ranks lowest.
5. No match gives `none`. The fingerprint is still stored, so "unknown" can always be explained.

Software text is read too. For example, a browser's User-Agent "Windows NT 10.0", an SSH banner
"Ubuntu", or a DHCP vendor class "udhcp" each name an OS. These claims are called **stated**.

Every result becomes one row in `os_claims`: the asset, the method (`tcp_syn`, `tcp_synack` or
`software`), the raw fingerprint, the OS name and version, and the match kind.

### Step 3: Module 6 picks one OS per asset

```
stated text  >  specific match  >  generic match  >  fuzzy match      (newest wins a tie)
```

- `os` is the name (`Linux`, `Windows`, `macOS`, ...) or `unknown`.
- `os_flavor` is the version or distro. It is set only for stated and specific matches, because
  a generic match like "2.2.x-3.x" says nothing reliable about the version.
- `os_basis` says how it was found, e.g. `tcp_syn:generic`. For an unknown OS it says why:
  `unmatched_fingerprint` (handshakes were seen, but none is in the database) or `none`
  (no TCP handshake and no OS text was seen).
- `os_evidence_ids` lists the Module 4 events behind the choice.

Three safety rules apply:

- **Relayed text is ignored.** A reverse proxy passes on the browser's User-Agent, so that text
  says nothing about the proxy's own OS.
- **p0f's tool class (`!`) is ignored.** It labels scanners such as Nmap, not an OS.
- **Two different OS names** at generic rank or better (NAT, a shared IP, a fake banner) raise a
  `conflicting_os` flag. The best claim is still used.

The graph does not build an OS CPE. CPEs come only from Module 7, as before.

### Step 4: Module 8 uses the OS for PrivLevel

```
PrivLevel(v) = zone override, if the zone has one (e.g. iot = 1)
             = otherwise the highest of: the service levels, the OS level
             = priv_level_default (2), if neither is known
```

The OS levels in `config/model.json` are assumed values: Windows 3, Linux / macOS / BSD 2,
Android / iOS 1. Windows is higher because it is usually joined to a domain, so taking it over
gives domain credentials.

## 4. How to run and check it

1. Unit tests: `scripts/test-all.sh` (164 tests). The new ones:
   - Module 4 keeps `orig_syn` and `resp_syn` as text.
   - Module 5, `tests/test_osfp.py` (7 tests): specific, generic, fuzzy and no-match SYNs,
     malformed input, User-Agent, SSH and DHCP text, and the engine storing all three methods.
   - Module 6: the order stated > specific > generic > fuzzy, no flavor on generic matches,
     tools ignored, `conflicting_os`, and relayed text ignored.
   - Module 8: PrivLevel from the OS, from services, the default, and the zone override.
2. Check the Zeek script offline, without the lab:
   ```bash
   python3 network/config/syn_test_pcap.py /tmp/os.pcap
   docker cp /tmp/os.pcap probe1:/tmp/os.pcap
   docker exec probe1 sh -c 'cd /tmp && zeek -C -r os.pcap /lab.zeek && cat conn.log'
   ```
3. Restart Zeek on both probes (see document 2, step 2), then run the pipeline:
   ```bash
   cd traffic-generator && python3 -m trafficgen run scenarios/smoke.yaml --check
   cd ../log-ingestion  && python3 -m logingest run --once
   cd ../asset-discovery # state is now v7: move the old files aside once, and it is rebuilt
   mv data/module5.db data/module5.v6.db   # (and the -shm / -wal files)
   PYTHONPATH=. python3 -m discovery.main --module4 ../log-ingestion/data/notline.db --state ./data/module5.db --snapshot ./data/snapshot.json
   cd ../twin-graph && .venv/bin/python -m graph.main sync
   cd ../vuln-enrichment && python3 -m enrich.main --offline
   cd ../twin-graph && .venv/bin/python -m graph.main sync
   cd ../attack-model && python3 -m attack.main
   ```
4. Look at `os`, `os_flavor` and `os_basis` on the assets in
   `twin-graph/data/graph_snapshot.json`, and at `priv_level_basis` in
   `attack-model/data/attack_model.json`.

## 5. Results and limits

Live lab, 2026-12-12. Every lab container runs Alpine Linux. We read that from each container's
`/etc/os-release` **only to check the result**. No module ever reads it.

| Host | Found OS | How | Correct? |
|---|---|---|---|
| pc1, pc2 | Linux | client SYN, generic | yes |
| web1 (frontend) | Linux | its own SYN to app1, generic | yes |
| app1 | Linux | its own SYN to db1, generic | yes |
| iot1 | Linux | DHCP vendor class "udhcp 1.37.0", stated | yes |
| db1, srv1, files1 | unknown | SYN-ACK seen, not in the database | — |
| dhcp1 (3 addresses), iot2, 2 old addresses | unknown | no TCP handshake, no OS text | — |

- **5 of 14 assets have an OS, and all 5 are right (0 wrong).** Every other asset is honestly
  `unknown`, with the reason in `os_basis`. This is the same rule as the paper's "Unknown".
- PrivLevel for pc1 and pc2 now comes from `os:Linux` instead of `default`. The level is the same
  (2), so Modules 8 and 9 give the same results as before.
- All 164 tests pass. Zeek matched 115 of 115 expected observations.

**Limits:**

- **Servers that only answer stay unknown.** The p0f database is from 2016. A modern Linux
  SYN-ACK (window 65160 or, in this lab, 56688 with scale 10) is not in it. A server is only
  classified when it also opens connections itself (web1, app1). We did not add our own
  signatures. Writing them from this lab, which is all Alpine, would tune the result to the test.
- **Only the OS family is reliable.** A modern Linux matches the generic "2.2.x-3.x" label, so
  `os_flavor` stays empty. The paper also claims only the family.
- **No JA3/JA4 TLS fingerprints.** The lab has no TLS traffic. FoxIO's JA4T (a TCP fingerprint)
  has a license that does not allow copying, so we did not use its code.
- **NAT and proxies.** A device behind NAT shows the router's TTL path, and many devices can share
  one IP. A second OS name on one asset raises `conflicting_os`. We do not try to split the devices.
- **Easy to fake.** Any host can change its TTL or window size. Passive fingerprinting finds the
  normal case, not a careful attacker.
- **Not done:** OS from the MAC vendor, the DHCP option list (Fingerbank), or a TTL-only guess.
  They are weaker evidence, and each needs its own database.
- The OS level values for PrivLevel are assumptions, labelled as such in `model.json`.

**Sources:**

- p0f v3 database and rules: https://raw.githubusercontent.com/p0f/p0f/master/p0f.fp and
  https://raw.githubusercontent.com/p0f/p0f/master/docs/README. `discovery/p0f.fp` is an unchanged
  copy (GNU LGPL, © 2012 Michal Zalewski).
- Zeek DHCP software script: https://docs.zeek.org/en/master/scripts/policy/protocols/dhcp/software.zeek.html
- Zeek community, OS fingerprinting from Zeek logs: https://community.zeek.org/t/os-fingerprint-on-zeek-logs/7401
- FoxIO JA4+ (read only, not copied): https://github.com/FoxIO-LLC/ja4
- SYN-ACK fingerprints (passivetcp-rs / huginn-net): https://biandratti.github.io/passivetcp-rs/docs/syn-ack-packet
- Satori (DHCP and TCP fingerprints): https://www.github.com/xnih/satori
- B. Anderson, D. McGrew, "OS Fingerprinting: New Techniques and a Study of Information Gain
  and Obfuscation", 2017: https://arxiv.org/pdf/1706.08003
