# 4. ARP, mDNS and SSDP correlation

## 1. The problem

NotLine reads three "chatty" local protocols besides normal traffic (§4.1):

- **ARP**: "IP address X belongs to network card (MAC) Y".
- **mDNS**: a device announcing its own name, e.g. `iot1.local`.
- **SSDP**: a UPnP device announcing what it is, e.g. `Linux/6.18 UPnP/1.1 MiniUPnPd/2.3.7`.

The paper's entity resolution joins the MAC (from ARP), the hostname (from mDNS) and the software
(from SSDP) into one asset. It also coalesces repeated broadcasts, so a device that shouts every
few seconds does not flood the twin.

Before this change we read none of the three:

- Zeek writes no ARP log by default.
- Zeek has no SSDP analyzer.
- Zeek's `dns.log` scrambles mDNS announcements. With no question section, the "query" column
  becomes the first record's name (often a reverse `in-addr.arpa` name).
- Hosts with a static IP (servers, routers) never use DHCP, so we never learned their MAC.
- Our IoT devices were plain Alpine containers that announced nothing, so there was nothing to read.

## 2. What we changed

| Part | File | Change |
|---|---|---|
| Lab | `network/iot/` (new) | An image `enterprise-iot:1.0` for iot1 and iot2. It is Alpine 3.21 with **avahi 0.8** (real mDNS) and **miniupnpd 2.3.7** (real SSDP), both pinned. `start-iot.sh` starts them once DHCP gives an address. |
| Lab | `enterprise.clab.yml`, `start-lab.sh`, `README.md` | iot1 and iot2 use the new image, and `start-lab.sh` builds it. |
| Lab | `inventory.py`, `verify-lab.sh` | The ground truth lists the two daemons, and the lab check confirms they run. Both are for validation only. |
| Probes | `network/config/lab.zeek` | Three new logs: `arp.log`, `mdns.log` and `ssdp.log`. Each repeat is kept once per 5 minutes (the coalescing). |
| 4 Log ingestion | `logingest/normalize.py` | `arp.log` becomes the new event `arp_observation`. `mdns` and `ssdp` are read as protocol logs. |
| 5 Asset discovery | `discovery/rules.py`, `engine.py`, `osfp.py`, `db.py` | The new rules are described in section 3. The schema is now v8. |
| Contracts | `log-ingestion/CONTRACT.md`, `asset-discovery/CONTRACT.md` | They describe the new event, the address state and the service state. |

Modules 6 to 9 needed no change. They already read MACs, hostnames, services, software and OS
from Module 5.

## 3. How it works

### ARP: tie a static host's IP to its network card

1. Zeek's `arp_request` and `arp_reply` events give the sender's MAC and IP.
2. `lab.zeek` writes one line per (MAC, IP) pair, at most once every 5 minutes.
3. Module 5 makes or finds the asset `mac:<MAC>`. The IP is bound to it with a new address state,
   **`link_bound`**. It is weaker than a DHCP lease (`assigned`), but it is still a binding.
4. All later traffic from that IP now lands on the MAC asset, exactly as for a DHCP host.

A DHCP lease always wins over an ARP binding, because the DHCP server's word is stronger.

### mDNS: the device names itself

1. Zeek's `dns_A_reply` event, on port 5353 only, gives each address record's own name. This
   avoids the scrambled `dns.log` row.
2. If the announced address is the **sender's own** address, Module 5 records a self-declared
   name (`iot1.local` for 10.10.40.102).
3. A record about someone else is kept as a weaker, claimed name.
4. `dns.log` rows on port 5353 are now skipped, so the scrambled names never enter the twin.

### SSDP: the device says what it runs

1. Zeek has no SSDP parser. `lab.zeek` asks for the raw UDP payload on port 1900, keeps only
   `NOTIFY` messages, and reads the `SERVER`, `LOCATION`, `NT` and `USN` headers.
2. Module 5 splits `SERVER` by the UPnP rule (UPnP Device Architecture 2.0 §1.1.2):
   `OS/version UPnP/x.y product/version`. Two claims come from it:
   - **software**: `MiniUPnPd 2.3.7`, which Module 7 can turn into a CPE and CVEs;
   - **OS**: `Linux 6.18`, a stated (not guessed) OS claim.
3. The port in `LOCATION` (`http://10.10.40.102:45975/rootDesc.xml`) becomes a service, but only
   if that URL points at the sender itself. It gets a new, weakest state, **`announced`**: the
   device said it listens there, but we never saw anyone connect.

## 4. How to run and check it

Unit tests (no lab needed):

```bash
scripts/test-all.sh
```

The new tests are:

- `log-ingestion/tests/test_logic.py`:
  - an ARP line keeps the sender's binding;
  - an address probe (sender IP 0.0.0.0) is flagged, not dropped;
  - mdns and ssdp are read as protocol logs.
- `asset-discovery/tests/test_fixes.py`:
  - ARP binds a static host to its MAC, and later traffic follows;
  - an mDNS announcement is the host naming itself;
  - an SSDP NOTIFY gives software, OS and an `announced` service.

The lab, from the repository root:

```bash
bash network/start-lab.sh        # builds enterprise-iot:1.0 (needs sudo)
bash network/verify-lab.sh       # includes "iotN announces itself"
docker exec probe1 sh -c 'cd /opt/zeek/logs && cat arp.log mdns.log ssdp.log'
```

Then run the pipeline. Module 5 must write its snapshot, or Module 6 reads an old one:

```bash
(cd log-ingestion && python3 -m logingest run --once)
(cd asset-discovery && python3 -m discovery.main --snapshot data/snapshot.json)
```

After that come the usual Module 6 → 7 → 6 → 8 → 9 steps from document 5.

## 5. Results and limits

**Results** (lab run, 2026-12-12). All 213 unit tests pass, and the lab check passes 45 of 45.

| | Before | After |
|---|---|---|
| Assets in the twin graph | 14 | 18 (the routers, found by ARP) |
| Services | 10 | 12 (the two UPnP ports, `announced`) |
| CVE records from Module 7 | 322 | 324 |
| iot1 / iot2 hostname | `iot1` / `iot2` (DHCP) | `iot1.local` / `iot2.local` (mDNS, self-declared) |
| iot1 / iot2 software and CPE | none | `miniupnpd 2.3.7` |
| iot1 / iot2 OS | Linux (from udhcp) | Linux 6.18 (stated in SSDP) |
| Static hosts with a MAC (app1, web1, files1, routers) | 0 | all that sent ARP during capture |

MiniUPnPd 2.3.7 has one CVE, CVE-2026-5720. It is denial-of-service only: it harms availability,
not confidentiality or integrity. So Module 8 correctly gives no attack action for it
(`no_control_impact`).

| Module 9, attack success R on db1 | Before | After |
|---|---|---|
| Observed model, all strategies | 0 | 0 |
| Worst case: MaxProb / Stealth / MaxPriv / Random | 0.0306 / 0.0587 / 0.0306 / 0.0232 | 0.0299 / 0.0586 / 0.0304 / 0.0230 |

The two runs are the same within random noise, as they should be: the IoT devices are not on the
path to the database.

**Limits:**

- **Only `NOTIFY` is read.** Unicast answers to an `M-SEARCH` are skipped. A device that only
  answers searches stays unseen.
- **mDNS service records are skipped.** SRV and TXT records (e.g. `_ipp._tcp`) are not read. Only
  A and AAAA names are read.
- **The UPnP uuid is evidence, not identity.** It is stored with the claim, but assets are still
  keyed by MAC.
- **Proxy ARP.** A router that answers ARP for other hosts would bind their IPs to its own MAC.
  `link_bound` is weaker than DHCP, but no check catches this yet.
- **ARP is only seen when it is sent.** A host whose neighbours already know its MAC can stay
  unbound until the caches expire. In the run, srv1 (10.10.35.10) had no ARP yet.
- **The running iot1/iot2 were patched live**, without sudo. A clean `bash network/start-lab.sh`
  builds them from the image instead.
