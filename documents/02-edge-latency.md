# 2. Edge latency in W(e)

## 1. The problem

NotLine gives every edge a weight vector W(e) = ⟨proto, freq, **lat**, vol⟩ (§5.1, eq. 2).
We already filled in proto, freq and vol. `latency_us` was always empty, because Zeek's
standard connection log has no round-trip time.

## 2. What we changed

The value travels through the pipeline, and each module only passes it on:

| Module | File | Change |
|---|---|---|
| Probes | `network/config/lab.zeek` | Adds an `rtt` field to `conn.log` |
| 4 Log ingestion | `logingest/normalize.py` | Copies `rtt` into `rtt_seconds` |
| 5 Asset discovery | `discovery/rules.py`, `discovery/db.py`, `discovery/engine.py` | Stores it as `rtt_us` on every interaction. The state schema is now v6. |
| 6 Twin graph | `graph/weights.py` | `latency_us` = the mean `rtt_us` over the edge's flows |
| 9 Monte Carlo | none | See "Limits" below |

Each module's `CONTRACT.md` describes the new field.

## 3. How it works

**What the probe measures.** A TCP connection starts with a handshake:

```
client                probe               server
  | ---- SYN ---------->  |  ---------------> |
  | <--- SYN-ACK -------  |  <--------------- |
  | ---- ACK ---------->  |                   |
        rtt = time of ACK - time of SYN
```

The probe sits in the middle and sees all three packets. The time from the client's SYN to the
client's ACK is one full round trip: probe to server and back, then probe to client and back.
That is the edge latency as the probe can see it.

**The Zeek code** is 10 lines at the end of `lab.zeek`. When Zeek sees the client's first ACK,
it sets `rtt = now - connection start`. It only does this if the connection began with a SYN and
a SYN-ACK came back. Without those two packets, the start time is not the SYN, so `rtt` stays
empty. Nothing is guessed.

**Modules 4 and 5** copy the number without changing it. Module 5 converts seconds into
microseconds, as it already does for `duration_us`.

**Module 6** averages it per edge, skipping the flows with no value:

```
latency_us = mean of rtt_us over the edge's flows that have one   (null if none have one)
```

As before, a flow seen by two probes counts once.

## 4. How to run and check it

1. Unit tests: `scripts/test-all.sh`. Three tests are new or extended:
   - Module 4 keeps `rtt`, and rejects a negative value.
   - Module 5 stores `rtt_us`: 0.000616 s becomes 616 µs.
   - Module 6 averages correctly: [100, none, 300] gives 200, and only "none" gives null.
2. Restart Zeek on the probes so they load the new script. `start-zeek.sh` first archives the old
   logs, and Module 4 still reads them.
   ```bash
   docker exec probe1 sh -c 'for c in /proc/[0-9]*/comm; do [ "$(cat $c)" = zeek ] && d=${c%/comm} && kill ${d#/proc/}; done; sleep 3; sh /start-zeek.sh'
   # same for probe2
   ```
3. Generate traffic and run the pipeline:
   ```bash
   cd traffic-generator && python3 -m trafficgen run scenarios/smoke.yaml --check
   cd ../log-ingestion  && python3 -m logingest run --once
   cd ../asset-discovery # Module 5 state is now v6: move the old file aside once, and it is rebuilt
   mv data/module5.db data/module5.v5.db   # (and the -shm / -wal files)
   PYTHONPATH=. python3 -m discovery.main --module4 ../log-ingestion/data/notline.db --state ./data/module5.db --snapshot ./data/snapshot.json
   cd ../twin-graph && .venv/bin/python -m graph.main sync
   ```
4. Look at `latency_us` on the edges in `twin-graph/data/graph_snapshot.json`.

## 5. Results and limits

Live lab, 2026-12-12:

| Edge | latency_us |
|---|---|
| pc1 → web1 :80 | 411 |
| pc2 → web1 :80 | 358 |
| web1 → app1 :3000 | 330 |
| app1 → db1 :5432 | 501 |
| pc1 → srv1 :22 | 620 |
| pc1 → files1 :445 | 300 |
| DNS and DHCP edges (UDP) | null |

- All 8 TCP edges now have a latency. The UDP edges stay null, which is correct: UDP has no handshake.
- All tests pass (151). Zeek matched 115 of 115 expected observations. Modules 7 to 9 give the same
  results as before: 130 CVEs, and db1 is still not reachable.

**Limits:**

- Only TCP gets a latency. Measuring DNS query-to-answer time is possible, but it was left out:
  it measures the server's response time, not the network path.
- It is the latency **as the probe sees it**. With the probe in the middle, it is the full round
  trip. A probe next to one end would see mostly the far side.
- **Module 9 does not use latency.** NotLine never says how latency affects the simulation, so we
  store it and do not invent a use.
- Old logs written before this change have no `rtt`. Their flows are skipped in the mean, not
  counted as 0.
- The Module 6 PDF guide script (`twin-graph/docs/build_guide.py`) was updated, but it was not
  rebuilt, because `reportlab` is not installed.
