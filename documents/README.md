# Documents: closing the gaps to NotLine

This folder explains, in plain words, how each gap between our project and the NotLine paper
was closed. There is one file per solution, and every file has the same five parts:

1. **The problem**: what was missing, and where the paper asks for it.
2. **What we changed**: the files touched, and why.
3. **How it works**: the idea, step by step.
4. **How to run and check it**: the exact commands.
5. **Results and limits**: what we measured, and what is still not covered.

## The solutions

| # | Solution | Status |
|---|---|---|
| 1 | [Run the checks that had never been run](01-existing-checks.md) | Done |
| 2 | [Edge latency in W(e)](02-edge-latency.md) | Done |
| 3 | [Passive OS fingerprinting](03-os-fingerprinting.md) | Done |
| 4 | [ARP, mDNS and SSDP correlation](04-arp-mdns-ssdp.md) | Done |
| 5 | [Missing software versions, and a labelled worst-case mode](05-software-versions.md) | Done |
| 6 | [Module 10 risk report, full re-run and new score](06-risk-report-and-rescore.md) | Done |
| 7 | [A full real-life run, scored against the truth and against NotLine](07-real-life-evaluation.md) | Done |
| 8 | [A control panel to run, test and understand the whole system](08-control-panel.md) | Done |
| 9 | [Testing on a real recorded network: CIC-IDS2017](09-cic-ids2017.md) | Done (Monday run) |
| 10 | [Better software identification: OS versions, client software and proven logins](10-software-identification.md) | Done (Thursday run) |

## Words used in these documents

| Word | Meaning |
|---|---|
| Module N | One step of the pipeline. Modules 4 to 10 are in the folders `log-ingestion`, `asset-discovery`, `twin-graph`, `vuln-enrichment`, `attack-model`, `monte-carlo` and `risk-report`. |
| Twin graph | The graph of hosts, services and connections that Module 6 builds. |
| Throwaway database | A temporary Neo4j that tests may wipe. It is never the real twin database. |
| NVD | The US National Vulnerability Database, where Module 7 looks up CVEs. |
