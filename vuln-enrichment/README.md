# Module 7: vulnerability enrichment

Attaches CVEs to the services in Module 6's `graph_snapshot.json`, without guessing. See `CONTRACT.md`.
It uses only the Python standard library.

```bash
cd vuln-enrichment
python3 -m enrich.main                         # NVD lookups, cached in data/kb/
python3 -m enrich.main --offline               # repeat from the cache, no network
python3 -m enrich.main --inventory inv.json    # add exact package versions (apk/dpkg/Syft)
python3 -m unittest -v                         # tests, no network
```

Set `NVD_API_KEY` for 10x faster NVD lookups. CPE names are resolved from the NVD CPE dictionary.
`config/products.json` only holds overrides, for names the dictionary cannot resolve, and the runtime a framework needs (`runs_on`), used for labelled `possible` CVEs.
