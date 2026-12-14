# Control panel

This is a local web page to run the lab, the traffic and every module (M4–M10), and to see each
result explained.

```bash
cd control-panel
python3 -m panel           # http://127.0.0.1:8765  (--port to change)
```

- **Home.** Two big buttons (Quick demo, Full test with the lab), the latest answer, "where to look
  next" cards, and the pipeline in four plain stages (Listen, Map, Find weak spots, Simulate).
- **Results.**
  - **Summary:** can the attacker reach the target, by which route, which machines fall, what to fix,
    can we trust the map.
  - **Attack paths:** every route from start to target, machine → machine with the CVE on each step,
    the chance of each step, which attacker styles used it, and whether the Monte Carlo run tried every
    route. Each route can be shown alone on the map.
  - **Found vs. real:** one bar per question (machines, names, OS, services, software/CPE, edges, CVEs,
    attack routes) against the ground truth, marked ✓ complete / ! partial / ✗ large gap / i no key.
  - **Findings & checks:** every automatic check as one sentence, problems first.
- **Graph explorer.** A player over the twin: machines appear, then conversations, OS and services,
  CVE badges, the attacker's options, then simulated attacks step by step (green = the step worked,
  dashed red = it failed), ending with the real M9 compromise rates. Play, step, drag the slider, jump
  to a phase, search a machine, hide layers, and change mode, attacker style, number of attacks and
  seed. Click any machine to see what was known about it at that frame. Keys: space, ←/→, Home/End.
- **Steps 1–9.** One page each: a sentence on what it does, a Run button, key numbers and one main
  picture. Tables are folded under "More details". Settings are saved in the browser.
- **Dataset** (top). Switches between the live lab and a recorded dataset (CIC-IDS2017). Runs, pages
  and the report all follow it. Each dataset keeps its own results, and a recording never writes the
  lab's Neo4j. See [documents/09-cic-ids2017.md](../documents/09-cic-ids2017.md).
- **Developer mode** (top right). Opens every setting and shows the raw JSON and extra tables.
- **For developers.** Pages are plain functions listed in `PAGES` at the end of `panel/static/pages.js`
  (id, title, menu group, renderer). Each reads one JSON view from `/api/view/<name>` (built in
  `panel/views.py`). The explorer's replay rules live in `panel/static/replay.js` (one test in
  `tests/test_panel.py`). Colours come from the CSS variables at the top of `style.css`.

How it works and what was checked: [documents/08-control-panel.md](../documents/08-control-panel.md).

**Safety:**
- The panel only listens on 127.0.0.1.
- POSTs from other web sites are refused.
- The sudo password is only for starting and stopping the lab. It is passed to `sudo -S` once and
  never saved.
- "Fresh start" moves old results into `archive-*` folders. It never deletes them.

`data/` (generated, not committed) holds job logs and the config copies the panel writes.
