# 8. A control panel to run, test and understand the whole system

## 1. The problem

The project had to be run as about fifteen shell commands in the right order, each with its own
flags. Each module's results were JSON files or a SQLite database. That worked for us, but:

- a reviewer who has never seen the project could not run it or read its results;
- a developer had to remember every flag to test one module with different settings;
- nothing showed how the picture of the network grows from module to module, which is the core idea
  of NotLine (§4 to §7: from logs, to G(t), to vulnerabilities, to attack paths, to risk).

## 2. What we changed

We added a new folder, `control-panel/`. The only module change is M9 writing `distinct_paths` (the number of different routes its successful attacks used), so the panel can say whether the simulation tried every route.

| File | Why |
|---|---|
| `panel/steps.py` | Every runnable step: its settings, a plain explanation, and the exact command a person would type. Also holds the presets (one-click full tests). |
| `panel/views.py` | Read-only summaries of each module's output file, plus `insights()`, which turns the numbers into plain sentences. |
| `panel/server.py` | A small local web server (Python stdlib). It runs one job at a time and streams its log. |
| `panel/static/` | The page: `app.js` (runner, charts, network graph), `pages.js` (one page per module plus the results pages and the graph explorer), `replay.js` (replays attacker walks with M9's rules for the explorer), `style.css`. No libraries, no build step. |
| `tests/test_panel.py` | Settings validation, command building, the "fresh start" file move, CVSS wording, and insights with no data. |
| `scripts/test-all.sh` | Now also runs the panel tests. |

## 3. How it works

1. **Steps are only commands.** The panel never re-implements a module. A step builds the same
   command line as the module's README, so a run from the panel is the same as a run from the shell.
   Settings that live in a module's config file (M8 `model.json`, M10 `report.json`) are copied into
   `control-panel/data/` with the changes on top. The module's own file is never edited.
2. **Settings are checked at the server.** Every value is converted to its declared type. Negative
   numbers and unknown choices are refused before anything runs.
3. **Jobs.** A job is a list of steps run in order. If one fails, the rest are skipped. The log is
   streamed to the page and saved in `control-panel/data/logs/`. Stop kills the whole process group.
4. **Fresh start.** Old results are moved into `<module>/data/archive-<time>/`. Nothing is deleted.
   With a recorded dataset selected, only that dataset's files are moved (document 9).
   The CVE cache is kept, because it is public data and costly to fetch again.
5. **Pages.** The menu has five parts: Overview (Home), Results (Summary, Attack paths, Found vs.
   real, Findings & checks), Explore (Graph explorer), the nine numbered steps in pipeline order
   (1 Lab … 9 Risk and fixes), and Check (accuracy, tests).
   Each step page reads top-down:
   - one sentence on what the step does, plus what it adds and why;
   - a run bar (Run, "Run this and all later steps", Settings folded away);
   - a few key numbers and one main picture;
   - tables under a folded "More details";
   - the raw JSON, in developer mode.
   The **Answer** page turns the M10 report into five questions: can the attacker reach the target
   (in each mode)? which route? which machines fall most often? what to fix first? can we trust the
   map (C(t))?
   - **Attack paths** lists every route M8's actions allow from the entry to each target
     (`views.routes`, a depth-first search up to M9's step limit), with the CVEs and chance of each
     step. It compares that count with M9's `distinct_paths` per attacker style: "tried every route"
     or "missed some". A style cannot take a route where one step scores 0 for it (Stealth on a link
     with no traffic). M9 only keeps the share of its 5 most common routes, so rarer ones show "–".
   - **Found vs. real** scores each question against the answer key (lab inventory, or the dataset's
     published host list) with a bar and a status icon. The answer key is only read here, never by a
     module.
   - **Findings & checks** groups every `insights()` sentence and sorts problems first.
6. **Network graph.** Drawn like the Neo4j Browser: one coloured circle per machine (colour = zone,
   in zones.json order, with a legend), its name inside, and arrows labelled with the port or CVE.
   Parallel facts between two machines are merged into one arrow. A small force layout places the
   circles. You can drag circles, pan, zoom, and click a circle to see its properties beside the graph.
   Rings mark the attacker's start (green), the target (red) and choke points (amber). Dashed circles
   are ghosts. Faded circles and arrows cannot be reached from the entry. The "See the network grow"
   page draws this graph once per stage: the real lab, M4's raw addresses, M5's assets, M6's edges and
   blocked attempts, M7's CVE badges, M8's attack actions, M9's compromise rates, and M10's route.
   The **Graph explorer** turns this into one timeline. Machines appear in the order they were
   first seen, then edges, then OS and services, CVE badges, and the M8 actions. Then `replay.js`
   replays a few attacker walks with NotLine Algorithm 1's rules (open action = needs held and it
   raises a privilege; pick by the style's weight; a failed dice roll ends the walk), and the last
   frame shows M9's real compromise rates. The replay uses its own seeded dice, so single walks
   differ from M9's; it only illustrates.
7. **Explaining CVEs.** Each CVSS vector is turned into plain words: how it is reached, how hard it
   is, whether a login or a victim's click is needed, and what it does to data and service. Each CVE
   also links to NVD for the full text. (Module 7's cache stores no CVE descriptions.)
8. **Safety.** The server listens only on 127.0.0.1. Any POST that does not come from the panel's
   own page is refused, which blocks other web sites (CSRF and DNS rebinding). The sudo password is
   only needed to start or stop the lab. It is written to `sudo -S` once and never stored or logged.

## 4. How to run and check it

```bash
cd control-panel
python3 -m panel            # then open http://127.0.0.1:8765
python3 -m unittest discover -s tests -v
bash ../scripts/test-all.sh  # every module, panel included
```

Presets:
- **Quick demo:** no lab needed, about 2 minutes. Rebuilds M4 to M10 from the Zeek logs already on disk.
- **Standard full test:** lab running, about 7 minutes. Records the truth, runs smoke traffic and
  the pipeline, then scores the result.
- **NotLine-size run:** about 40 minutes.
- **All unit tests.**

## 5. Results and limits

**Checked:**
- Every page and every journey stage was rendered against the 2026-12-13 results (jsdom, real
  server), with no script errors. The graphs drew 16 twin nodes, 13 merged arrows, and the 3-step worst-case
  route pc1 → frontend → app → db.
- After the redesign (2026-12-14), the main pages were screenshotted in headless Chromium in light
  and dark mode. In the real browser, dragging a circle, zooming, and clicking a circle to see its
  properties all worked.
- A test job ran through the panel and its log streamed.
- A lab step sent without a password failed with a clear message.
- A POST from another origin got 403.
- A negative setting got 400.
- The password never appeared in a log.
- All 194 tests pass.
- After the results redesign (2026-12-14), every page was opened in headless Chromium on both
  datasets, in light and dark mode, with no script errors. Checked by hand: route selection on the
  map, stepping the explorer through all phases, clicking a node at the last frame. Panel tests: 13 OK.
- Fixed during this review: numeric table cells drew as blue circles (CSS clash); the step ticks
  loaded the whole M5 snapshot (3.8 GB on CIC, which got the panel killed) and now only check that
  files exist; a fix that makes attacks more likely now reads "+75% (worse)", not "−-75%".

**Limits:**
- Opening step 4 (M5) on CIC still loads the 1.3 GB snapshot (about 4 GB of memory, 20 s).
- The explorer's graph gets crowded past about 30 machines; layers can be hidden.
- The graph layout is a simple force simulation. On a much larger network (hundreds of machines)
  it gets slow and crowded.
  shortcut: O(n²) layout, swap for a Barnes-Hut layout past ~200 nodes.
- Only one job runs at a time. Job history is kept in memory and is lost when the server restarts.
  The logs stay on disk.
- The panel shows the latest results only. Older runs live in the `archive-*` folders and are not
  browsable from the page.
- Starting the lab needs sudo, as it does from the shell.
