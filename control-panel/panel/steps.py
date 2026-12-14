"""Every step the panel can run: its settings, its plain-language explanation and the real commands.

The panel never re-implements a module. A step only builds the same command line a person would type
(see each module's README), so a run from the panel equals a run from the shell.
"""
import json
import shutil
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "control-panel/data"
PY = sys.executable
GRAPH_PY = str(ROOT / "twin-graph/.venv/bin/python") if (ROOT / "twin-graph/.venv/bin/python").exists() else PY
MODULES = ["log-ingestion", "asset-discovery", "traffic-generator", "twin-graph", "vuln-enrichment",
           "attack-model", "monte-carlo", "risk-report", "control-panel"]

# Which network the pipeline runs on. "lab" is the containerlab network with the modules' own data folders.
# A recorded dataset keeps every input and result in its own folder, so it never touches the lab's results.
DATASETS = {
    "lab": {"title": "Lab network (live, containerlab)", "dir": None},
    "cic-ids2017": {"title": "CIC-IDS2017 (recorded, UNB 2017)", "dir": ROOT / "datasets/cic-ids2017"},
}


def paths(ds="lab"):
    """Every file a run reads or writes for one dataset. The lab paths are the modules' own defaults."""
    if ds not in DATASETS:
        raise ValueError(f"unknown dataset {ds!r}")
    d = DATASETS[ds]["dir"]
    if d is None:
        return {"m4": ROOT / "log-ingestion/data/notline.db", "m5state": ROOT / "asset-discovery/data/module5.db",
                "m5": ROOT / "asset-discovery/data/snapshot.json", "m6": ROOT / "twin-graph/data/graph_snapshot.json",
                "m7": ROOT / "vuln-enrichment/data/vulnerability_evidence.json",
                "m8": ROOT / "attack-model/data/attack_model.json",
                "m8w": ROOT / "attack-model/data/attack_model.worst_case.json",
                "m9": ROOT / "monte-carlo/data/simulation.json", "m9w": ROOT / "monte-carlo/data/simulation.worst_case.json",
                "m10": ROOT / "risk-report/data/risk_report.json", "evaluation": ROOT / "documents/results/evaluation.json",
                "zones": ROOT / "twin-graph/config/zones.json", "model": ROOT / "attack-model/config/model.json",
                "logs": None, "truth": None, "work": DATA}
    out = d / "data"
    return {"m4": out / "notline.db", "m5state": out / "module5.db", "m5": out / "snapshot.json",
            "m6": out / "graph_snapshot.json", "m7": out / "vulnerability_evidence.json",
            "m8": out / "attack_model.json", "m8w": out / "attack_model.worst_case.json",
            "m9": out / "simulation.json", "m9w": out / "simulation.worst_case.json", "m10": out / "risk_report.json",
            "evaluation": out / "evaluation.json", "zones": d / "config/zones.json", "model": d / "config/model.json",
            "logs": d / "zeek-logs", "truth": d / "config/truth.json", "work": out}


def results(p):
    """Outputs moved aside by "fresh start". The CVE cache (vuln-enrichment/data/kb) is kept on purpose:
    it is public NVD/OSV data, not a result, and refetching it costs minutes."""
    out = []
    for key in ("m4", "m5state", "m5", "m6", "m7", "m8", "m8w", "m9", "m9w", "m10"):
        out.append(p[key])
        if key in ("m4", "m5state"):
            out += [p[key].with_name(p[key].name + "-wal"), p[key].with_name(p[key].name + "-shm")]
    return out + [p["m10"].with_suffix(".md")]


def S(key, label, kind, default, help="", choices=None):
    return {"key": key, "label": label, "type": kind, "default": default, "help": help, "choices": choices}


def scenarios():
    return sorted(p.name for p in (ROOT / "traffic-generator/scenarios").glob("*.yaml"))


def cmd(argv, cwd, stdin=None):
    return {"argv": [str(a) for a in argv], "cwd": str(ROOT / cwd), "stdin": stdin}


def fresh_start(p):
    """Move every result of this dataset into data/archive-<time>/ next to it: nothing is deleted."""
    stamp = time.strftime("archive-%Y%m%dT%H%M%S")
    moved = []
    for path in results(p):
        if path.exists():
            target = path.parent / stamp / path.name
            target.parent.mkdir(exist_ok=True)
            shutil.move(path, target)
            moved.append(f"{path.relative_to(ROOT)} -> {target.relative_to(ROOT)}")
    return moved or ["nothing to move: no module results yet"]


def m4_config(s, p):
    """Module 4 reads a TOML config; the panel writes its own copy so the original is never changed.
    A recorded dataset is one sensor whose days sit in <logs>/archive/<n>-<day>/ (see its zeek.sh)."""
    if p["logs"] is None:
        archive = "" if s["include_archive"] else "include_archive = false\n"
        probes = "".join(f'\n[[probes]]\nprobe_id = "{i}"\nlog_dir = "{ROOT / "network" / d}"\n{archive}'
                         for i, d in (("probe1", "probe-logs"), ("probe2", "probe2-logs")))
    else:
        probes = f'\n[[probes]]\nprobe_id = "mirror"\nlog_dir = "{p["logs"]}"\n'
    p["work"].mkdir(parents=True, exist_ok=True)
    path = p["work"] / "m4.toml"
    path.write_text(f'database = "{p["m4"]}"\npoll_interval = 1.0\nread_chunk_bytes = 1048576\n{probes}',
                    encoding="utf-8")
    return path


def m4(s, p):
    if p["logs"] is not None and not list(p["logs"].glob("archive/*/.done")):
        raise ValueError(f"no Zeek logs in {p['logs'].relative_to(ROOT)}: run the 'Zeek' step first")
    config = m4_config(s, p)
    return [cmd([PY, "-m", "logingest", "-c", config, "init"], "log-ingestion"),
            cmd([PY, "-m", "logingest", "-c", config, "run", "--once"], "log-ingestion")]


def m5(s, p):
    argv = [PY, "-m", "discovery.main", "--module4", p["m4"], "--state", p["m5state"], "--snapshot", p["m5"]]
    if p["logs"] is not None:  # a recording: judge "dormant/expired" at the end of the capture, not today
        db = sqlite3.connect(f"file:{p['m4']}?mode=ro", uri=True)
        argv += ["--now-us", db.execute("SELECT max(observed_at_us) FROM observations").fetchone()[0]]
        db.close()
    argv += ["--dormant-after-seconds", s["dormant"]] if s["dormant"] else []
    return [cmd(argv + (["--expired-after-seconds", s["expired"]] if s["expired"] else []), "asset-discovery")]


def overlay(base: Path, name: str, changes: dict, work: Path = DATA) -> Path:
    """Copy a module's JSON config with the panel's settings on top; the module's own file stays as it is."""
    config = json.loads(base.read_text(encoding="utf-8"))
    for dotted, value in changes.items():
        node = config
        *parents, leaf = dotted.split(".")
        for p in parents:
            node = node.setdefault(p, {})
        node[leaf] = value
    work.mkdir(parents=True, exist_ok=True)
    path = work / name
    path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return path


def split(text):
    return [t.strip() for t in str(text).split(",") if t.strip()]


def m8(s, p):
    # an empty box means "the dataset's own scenario" (each dataset's config/model.json names its hosts)
    changes = {"credential_probability": s["credential_probability"], "possible_factor": s["possible_factor"],
               "scenario.entry_privilege": s["entry_privilege"]}
    changes.update({f"scenario.{k}": split(s[k]) for k in ("entry", "targets") if split(s[k])})
    config = overlay(p["model"], "model.json", changes, p["work"])
    base = [PY, "-m", "attack.main", "--snapshot", p["m6"], "--config", config]
    out = [cmd(base + ["--out", p["m8"]], "attack-model")]
    if s["worst_case"]:
        out.append(cmd(base + ["--worst-case", "--out", p["m8w"]], "attack-model"))
    return out


def m9(s, p):
    common = ["--iterations", s["iterations"], "--seed", s["seed"], "--lmax", s["lmax"]]
    out = [cmd([PY, "-m", "simulation.main", *common, "--model", p["m8"], "--out", p["m9"]], "monte-carlo")]
    if s["worst_case"] and p["m8w"].exists():
        out.append(cmd([PY, "-m", "simulation.main", *common, "--model", p["m8w"], "--out", p["m9w"]], "monte-carlo"))
    return out


def m10(s, p):
    config = overlay(ROOT / "risk-report/config/report.json", "report.json", {
        "tau_ready": s["tau_ready"], "high_risk_path": s["high_risk_path"], "max_candidates": s["max_candidates"]},
        p["work"])
    argv = [PY, "-m", "report.main", "--graph", p["m6"], "--attack-dir", p["m8"].parent,
            "--simulation-dir", p["m9"].parent, "--out-dir", p["m10"].parent, "--config", config,
            "--what-if-iterations", s["what_if_iterations"]]
    return [cmd(argv + (["--allow-unready"] if s["allow_unready"] else []), "risk-report")]


def traffic(s, p):
    argv = [PY, "-m", "trafficgen", "run", f"scenarios/{s['scenario']}", "--seed", s["seed"]]
    if s["duration"]:
        argv += ["--duration", s["duration"]]
    if s["check"]:
        argv += ["--check", "--settle", s["settle"]]
    return [cmd(argv, "traffic-generator")]


def sync(s, p):
    argv = [GRAPH_PY, "-m", "graph.main", "sync", "--force", "--module5", p["m5"], "--zones", p["zones"],
            "--vulns", p["m7"], "--out", p["m6"]]
    # only the lab may write the lab's Neo4j database: a dataset would overwrite its graph
    argv += ["--snapshot-only"] if not s["neo4j"] or p["logs"] is not None else []
    return [cmd(argv + (["--include-expired"] if s["include_expired"] else []), "twin-graph")]


def m7(s, p):
    argv = [PY, "-m", "enrich.main", "--graph", p["m6"], "--out", p["m7"], "--max-age-hours", s["max_age"]]
    out = [cmd(argv + (["--offline"] if s["offline"] else []), "vuln-enrichment")]
    return out + (sync({"neo4j": False, "include_expired": s["include_expired"]}, p) if s["attach"] else [])


def score(s, p):
    return [cmd([PY, "-I", p["truth"].parents[1] / "score.py"], ".")]


TRUTH = ("import json,sys; sys.path.insert(0,'scripts'); import evaluate; "
         "open('control-panel/data/truth.json','w').write(json.dumps(evaluate.collect_truth(), indent=1)); "
         "print('real network collected from docker: control-panel/data/truth.json')")

# id -> title, which result view to open, the explanation for a newcomer, settings, command builder
STEPS = {
    "lab_start": {
        "datasets": ["lab"], "title": "Lab: start (or restart) from zero", "group": "Lab", "view": "lab", "sudo": True,
        "explain": "Destroys and redeploys the containerlab network: 13 containers, 2 switches, 6 VLANs, "
                   "a firewall router and 2 Zeek probes that copy every packet. Needs your sudo password "
                   "(sent to sudo once, never saved). Restarting also gives Zeek empty logs.",
        "settings": [],
        "build": lambda s, p: [cmd(["sudo", "-S", "-p", "", "bash", "start-lab.sh"], "network", stdin="SUDO")]},
    "lab_stop": {
        "datasets": ["lab"], "title": "Lab: stop", "group": "Lab", "view": "lab", "sudo": True, "settings": [],
        "explain": "Destroys the lab containers. Module results on disk are kept.",
        "build": lambda s, p: [cmd(["sudo", "-S", "-p", "", "containerlab", "destroy", "-t", "enterprise.clab.yml",
                                 "-c"], "network", stdin="SUDO")]},
    "lab_verify": {
        "datasets": ["lab"], "title": "Lab: verify (45 checks)", "group": "Lab", "view": "lab", "settings": [],
        "explain": "Checks addresses, DHCP, DNS, the firewall rules, web/app/db services and both probes.",
        "build": lambda s, p: [cmd(["bash", "verify-lab.sh"], "network")]},
    "truth": {
        "datasets": ["lab"], "title": "Real network: read it from docker", "group": "Lab", "view": "lab", "settings": [],
        "explain": "Reads what really runs (addresses, open ports, OS) straight from the containers. "
                   "This is the answer key for grading only: no module ever reads it.",
        "build": lambda s, p: [cmd([PY, "-c", TRUTH], ".")]},
    "traffic": {
        "datasets": ["lab"], "title": "Traffic: generate normal company activity", "group": "Traffic", "view": "traffic",
        "explain": "Users browse the web shop, call the API, look up names, renew DHCP leases, open SSH and "
                   "list file shares, at random times, plus a few connections the firewall must block. "
                   "Every action is written to a ledger, then checked against what Zeek saw.",
        "settings": [S("scenario", "Scenario", "choice", "smoke.yaml", "smoke = 3 min test, baseline = 30 min "
                       "work period, quiet-host = 1 h with silent hosts", scenarios()),
                     S("seed", "Random seed", "int", 1, "same seed = same timetable"),
                     S("duration", "Duration (s), 0 = scenario's own", "int", 0),
                     S("check", "Compare with Zeek after the run", "bool", True),
                     S("settle", "Wait before the check (s)", "int", 20)],
        "build": traffic},
    "zeek": {
        "datasets": ["cic-ids2017"], "title": "Zeek: turn the recorded packets into logs", "group": "Recording",
        "view": "m4", "settings": [S("days", "Days (space list, empty = every downloaded day)", "text", "",
                                     "monday tuesday wednesday thursday friday")],
        "explain": "Runs the lab's own Zeek image and scripts over each downloaded day of packets (pcap), "
                   "keeping only traffic inside the victim network. Days already converted are skipped. "
                   "About 6 minutes per day.",
        "build": lambda s, p: [cmd(["bash", p["logs"].parent / "zeek.sh", *s["days"].split()], ".")]},
    "fresh": {
        "title": "Fresh start: archive old results", "group": "Pipeline", "view": "stages", "settings": [],
        "explain": "Moves every module result into data/archive-<time>/ (nothing is deleted) so the twin is "
                   "rebuilt from scratch. The CVE download cache is kept. Zeek logs are not touched: restart "
                   "the lab to empty them too.",
        "build": lambda s, p: [{"python": lambda _: fresh_start(p)}]},
    "m4": {
        "title": "M4 Log ingestion", "group": "Pipeline", "view": "m4",
        "explain": "Reads the Zeek log files of both probes, checks every line and stores it as a normalized, "
                   "traceable event in one database. Nothing is guessed yet: it is the raw evidence.",
        "settings": [S("include_archive", "Also read archived Zeek logs", "bool", False,
                       "archives are logs from before the last lab restart")],
        "build": m4},
    "m5": {
        "title": "M5 Asset discovery", "group": "Pipeline", "view": "m5",
        "explain": "Turns events into assets: which machines exist (by MAC/IP), their names, the services they "
                   "answer on, their software and OS, and whether each is active, dormant or gone.",
        "settings": [S("dormant", "Dormant after (s) of silence", "int", 0, "0 = module default"),
                     S("expired", "Expired after (s) of silence", "int", 0, "0 = module default")],
        "build": m5},
    "m6": {
        "title": "M6 Digital-twin graph", "group": "Pipeline", "view": "m6",
        "explain": "Builds the twin graph G(t): nodes are assets placed in network zones, edges are the real "
                   "conversations seen (with rate and latency), red dashed edges are blocked attempts.",
        "settings": [S("neo4j", "Also write to Neo4j", "bool", False, "needs the Neo4j container and twin-graph/.env"),
                     S("include_expired", "Keep expired assets", "bool", False)],
        "build": sync},
    "m7": {
        "title": "M7 Vulnerability enrichment", "group": "Pipeline", "view": "m7",
        "explain": "Names the software behind each service (product + version), looks it up in the public "
                   "NVD and OSV databases and attaches the known CVEs, each with its CVSS severity.",
        "settings": [S("offline", "Offline (cache only)", "bool", False),
                     S("max_age", "Refetch cache older than (h)", "float", 720.0, "big = fast, uses the cache"),
                     S("attach", "Re-run M6 to attach CVEs to the graph", "bool", True),
                     S("include_expired", "Keep expired assets (in that re-run)", "bool", False)],
        "build": m7},
    "m8": {
        "title": "M8 Attack model", "group": "Pipeline", "view": "m8",
        "explain": "Combines reachability and CVEs into attacker actions with preconditions and effects: "
                   "'from pc1, exploit nginx on web1 over port 80 to become user there'. A link alone or a CVE "
                   "alone is never an attack.",
        "settings": [S("entry", "Attacker starts on (comma list)", "text", "",
                       "hostname, IP or zone:<name>; empty = the dataset's own scenario (lab: pc1)"),
                     S("targets", "Targets (comma list)", "text", "", "empty = the dataset's own (lab: db.enterprise.local)"),
                     S("entry_privilege", "Starting privilege", "choice", "user", "", ["user", "root"]),
                     S("credential_probability", "Chance a login is reusable", "float", 0.5),
                     S("possible_factor", "Weight of unproven CVEs (worst case)", "float", 0.5),
                     S("worst_case", "Also build the worst case", "bool", True,
                       "worst case also trusts 'possible' CVEs (product seen, version not proven)")],
        "build": m8},
    "m9": {
        "title": "M9 Monte-Carlo simulation", "group": "Pipeline", "view": "m9",
        "explain": "Plays the intrusion N times per attacker strategy (MaxProb, Stealth, MaxPriv, Random, "
                   "NotLine Algorithm 1). Success rate = share of runs that reach the target.",
        "settings": [S("iterations", "Runs per strategy (NotLine: 100000)", "int", 100000),
                     S("seed", "Seed", "int", 0), S("lmax", "Max steps per run", "int", 32),
                     S("worst_case", "Also simulate the worst case", "bool", True)],
        "build": m9},
    "m10": {
        "title": "M10 Risk report", "group": "Pipeline", "view": "m10",
        "explain": "Checks that discovery is complete enough to trust (readiness), ranks the attack paths, "
                   "finds choke points and tests which hardening cuts risk most (what-if runs).",
        "settings": [S("what_if_iterations", "Runs per what-if", "int", 20000),
                     S("allow_unready", "Report even if discovery is not ready", "bool", True),
                     S("tau_ready", "Readiness threshold tau", "float", 0.95),
                     S("high_risk_path", "High-risk path share", "float", 0.8),
                     S("max_candidates", "Hardening candidates", "int", 5)],
        "build": m10},
    "evaluate": {
        "datasets": ["lab"], "title": "Evaluate: score the twin against the real network", "group": "Check", "view": "evaluation",
        "explain": "Compares the twin with the truth read from docker: detected nodes, names, OS, services, "
                   "edges, software, CVEs, and whether each attack path really is reachable. Needs the lab up.",
        "settings": [], "build": lambda s, p: [cmd([PY, "scripts/evaluate.py"], ".")]},
    "score": {
        "datasets": ["cic-ids2017"], "title": "Score: compare the twin with the dataset's published facts",
        "group": "Check", "view": "evaluation", "settings": [], "build": score,
        "explain": "Checks the twin against what the dataset's authors published (hosts, operating systems, "
                   "the attacks of each day). That answer key is never given to a module."},
    "tests": {
        "title": "Unit tests", "group": "Check", "view": "tests",
        "explain": "Runs the modules' own unit tests (no lab needed).",
        "settings": [S("module", "Module", "choice", "all", "", ["all"] + MODULES)],
        "build": lambda s, p: [cmd(["bash", "scripts/test-all.sh"], ".") if s["module"] == "all" else
                            cmd([GRAPH_PY if s["module"] == "twin-graph" else PY, "-m", "unittest", "discover",
                                 "-s", "tests", "-v"], s["module"])]},
}

# Fixed one-click runs. Each entry is (step id, settings that differ from the step defaults).
PRESETS = {
    "demo": {"datasets": ["lab"], "title": "Quick demo (no lab needed, ~2 min)",
             "explain": "Rebuilds the whole twin and risk report from the Zeek logs already on disk.",
             "steps": [("fresh", {}), ("m4", {}), ("m5", {}), ("m6", {}), ("m7", {"offline": True}),
                       ("m8", {}), ("m9", {"iterations": 20000}), ("m10", {"what_if_iterations": 5000})]},
    "standard": {"datasets": ["lab"], "title": "Standard full test (lab, ~7 min)",
                 "explain": "Lab check, real network, 3-minute smoke traffic, the full M4-M10 pipeline, "
                            "then the score against the real network.",
                 "steps": [("lab_verify", {}), ("truth", {}), ("traffic", {}), ("fresh", {}), ("m4", {}),
                           ("m5", {}), ("m6", {}), ("m7", {}), ("m8", {}), ("m9", {"iterations": 20000}),
                           ("m10", {"what_if_iterations": 5000}), ("evaluate", {})]},
    "notline": {"datasets": ["lab"], "title": "NotLine-size run (lab, ~40 min)",
                "explain": "30-minute baseline workday, 100 000 runs per strategy, full what-if analysis.",
                "steps": [("lab_verify", {}), ("truth", {}), ("traffic", {"scenario": "baseline.yaml", "seed": 42}),
                          ("fresh", {}), ("m4", {}), ("m5", {}), ("m6", {}), ("m7", {}), ("m8", {}), ("m9", {}),
                          ("m10", {}), ("evaluate", {})]},
    "dataset": {"datasets": ["cic-ids2017"], "title": "Full run on the recording (~20 min per day)",
                "explain": "Zeek over every downloaded day, then the full M4-M10 pipeline with live CVE lookups, "
                           "then the score against the dataset's published facts.",
                "steps": [("zeek", {}), ("fresh", {}), ("m4", {}), ("m5", {}), ("m6", {}), ("m7", {}), ("m8", {}),
                          ("m9", {"iterations": 20000}), ("m10", {"what_if_iterations": 5000}), ("score", {})]},
    "tests": {"title": "All unit tests", "explain": "Every module's tests.", "steps": [("tests", {})]},
}


def settings_for(step_id: str, given: dict) -> dict:
    """Defaults overlaid with the user's values, each converted to its declared type (trust boundary)."""
    out = {}
    for spec in STEPS[step_id]["settings"]:
        value = given.get(spec["key"], spec["default"])
        kind = spec["type"]
        if kind == "bool":
            value = value in (True, "true", "on", "1", 1)
        elif kind in ("int", "float"):
            value = (int if kind == "int" else float)(value)
            if value < 0:
                raise ValueError(f"{spec['label']} must not be negative")
        elif kind == "choice" and value not in spec["choices"]:
            raise ValueError(f"{spec['label']}: {value!r} is not one of {spec['choices']}")
        else:
            value = str(value)
        out[spec["key"]] = value
    return out


def allowed(item, ds):
    """A step or preset without "datasets" works on every dataset."""
    return ds in item.get("datasets", DATASETS)


def public():
    """The registry without the build functions, for the browser."""
    return {"steps": {k: {f: v for f, v in s.items() if f != "build"} for k, s in STEPS.items()},
            "presets": PRESETS, "datasets": {k: {"title": d["title"], "zones": json.loads(
                paths(k)["zones"].read_text(encoding="utf-8"))["zones"]} for k, d in DATASETS.items()}}
