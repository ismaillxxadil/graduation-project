"""The control panel's local web server: python3 -m panel [--port 8765], then open http://127.0.0.1:8765.

One job runs at a time (the lab and the modules share files). A job is a list of steps; each step is one
or more commands from steps.py. Output is kept in memory for the page and in data/logs/<job>.log.
The sudo password, when given, is written to sudo's stdin and dropped: never stored, logged or echoed.
"""
import argparse
import json
import os
import signal
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import steps, views

STATIC = Path(__file__).parent / "static"
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}


class Job:
    def __init__(self, title, plan, password, ds="lab"):
        self.id = time.strftime("%Y%m%dT%H%M%S")
        self.title, self.plan, self._password, self.ds = title, plan, password, ds
        self.lines, self.status, self.started, self.ended = [], "running", time.time(), None
        self.steps = [{"id": sid, "title": steps.STEPS[sid]["title"], "status": "waiting", "seconds": None}
                      for sid, _ in plan]
        self.proc, self.stopping = None, False
        (steps.DATA / "logs").mkdir(parents=True, exist_ok=True)
        self.log = open(steps.DATA / "logs" / f"{self.id}.log", "w", encoding="utf-8")

    def say(self, line):
        self.lines.append(line)
        self.log.write(line + "\n")
        self.log.flush()

    def run(self):
        try:
            for index, (sid, settings) in enumerate(self.plan):
                step = self.steps[index]
                if self.stopping:
                    step["status"] = "skipped"
                    continue
                step["status"], began = "running", time.time()
                self.say(f"\n=== {step['title']} ===")
                ok = self.run_step(sid, settings)
                step["seconds"] = round(time.time() - began, 1)
                step["status"] = "done" if ok else ("stopped" if self.stopping else "failed")
                if not ok:
                    self.stopping = True  # later steps read this step's output, so they would be wrong
            self.status = "stopped" if any(s["status"] == "stopped" for s in self.steps) else \
                "failed" if any(s["status"] == "failed" for s in self.steps) else "done"
        except Exception as error:  # a bug in the panel must not leave the job "running" forever
            self.say(f"panel error: {error!r}")
            self.status = "failed"
        finally:
            self._password = None
            self.ended = time.time()
            self.say(f"\n### job {self.status} in {self.ended - self.started:.1f} s")
            self.log.close()

    def run_step(self, sid, settings):
        try:
            commands = steps.STEPS[sid]["build"](settings, steps.paths(self.ds))
        except (OSError, ValueError, KeyError) as error:
            self.say(f"cannot prepare this step: {error}")
            return False
        for command in commands:
            if "python" in command:  # an in-process step (fresh start)
                for line in command["python"](settings):
                    self.say(line)
                continue
            stdin = None
            if command["stdin"] == "SUDO":
                if not self._password:
                    self.say("this step needs your sudo password: type it in the box at the top and run again")
                    return False
                stdin = self._password + "\n"
            self.say("$ " + " ".join(command["argv"]) + f"    (in {Path(command['cwd']).relative_to(steps.ROOT)})")
            env = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONPATH": "."}
            self.proc = subprocess.Popen(command["argv"], cwd=command["cwd"], env=env, text=True, bufsize=1,
                                         stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
            if stdin:
                self.proc.stdin.write(stdin)
                self.proc.stdin.close()
            for line in self.proc.stdout:
                self.say(line.rstrip("\n"))
            code = self.proc.wait()
            if code != 0:
                self.say(f"exit code {code}")
                return False
        return True

    def stop(self):
        self.stopping = True
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                self.proc.terminate()

    def state(self, since=0):
        return {"id": self.id, "title": self.title, "dataset": self.ds, "status": self.status, "steps": self.steps,
                "lines": self.lines[since:], "next": len(self.lines),
                "elapsed": round((self.ended or time.time()) - self.started, 1)}


class Panel:
    def __init__(self):
        self.job, self.history, self.lock = None, [], threading.Lock()

    def start(self, body):
        """body: {"preset": id} or {"steps": [[step id, settings], ...]}, plus optional "password" and "dataset"."""
        ds = body.get("dataset", "lab")
        steps.paths(ds)  # ValueError on an unknown dataset
        if "preset" in body:
            preset = steps.PRESETS[body["preset"]]
            if not steps.allowed(preset, ds):
                raise ValueError(f"preset {body['preset']!r} is not for dataset {ds!r}")
            title, raw = preset["title"], preset["steps"]
        else:
            raw = body["steps"]
            title = body.get("title") or ", ".join(steps.STEPS[sid]["title"] for sid, _ in raw)
        for sid, _ in raw:
            if not steps.allowed(steps.STEPS[sid], ds):
                raise ValueError(f"step {sid!r} is not for dataset {ds!r}")
        if ds != "lab":
            title += f" [{ds}]"
        plan = [(sid, steps.settings_for(sid, given or {})) for sid, given in raw]
        with self.lock:
            if self.job and self.job.status == "running":
                raise RuntimeError("a job is already running: stop it or wait")
            if self.job:
                self.history.insert(0, {k: v for k, v in self.job.state().items() if k != "lines"})
            self.job = Job(title, plan, body.get("password") or None, ds)
        threading.Thread(target=self.job.run, daemon=True).start()
        return self.job.state()


def handler(panel: Panel, port: int):
    allowed = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the terminal quiet; job output goes to the page
            pass

        def send(self, code, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body, default=sorted).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            url = urlparse(self.path)
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            path = url.path
            ds = query.get("ds", "lab")
            if ds not in steps.DATASETS:
                return self.send(400, {"error": f"unknown dataset {ds!r}"})
            views.DS.set(ds)  # each request runs in its own thread, so this does not leak between requests
            if path in ("/", "/index.html"):
                return self.send(200, (STATIC / "index.html").read_bytes(), "text/html")
            if path.startswith("/static/"):
                file = STATIC / Path(path).name  # name only: no path traversal
                if file.exists():
                    return self.send(200, file.read_bytes(), TYPES.get(file.suffix, "text/plain"))
            if path == "/api/registry":
                return self.send(200, {**steps.public(), "zones": views.load("zones")["zones"]})
            if path.startswith("/api/view/"):
                name = path.rsplit("/", 1)[1]
                if name in views.VIEWS:
                    try:
                        result = views.VIEWS[name](query["run"]) if name == "traffic" and "run" in query \
                            else views.VIEWS[name]()
                    except Exception as error:  # a half-written or old-format file: show it, don't crash
                        result = {"error": f"{type(error).__name__}: {error}"}
                    return self.send(200, result)
            if path == "/api/job":
                job = panel.job
                return self.send(200, {"job": job.state(int(query.get("since", 0))) if job else None,
                                       "history": panel.history[:20]})
            if path == "/api/report.md":
                report = steps.paths(ds)["m10"].with_suffix(".md")
                if report.exists():
                    return self.send(200, report.read_bytes(), "text/plain; charset=utf-8")
            self.send(404, {"error": "not found"})

        def do_POST(self):
            # only this page may start jobs: blocks other web sites from driving the lab through the browser
            if self.headers.get("Origin") not in allowed:
                return self.send(403, {"error": "requests must come from the panel page"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                if self.path == "/api/run":
                    return self.send(200, panel.start(body))
                if self.path == "/api/stop":
                    panel.job and panel.job.stop()
                    return self.send(200, {"ok": True})
            except KeyError as error:
                return self.send(400, {"error": f"unknown step, preset or field: {error}"})
            except (ValueError, TypeError, RuntimeError) as error:
                return self.send(400, {"error": str(error)})
            self.send(404, {"error": "not found"})

    return Handler


def main():
    parser = argparse.ArgumentParser(description="NotLine control panel (local web UI)")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    steps.DATA.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler(Panel(), args.port))
    print(f"control panel: open http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
