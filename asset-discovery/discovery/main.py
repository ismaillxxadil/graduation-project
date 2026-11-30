"""Minimal command line entry point for Module 5 processing and maintenance."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .engine import DEFAULT_DORMANT_AFTER_US, DEFAULT_EXPIRED_AFTER_US, maintain, run
from .export import write_snapshot


def _cycle(args) -> dict:
    lifecycle = dict(
        now_us=args.now_us,
        dormant_after_us=args.dormant_after_seconds * 1_000_000,
        expired_after_us=args.expired_after_seconds * 1_000_000,
    )
    if args.maintain:
        result = maintain(args.state, **lifecycle)
    else:
        result = run(args.module4, args.state, args.batch_size)
        # Lifecycle follows every processing run, so new traffic wakes a dormant
        # device in the same command (problem 3). --no-maintain skips it.
        if not args.no_maintain:
            result["lifecycle"] = maintain(args.state, **lifecycle)
    if args.snapshot:
        write_snapshot(args.state, args.snapshot)
    return result


def main(argv: list[str] | None = None) -> int:
    project = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Process Module 4 observations into Module 5 state")
    parser.add_argument("--module4", default=str(project / "log-ingestion/data/notline.db"))
    parser.add_argument("--state", default=str(project / "asset-discovery/data/module5.db"))
    parser.add_argument("--snapshot", help="write a complete JSON snapshot after processing")
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument("--maintain", action="store_true", help="apply lifecycle policy without reading Module 4")
    parser.add_argument("--no-maintain", action="store_true",
                        help="process events without the lifecycle pass that normally follows")
    parser.add_argument("--follow", type=float, metavar="SECONDS",
                        help="keep running: process, maintain and snapshot every SECONDS until Ctrl+C")
    parser.add_argument("--now-us", type=int, help="maintenance evaluation time in Unix microseconds")
    parser.add_argument("--dormant-after-seconds", type=int,
                        default=DEFAULT_DORMANT_AFTER_US // 1_000_000)
    parser.add_argument("--expired-after-seconds", type=int,
                        default=DEFAULT_EXPIRED_AFTER_US // 1_000_000)
    args = parser.parse_args(argv)
    if args.follow is not None and args.follow <= 0:
        parser.error("--follow needs a positive number of seconds")
    if args.follow is None:
        print(json.dumps(_cycle(args), sort_keys=True))
        return 0
    try:
        while True:
            print(json.dumps(_cycle(args), sort_keys=True), flush=True)
            time.sleep(args.follow)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
