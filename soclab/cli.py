"""Command line entry point."""

import argparse
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from soclab import rules

# Loki refuses to return more log lines than this from one query by default.
EVENT_LIMIT = 5000


def get(base_url: str, endpoint: str, **params) -> list[dict]:
    url = f"{base_url}/loki/api/v1/{endpoint}?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.load(response)["data"]["result"]


def query_loki(base_url: str, query: str, at: int | None = None) -> list[dict]:
    """Run a metric query, now or at a time given in nanoseconds."""
    return get(base_url, "query", query=query, **({} if at is None else {"time": at}))


def query_events(base_url: str, query: str, seconds: int) -> list[tuple[int, dict]]:
    """Return (nanoseconds, labels) for each matching event of the last `seconds`, oldest first."""
    end = time.time_ns()
    streams = get(
        base_url,
        "query_range",
        query=query,
        start=end - seconds * 1_000_000_000,
        end=end,
        limit=EVENT_LIMIT,
    )
    events = [(int(at), stream["stream"]) for stream in streams for at, _ in stream["values"]]
    if len(events) >= EVENT_LIMIT:
        raise ValueError(f"{EVENT_LIMIT} or more events to check, so some could be missing")
    return sorted(events, key=lambda event: event[0])


def check_ordered(base_url: str, detection: rules.Detection) -> list[dict]:
    """Find events that came after the first step of an ordered rule already matched."""
    found = {}
    for at, event in query_events(base_url, detection.followed_by, detection.window_seconds):
        # The first step's query, evaluated as of this event, sees only what came before it.
        for result in query_loki(base_url, detection.query, at):
            if result["metric"].items() <= event.items():
                labels = dict(result["metric"])
                if "user" in event:
                    labels["user"] = event["user"]
                key = tuple(sorted(labels.items()))
                found.setdefault(key, {"metric": labels, "value": result["value"]})
    return list(found.values())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soclab",
        description="Run the lab's detections.",
        epilog="Exit codes for detect: 0 no alerts, 1 alerts, 2 the check couldn't finish.",
    )
    parser.add_argument("command", choices=["detect", "queries"])
    parser.add_argument("--rules", type=Path, default=Path("rules"))
    parser.add_argument("--loki", default="http://127.0.0.1:3100")
    args = parser.parse_args(argv)

    detections = rules.load(args.rules)
    if not detections:
        print(f"no detections found in {args.rules}", file=sys.stderr)
        return 2
    alerts = 0
    for detection in detections:
        if args.command == "queries":
            print(f"# {detection.title}\n{detection.query}")
            if detection.followed_by:
                print("# ... already matching at the time of one of these:")
                print(detection.followed_by)
            print()
            continue
        try:
            if detection.followed_by:
                results = check_ordered(args.loki, detection)
            else:
                results = query_loki(args.loki, detection.query)
        except (OSError, ValueError, KeyError) as error:
            print(f"can't run {detection.title!r}: {error}", file=sys.stderr)
            return 2
        for result in results:
            alerts += 1
            source = " ".join(f"{k}={v}" for k, v in sorted(result["metric"].items()))
            print(
                f"[{detection.level.upper()}] {detection.title} "
                f"({', '.join(detection.techniques)}) {source} count={result['value'][1]}"
            )
    if args.command == "detect" and not alerts:
        print("no alerts")
    return 1 if alerts else 0
