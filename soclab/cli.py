"""Command line entry point."""

import argparse
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from soclab import rules


def query_loki(base_url: str, query: str) -> list[dict]:
    url = f"{base_url}/loki/api/v1/query?" + urllib.parse.urlencode({"query": query})
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.load(response)["data"]["result"]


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
            print(f"# {detection.title}\n{detection.query}\n")
            continue
        try:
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
