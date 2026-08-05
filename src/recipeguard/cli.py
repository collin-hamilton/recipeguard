from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLog
from .core import Rule, compare, sign, verify
from .report import render


def _values(document: dict[str, object]) -> object:
    if "snapshot" in document:
        return document["snapshot"].get("values", document["snapshot"])
    return document.get("values", document)


def main() -> None:
    parser = argparse.ArgumentParser(description="snapshot and compare machine configuration")
    subparsers = parser.add_subparsers(dest="command", required=True)
    snapshot = subparsers.add_parser("snapshot")
    snapshot.add_argument("values")
    snapshot.add_argument("output")
    snapshot.add_argument("--source", default="manual-export")
    snapshot.add_argument("--key-env")
    compare_parser = subparsers.add_parser("compare")
    compare_parser.add_argument("baseline")
    compare_parser.add_argument("current")
    compare_parser.add_argument("--policy", default="examples/policy.json")
    compare_parser.add_argument("--report", default="recipeguard-report.html")
    compare_parser.add_argument("--audit-log", default="recipeguard-audit.jsonl")
    args = parser.parse_args()

    if args.command == "snapshot":
        values = json.loads(Path(args.values).read_text(encoding="utf-8"))
        document = {
            "schema": "recipeguard/snapshot-v1",
            "source": args.source,
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "values": values,
        }
        if args.key_env:
            key = os.environ.get(args.key_env)
            if key is None:
                raise SystemExit(f"environment variable {args.key_env} is not set")
            document = sign(document, key.encode())
        Path(args.output).write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
        print(f"snapshot written: {Path(args.output).resolve()}")
        return

    baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    current = json.loads(Path(args.current).read_text(encoding="utf-8"))
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    rules = [Rule(**rule) for rule in policy["rules"]]
    changes = compare(_values(baseline), _values(current), rules)
    Path(args.report).write_text(render(changes), encoding="utf-8")
    AuditLog(args.audit_log).append(
        {"type": "compare", "baseline": args.baseline, "current": args.current, "changes": len(changes)}
    )
    print(f"{len(changes)} change(s); report written: {Path(args.report).resolve()}")
    raise SystemExit(2 if any(change.severity == "critical" for change in changes) else 0)


if __name__ == "__main__":
    main()

