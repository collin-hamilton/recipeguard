from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
from dataclasses import asdict, dataclass
from typing import Iterable, Mapping


@dataclass(frozen=True)
class Rule:
    pattern: str
    severity: str = "warning"
    tolerance: float = 0.0
    ignore: bool = False

    def __post_init__(self) -> None:
        if self.severity not in {"info", "warning", "critical"}:
            raise ValueError(f"invalid severity: {self.severity}")
        if self.tolerance < 0:
            raise ValueError("tolerance cannot be negative")


@dataclass(frozen=True)
class Change:
    path: str
    kind: str
    before: object
    after: object
    severity: str
    rule: str | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(snapshot: Mapping[str, object], key: bytes) -> dict[str, object]:
    if len(key) < 16:
        raise ValueError("signing key must contain at least 16 bytes")
    signature = hmac.new(key, canonical(snapshot), hashlib.sha256).hexdigest()
    return {"algorithm": "HMAC-SHA256", "snapshot": dict(snapshot), "signature": signature}


def verify(envelope: Mapping[str, object], key: bytes) -> bool:
    if envelope.get("algorithm") != "HMAC-SHA256" or not isinstance(envelope.get("snapshot"), dict):
        return False
    expected = hmac.new(key, canonical(envelope["snapshot"]), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(envelope.get("signature", "")))


def flatten(value: object, prefix: str = "") -> dict[str, object]:
    if isinstance(value, dict):
        flattened: dict[str, object] = {}
        for key in sorted(value):
            path = f"{prefix}.{key}" if prefix else str(key)
            flattened.update(flatten(value[key], path))
        return flattened
    if isinstance(value, list):
        flattened = {}
        for index, item in enumerate(value):
            path = f"{prefix}[{index}]"
            flattened.update(flatten(item, path))
        return flattened
    return {prefix: value}


def _rule(path: str, rules: Iterable[Rule]) -> Rule | None:
    matches = [rule for rule in rules if fnmatch.fnmatchcase(path, rule.pattern)]
    return matches[-1] if matches else None


def _equal(before: object, after: object, tolerance: float) -> bool:
    if isinstance(before, (int, float)) and not isinstance(before, bool) and isinstance(after, (int, float)) and not isinstance(after, bool):
        return abs(float(before) - float(after)) <= tolerance
    return before == after


def compare(baseline: object, current: object, rules: Iterable[Rule] = ()) -> list[Change]:
    rules = list(rules)
    left, right = flatten(baseline), flatten(current)
    changes: list[Change] = []
    for path in sorted(set(left) | set(right)):
        rule = _rule(path, rules)
        if rule and rule.ignore:
            continue
        before, after = left.get(path), right.get(path)
        missing_left, missing_right = path not in left, path not in right
        if not missing_left and not missing_right and _equal(before, after, rule.tolerance if rule else 0.0):
            continue
        kind = "added" if missing_left else "removed" if missing_right else "changed"
        changes.append(
            Change(
                path=path,
                kind=kind,
                before=None if missing_left else before,
                after=None if missing_right else after,
                severity=rule.severity if rule else "warning",
                rule=rule.pattern if rule else None,
            )
        )
    severity_order = {"critical": 0, "warning": 1, "info": 2}
    return sorted(changes, key=lambda change: (severity_order[change.severity], change.path))

