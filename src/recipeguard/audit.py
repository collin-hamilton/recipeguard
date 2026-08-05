from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Mapping

from .core import canonical


class AuditLog:
    """Append-only hash chain. External retention is still required for tamper evidence."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def append(self, event: Mapping[str, object]) -> dict[str, object]:
        previous = "0" * 64
        if self.path.exists() and self.path.stat().st_size:
            previous = json.loads(self.path.read_text(encoding="utf-8").splitlines()[-1])["hash"]
        record = {"previous_hash": previous, "event": dict(event)}
        record["hash"] = hashlib.sha256(canonical(record)).hexdigest()
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        return record

    def verify(self) -> bool:
        previous = "0" * 64
        if not self.path.exists():
            return True
        for line in self.path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            supplied = record.pop("hash")
            if record.get("previous_hash") != previous:
                return False
            calculated = hashlib.sha256(canonical(record)).hexdigest()
            if supplied != calculated:
                return False
            previous = supplied
        return True

