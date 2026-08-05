import json
import tempfile
import unittest
from pathlib import Path

from recipeguard.audit import AuditLog
from recipeguard.core import Rule, compare, sign, verify


class RecipeGuardTests(unittest.TestCase):
    def test_compare_applies_tolerance_and_severity(self) -> None:
        baseline = {"plc": {"speed": 40.0, "mode": "auto"}, "camera": {"exposure": 3.0}}
        current = {"plc": {"speed": 40.2, "mode": "manual"}, "camera": {"exposure": 3.8}}
        rules = [
            Rule("plc.speed", tolerance=0.5),
            Rule("plc.mode", severity="critical"),
            Rule("camera.*", severity="warning"),
        ]
        changes = compare(baseline, current, rules)
        self.assertEqual(["plc.mode", "camera.exposure"], [change.path for change in changes])
        self.assertEqual("critical", changes[0].severity)

    def test_signature_detects_tampering(self) -> None:
        key = b"a sufficiently long local key"
        envelope = sign({"values": {"speed": 40}}, key)
        self.assertTrue(verify(envelope, key))
        envelope["snapshot"]["values"]["speed"] = 55
        self.assertFalse(verify(envelope, key))

    def test_audit_hash_chain_detects_edit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.jsonl"
            log = AuditLog(path)
            log.append({"type": "snapshot", "id": 1})
            log.append({"type": "compare", "changes": 0})
            self.assertTrue(log.verify())
            lines = path.read_text().splitlines()
            record = json.loads(lines[0])
            record["event"]["id"] = 2
            lines[0] = json.dumps(record)
            path.write_text("\n".join(lines) + "\n")
            self.assertFalse(log.verify())


if __name__ == "__main__":
    unittest.main()

