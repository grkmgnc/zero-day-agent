import unittest
from dataclasses import FrozenInstanceError

from src.core.models import (
    AuditDecision,
    CodeChunk,
    SeverityLevel,
    VulnerabilityFinding,
)


class TestModels(unittest.TestCase):
    """Verifies frozen dataclass immutability and SeverityLevel normalization."""

    def test_severity_normalization(self) -> None:
        self.assertEqual(SeverityLevel.from_raw(" high "), SeverityLevel.HIGH)
        self.assertEqual(SeverityLevel.from_raw("critical"), SeverityLevel.CRITICAL)
        self.assertEqual(SeverityLevel.from_raw("unknown"), SeverityLevel.INFO)
        self.assertEqual(SeverityLevel.from_raw(None), SeverityLevel.INFO)  # type: ignore[arg-type]

    def test_frozen_dataclasses_are_immutable(self) -> None:
        chunk = CodeChunk(
            file_path="app.py",
            function_name="demo",
            start_line=1,
            end_line=2,
            source_code="def demo(): pass",
        )
        finding = VulnerabilityFinding(
            chunk=chunk,
            is_vulnerable=True,
            cwe_id="CWE-89",
            severity=SeverityLevel.HIGH,
            title="SQLi",
            root_cause="Unsanitized input",
            remediation="Use parameters",
            confidence=0.9,
        )
        decision = AuditDecision(
            finding=finding,
            is_confirmed=True,
            auditor_reasoning="Verified",
            adjusted_severity=SeverityLevel.HIGH,
        )

        with self.assertRaises(FrozenInstanceError):
            chunk.function_name = "mutated"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            finding.is_vulnerable = False  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            decision.is_confirmed = False  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
