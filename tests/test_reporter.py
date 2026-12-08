import json
import tempfile
import unittest
from pathlib import Path

from src.core.models import AuditDecision, CodeChunk, SeverityLevel, VulnerabilityFinding
from src.core.reporter import AuditReporter


class TestAuditReporter(unittest.TestCase):
    """Verifies Markdown and JSON audit report generation, ordering, and counts."""

    def test_audit_reporter_writes_sorted_markdown_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            reports_dir = Path(tmp_dir) / "reports"
            reporter = AuditReporter(output_dir=reports_dir)

            low_chunk = CodeChunk("a.py", "low_fn", 1, 5, "def low_fn(): pass")
            crit_chunk = CodeChunk("b.py", "crit_fn", 10, 20, "def crit_fn(): pass")

            low_decision = AuditDecision(
                finding=VulnerabilityFinding(
                    chunk=low_chunk,
                    is_vulnerable=True,
                    cwe_id="CWE-208",
                    severity=SeverityLevel.LOW,
                    title="Low Risk",
                    root_cause="Root cause A",
                    remediation="Use compare_digest()",
                    confidence=0.75,
                ),
                is_confirmed=True,
                auditor_reasoning="Confirmed A",
                adjusted_severity=SeverityLevel.LOW,
            )
            crit_decision = AuditDecision(
                finding=VulnerabilityFinding(
                    chunk=crit_chunk,
                    is_vulnerable=True,
                    cwe_id="CWE-89",
                    severity=SeverityLevel.CRITICAL,
                    title="SQL Injection",
                    root_cause="Root cause B",
                    remediation="Use parameterized queries",
                    confidence=0.95,
                    rag_rules_used=["Rule CWE-89"],
                ),
                is_confirmed=True,
                auditor_reasoning="Confirmed B",
                adjusted_severity=SeverityLevel.CRITICAL,
            )

            md_path, json_path = reporter.write_reports(
                [low_decision, crit_decision],
                total_files=3,
                scanned_functions=8,
                filtered_false_positives=2,
                failed_chunks=1,
                target="targets",
            )

            self.assertTrue(md_path.is_file())
            self.assertTrue(json_path.is_file())

            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("| Scan Status | PARTIAL |", md_text)
            self.assertIn("| Total Files | 3 |", md_text)
            self.assertIn("| Scanned Functions | 8 |", md_text)
            self.assertIn("| Confirmed Findings | 2 |", md_text)
            self.assertIn("| Filtered False Positives | 2 |", md_text)
            self.assertIn("| Failed Analyses | 1 |", md_text)
            self.assertIn("Scan status is **PARTIAL**", md_text)
            self.assertLess(md_text.index("CRITICAL | CWE-89"), md_text.index("LOW | CWE-208"))

            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["scan_status"], "PARTIAL")
            self.assertEqual(payload["summary"]["total_files"], 3)
            self.assertEqual(payload["summary"]["scanned_functions"], 8)
            self.assertEqual(payload["summary"]["confirmed_findings"], 2)
            self.assertEqual(payload["summary"]["filtered_false_positives"], 2)
            self.assertEqual(payload["summary"]["failed_chunks"], 1)
            self.assertEqual([f["severity"] for f in payload["findings"]], ["CRITICAL", "LOW"])

    def test_audit_reporter_complete_and_failed_scan_statuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            reports_dir = Path(tmp_dir) / "reports"
            reporter = AuditReporter(output_dir=reports_dir)

            md_complete, json_complete = reporter.write_reports(
                [],
                total_files=1,
                scanned_functions=4,
                filtered_false_positives=0,
                failed_chunks=0,
                target="clean.py",
            )
            self.assertIn("| Scan Status | COMPLETE |", md_complete.read_text(encoding="utf-8"))
            self.assertIn("No confirmed security vulnerabilities detected.", md_complete.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(json_complete.read_text(encoding="utf-8"))["summary"]["scan_status"], "COMPLETE")

            md_failed, json_failed = reporter.write_reports(
                [],
                total_files=1,
                scanned_functions=4,
                filtered_false_positives=0,
                failed_chunks=4,
                target="broken.py",
            )
            md_failed_text = md_failed.read_text(encoding="utf-8")
            self.assertIn("| Scan Status | FAILED |", md_failed_text)
            self.assertIn("Scan status is **FAILED**", md_failed_text)
            self.assertNotIn("No confirmed security vulnerabilities detected.", md_failed_text)
            self.assertEqual(json.loads(json_failed.read_text(encoding="utf-8"))["summary"]["scan_status"], "FAILED")

            _, json_zero = reporter.write_reports(
                [],
                total_files=1,
                scanned_functions=0,
                filtered_false_positives=0,
                failed_chunks=0,
                target="empty.py",
            )
            self.assertEqual(json.loads(json_zero.read_text(encoding="utf-8"))["summary"]["scan_status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
