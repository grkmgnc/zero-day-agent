import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from src import main as pipeline_main
from src.agents.auditor_agent import AuditorAgent
from src.agents.hunter_agent import HunterAgent
from src.core.models import CodeChunk, LLMInferenceError, SeverityLevel, VectorStoreError, VulnerabilityFinding


class TestAgentsAndPipeline(unittest.TestCase):
    """Verifies HunterAgent, AuditorAgent, and main.run_pipeline() with mocked services."""

    def test_hunter_continues_when_vector_store_fails(self) -> None:
        mock_store = MagicMock()
        mock_store.search_rules.side_effect = VectorStoreError("Qdrant unavailable")

        mock_llm = MagicMock()
        mock_llm.invoke_json.return_value = {
            "analysis_en": "No issue found.",
            "is_vulnerable": False,
            "cwe_id": "NONE",
            "severity": "INFO",
            "confidence": 0.9,
            "title": "Temiz",
            "root_cause": "",
            "remediation": "",
        }

        chunk = CodeChunk(
            file_path="app.py",
            function_name="ping",
            start_line=1,
            end_line=2,
            source_code="def ping(): return 'pong'",
        )

        hunter = HunterAgent(vector_store=mock_store, llm_client=mock_llm)
        finding = hunter.hunt(chunk)

        self.assertFalse(finding.is_vulnerable)
        self.assertEqual(finding.rag_rules_used, [])
        mock_llm.invoke_json.assert_called_once()

    def test_hunter_and_auditor_include_extended_context_tags(self) -> None:
        mock_store = MagicMock()
        mock_store.search_rules.return_value = ["Rule 1"]
        mock_llm = MagicMock()
        mock_llm.invoke_json.side_effect = [
            {
                "analysis_en": "Potential issue.",
                "is_vulnerable": True,
                "cwe_id": "CWE-22",
                "severity": "HIGH",
                "confidence": 0.8,
                "title": "Path Traversal",
                "root_cause": "Missing validation.",
                "remediation": "Use resolve().",
            },
            {
                "analysis_en": "Mitigated by helper.",
                "evidence_quote": "Line 10: return self._safe(name)",
                "is_confirmed": False,
                "adjusted_severity": "INFO",
                "auditor_reasoning": "Mitigated by helper function.",
            },
        ]

        chunk = CodeChunk(
            file_path="app.py",
            function_name="download",
            start_line=10,
            end_line=15,
            source_code="def download(self, name): return self._safe(name)",
            decorators=("@require_auth",),
            class_context="class FileHandler:\n  self.base = '/srv'",
            helper_functions="def _safe(self, name): return name",
        )

        hunter = HunterAgent(vector_store=mock_store, llm_client=mock_llm)
        finding = hunter.hunt(chunk)
        auditor = AuditorAgent(llm_client=mock_llm)
        decision = auditor.audit(finding)

        self.assertFalse(decision.is_confirmed)
        self.assertEqual(mock_llm.invoke_json.call_count, 2)
        hunter_user_prompt = mock_llm.invoke_json.call_args_list[0].args[1]
        auditor_user_prompt = mock_llm.invoke_json.call_args_list[1].args[1]

        for prompt in (hunter_user_prompt, auditor_user_prompt):
            self.assertIn("<decorators>\n@require_auth\n</decorators>", prompt)
            self.assertIn("<class_context>\nclass FileHandler:\n  self.base = '/srv'\n</class_context>", prompt)
            self.assertIn("<helper_functions>\ndef _safe(self, name): return name\n</helper_functions>", prompt)

        self.assertIn("<target_code>\n10: def download(self, name): return self._safe(name)\n</target_code>", auditor_user_prompt)
        self.assertIn("[Evidence: Line 10: return self._safe(name)]", decision.auditor_reasoning)

    def test_auditor_skips_llm_when_hunter_reports_clean(self) -> None:
        mock_llm = MagicMock()
        auditor = AuditorAgent(llm_client=mock_llm)
        clean_finding = VulnerabilityFinding(
            chunk=CodeChunk("app.py", "ok", 1, 2, "def ok(): pass"),
            is_vulnerable=False,
            cwe_id="NONE",
            severity=SeverityLevel.INFO,
            title="Temiz",
            root_cause="",
            remediation="",
            confidence=0.95,
        )

        decision = auditor.audit(clean_finding)
        self.assertFalse(decision.is_confirmed)
        mock_llm.invoke_json.assert_not_called()

    def test_auditor_rejects_deterministic_mitigated_patterns(self) -> None:
        mock_llm = MagicMock()
        auditor = AuditorAgent(llm_client=mock_llm)

        cases = [
            (
                "CWE-502",
                CodeChunk("s.py", "load_ok", 1, 3, "def load_ok(raw):\n    return json.loads(raw)"),
            ),
            (
                "CWE-22",
                CodeChunk(
                    "w.py",
                    "read_ok",
                    1,
                    4,
                    "def read_ok(name):\n    p = resolve_report(name)\n    return open(p).read()",
                    helper_functions="def resolve_report(n):\n    t = Path(n).resolve()\n    assert t.is_relative_to(Path('/srv'))",
                ),
            ),
            (
                "CWE-601",
                CodeChunk(
                    "w.py",
                    "redir_ok",
                    1,
                    4,
                    "def redir_ok(u):\n    if is_safe(u): return redirect(u)",
                    helper_functions="ALLOWED_HOSTS = {'a.com'}\ndef is_safe(u):\n    p = urlparse(u)\n    return p.hostname in ALLOWED_HOSTS",
                ),
            ),
            (
                "CWE-639",
                CodeChunk(
                    "a.py",
                    "dl_admin",
                    1,
                    3,
                    "def dl_admin(self, filename, current_user_id):\n    return filename",
                    decorators=("@require_auth",),
                    module_context="REPORT_DIR = '/var/reports'",
                ),
            ),
        ]

        for cwe, chunk in cases:
            finding = VulnerabilityFinding(
                chunk=chunk,
                is_vulnerable=True,
                cwe_id=cwe,
                severity=SeverityLevel.HIGH,
                title="Candidate",
                root_cause="Claimed",
                remediation="Fix",
                confidence=0.9,
            )
            decision = auditor.audit(finding)
            self.assertFalse(decision.is_confirmed, msg=f"Expected {cwe} to be rejected")
            self.assertIn("Rejected as false positive", decision.auditor_reasoning)

        mock_llm.invoke_json.assert_not_called()

    def test_run_pipeline_fails_fast_when_vector_store_init_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "sample.py"
            target.write_text("def demo(): pass\n", encoding="utf-8")

            with patch.object(pipeline_main, "ZeroDayVectorStore", side_effect=VectorStoreError("down")):
                exit_code = pipeline_main.run_pipeline(target)

            self.assertEqual(exit_code, 1)

    def test_run_pipeline_executes_end_to_end_and_writes_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            target = root / "app.py"
            target.write_text(
                "def vuln_fn(x):\n"
                "    return eval(x)\n"
                "\n"
                "def fp_fn(x):\n"
                "    return x\n",
                encoding="utf-8",
            )

            mock_store = MagicMock()
            mock_store.__enter__.return_value = mock_store
            mock_store.__exit__.return_value = None
            mock_store.search_rules.return_value = ["Rule 1"]

            mock_llm = MagicMock()
            mock_llm.invoke_json.side_effect = [
                {
                    "analysis_en": "eval used",
                    "is_vulnerable": True,
                    "cwe_id": "CWE-94",
                    "severity": "CRITICAL",
                    "confidence": 0.95,
                    "title": "Code Injection",
                    "root_cause": "Use of eval()",
                    "remediation": "Use ast.literal_eval()",
                },
                {
                    "analysis_en": "confirmed",
                    "is_confirmed": True,
                    "adjusted_severity": "CRITICAL",
                    "auditor_reasoning": "Confirmed.",
                },
                {
                    "analysis_en": "maybe issue",
                    "is_vulnerable": True,
                    "cwe_id": "CWE-22",
                    "severity": "LOW",
                    "confidence": 0.5,
                    "title": "Suspicious",
                    "root_cause": "Unclear",
                    "remediation": "Check input",
                },
                {
                    "analysis_en": "false positive",
                    "is_confirmed": False,
                    "adjusted_severity": "INFO",
                    "auditor_reasoning": "False positive.",
                },
            ]

            mock_reporter = MagicMock()
            mock_reporter.write_reports.return_value = (root / "audit_report.md", root / "audit_report.json")

            with (
                patch.object(pipeline_main, "ZeroDayVectorStore", return_value=mock_store),
                patch.object(pipeline_main, "ZeroDayLLMClient", return_value=mock_llm),
                patch.object(pipeline_main, "AuditReporter", return_value=mock_reporter),
            ):
                exit_code = pipeline_main.run_pipeline(target)

            self.assertEqual(exit_code, 0)
            mock_reporter.write_reports.assert_called_once()
            call_kwargs = mock_reporter.write_reports.call_args.kwargs
            self.assertEqual(call_kwargs["total_files"], 1)
            self.assertEqual(call_kwargs["scanned_functions"], 2)
            self.assertEqual(call_kwargs["filtered_false_positives"], 1)
            self.assertEqual(call_kwargs["failed_chunks"], 0)
            self.assertEqual(len(mock_reporter.write_reports.call_args.args[0]), 1)

    def test_run_pipeline_returns_exit_code_1_when_all_chunks_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            target = root / "app.py"
            target.write_text("def only_fn(x):\n    return x\n", encoding="utf-8")

            mock_store = MagicMock()
            mock_store.__enter__.return_value = mock_store
            mock_store.__exit__.return_value = None
            mock_store.search_rules.return_value = []

            mock_llm = MagicMock()
            mock_llm.invoke_json.side_effect = LLMInferenceError("Ollama timeout")

            mock_reporter = MagicMock()
            mock_reporter.write_reports.return_value = (root / "audit_report.md", root / "audit_report.json")

            buf = io.StringIO()
            with (
                patch.object(pipeline_main, "ZeroDayVectorStore", return_value=mock_store),
                patch.object(pipeline_main, "ZeroDayLLMClient", return_value=mock_llm),
                patch.object(pipeline_main, "AuditReporter", return_value=mock_reporter),
                redirect_stdout(buf),
            ):
                exit_code = pipeline_main.run_pipeline(target)

            output = buf.getvalue()
            self.assertEqual(exit_code, 1)
            self.assertNotIn("No confirmed vulnerabilities detected.", output)
            self.assertIn("WARNING: Scan FAILED", output)

    def test_run_pipeline_returns_exit_code_1_when_no_functions_analyzed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            target = root / "empty.py"
            target.write_text("X = 1\n", encoding="utf-8")

            mock_store = MagicMock()
            mock_store.__enter__.return_value = mock_store
            mock_store.__exit__.return_value = None

            mock_llm = MagicMock()
            mock_reporter = MagicMock()
            mock_reporter.write_reports.return_value = (root / "audit_report.md", root / "audit_report.json")

            buf = io.StringIO()
            with (
                patch.object(pipeline_main, "ZeroDayVectorStore", return_value=mock_store),
                patch.object(pipeline_main, "ZeroDayLLMClient", return_value=mock_llm),
                patch.object(pipeline_main, "AuditReporter", return_value=mock_reporter),
                redirect_stdout(buf),
            ):
                exit_code = pipeline_main.run_pipeline(target)

            output = buf.getvalue()
            self.assertEqual(exit_code, 1)
            self.assertNotIn("No confirmed vulnerabilities detected.", output)
            self.assertIn("WARNING: Scan FAILED", output)

    def test_print_report_warns_on_partial_scan_without_clean_message(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            pipeline_main.print_report([], failed_chunks=2, total_chunks=5, total_files=1)

        output = buf.getvalue()
        self.assertNotIn("No confirmed vulnerabilities detected.", output)
        self.assertIn("WARNING: Scan PARTIAL/INCOMPLETE", output)


if __name__ == "__main__":
    unittest.main()
