import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from src.core.models import AuditDecision, SeverityLevel

SEVERITY_RANK: Final[dict[SeverityLevel, int]] = {
    SeverityLevel.CRITICAL: 0,
    SeverityLevel.HIGH: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.LOW: 3,
    SeverityLevel.INFO: 4,
}


class AuditReporter:
    """Generates Markdown and JSON security audit reports from verified findings."""

    def __init__(self, output_dir: Path = Path("reports")) -> None:
        self._output_dir = output_dir

    def write_reports(
        self,
        decisions: list[AuditDecision],
        *,
        total_files: int,
        scanned_functions: int,
        filtered_false_positives: int,
        failed_chunks: int,
        target: str = "",
    ) -> tuple[Path, Path]:
        """Writes audit_report.md and audit_report.json into output_dir."""
        self._output_dir.mkdir(parents=True, exist_ok=True)
        sorted_decisions = sorted(
            decisions,
            key=lambda d: (
                SEVERITY_RANK.get(d.adjusted_severity, 99),
                -d.finding.confidence,
                d.finding.chunk.file_path,
                d.finding.chunk.start_line,
            ),
        )
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        md_path = self._output_dir / "audit_report.md"
        json_path = self._output_dir / "audit_report.json"

        md_content = self._render_markdown(
            sorted_decisions,
            generated_at=generated_at,
            total_files=total_files,
            scanned_functions=scanned_functions,
            filtered_false_positives=filtered_false_positives,
            failed_chunks=failed_chunks,
            target=target,
        )
        json_content = self._render_json(
            sorted_decisions,
            generated_at=generated_at,
            total_files=total_files,
            scanned_functions=scanned_functions,
            filtered_false_positives=filtered_false_positives,
            failed_chunks=failed_chunks,
            target=target,
        )

        md_path.write_text(md_content, encoding="utf-8")
        json_path.write_text(json_content, encoding="utf-8")
        return md_path, json_path

    @staticmethod
    def _render_markdown(
        decisions: list[AuditDecision],
        *,
        generated_at: str,
        total_files: int,
        scanned_functions: int,
        filtered_false_positives: int,
        failed_chunks: int,
        target: str,
    ) -> str:
        lines: list[str] = [
            "# Security Audit Report",
            "",
            f"- **Generated (UTC):** `{generated_at}`",
        ]
        if target:
            lines.append(f"- **Target:** `{target}`")

        lines.extend([
            "",
            "## Executive Summary",
            "",
            "| Metric | Value |",
            "| --- | ---: |",
            f"| Total Files | {total_files} |",
            f"| Scanned Functions | {scanned_functions} |",
            f"| Confirmed Findings | {len(decisions)} |",
            f"| Filtered False Positives | {filtered_false_positives} |",
            f"| Failed Analyses | {failed_chunks} |",
            "",
            "## Findings",
            "",
        ])

        if not decisions:
            lines.append("No confirmed security vulnerabilities detected.")
            lines.append("")
            return "\n".join(lines)

        for idx, decision in enumerate(decisions, start=1):
            finding = decision.finding
            chunk = finding.chunk
            lines.extend([
                f"### [{idx}] {decision.adjusted_severity.value} | {finding.cwe_id} - {finding.title}",
                "",
                f"- **File:** `{chunk.file_path}`",
                f"- **Function:** `{chunk.function_name}` (Lines {chunk.start_line}-{chunk.end_line})",
                f"- **Confidence:** {finding.confidence:.2f}",
                f"- **Root Cause:** {finding.root_cause}",
                f"- **Auditor Verification:** {decision.auditor_reasoning}",
                "",
                "**Recommended Remediation:**",
                "",
                finding.remediation.strip(),
                "",
            ])

        return "\n".join(lines)

    @staticmethod
    def _render_json(
        decisions: list[AuditDecision],
        *,
        generated_at: str,
        total_files: int,
        scanned_functions: int,
        filtered_false_positives: int,
        failed_chunks: int,
        target: str,
    ) -> str:
        payload: dict[str, Any] = {
            "summary": {
                "generated_at": generated_at,
                "target": target,
                "total_files": total_files,
                "scanned_functions": scanned_functions,
                "confirmed_findings": len(decisions),
                "filtered_false_positives": filtered_false_positives,
                "failed_chunks": failed_chunks,
            },
            "findings": [
                {
                    "severity": decision.adjusted_severity.value,
                    "cwe_id": decision.finding.cwe_id,
                    "title": decision.finding.title,
                    "file_path": decision.finding.chunk.file_path,
                    "function_name": decision.finding.chunk.function_name,
                    "start_line": decision.finding.chunk.start_line,
                    "end_line": decision.finding.chunk.end_line,
                    "confidence": round(decision.finding.confidence, 4),
                    "root_cause": decision.finding.root_cause,
                    "auditor_reasoning": decision.auditor_reasoning,
                    "remediation": decision.finding.remediation,
                    "rag_rules_used": list(decision.finding.rag_rules_used),
                }
                for decision in decisions
            ],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
