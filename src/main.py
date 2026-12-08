import argparse
import logging
import sys
from pathlib import Path

from src.agents.auditor_agent import AuditorAgent
from src.agents.hunter_agent import HunterAgent
from src.agents.scanner_agent import ScannerAgent
from src.core.llm_client import ZeroDayLLMClient
from src.core.models import (
    AuditDecision,
    CodeChunk,
    LLMInferenceError,
    ScannerError,
    VectorStoreError,
)
from src.core.reporter import AuditReporter
from src.core.vector_store import ZeroDayVectorStore

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("zero_day_orchestrator")


def collect_target_files(target_path: Path) -> list[Path]:
    """Resolves a single file or recursively discovers Python files under a directory."""
    if target_path.is_file():
        return [target_path]
    if target_path.is_dir():
        return sorted(p for p in target_path.rglob("*.py") if p.is_file())
    raise FileNotFoundError(f"Target path does not exist: {target_path}")


def run_pipeline(target_path: Path) -> int:
    """Executes Scanner -> Hunter -> Auditor pipeline with batch fault tolerance."""
    resolved_target = target_path.resolve()
    scan_root = resolved_target if resolved_target.is_dir() else resolved_target.parent

    try:
        target_files = collect_target_files(resolved_target)
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        return 1

    if not target_files:
        logger.warning("No Python files found under '%s'.", resolved_target)
        return 0

    confirmed_decisions: list[AuditDecision] = []
    filtered_false_positives = 0
    failed_chunks = 0
    total_chunks = 0

    try:
        with ZeroDayVectorStore() as vector_store:
            llm_client = ZeroDayLLMClient()
            scanner = ScannerAgent(allowed_root=scan_root)
            hunter = HunterAgent(vector_store=vector_store, llm_client=llm_client)
            auditor = AuditorAgent(llm_client=llm_client)

            # Phase 1: AST scanning + batched RAG retrieval (loads embedding model once)
            batched_items: list[tuple[Path, CodeChunk, list[str]]] = []
            logger.info("Phase 1/2: Scanning files and pre-fetching RAG security rules...")
            for file_path in target_files:
                logger.info("Scanning file: %s", file_path.name)
                try:
                    chunks = scanner.scan_file(file_path)
                except ScannerError as exc:
                    logger.error("Skipping file due to scanner error: %s", exc)
                    continue

                for chunk in chunks:
                    pre_fetched_rules = hunter.retrieve_rules(chunk)
                    batched_items.append((file_path, chunk, pre_fetched_rules))

            total_chunks = len(batched_items)

            # Phase 2: Sequential LLM hunting & auditing (loads reasoning model once)
            logger.info(
                "Phase 2/2: Running LLM security analysis on %d function(s)...",
                total_chunks,
            )
            for file_path, chunk, pre_fetched_rules in batched_items:
                logger.info(
                    "Analyzing function '%s' in '%s' (lines %d-%d)...",
                    chunk.function_name,
                    file_path.name,
                    chunk.start_line,
                    chunk.end_line,
                )
                try:
                    finding = hunter.hunt(chunk, pre_fetched_rules=pre_fetched_rules)
                    if not finding.is_vulnerable:
                        continue

                    decision = auditor.audit(finding)
                    if decision.is_confirmed:
                        confirmed_decisions.append(decision)
                        logger.warning(
                            "CONFIRMED [%s] %s in %s:%d (%s)",
                            decision.adjusted_severity.value,
                            finding.cwe_id,
                            file_path.name,
                            chunk.start_line,
                            finding.title,
                        )
                    else:
                        filtered_false_positives += 1
                        logger.info(
                            "Filtered false positive in '%s': %s",
                            chunk.function_name,
                            decision.auditor_reasoning,
                        )
                except LLMInferenceError as exc:
                    failed_chunks += 1
                    logger.error(
                        "Inference failed for '%s' in '%s': %s",
                        chunk.function_name,
                        file_path.name,
                        exc,
                    )
    except VectorStoreError as exc:
        logger.critical("Fatal infrastructure error: %s", exc)
        return 1

    print_report(confirmed_decisions, failed_chunks, total_chunks=total_chunks, total_files=len(target_files))
    reporter = AuditReporter()
    md_path, json_path = reporter.write_reports(
        confirmed_decisions,
        total_files=len(target_files),
        scanned_functions=total_chunks,
        filtered_false_positives=filtered_false_positives,
        failed_chunks=failed_chunks,
        target=str(resolved_target),
    )
    logger.info("Audit reports written to '%s' and '%s'.", md_path, json_path)

    if (total_chunks > 0 and failed_chunks == total_chunks) or (len(target_files) > 0 and total_chunks == 0):
        logger.error(
            "Security audit failed: %d file(s), %d function(s) scanned, %d failed.",
            len(target_files),
            total_chunks,
            failed_chunks,
        )
        return 1
    return 0


def print_report(
    decisions: list[AuditDecision],
    failed_chunks: int,
    *,
    total_chunks: int = 0,
    total_files: int = 0,
) -> None:
    print("\n" + "=" * 72)
    print(f"SECURITY AUDIT SUMMARY | Confirmed Findings: {len(decisions)} | Failed Chunks: {failed_chunks}")
    print("=" * 72)

    if (total_chunks > 0 and failed_chunks == total_chunks) or (total_files > 0 and total_chunks == 0):
        print(
            f"WARNING: Scan FAILED — {failed_chunks} of {total_chunks} function(s) failed analysis "
            f"across {total_files} file(s). Results cannot be treated as clean."
        )
        if not decisions:
            return
    elif failed_chunks > 0:
        print(
            f"WARNING: Scan PARTIAL/INCOMPLETE — {failed_chunks} function(s) failed analysis; "
            "unscanned functions may still contain vulnerabilities."
        )
        if not decisions:
            return
    elif not decisions:
        print("No confirmed vulnerabilities detected.")
        return

    for idx, decision in enumerate(decisions, start=1):
        f = decision.finding
        print(
            f"\n[{idx}] {decision.adjusted_severity.value} | {f.cwe_id} - {f.title}\n"
            f"    Location    : {f.chunk.file_path} (lines {f.chunk.start_line}-{f.chunk.end_line})\n"
            f"    Confidence  : {f.confidence:.2f}\n"
            f"    Root Cause  : {f.root_cause}\n"
            f"    Verification: {decision.auditor_reasoning}\n"
            f"    Remediation : {f.remediation}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Air-gapped Agentic AI Static Security Analyzer")
    parser.add_argument("target", type=Path, help="Path to a target Python file or directory")
    args = parser.parse_args()
    sys.exit(run_pipeline(args.target))


if __name__ == "__main__":
    main()