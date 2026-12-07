from dataclasses import dataclass, field
from enum import Enum


class SecurityAnalyzerError(Exception):
    """Base domain exception for the static analysis pipeline."""


class VectorStoreError(SecurityAnalyzerError):
    """Raised when Qdrant connection or retrieval fails."""


class LLMInferenceError(SecurityAnalyzerError):
    """Raised when local Ollama inference or JSON parsing fails."""


class ScannerError(SecurityAnalyzerError):
    """Raised when target source code cannot be safely read or parsed."""


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @classmethod
    def from_raw(cls, raw_value: str) -> "SeverityLevel":
        """Safely normalizes external LLM severity strings with a fallback."""
        if not isinstance(raw_value, str):
            return cls.INFO
        normalized = raw_value.strip().upper()
        try:
            return cls(normalized)
        except ValueError:
            return cls.INFO


@dataclass(frozen=True)
class CodeChunk:
    """Immutable AST-extracted code unit ready for security analysis."""

    file_path: str
    function_name: str
    start_line: int
    end_line: int
    source_code: str
    detected_sources: tuple[str, ...] = ()
    detected_sinks: tuple[str, ...] = ()
    module_context: str = ""
    decorators: tuple[str, ...] = ()
    class_context: str = ""
    helper_functions: str = ""


@dataclass(frozen=True)
class VulnerabilityFinding:
    """Structured output produced by the HunterAgent."""

    chunk: CodeChunk
    is_vulnerable: bool
    cwe_id: str
    severity: SeverityLevel
    title: str
    root_cause: str
    remediation: str
    confidence: float
    rag_rules_used: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AuditDecision:
    """Final verification verdict produced by the AuditorAgent."""

    finding: VulnerabilityFinding
    is_confirmed: bool
    auditor_reasoning: str
    adjusted_severity: SeverityLevel