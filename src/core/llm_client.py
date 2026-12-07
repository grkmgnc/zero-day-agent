import json
import logging
import os
import time
from typing import Any, Optional

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_ollama import ChatOllama

from src.core.models import LLMInferenceError

logger = logging.getLogger(__name__)


class ZeroDayLLMClient:
    """Thread-safe wrapper around local Ollama ChatOllama enforcing structured JSON output."""

    MAX_PROMPT_CHARS = 12_000

    def __init__(
        self,
        model_name: Optional[str] = None,
        base_url: Optional[str] = None,
        temperature: float = 0.1,
        num_ctx: int = 2048,
        num_gpu: Optional[int] = None,
        timeout_seconds: float = 300.0,
    ) -> None:
        if not (0.0 <= temperature <= 1.0):
            raise ValueError("temperature must be between 0.0 and 1.0.")
        if num_ctx < 1024:
            raise ValueError("num_ctx must be at least 1024 tokens.")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be strictly positive.")

        self._base_url = base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        self._model_name = model_name or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")
        resolved_num_gpu = num_gpu if num_gpu is not None else int(os.getenv("OLLAMA_NUM_GPU", "16"))

        # format="json" enforces valid JSON grammar at sampling time in Ollama.
        self._llm = ChatOllama(
            model=self._model_name,
            base_url=self._base_url,
            temperature=temperature,
            num_ctx=num_ctx,
            num_gpu=resolved_num_gpu,
            format="json",
            client_kwargs={"timeout": timeout_seconds, "trust_env": False},
        )

    def invoke_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Executes an inference call and returns a validated JSON object."""
        if not system_prompt or not system_prompt.strip():
            raise ValueError("system_prompt cannot be empty.")
        if not user_prompt or not user_prompt.strip():
            raise ValueError("user_prompt cannot be empty.")

        if len(system_prompt) + len(user_prompt) > self.MAX_PROMPT_CHARS:
            raise LLMInferenceError(
                f"Combined prompt exceeds safe limit of {self.MAX_PROMPT_CHARS} characters."
            )

        messages = [
            SystemMessage(content=system_prompt),
            HumanMessage(content=user_prompt),
        ]

        raw_content = ""
        max_attempts = 2
        for attempt in range(1, max_attempts + 1):
            try:
                response = self._llm.invoke(messages)
                raw_content = response.content if isinstance(response.content, str) else str(response.content)
                break
            except Exception as exc:
                if attempt < max_attempts:
                    logger.warning(
                        "Transient Ollama inference error on model '%s' (attempt %d/%d); retrying in 2s: %s",
                        self._model_name,
                        attempt,
                        max_attempts,
                        exc,
                    )
                    time.sleep(2.0)
                    continue
                logger.error("Ollama inference error on model '%s': %s", self._model_name, exc)
                raise LLMInferenceError(f"Local LLM invocation failed: {exc}") from exc

        return self._parse_json_response(raw_content)

    @staticmethod
    def _parse_json_response(raw_content: str) -> dict[str, Any]:
        """Parses and validates that the LLM response is a JSON dictionary."""
        cleaned = raw_content.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            cleaned = "\n".join(line for line in lines if not line.strip().startswith("```")).strip()

        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            logger.error("Malformed JSON received from local LLM: %s", exc)
            raise LLMInferenceError("LLM returned invalid JSON payload.") from exc

        if not isinstance(parsed, dict):
            raise LLMInferenceError(f"Expected JSON object from LLM, got {type(parsed).__name__}.")

        return parsed