# Zero-Day Agent

Air-gapped, multi-agent Python static security analyzer powered by AST context extraction, local Qdrant RAG, and local Ollama LLM verification.

---

## Architecture

```mermaid
flowchart LR
    T["Target Python Files"] --> S["ScannerAgent (AST + 1-Hop Call Graph)"]
    S --> V["ZeroDayVectorStore (Qdrant + nomic-embed-text)"]
    S --> H["HunterAgent (RAG-Augmented Taint Analysis)"]
    V --> H
    H --> A["AuditorAgent (Skeptical Second-Pass Verifier)"]
    A --> R["AuditReporter (audit_report.md & audit_report.json)"]
```

### Pipeline Components
1. **`ScannerAgent` (`src/agents/scanner_agent.py`)**:
   - Enforces path traversal protection (`is_relative_to`) and a 1 MB file size ceiling.
   - Extracts function chunks (`CodeChunk`) with module-level globals (`<module_globals>`), decorators (`<decorators>`), enclosing class `__init__` attributes (`<class_context>`), and 1-hop local helper functions (`<helper_functions>`, capped at 40 lines).
2. **`ZeroDayVectorStore` (`src/core/vector_store.py`)**:
   - Queries the local Qdrant `security_rules` collection using `nomic-embed-text` embeddings.
   - Degrades gracefully if Qdrant is unavailable during retrieval, while failing fast at pipeline startup if Qdrant cannot be initialized.
3. **`HunterAgent` (`src/agents/hunter_agent.py`)**:
   - Performs high-recall static analysis across 8 vulnerability classes (`CWE-22`, `CWE-78`, `CWE-89`, `CWE-94`, `CWE-208`, `CWE-362`, `CWE-502`, `CWE-639`, `CWE-918`) using strict JSON output.
4. **`AuditorAgent` (`src/agents/auditor_agent.py`)**:
   - Performs skeptical second-pass verification against Python security axioms, `@require_auth`/`@require_admin` decorators, and `<helper_functions>` sanitizers to filter false positives.
5. **`AuditReporter` (`src/core/reporter.py`)**:
   - Generates `reports/audit_report.md` (Turkish executive summary table + severity-sorted findings) and `reports/audit_report.json` (machine-readable `summary` and `findings`).

---

## Hardware & WSL2 Optimization (RTX 2060 6 GB + 16 GB RAM)

- **Two-Phase Batching (`src/main.py`)**: Phase 1 pre-fetches all RAG embeddings (`nomic-embed-text`), and Phase 2 runs all reasoning calls (`qwen2.5-coder:7b`) sequentially so Ollama does not thrash VRAM/RAM swapping models.
- **Ollama Environment**:
  - `OLLAMA_MAX_LOADED_MODELS=1`
  - `OLLAMA_NUM_GPU` (defaults to `16` in `ZeroDayLLMClient`; configurable via environment variable)
  - `num_ctx=2048` to bound KV-cache memory.
- **WSL2 Memory (`.wslconfig`)**: Keep Docker/Qdrant memory bounded (e.g. `memory=2GB` in `%USERPROFILE%\.wslconfig`) so sufficient host/pinned `CUDA_Host` memory remains available for `qwen2.5-coder:7b`.

---

## Setup & Usage

1. **Start Qdrant & Ollama**:
   ```powershell
   docker compose up -d
   ```
2. **Ingest CWE Knowledge Base (`data/rag-docs/cwe_rules.txt`)**:
   ```powershell
   .\venv\Scripts\python.exe src\core\rag_ingest.py
   ```
3. **Run Security Audit on `targets/`**:
   ```powershell
   .\venv\Scripts\python.exe -m src.main targets
   ```
4. **Run Offline Unit Tests**:
   ```powershell
   .\venv\Scripts\python.exe -m unittest discover -s tests -v
   ```

---

## Benchmark Suite (`targets/`)

The `targets/` suite contains **8 Python files / 20 functions** covering 8 vulnerable patterns and 12 clean/mitigated functions:

| File | Function | Ground Truth | Notes |
| --- | --- | --- | --- |
| `auth_service.py` | `verify_api_token` | Vulnerable (`CWE-208`) | `==` comparison on secret token |
| `auth_service.py` | `verify_webhook_signature` | Clean | `hmac.compare_digest()` |
| `document_service.py` | `get_user_document` | Vulnerable (`CWE-639`) | Missing `owner_id` check (IDOR) |
| `document_service.py` | `read_exported_report` | Vulnerable (`CWE-22`) | Unvalidated `os.path.join()` |
| `wallet_service.py` | `transfer_funds` | Vulnerable (`CWE-362`) | Unsynchronized check-then-act |
| `wallet_service.py` | `withdraw_with_lock` | Clean | Protected by `ACCOUNT_LOCK` |
| `sql_service.py` | `find_user_by_username` | Vulnerable (`CWE-89`) | SQL f-string interpolation |
| `sql_service.py` | `find_user_by_id_safe` | Clean | Parameterized SQL query |
| `system_service.py` | `ping_host_unsafe` | Vulnerable (`CWE-78`) | `subprocess.run(..., shell=True)` |
| `system_service.py` | `ping_host_safe` | Clean | `shell=False` argument list |
| `network_service.py` | `fetch_remote_preview` | Vulnerable (`CWE-918`) | Unvalidated `requests.get()` |
| `network_service.py` | `fetch_allowed_webhook` | Clean | HTTPS + domain allowlist |
| `serialization_service.py` | `load_session_cookie_unsafe` | Vulnerable (`CWE-502`) | `pickle.loads()` on cookie |
| `serialization_service.py` | `load_session_cookie_safe` | Clean | `json.loads()` validation |
| `admin_controller.py` | `require_auth`, `require_admin` | Clean | Decorator definitions |
| `admin_controller.py` | `__init__`, `_resolve_safe_path` | Clean | Path containment helper |
| `admin_controller.py` | `get_audit_record` | Clean | `@require_auth` + `@require_admin` + ownership check |
| `admin_controller.py` | `download_admin_report` | Clean | `@require_auth` + 1-hop `_resolve_safe_path()` |

---

## Verified Results

- **Unit Tests (`unittest`)**: **15 / 15 passing** (`tests/test_scanner.py`, `tests/test_models.py`, `tests/test_agents.py`, `tests/test_reporter.py`).
- **RAG Ingestion (`rag_ingest.py`)**: **Succeeded** — all 8 Few-Shot CWE pairs indexed into Qdrant `security_rules` via `nomic-embed-text`.
- **Live Benchmark (`src.main targets`)**: Phase 1/2 (AST + Qdrant/embedding retrieval across all 20 functions) succeeded (`200 OK`). Phase 2/2 (`qwen2.5-coder:7b`) could not complete on this host due to Ollama `CUDA_Host` buffer allocation failure (`unable to allocate CUDA_Host buffer`, HTTP 500 across `OLLAMA_NUM_GPU=14, 16, 18`), so live Precision/Recall/F1 metrics are pending execution on a host with sufficient free pinned memory.
