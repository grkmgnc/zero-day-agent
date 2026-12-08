# Zero-Day Agent

Air-gapped, multi-agent Python static security analyzer powered by AST + cross-file call graph extraction, local Qdrant RAG, and local Ollama LLM verification.

- **Group No:** 15
- **Group Members:**
  - Ahmet Çağatay Ertürk
  - Adem Can Berkyürek
  - Görkem Genç
- **License:** [MIT License](LICENSE)

---

## Project Deliverables & RAG Tutorial

- **RAG Package:** [`rag.zip`](rag.zip) — self-contained bundle with `cwe_rules.txt`, `rag_ingest.py`, `docker-compose.yml`, `requirements.txt`, and `HOW_TO_IMPLEMENT_RAG.md`.
- **RAG Embedding Tutorial (Ollama / Ubuntu WSL2 / Windows):** [`HOW_TO_IMPLEMENT_RAG.md`](HOW_TO_IMPLEMENT_RAG.md)

---

## Architecture

```mermaid
flowchart LR
    T["Target Python Files"] --> S["ScannerAgent (AST + Cross-File 1-Hop Call Graph)"]
    S --> V["ZeroDayVectorStore (Qdrant + nomic-embed-text)"]
    S --> H["HunterAgent (RAG-Augmented Taint & Logic Analysis)"]
    V --> H
    H --> A["AuditorAgent (Evidence-Backed Second-Pass Verifier)"]
    A --> R["AuditReporter (audit_report.md & audit_report.json)"]
```

### Pipeline Components
1. **`ScannerAgent` (`src/agents/scanner_agent.py`)**:
   - Enforces path traversal protection (`is_relative_to`) and a 1 MB file size ceiling.
   - Extracts function chunks (`CodeChunk`) with module-level globals (`<module_globals>`), decorators (`<decorators>`), enclosing class `__init__` attributes (`<class_context>`), and 1-hop local + cross-file helper functions (`<helper_functions>`, capped at 40 lines).
2. **`ZeroDayVectorStore` (`src/core/vector_store.py`)**:
   - Queries the local Qdrant `security_rules` collection using `nomic-embed-text` embeddings.
   - Degrades gracefully if Qdrant is unavailable during retrieval, while failing fast at pipeline startup if Qdrant cannot be initialized.
3. **`HunterAgent` (`src/agents/hunter_agent.py`)**:
   - Performs high-recall static analysis across injection, crypto/timing, IDOR, race conditions, SSRF, insecure deserialization, SSTI, XXE, open redirect, and business logic flaws (`CWE-22`, `CWE-78`, `CWE-89`, `CWE-94`, `CWE-208`, `CWE-362`, `CWE-502`, `CWE-601`, `CWE-611`, `CWE-639`, `CWE-840`, `CWE-918`, `CWE-1336`) using strict JSON output.
4. **`AuditorAgent` (`src/agents/auditor_agent.py`)**:
   - Performs skeptical second-pass verification with line-numbered `<target_code>` and mandatory `evidence_quote` citations against Python security axioms, `@require_auth`/`@require_admin` decorators, and `<helper_functions>` sanitizers.
5. **`AuditReporter` (`src/core/reporter.py`)**:
   - Generates `reports/audit_report.md` (executive summary table with `Scan Status`: `COMPLETE` / `PARTIAL` / `FAILED` + severity-sorted findings) and `reports/audit_report.json` (machine-readable `summary` with `scan_status` and `findings`).
   - `run_pipeline()` returns exit code `1` when `scan_status` is `FAILED` (all functions fail LLM analysis or target files yield 0 functions) so failed scans are never treated as clean passes.

---

## Hardware & WSL2 Optimization (RTX 2060 6 GB + 16 GB RAM)

- **Two-Phase Batching (`src/main.py`)**: Phase 1 pre-fetches all RAG embeddings (`nomic-embed-text`), and Phase 2 runs all reasoning calls (`qwen2.5-coder:7b`) sequentially so Ollama does not thrash VRAM/RAM swapping models.
- **Ollama Environment**:
  - `OLLAMA_MODEL` (defaults to `qwen2.5-coder:7b`)
  - `OLLAMA_NUM_GPU` (defaults to `16` in `ZeroDayLLMClient`; configurable via environment variable)
  - `OLLAMA_MAX_LOADED_MODELS=1`, `OLLAMA_NUM_PARALLEL=1`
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
   *(See [`HOW_TO_IMPLEMENT_RAG.md`](HOW_TO_IMPLEMENT_RAG.md) for Ubuntu WSL2 setup and example outputs.)*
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

The `targets/` suite contains **10 Python files / 29 functions** covering 13 vulnerable patterns and 16 clean/mitigated functions (including cross-file helper validation, decorators, SSTI, XXE, Open Redirect, weak hashing, and financial business logic flaws):

| File | Function | Ground Truth | Notes |
| --- | --- | --- | --- |
| `auth_service.py` | `verify_api_token` | Vulnerable (`CWE-208`) | `==` comparison on secret token |
| `auth_service.py` | `verify_webhook_signature` | Clean | `hmac.compare_digest()` |
| `document_service.py` | `get_invoice_details` | Vulnerable (`CWE-639`) | Missing `owner_id` check (IDOR) |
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
| `admin_controller.py` | `require_auth`, `require_admin`, `__init__`, `_resolve_safe_path`, `get_audit_record`, `download_admin_report` | Clean (6 functions) | Decorators + ownership check + 1-hop path containment |
| `security_helpers.py` | `is_safe_redirect_target`, `resolve_report_in_dir` | Clean (2 functions) | Cross-file redirect allowlist & `is_relative_to()` helpers |
| `web_and_logic_service.py` | `render_greeting_unsafe` | Vulnerable (`CWE-1336`) | SSTI via `render_template_string()` |
| `web_and_logic_service.py` | `parse_invoice_xml_unsafe` | Vulnerable (`CWE-611`) | Unsafe `ET.fromstring()` XML parsing |
| `web_and_logic_service.py` | `redirect_after_login_unsafe` | Vulnerable (`CWE-601`) | Unvalidated `redirect()` |
| `web_and_logic_service.py` | `apply_refund_unsafe` | Vulnerable (`CWE-840`) | Missing positive `refund_amount` check |
| `web_and_logic_service.py` | `hash_password_weak` | Vulnerable (`CWE-327`) | Unsalted `hashlib.md5()` password hashing |
| `web_and_logic_service.py` | `redirect_after_login_safe`, `read_shared_report_safe` | Clean (2 functions) | Protected via cross-file `security_helpers` imports |

---

## Verified Results

- **Unit Tests (`unittest`)**: **22 / 22 passing** (`tests/test_scanner.py`, `tests/test_models.py`, `tests/test_agents.py`, `tests/test_reporter.py`).
- **RAG Ingestion (`rag_ingest.py`)**: All 8 Few-Shot CWE pairs indexed into Qdrant `security_rules` (`points_count=8`, `vector_dim=768`) via `nomic-embed-text`.
- **Live Benchmark (`src.main targets`)**: Executed end-to-end across all **29 functions** (`Scan Status: COMPLETE`, `Failed Analyses: 0`):
  - **True Positives:** `13 / 13` (**Recall: 100.0%**)
  - **False Positives:** `0 / 16` (**Precision: 100.0%**, `Filtered False Positives: 3`)
  - **F1-Score:** **100.0%**

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
