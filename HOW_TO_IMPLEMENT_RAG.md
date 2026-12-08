# How to Implement & Embed RAG Rules (`Zero-Day Agent`)

This tutorial explains how the local, air-gapped **Retrieval-Augmented Generation (RAG)** pipeline is implemented in `Zero-Day Agent` and how to embed the CWE security rule base (`cwe_rules.txt`) into **Qdrant** using **Ollama** (`nomic-embed-text`) on **Ubuntu (WSL2)** or **Windows**.

---

## 1. Overview & Architecture

Instead of relying solely on abstract CWE descriptions, `Zero-Day Agent` indexes **Few-Shot Vulnerable vs. Secure code pairs** into a local Qdrant vector database (`security_rules` collection, 768-dimensional cosine vectors):

```text
cwe_rules.txt ──▶ CharacterTextSplitter ──▶ OllamaEmbeddings (nomic-embed-text, 768-dim) ──▶ Qdrant (security_rules)
                                                                                                    │
Target .py AST Chunk ──▶ ZeroDayVectorStore.search_rules(top_k=3, score_threshold=0.35) ◀──────────┘
```

### Key Files Included in `rag.zip`
`rag.zip` is self-contained and includes everything needed to stand up Qdrant and index the CWE rule base from an empty directory:
- `cwe_rules.txt`: 8 structured Few-Shot rules (`CWE-208`, `CWE-639`, `CWE-22`, `CWE-362`, `CWE-89`, `CWE-78`, `CWE-918`, `CWE-502`) formatted as:
  `[CWE-ID] Description | VULNERABLE EXAMPLE: ... | SECURE EXAMPLE: ...`
- `rag_ingest.py`: Self-contained ingestion script that resolves `cwe_rules.txt` next to the script first (falling back to `../../data/rag-docs/cwe_rules.txt` inside the repo), resets/creates the `security_rules` collection in Qdrant, embeds each rule block, and runs a verification similarity query (`"os.path.join user filename"`).
- `docker-compose.yml`: Qdrant container definition (`qdrant/qdrant:latest` on ports `6333` and `6334`).
- `requirements.txt`: Python dependencies for RAG ingestion and pipeline execution.
- `HOW_TO_IMPLEMENT_RAG.md`: This step-by-step guide.

---

## 2. Verified Environment & Package Versions

The pipeline and `rag_ingest.py` were verified against the following exact installed versions:

| Component / Package | Verified Version |
| --- | --- |
| `ollama` CLI | `0.40.21` |
| `qdrant-client` | `1.20.0` |
| `langchain` | `1.4.8` |
| `langchain-core` | `1.7.4` |
| `langchain-community` | `0.4.2` |
| `langchain-qdrant` | `1.1.0` |
| `langchain-ollama` | `1.1.0` |
| `langchain-text-splitters` | `1.1.3` |
| `requests` | `2.34.2` |

---

## 3. How It Is Implemented

### Step A — Rule Resolution & Chunking Strategy (`rag_ingest.py`)
1. `rag_ingest.py` checks `Path(__file__).resolve().parent / "cwe_rules.txt"` first (standalone `rag.zip` mode), and falls back to `../../data/rag-docs/cwe_rules.txt` when executed from `src/core/rag_ingest.py` inside the repository.
2. Each rule in `cwe_rules.txt` is kept under 500 characters and separated by a blank line. `rag_ingest.py` uses:
   ```python
   text_splitter = CharacterTextSplitter(chunk_size=500, chunk_overlap=50)
   docs = text_splitter.split_documents([document])
   ```
   This guarantees each CWE rule pair stays intact as a single vector point (8 points total).

### Step B — Embedding, Vector Storage & Verification (`rag_ingest.py`)
1. Connects to Qdrant at `http://localhost:6333`.
2. If `security_rules` exists, clears existing points via `FilterSelector(filter=Filter())` (avoiding filesystem rename locks on mounted volumes); otherwise creates the collection with `VectorParams(size=768, distance=Distance.COSINE)`.
3. Instantiates `OllamaEmbeddings(model="nomic-embed-text", base_url="http://127.0.0.1:11434")` and writes vectors with `QdrantVectorStore.from_documents(...)`.
4. Immediately verifies the collection by printing `points_count` (`8`), `vector_dim` (`768`), and the top similarity match for `"os.path.join user filename"`.

### Step C — Runtime Retrieval (`src/core/vector_store.py` & `src/main.py`)
- **Two-Phase Batching:** `src/main.py` runs Phase 1 (`HunterAgent.retrieve_rules`) across all AST-extracted functions first so `nomic-embed-text` is loaded once, then runs Phase 2 (`qwen2.5-coder:7b`) sequentially.
- **Threshold & Graceful Degradation:** `ZeroDayVectorStore.search_rules(top_k=3, score_threshold=0.35)` retrieves matching rules; if Qdrant is temporarily unreachable during search, `HunterAgent` logs a warning and continues with base model knowledge.

---

## 4. Step-by-Step Setup & Embedding Guide

**Qdrant** (vector database) and **Ollama** (embedding & reasoning LLM runtime) are two separate services:

1. **Qdrant** runs in Docker via `docker compose up -d` (listens on `localhost:6333`).
2. **Ollama** runs natively on the host or WSL2 via `ollama serve` (listens on `127.0.0.1:11434`).

### Option A: Standalone `rag.zip` Quickstart (Any Empty Directory)

1. **Extract `rag.zip`** into a new directory:
   ```bash
   mkdir rag-setup && cd rag-setup
   unzip /path/to/rag.zip
   ```
   *(On Windows PowerShell: `Expand-Archive rag.zip -DestinationPath .\rag-setup; Set-Location .\rag-setup`)*

2. **Start Qdrant (Docker):**
   ```bash
   docker compose up -d
   ```

3. **Start Ollama & Pull the Embedding Model:**
   ```bash
   ollama serve &
   ollama pull nomic-embed-text
   ```
   *(If running the full `Zero-Day Agent` pipeline later, also pull the reasoning model: `ollama pull qwen2.5-coder:7b`.)*

4. **Install Python Dependencies & Run Ingestion:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   python3 rag_ingest.py
   ```
   *(On Windows PowerShell: `.\venv\Scripts\python.exe -m pip install -r requirements.txt` then `.\venv\Scripts\python.exe rag_ingest.py`)*

### Option B: Full Repository Setup (Ubuntu / WSL2)

1. **Start Qdrant (Docker):**
   ```bash
   docker compose up -d
   ```
2. **Start Ollama & Pull Required Models:**
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ollama serve &
   ollama pull nomic-embed-text
   ollama pull qwen2.5-coder:7b
   ```
3. **Create Python Virtual Environment & Install Dependencies:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
4. **Embed & Index `data/rag-docs/cwe_rules.txt` into Qdrant:**
   ```bash
   python3 src/core/rag_ingest.py
   ```

### Option C: Full Repository Setup (Windows PowerShell)

1. **Start Qdrant (Docker):**
   ```powershell
   docker compose up -d
   ```
2. **Start Ollama & Pull Required Models:**
   ```powershell
   ollama serve
   ollama pull nomic-embed-text
   ollama pull qwen2.5-coder:7b
   ```
   *(If the Ollama desktop service is already running in the system tray, you can skip `ollama serve`.)*
3. **Embed & Index `cwe_rules.txt`:**
   ```powershell
   .\venv\Scripts\python.exe src\core\rag_ingest.py
   ```

---

## 5. Example Run & Expected Output

### 1. Running the RAG Ingestion Script
```text
$ python3 rag_ingest.py
[INFO] Using rules file: .../cwe_rules.txt
Connecting to Qdrant vector database...
[INFO] Created collection 'security_rules'.
Loading embedding model and indexing vectors into Qdrant...
[SUCCESS] CWE rules dataset successfully indexed into Qdrant!
[VERIFY] Collection 'security_rules': points_count=8, vector_dim=768
[VERIFY] Top match for 'os.path.join user filename' (score=0.7312): [CWE-22] Path Traversal: Passing untrusted filenames to os.path.join(base_dir, name) or open() allows '../' or absolute path escape...
```

### 2. Verifying Qdrant Collection via HTTP
```bash
curl http://localhost:6333/collections/security_rules
```
Returns `"status":"ok"` with `"points_count": 8` and `"vectors": {"size": 768, "distance": "Cosine"}`.

### 3. Running the Full Security Analysis Pipeline on `targets/`
```powershell
.\venv\Scripts\python.exe -m src.main targets
```
Example output flow:
```text
INFO | zero_day_orchestrator | Phase 1/2: Scanning files and pre-fetching RAG security rules...
INFO | zero_day_orchestrator | Scanning file: admin_controller.py
INFO | zero_day_orchestrator | Scanning file: auth_service.py
...
INFO | zero_day_orchestrator | Phase 2/2: Running LLM security analysis on 29 function(s)...
WARNING | zero_day_orchestrator | CONFIRMED [HIGH] CWE-208 in auth_service.py:11 (Timing Attack on Secret Comparison)
...
INFO | zero_day_orchestrator | Audit reports written to 'reports/audit_report.md' and 'reports/audit_report.json'.
```
Exit code behavior:
- `0`: Scan completed (`COMPLETE`) or partially completed (`PARTIAL`, some functions analyzed).
- `1`: Scan failed (`FAILED` — all functions failed LLM analysis, or target files yielded 0 functions, or Qdrant failed to initialize).

### 4. Running Offline Unit Tests (No Ollama/Qdrant Required)
```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```
