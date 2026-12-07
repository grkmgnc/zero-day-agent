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
- `cwe_rules.txt`: 8 structured Few-Shot rules (`CWE-208`, `CWE-639`, `CWE-22`, `CWE-362`, `CWE-89`, `CWE-78`, `CWE-918`, `CWE-502`) formatted as:
  `[CWE-ID] Description | VULNERABLE EXAMPLE: ... | SECURE EXAMPLE: ...`
- `rag_ingest.py`: Ingestion script that resets/creates the `security_rules` collection in Qdrant and embeds each rule block.
- `HOW_TO_IMPLEMENT_RAG.md`: This step-by-step guide.

---

## 2. How It Is Implemented

### Step A — Chunking Strategy (`rag_ingest.py`)
Each rule in `cwe_rules.txt` is kept under 500 characters and separated by a blank line. `rag_ingest.py` uses:
```python
text_splitter = CharacterTextSplitter(chunk_size=500, chunk_overlap=50)
docs = text_splitter.split_documents([document])
```
This guarantees each CWE rule pair stays intact as a single vector point.

### Step B — Embedding & Vector Storage (`rag_ingest.py`)
1. Connects to Qdrant at `http://localhost:6333`.
2. If `security_rules` exists, clears existing points via `FilterSelector(filter=Filter())` (avoiding filesystem rename locks on mounted volumes); otherwise creates the collection with `VectorParams(size=768, distance=Distance.COSINE)`.
3. Instantiates `OllamaEmbeddings(model="nomic-embed-text", base_url="http://127.0.0.1:11434")` and writes vectors with `QdrantVectorStore.from_documents(...)`.

### Step C — Runtime Retrieval (`src/core/vector_store.py` & `src/main.py`)
- **Two-Phase Batching:** `src/main.py` runs Phase 1 (`HunterAgent.retrieve_rules`) across all AST-extracted functions first so `nomic-embed-text` is loaded once, then runs Phase 2 (`qwen2.5-coder:7b`) sequentially.
- **Threshold & Graceful Degradation:** `ZeroDayVectorStore.search_rules(top_k=3, score_threshold=0.35)` retrieves matching rules; if Qdrant is temporarily unreachable during search, `HunterAgent` logs a warning and continues with base model knowledge.

---

## 3. Step-by-Step Setup & Embedding Guide

### Option A: Ubuntu / WSL2

1. **Install & Start Ollama (Ubuntu / WSL2):**
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ollama serve &
   ```
2. **Pull Required Models:**
   ```bash
   ollama pull nomic-embed-text
   ollama pull qwen2.5-coder:7b
   ```
3. **Start Qdrant Vector Database (Docker):**
   ```bash
   docker compose up -d
   ```
   *(Or run Qdrant directly without compose: `docker run -d -p 6333:6333 -p 6334:6334 -v qdrant_storage:/qdrant/storage qdrant/qdrant:latest`)*
4. **Create Python Virtual Environment & Install Dependencies:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
5. **Embed & Index `cwe_rules.txt` into Qdrant:**
   ```bash
   python3 src/core/rag_ingest.py
   ```
   *(If running `rag_ingest.py` standalone from `rag.zip`, ensure `cwe_rules.txt` is placed at `data/rag-docs/cwe_rules.txt` or adjust `doc_path` in `rag_ingest.py`.)*

### Option B: Windows PowerShell

1. **Start Qdrant & Pull Models:**
   ```powershell
   docker compose up -d
   ollama pull nomic-embed-text
   ollama pull qwen2.5-coder:7b
   ```
2. **Embed & Index `cwe_rules.txt`:**
   ```powershell
   .\venv\Scripts\python.exe src\core\rag_ingest.py
   ```

---

## 4. Example Run & Expected Output

### 1. Running the RAG Ingestion Script
```bash
$ python3 src/core/rag_ingest.py
Connecting to Qdrant vector database...
[INFO] Created collection 'security_rules'.
Loading embedding model and indexing vectors into Qdrant...
[SUCCESS] CWE rules dataset successfully indexed into Qdrant!
```

### 2. Verifying Qdrant Collection via HTTP
```bash
$ curl http://localhost:6333/collections/security_rules
```
Returns `"status":"ok"` with `"points_count": 8` and `"vectors": {"size": 768, "distance": "Cosine"}`.

### 3. Running the Full Security Analysis Pipeline
```bash
$ python3 -m src.main targets
```
Example output flow:
```text
INFO | zero_day_orchestrator | Phase 1/2: Scanning files and pre-fetching RAG security rules...
INFO | zero_day_orchestrator | Scanning file: auth_service.py
...
INFO | zero_day_orchestrator | Phase 2/2: Running LLM security analysis on 29 function(s)...
WARNING | zero_day_orchestrator | CONFIRMED [HIGH] CWE-208 in auth_service.py:11 (Timing Attack on Secret Comparison)
...
INFO | zero_day_orchestrator | Audit reports written to 'reports/audit_report.md' and 'reports/audit_report.json'.
```

### 4. Running Offline Unit Tests (No Ollama/Qdrant Required)
```bash
$ python3 -m unittest discover -s tests -v
----------------------------------------------------------------------
Ran 17 tests in 0.44s

OK
```
