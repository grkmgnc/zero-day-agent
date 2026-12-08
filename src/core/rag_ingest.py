from pathlib import Path
import sys

from langchain_core.documents import Document
from langchain_ollama import OllamaEmbeddings
from langchain_qdrant import QdrantVectorStore
from langchain_text_splitters import CharacterTextSplitter
from qdrant_client import QdrantClient
from qdrant_client.http.exceptions import UnexpectedResponse
from qdrant_client.http.models import Distance, Filter, FilterSelector, VectorParams


def main() -> None:
    # 1. Validate training rules file path (check next to script first for standalone rag.zip, then repo path)
    script_dir = Path(__file__).resolve().parent
    local_doc_path = script_dir / "cwe_rules.txt"
    repo_doc_path = script_dir.parent.parent / "data" / "rag-docs" / "cwe_rules.txt"
    doc_path = local_doc_path if local_doc_path.exists() else repo_doc_path

    if not doc_path.exists():
        print(
            "[ERROR] Rules file not found. Checked:\n"
            f"  - {local_doc_path}\n"
            f"  - {repo_doc_path}"
        )
        sys.exit(1)

    print(f"[INFO] Using rules file: {doc_path}")

    try:
        # 2. Connect to Qdrant and clear/create collection without filesystem rename
        print("Connecting to Qdrant vector database...")
        client = QdrantClient(url="http://localhost:6333", timeout=5.0)
        collection_name = "security_rules"

        if client.collection_exists(collection_name):
            print(f"[INFO] Clearing existing points in '{collection_name}'...")
            client.delete(
                collection_name=collection_name,
                points_selector=FilterSelector(filter=Filter()),
            )
        else:
            client.create_collection(
                collection_name=collection_name,
                vectors_config=VectorParams(size=768, distance=Distance.COSINE),
            )
            print(f"[INFO] Created collection '{collection_name}'.")

    except Exception as exc:
        print(f"[ERROR] Qdrant connection failed. Ensure the Docker container is running.\nDetails: {exc}")
        sys.exit(1)

    try:
        # 3. Read and split CWE rules document
        raw_text = doc_path.read_text(encoding="utf-8")

        document = Document(page_content=raw_text, metadata={"source": str(doc_path)})
        text_splitter = CharacterTextSplitter(chunk_size=500, chunk_overlap=50)
        docs = text_splitter.split_documents([document])

        # 4. Generate embeddings via Ollama and upsert into Qdrant
        print("Loading embedding model and indexing vectors into Qdrant...")
        embeddings = OllamaEmbeddings(
            model="nomic-embed-text",
            base_url="http://127.0.0.1:11434",
        )

        vector_store = QdrantVectorStore.from_documents(
            docs,
            embeddings,
            url="http://localhost:6333",
            collection_name=collection_name,
        )
        print("[SUCCESS] CWE rules dataset successfully indexed into Qdrant!")

        # 5. Verify collection count, vector dimensions, and sample similarity search
        collection_info = client.get_collection(collection_name)
        vectors_cfg = collection_info.config.params.vectors
        vector_dim = getattr(vectors_cfg, "size", "unknown")
        print(
            f"[VERIFY] Collection '{collection_name}': "
            f"points_count={collection_info.points_count}, vector_dim={vector_dim}"
        )

        sample_query = "os.path.join user filename"
        results = vector_store.similarity_search_with_score(sample_query, k=1)
        if results:
            top_doc, top_score = results[0]
            preview = top_doc.page_content.replace("\n", " ")[:140]
            print(f"[VERIFY] Top match for '{sample_query}' (score={top_score:.4f}): {preview}...")
        else:
            print(f"[VERIFY] No results returned for sample query '{sample_query}'.")

    except UnexpectedResponse as exc:
        print(f"[ERROR] Qdrant rejected write operation.\nDetails: {exc}")
        sys.exit(1)
    except ConnectionError as exc:
        print(f"[ERROR] Unable to reach Ollama service. Check service status.\nDetails: {exc}")
        sys.exit(1)
    except Exception as exc:
        print(f"[ERROR] Unexpected error during ingestion:\n{exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
