import os
import sys

from langchain_core.documents import Document
from langchain_ollama import OllamaEmbeddings
from langchain_qdrant import QdrantVectorStore
from langchain_text_splitters import CharacterTextSplitter
from qdrant_client import QdrantClient
from qdrant_client.http.exceptions import UnexpectedResponse
from qdrant_client.http.models import Distance, Filter, FilterSelector, VectorParams


def main() -> None:
    # 1. Validate training rules file path
    doc_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "data", "rag-docs", "cwe_rules.txt")
    )

    if not os.path.exists(doc_path):
        print(f"[ERROR] Rules file not found. Expected path: {doc_path}")
        sys.exit(1)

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
        with open(doc_path, "r", encoding="utf-8") as handle:
            raw_text = handle.read()

        document = Document(page_content=raw_text, metadata={"source": doc_path})
        text_splitter = CharacterTextSplitter(chunk_size=500, chunk_overlap=50)
        docs = text_splitter.split_documents([document])

        # 4. Generate embeddings via Ollama and upsert into Qdrant
        print("Loading embedding model and indexing vectors into Qdrant...")
        embeddings = OllamaEmbeddings(
            model="nomic-embed-text",
            base_url="http://127.0.0.1:11434",
        )

        QdrantVectorStore.from_documents(
            docs,
            embeddings,
            url="http://localhost:6333",
            collection_name=collection_name,
        )
        print("[SUCCESS] CWE rules dataset successfully indexed into Qdrant!")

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
