import logging
import os
from types import TracebackType
from typing import Optional, Type

from langchain_ollama import OllamaEmbeddings
from langchain_qdrant import QdrantVectorStore
from qdrant_client import QdrantClient
from qdrant_client.http.exceptions import UnexpectedResponse

from src.core.models import VectorStoreError

logger = logging.getLogger(__name__)


class ZeroDayVectorStore:
    """Manages air-gapped semantic rule retrieval from local Qdrant."""

    MAX_TOP_K = 10
    MAX_QUERY_LENGTH = 4000

    def __init__(
        self,
        qdrant_url: Optional[str] = None,
        ollama_base_url: Optional[str] = None,
        collection_name: str = "security_rules",
        embedding_model: str = "nomic-embed-text",
        timeout_seconds: float = 10.0,
    ) -> None:
        self._qdrant_url = qdrant_url or os.getenv("QDRANT_URL", "http://localhost:6333")
        self._ollama_base_url = ollama_base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        self._collection_name = collection_name

        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be strictly positive.")

        try:
            self._client = QdrantClient(url=self._qdrant_url, timeout=timeout_seconds)
            if not self._client.collection_exists(self._collection_name):
                raise VectorStoreError(
                    f"Qdrant collection '{self._collection_name}' does not exist. Run rag_ingest.py first."
                )

            # trust_env=False prevents unintended system proxy lookups in air-gapped networks.
            self._embeddings = OllamaEmbeddings(
                model=embedding_model,
                base_url=self._ollama_base_url,
                client_kwargs={"timeout": 60.0, "trust_env": False},
            )
            self._store = QdrantVectorStore(
                client=self._client,
                collection_name=self._collection_name,
                embedding=self._embeddings,
            )
        except VectorStoreError:
            self.close()
            raise
        except Exception as exc:
            self.close()
            logger.error("Failed to initialize ZeroDayVectorStore: %s", exc)
            raise VectorStoreError(f"Vector store initialization failed: {exc}") from exc

    def search_rules(
        self,
        query: str,
        top_k: int = 3,
        score_threshold: float = 0.35,
    ) -> list[str]:
        """Retrieves semantically relevant security rules above a cosine similarity threshold."""
        if not query or not query.strip():
            raise ValueError("Search query cannot be empty.")
        if not (1 <= top_k <= self.MAX_TOP_K):
            raise ValueError(f"top_k must be between 1 and {self.MAX_TOP_K}.")
        if not (0.0 <= score_threshold <= 1.0):
            raise ValueError("score_threshold must be between 0.0 and 1.0.")

        bounded_query = query.strip()[: self.MAX_QUERY_LENGTH]

        try:
            results = self._store.similarity_search_with_score(
                query=bounded_query,
                k=top_k,
                score_threshold=score_threshold,
            )
            return [doc.page_content for doc, _score in results]
        except (UnexpectedResponse, ConnectionError, TimeoutError) as exc:
            logger.error("Qdrant/Ollama infrastructure failure during search: %s", exc)
            raise VectorStoreError(f"Rule retrieval failed: {exc}") from exc
        except Exception as exc:
            logger.error("Unexpected error during vector retrieval: %s", exc)
            raise VectorStoreError(f"Unexpected retrieval failure: {exc}") from exc

    def close(self) -> None:
        """Releases underlying Qdrant HTTP/gRPC client resources."""
        client = getattr(self, "_client", None)
        if client is not None:
            try:
                client.close()
            except Exception as exc:
                logger.warning("Error while closing Qdrant client: %s", exc)

    def __enter__(self) -> "ZeroDayVectorStore":
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        self.close()