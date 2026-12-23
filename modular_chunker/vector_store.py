import numpy as np


class VectorStore:
    """In-memory store. Vectors are normalized, so dot product = cosine similarity."""

    def __init__(self):
        self.chunks: list[str] = []
        self.vectors = None

    def add(self, chunks: list[str], vectors) -> None:
        if len(chunks) != len(vectors):
            raise ValueError("chunks and vectors must have the same length")
        if not chunks:
            return
        new = np.asarray(vectors, dtype=np.float32)
        self.vectors = new if self.vectors is None else np.vstack([self.vectors, new])
        self.chunks.extend(chunks)

    def search(self, query_vector, top_k: int = 3) -> list[tuple[str, float]]:
        if self.vectors is None:
            return []
        scores = self.vectors @ np.asarray(query_vector, dtype=np.float32)
        best = np.argsort(scores)[::-1][:top_k]
        return [(self.chunks[i], float(scores[i])) for i in best]