# chunkers/base_chunker.py

from abc import ABC, abstractmethod


class BaseChunker(ABC):

    @abstractmethod
    def chunk(self, text: str) -> list[str]:
        pass