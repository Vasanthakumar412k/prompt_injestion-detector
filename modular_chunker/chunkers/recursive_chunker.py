from langchain_text_splitters import RecursiveCharacterTextSplitter
from .base_chunker import BaseChunker


class RecursiveChunker(BaseChunker):

    def __init__(self, chunk_size=100, chunk_overlap=20):

        self.splitter = RecursiveCharacterTextSplitter(
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            separators=["\n\n", "\n", " ", ""],
            length_function=len
        )

    def chunk(self, text: str) -> list[str]:
        return self.splitter.split_text(text)