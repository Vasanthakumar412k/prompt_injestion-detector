from pathlib import Path
from chunkers.recursive_chunker import RecursiveChunker

BASE_DIR = Path(__file__).resolve().parent


def main():

    file_path = BASE_DIR / "input.txt"

    with open(file_path, "r", encoding="utf-8") as file:
        text = file.read()

    chunker = RecursiveChunker(
        chunk_size=100,
        chunk_overlap=20
    )

    chunks = chunker.chunk(text)

    for i, chunk in enumerate(chunks, start=1):
        print(f"\n--- Chunk {i} ---")
        print(f"Length: {len(chunk)}")
        print(chunk)

    print(f"\nTotal chunks: {len(chunks)}")


if __name__ == "__main__":
    main()