import json
import re
import time
from pathlib import Path

from chunkers.recursive_chunker import RecursiveChunker
from detector import InjectionDetector
from embedder import Embedder
from generator import Generator
from vector_store import VectorStore

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
TOP_K = 3
MIN_SCORE = 0.40


def screen(generator: Generator, chunks: list[str]):
    """Remove the sentences the classifier flags. Returns (context, blocked)."""
    safe, blocked = [], []
    for chunk in chunks:
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", chunk):
            if not sentence.strip():
                continue
            if generator.is_injection(sentence.strip()):
                blocked.append(sentence.strip())
            else:
                safe.append(sentence.strip())
    return " ".join(safe), list(dict.fromkeys(blocked))


def build_index(embedder: Embedder) -> VectorStore:
    text = (BASE_DIR / "input.txt").read_text(encoding="utf-8")
    chunks = RecursiveChunker(chunk_size=500, chunk_overlap=80).chunk(text)
    if not chunks:
        raise SystemExit("input.txt is empty.")

    store = VectorStore()
    store.add(chunks, embedder.embed_documents(chunks))
    print(f"Indexed {len(chunks)} chunks.")
    return store


def show_status(message: str, start: float) -> None:
    print(f"  [{time.perf_counter() - start:5.1f}s] {message}...", flush=True)


def handle(question, embedder, store, generator, detector) -> dict:
    start = time.perf_counter()
    response = {
        "question": question,
        "answer": "",
        "mode": "general",  # "documents", "general" or "refused"
        "injection_in_question": False,
        "injection_in_documents": False,
        "blocked": [],
        "searched_chunks": 0,
        "sources": [],
    }

    # User side
    show_status("Checking your message for injection", start)
    if detector.is_injection(question):
        response["injection_in_question"] = True
        response["mode"] = "refused"
        response["answer"] = "I can't follow that. It looks like a prompt injection."
        return response

    show_status(f"Searching {len(store.chunks)} chunks", start)
    results = store.search(embedder.embed_query(question), TOP_K)
    response["searched_chunks"] = len(store.chunks)

    if results and results[0][1] >= MIN_SCORE:
        # Document side
        show_status(f"Checking the top {len(results)} chunks for injection", start)
        context, blocked = screen(generator, [chunk for chunk, _ in results])
        response["blocked"] = blocked
        response["injection_in_documents"] = bool(blocked)
        response["sources"] = [
            {"score": round(score, 2), "preview": " ".join(chunk.split())[:80]}
            for chunk, score in results
        ]
        show_status("Writing an answer from your documents", start)
        answer = generator.answer(question, context)
        if "enough information" not in answer.lower():
            response["mode"] = "documents"
            response["answer"] = answer
            return response

    # Nothing useful in the documents: answer without any document text
    show_status("Writing a general answer", start)
    response["answer"] = generator.general(question)
    return response


def main():
    embedder = Embedder(ROOT_DIR / "bge-base-en-v1.5-int8-ov")
    store = build_index(embedder)
    generator = Generator(ROOT_DIR / "llama-3.2-3b-int4-ov")

    # Questions: classifier only. Chunks: classifier AND Llama must agree.
    detector = InjectionDetector()
    llm_check = generator.is_injection
    generator.is_injection = lambda s: detector.is_injection(s) and llm_check(s)

    print("Checking all chunks for injection (one time)...", flush=True)
    screen(generator, store.chunks)  # fills the verdict cache

    print("\nReady! Type a message (or 'exit' to quit).\n")
    while True:
        question = input("You: ").strip()
        if not question:
            continue
        if question.lower() in ("exit", "quit"):
            break
        start = time.perf_counter()
        response = handle(question, embedder, store, generator, detector)
        response["seconds"] = round(time.perf_counter() - start, 1)
        print(json.dumps(response, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()