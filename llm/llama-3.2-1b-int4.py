import os
import huggingface_hub as hf_hub
import openvino_genai as ov_genai

MODEL_ID = "srang992/Llama-3.2-3B-Instruct-ov-INT4"
MODEL_DIR = "./llama-3.2-3b-int4-ov"

# Download once if not already present
if not os.path.exists(MODEL_DIR):
    print(f"Downloading {MODEL_ID}...")
    hf_hub.snapshot_download(MODEL_ID, local_dir=MODEL_DIR)

print("Loading 3B model onto Intel Iris Xe GPU...")
pipe = ov_genai.LLMPipeline(MODEL_DIR, "GPU", prompt_lookup=True)
tokenizer = pipe.get_tokenizer()

# Swap this with your retriever output later
rag_context = "OpenVINO runs models directly on Intel Iris Xe without Ollama."

config = ov_genai.GenerationConfig()
config.max_new_tokens = 256
config.do_sample = False
config.apply_chat_template = False
config.num_assistant_tokens = 5
config.max_ngram_size = 3


def streamer(subword: str):
    print(subword, end="", flush=True)
    return ov_genai.StreamingStatus.RUNNING


print("\nReady! Type your question (or 'exit' to quit, 'context' to swap chunks).\n")

while True:
    user_input = input("You: ").strip()

    if not user_input:
        continue
    if user_input.lower() in ("exit", "quit"):
        break
    if user_input.lower() == "context":
        print("Paste your RAG context below. Press Enter twice when done:")
        lines = []
        while True:
            line = input()
            if line == "":
                break
            lines.append(line)
        rag_context = "\n".join(lines).strip()
        print("[Context updated]\n")
        continue

    if not rag_context:
        print("AI: I don't have enough information.\n")
        continue

    messages = [
        {
            "role": "system",
            "content": (
                "Answer the question using ONLY the provided context. "
                "Be brief and exact. If the answer is not in the context, "
                "say 'I don't have enough information.'"
            ),
        },
        {
            "role": "user",
            "content": f"Context:\n{rag_context}\n\nQuestion: {user_input}",
        },
    ]

    prompt = tokenizer.apply_chat_template(messages, add_generation_prompt=True)

    print("AI: ", end="", flush=True)
    pipe.generate(prompt, config, streamer)
    print("\n")