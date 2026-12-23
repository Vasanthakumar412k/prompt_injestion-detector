# Secure RAG with Prompt Injection Detection

A local RAG desktop app that runs on Intel hardware with OpenVINO.
It answers questions from your files and screens them for prompt injection.

## Features

- Desktop chat app with a loading screen and file upload
- Supports PDF, Word, PowerPoint, Excel, text, CSV, JSON and code files
- Agent that can list, summarize and search files, or just chat
- Injection checks on both user messages and uploaded files

## Models

| Task | Model | Device |
|---|---|---|
| Answers | Llama 3.2 3B Instruct (INT4) | GPU |
| Embeddings | BGE base en v1.5 (INT8) | CPU |
| Injection detection | ProtectAI DeBERTa v3, confirmed by Llama | CPU and GPU |

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install openvino-genai huggingface_hub numpy langchain-text-splitters
pip install "optimum-intel[openvino]" transformers
pip install customtkinter pypdf python-docx python-pptx openpyxl
python modular_chunker\App.py
```

The models are downloaded on first run.

## Limitations

- Injection detection can miss attacks or block normal text
- Scanned PDFs and images are not supported
- Added files are not saved after the app is closed
