import os

import huggingface_hub as hf_hub
import openvino_genai as ov_genai

MODEL_ID = "OpenVINO/bge-base-en-v1.5-int8-ov"


class Embedder:

    def __init__(self, model_dir, device: str = "CPU"):
        if not os.path.exists(os.path.join(model_dir, "openvino_model.xml")):
            print(f"Downloading {MODEL_ID}...")
            hf_hub.snapshot_download(MODEL_ID, local_dir=model_dir)

        # BGE models use CLS pooling and an instruction on the query only
        config = ov_genai.TextEmbeddingPipeline.Config()
        config.pooling_type = ov_genai.TextEmbeddingPipeline.PoolingType.CLS
        config.normalize = True
        config.query_instruction = (
            "Represent this sentence for searching relevant passages: "
        )
        self.pipe = ov_genai.TextEmbeddingPipeline(str(model_dir), device, config)

    def embed_documents(self, texts: list[str], batch_size: int = 16):
        vectors = []
        for start in range(0, len(texts), batch_size):
            vectors.extend(self.pipe.embed_documents(texts[start:start + batch_size]))
        return vectors

    def embed_query(self, text: str):
        return self.pipe.embed_query(text)