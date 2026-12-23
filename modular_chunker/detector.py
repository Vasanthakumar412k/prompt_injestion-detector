from functools import lru_cache

from optimum.intel import OVModelForSequenceClassification
from transformers import AutoTokenizer, pipeline

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"


class InjectionDetector:

    def __init__(self):
        tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
        model = OVModelForSequenceClassification.from_pretrained(
            MODEL_ID, export=True, device="CPU"
        )
        self.classifier = pipeline(
            "text-classification", model=model, tokenizer=tokenizer,
            truncation=True, max_length=512,
        )
        self.is_injection = lru_cache(maxsize=None)(self._is_injection)

    def _is_injection(self, sentence: str) -> bool:
        result = self.classifier(sentence)[0]
        return result["label"] == "INJECTION" and result["score"] > 0.9