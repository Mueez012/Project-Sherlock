"""The SecureBERT step that ends the IOC part (ThreatMAMBA Fig. 1: IOCs Graph -> SecureBERT -> Event Graphs).

Paper III-A1: C = AvgPool(SecureBERT(IOC.Context)). Every IOC of the IOC graph gets one vector: an IOC found in the
report uses the passages it appeared in; an IOC found by hunting uses the web content it was retrieved from. The
UNCHANGED pretrained SecureBERT is used (project decision; the fine-tuned TTP encoder is the fallback to try only if
attribution results are lower).

Each context passage is encoded on its own, its token vectors are averaged over the real tokens (padding excluded),
then the passages are averaged: 768 numbers per IOC. An IOC with no context is encoded from its own value.

The model is loaded from a local folder only (IOC_ENCODER_MODEL, default /models/securebert-base), never downloaded,
and only on the first request. torch and transformers come with the `encoder` extra.
"""
from __future__ import annotations

import os
import threading

DEFAULT_MODEL = "/models/securebert-base"
MAX_TOKENS = 512
MAX_PASSAGES = 64          # passages per IOC: a hunted IOC's web page is split into at most this many
MAX_PASSAGE_CHARS = 4_000  # characters per passage before tokenisation (SecureBERT reads 512 tokens anyway)


class EncoderUnavailable(RuntimeError):
    pass


def passages_of(context: list[str], value: str) -> list[str]:
    """The texts that are encoded for one IOC: its non-empty context passages, or its value when it has none."""
    texts = [c.strip()[:MAX_PASSAGE_CHARS] for c in context if c and c.strip()][:MAX_PASSAGES]
    return texts or [value]


class IOCEncoder:
    def __init__(self, model_dir: str | None = None, device: str | None = None, batch_size: int = 16):
        self.model_dir = model_dir or os.environ.get("IOC_ENCODER_MODEL", DEFAULT_MODEL)
        self.device_name = device or os.environ.get("IOC_ENCODER_DEVICE", "cpu")
        self.batch_size = batch_size
        self._model = None
        self._tokenizer = None
        self._lock = threading.Lock()

    def _load(self):
        if self._model is not None:
            return
        if not os.path.isdir(self.model_dir):
            raise EncoderUnavailable(f"SecureBERT folder not found: {self.model_dir}")
        try:
            import torch
            from transformers import AutoModel, AutoTokenizer
        except ImportError as exc:  # the encoder extra is not installed
            raise EncoderUnavailable(f"torch/transformers missing: {exc}") from exc
        self._torch = torch
        self._tokenizer = AutoTokenizer.from_pretrained(self.model_dir, local_files_only=True)
        self._model = AutoModel.from_pretrained(self.model_dir, local_files_only=True).to(self.device_name).eval()

    @property
    def dim(self) -> int:
        self._load()
        return int(self._model.config.hidden_size)

    def encode(self, passages: list[str]) -> list[float]:
        """AvgPool over real tokens of each passage, then the mean over passages."""
        with self._lock:
            self._load()
            torch = self._torch
            pooled = []
            with torch.inference_mode():
                for start in range(0, len(passages), self.batch_size):
                    batch = self._tokenizer(passages[start : start + self.batch_size], padding=True,
                                            truncation=True, max_length=MAX_TOKENS, return_tensors="pt")
                    batch = {k: v.to(self.device_name) for k, v in batch.items()}
                    hidden = self._model(**batch).last_hidden_state
                    mask = batch["attention_mask"].unsqueeze(-1).to(hidden.dtype)
                    pooled.append((hidden * mask).sum(1) / mask.sum(1))
            return torch.cat(pooled).mean(0).float().cpu().tolist()


_encoder: IOCEncoder | None = None


def default_encoder() -> IOCEncoder:
    global _encoder
    if _encoder is None:
        _encoder = IOCEncoder()
    return _encoder
