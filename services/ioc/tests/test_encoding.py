"""The SecureBERT step after the IOC graph: passage choice, pooling and the /v1/encode door (fake model)."""

import pytest

from ioc_hunter import encoding


def test_passages_are_the_context_or_the_value_when_there_is_none():
    assert encoding.passages_of(["  the loader beaconed  ", "", "   "], "x.example") == ["the loader beaconed"]
    assert encoding.passages_of([], "185.12.45.201") == ["185.12.45.201"]
    long = ["a" * 10_000] * 100
    out = encoding.passages_of(long, "v")
    assert len(out) == encoding.MAX_PASSAGES and all(len(p) == encoding.MAX_PASSAGE_CHARS for p in out)


torch = pytest.importorskip("torch")


class _Tok:
    """Passage i has i + 1 real tokens, padded to the longest."""

    def __call__(self, passages, **kw):
        n = max(len(p.split()) for p in passages)
        mask = torch.tensor([[1] * len(p.split()) + [0] * (n - len(p.split())) for p in passages])
        return {"input_ids": torch.zeros_like(mask), "attention_mask": mask}


class _Model:
    config = type("C", (), {"hidden_size": 2})()

    def __call__(self, input_ids, attention_mask):
        # every real token of passage p is the vector (p_tokens, 1); padding is 999 and must be ignored
        lengths = attention_mask.sum(1)
        hidden = torch.full((*attention_mask.shape, 2), 999.0)
        for row, k in enumerate(lengths.tolist()):
            hidden[row, :k] = torch.tensor([float(k), 1.0])
        return type("Out", (), {"last_hidden_state": hidden})()


def fake_encoder():
    enc = encoding.IOCEncoder(model_dir="unused", device="cpu", batch_size=1)   # batch 1: pooling across batches
    enc._model, enc._tokenizer, enc._torch = _Model(), _Tok(), torch
    return enc


def test_mean_over_real_tokens_then_over_passages():
    # passage "a" -> (1, 1); passage "a b c" -> (3, 1); mean of the two passages -> (2, 1)
    assert fake_encoder().encode(["a", "a b c"]) == pytest.approx([2.0, 1.0])


def test_missing_model_folder_is_reported_not_downloaded(tmp_path):
    with pytest.raises(encoding.EncoderUnavailable):
        encoding.IOCEncoder(model_dir=str(tmp_path / "nope")).encode(["x"])


pytest.importorskip("fastapi")


def test_encode_door_returns_one_vector_per_ioc(monkeypatch):
    from fastapi.testclient import TestClient

    from ioc_hunter import http_api

    monkeypatch.setattr(encoding, "_encoder", fake_encoder())
    body = TestClient(http_api.app).post("/v1/encode", json={"iocs": [
        {"id": "IOC:domain:x.example", "type": "domain", "value": "x.example", "context": ["a", "a b c"]},
        {"id": "IOC:ipv4:1.2.3.4", "type": "ipv4", "value": "1.2.3.4", "context": []},
    ]}).json()
    assert body["dim"] == 2
    assert body["vectors"]["IOC:domain:x.example"] == pytest.approx([2.0, 1.0])
    assert body["vectors"]["IOC:ipv4:1.2.3.4"] == pytest.approx([1.0, 1.0])   # its value "1.2.3.4" is one token


def test_encode_door_says_503_when_the_model_is_missing(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from ioc_hunter import http_api

    monkeypatch.setattr(encoding, "_encoder", encoding.IOCEncoder(model_dir=str(tmp_path / "nope")))
    r = TestClient(http_api.app).post("/v1/encode", json={"iocs": [{"id": "a", "type": "domain", "value": "a.b"}]})
    assert r.status_code == 503
