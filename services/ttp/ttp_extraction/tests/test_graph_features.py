"""Eq. 6 timeline vectors and TTP node vectors (no model needed)."""
import numpy as np
import torch

from ttp_extraction.inference.graph_features import IOCEncoder, eq6, node_vectors


def test_eq6_is_the_probability_weighted_sum_over_all_labels():
    rng = np.random.default_rng(0)
    Y = rng.random((3, 5)).astype(np.float32)
    T = rng.normal(size=(3, 5, 4)).astype(np.float32)
    S = eq6(Y, T)
    assert S.shape == (3, 4)
    for i in range(3):
        expected = sum(Y[i, label] * T[i, label] for label in range(5))   # every label, no threshold
        np.testing.assert_allclose(S[i], expected, rtol=1e-5)


def test_eq6_a_label_with_zero_probability_adds_nothing():
    Y = np.array([[1.0, 0.0]])
    T = np.array([[[1.0, 2.0], [100.0, 100.0]]])
    np.testing.assert_allclose(eq6(Y, T), [[1.0, 2.0]])


def test_ttp_node_vector_is_the_mean_over_sentences_where_it_was_accepted():
    T = np.zeros((3, 2, 2))
    T[0, 0], T[1, 0], T[2, 0] = [1, 1], [3, 3], [100, 100]
    accepted = np.array([[True, False], [True, False], [False, False]])   # label 0 in sentences 0 and 1 only
    vectors = node_vectors(T, accepted)
    assert set(vectors) == {0}                                            # label 1 never accepted: no node
    np.testing.assert_allclose(vectors[0], [2, 2])


class _Batch(dict):
    def to(self, device):
        return self


def test_ioc_vector_averages_real_tokens_of_each_passage_then_the_passages():
    """C = AvgPool(SecureBERT(context)): padding never counts, every passage weighs the same."""
    hidden = torch.tensor([[[1.0, 1.0], [3.0, 3.0], [99.0, 99.0]],     # passage 0: 2 real tokens -> (2, 2)
                           [[10.0, 0.0], [99.0, 99.0], [99.0, 99.0]]])  # passage 1: 1 real token  -> (10, 0)
    mask = torch.tensor([[1, 1, 0], [1, 0, 0]])
    encoder = IOCEncoder.__new__(IOCEncoder)
    encoder.device, encoder.max_length = torch.device("cpu"), 512
    encoder.tokenizer = lambda passages, **kw: _Batch(input_ids=torch.zeros_like(mask), attention_mask=mask)
    encoder.model = lambda **kw: type("Out", (), {"last_hidden_state": hidden})()
    np.testing.assert_allclose(encoder.encode(["a b", "c"]), [6.0, 1.0])
