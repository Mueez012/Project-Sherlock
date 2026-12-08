"""assemble_cskg: the builder's structure joined with every node's vector."""

from threatmamba.contracts import IOC, TTPHit
from threatmamba.cskg.assemble import TACTIC_ORDER, TTPPart, assemble_cskg


def test_vectors_are_joined_to_their_nodes():
    ttp = TTPPart(
        hits=[TTPHit(technique_id="T1566", score=0.9, sentence_index=0)],
        technique_tactics={"T1566": ["TA0001"]},
        seq_vectors={0: [1.0], 1: [2.0]},
        ttp_vectors={"T1566": [3.0]},
    )
    ioc = IOC(type="domain", value="x.example", sentence_indices=[1], context=["s1"])
    g = assemble_cskg("r", 2, ttp, [ioc], {"IOC:domain:x.example": [4.0]})
    assert g.vectors == {"S0": [1.0], "S1": [2.0], "T1566": [3.0], "IOC:domain:x.example": [4.0]}


def test_no_sentences_means_no_graph():
    assert assemble_cskg("r", 0, TTPPart(hits=[]), []) is None


def test_stub_tactic_order_is_the_attack_v14_matrix():
    assert list(TACTIC_ORDER)[:3] == ["TA0043", "TA0042", "TA0001"] and TACTIC_ORDER["TA0040"] == 14
    assert len(TACTIC_ORDER) == 14
