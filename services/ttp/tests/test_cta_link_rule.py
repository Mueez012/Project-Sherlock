"""Track A5: the stricter IOC-technique link rule is an option; the paper's rule stays the default."""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cta import ONTO, col, record  # noqa: E402

from cta.graph import IOC_LINK, set_ioc_link_rule, structure  # noqa: E402
from cta.link_rule import a5_keeps, nearest_links  # noqa: E402


def links(rec):
    present, edges = structure(rec, ONTO)
    names = [f"S{i}" for i in range(rec.n)] + [ONTO.labels[c] for c in present] + sorted(rec.ioc_key)
    return sorted((names[a], names[b]) for a, b, r in edges if r == "ioc_ttp")


def test_default_is_the_paper_rule():
    assert IOC_LINK["rule"] == "paper"
    # ipv4 sits in sentence 3: T1071 (d0), T1027 (d1), T1059 (d1)
    assert ("IOC:ipv4:192.0.2.10", "T1071") in links(record())


def test_a5_drops_far_links_and_no_link_iocs_then_restores():
    rec = record()
    paper = links(rec)
    try:
        set_ioc_link_rule("a5", window=0, no_link=["IOC:domain:evil.example"])
        a5 = links(rec)
    finally:
        set_ioc_link_rule("paper")
    assert a5 == [("IOC:ipv4:192.0.2.10", "T1071")]
    assert set(a5) < set(paper) and links(rec) == paper


def test_nearest_links_matches_graph_and_a5_keeps():
    rec = record()
    got = nearest_links(rec.hit_i, rec.hit_l, rec.hit_p, rec.ioc_rows[0], ONTO.n_tactics, ONTO.labels)
    assert {ONTO.labels[c] for c, _, _ in got} == {t for i, t in links(rec) if i == "IOC:ipv4:192.0.2.10"}
    assert got[0][0] == col("T1071") and got[0][1] == 0
    assert a5_keeps("IOC:x:y", 2, set()) and not a5_keeps("IOC:x:y", 3, set()) and not a5_keeps("IOC:x:y", 0, {"IOC:x:y"})
