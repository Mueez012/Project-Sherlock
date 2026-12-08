"""Track A4: an IOC's passage is the newline-delimited paragraph(s) around its sentences."""
from cta.ioc_passages import MAX_CHARS, blocks, passages

TEXT = ("Intro line one. Intro line two.\n"
        "The loader contacts evil.com. It then downloads stage two.\n"
        "\n"
        "Unrelated paragraph here.\n"
        "Later the C2 evil.com was sinkholed.")


def spans_of(text, sentences):
    out, pos = [], 0
    for s in sentences:
        a = text.index(s, pos)
        out.append((a, a + len(s)))
        pos = a + len(s)
    return out


SENTS = ["Intro line one.", "Intro line two.", "The loader contacts evil.com.", "It then downloads stage two.",
         "Unrelated paragraph here.", "Later the C2 evil.com was sinkholed."]
SPANS = spans_of(TEXT, SENTS)


def test_blocks_skip_empty_lines():
    assert [TEXT[a:b] for a, b in blocks(TEXT)] == [
        "Intro line one. Intro line two.", "The loader contacts evil.com. It then downloads stage two.",
        "Unrelated paragraph here.", "Later the C2 evil.com was sinkholed."]


def test_passage_is_the_whole_paragraph_of_each_sentence_once_in_order():
    assert passages(TEXT, SPANS, [5, 2, 2]) == ["The loader contacts evil.com. It then downloads stage two.",
                                                "Later the C2 evil.com was sinkholed."]


def test_long_paragraph_is_cut_around_the_sentence():
    filler = "word " * 2000
    text = filler + "The C2 is evil.com. " + filler
    a = text.index("The C2")
    p = passages(text, [(a, a + len("The C2 is evil.com."))], [0])
    assert len(p) == 1 and len(p[0]) <= MAX_CHARS and "The C2 is evil.com." in p[0]
