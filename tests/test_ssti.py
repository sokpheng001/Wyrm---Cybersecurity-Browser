#------------------------------------------------------------------------------
# Wyrm — tests/test_ssti.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Server-side template injection: arithmetic differential, engine fingerprint, benign OOB RCE gadget."""
import random
import sys

from wyrm.security import ssti


def test_random_operands_are_distinctive_and_seedable():
    a, b = ssti.random_operands(random.Random(1))
    assert 101 <= a <= 999 and 101 <= b <= 999
    # deterministic with a seed (so a test / replay can reproduce the exact probe)
    assert ssti.random_operands(random.Random(1)) == (a, b)


def test_arithmetic_probes_cover_the_syntax_families():
    probes = ssti.arithmetic_probes(7, 7)
    fams = {p["family"] for p in probes}
    assert {"curly", "dollar", "hash", "erb", "razor"} <= fams
    curly = next(p for p in probes if p["family"] == "curly")
    assert curly["payload"] == "{{7*7}}" and curly["product"] == "49"
    assert "Jinja2" in curly["engines"] and "Twig" in curly["engines"]
    dollar = next(p for p in probes if p["family"] == "dollar")
    assert dollar["payload"] == "${7*7}"


def test_evaluated_distinguishes_eval_from_reflection():
    # product present, literal gone -> evaluated
    r = ssti.evaluated("Hello 49!", "49", "{{7*7}}")
    assert r["evaluated"] is True and r["reflected"] is False
    # literal echoed back verbatim -> reflected only, NOT evaluated
    r = ssti.evaluated("Hello {{7*7}}!", "49", "{{7*7}}")
    assert r["reflected"] is True and r["evaluated"] is False
    # neither -> nothing
    r = ssti.evaluated("Hello world", "49", "{{7*7}}")
    assert r["reflected"] is False and r["evaluated"] is False


def test_evaluated_guards_against_coincidental_product():
    # the literal payload is still present (so it was reflected, not evaluated) even though "49" also appears
    r = ssti.evaluated("pay {{7*7}} ... order 49", "49", "{{7*7}}")
    assert r["reflected"] is True and r["evaluated"] is False


def test_random_operands_product_confirms_eval():
    a, b = ssti.random_operands(random.Random(42))
    probes = ssti.arithmetic_probes(a, b)
    curly = next(p for p in probes if p["family"] == "curly")
    assert curly["product"] == str(a * b)
    assert ssti.evaluated(f"<h1>{a*b}</h1>", curly["product"], curly["payload"])["evaluated"] is True


def test_candidate_engines_union_in_order():
    eng = ssti.candidate_engines(["curly", "dollar"])
    assert eng[0] == "Jinja2" and "Twig" in eng and "Freemarker" in eng
    # de-duplicated
    assert len(eng) == len(set(eng))
    assert ssti.candidate_engines([]) == []


def test_fingerprint_jinja2_vs_twig():
    probe = ssti.narrowing_probe("curly")
    assert probe["payload"] == "{{7*'7'}}"
    assert ssti.identify_engine("curly", "value: 7777777") == "Jinja2"   # Python string repeat
    assert ssti.identify_engine("curly", "value: 49") == "Twig"          # PHP multiply
    # neither -> JS fallthrough
    assert "Nunjucks" in ssti.identify_engine("curly", "value: nothing")


def test_fingerprint_dollar_family():
    assert ssti.identify_engine("dollar", "x 49 y") == "Freemarker"
    assert ssti.identify_engine("dollar", "x 7777777 y") == "Smarty/Mako"
    assert ssti.narrowing_probe("unknownfam") is None
    assert ssti.identify_engine("unknownfam", "x") == "unknown"


def test_oob_command_is_a_benign_fetch():
    c = ssti.oob_command("http://10.0.0.5:8000/tok")
    assert "curl" in c and "http://10.0.0.5:8000/tok" in c
    assert not any(bad in c for bad in ("rm ", "del ", "mkfs", ">", "|| rm", ";"))


def test_rce_payloads_embed_the_oob_command_per_engine():
    url = "http://127.0.0.1:9000/tok42"
    for engine, needle in (("Jinja2", "popen"), ("Twig", "system"), ("Freemarker", "Execute"),
                           ("Nunjucks", "child_process"), ("ERB", "`"), ("Smarty", "system")):
        p = ssti.rce_payloads(engine, url)
        assert p["ready"] is True, engine
        assert "tok42" in p["payload"] and needle in p["payload"], engine
        assert "tok42" in p["cmd"]


def test_rce_payloads_unknown_engine_is_not_ready():
    p = ssti.rce_payloads("SomeProprietaryEngine", "http://x/y")
    assert p["ready"] is False and "payload" not in p and p["cmd"]


def test_verdicts():
    assert ssti.verdict_eval(True)["confirmed"] is True
    assert ssti.verdict_eval(False)["confirmed"] is False
    assert ssti.verdict_rce(True)["confirmed"] is True
    assert ssti.verdict_rce(False)["confirmed"] is False
    # an un-confirmed RCE still affirms SSTI in its wording
    assert "SSTI" in ssti.verdict_rce(False)["detail"]


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn(); print(f"PASS {fn.__name__}")
        except Exception:
            failed += 1; print(f"FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
