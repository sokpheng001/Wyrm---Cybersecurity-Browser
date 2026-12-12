"""Modern-web attack engine — pure logic for HTTP smuggling (desync) and race conditions. No sockets."""
from wyrm.security import desync
from wyrm.security.desync import SmuggleProbe


# --------------------------------------------------------------------------- smuggling payloads
def test_normal_payload_is_well_formed():
    p = desync.normal_payload("example.com", "/")
    assert p.startswith(b"GET / HTTP/1.1\r\n")
    assert b"Host: example.com\r\n" in p
    assert p.endswith(b"\r\n\r\n")
    assert b"Transfer-Encoding" not in p       # baseline must not carry the smuggling header


def test_clte_payload_has_both_length_headers():
    p = desync.clte_payload("example.com", "/x")
    assert p.startswith(b"POST /x HTTP/1.1\r\n")
    assert b"Host: example.com\r\n" in p
    assert b"Content-Length: " in p
    assert b"Transfer-Encoding: chunked\r\n" in p
    # the declared Content-Length matches the actual body length after the header terminator
    head, _, body = p.partition(b"\r\n\r\n")
    cl = int([ln.split(b":")[1].strip() for ln in head.split(b"\r\n")
              if ln.lower().startswith(b"content-length")][0])
    assert cl == len(body)


def test_telc_payload_has_both_length_headers():
    p = desync.telc_payload("host.test", "/")
    assert b"Content-Length: 6\r\n" in p
    assert b"Transfer-Encoding: chunked\r\n" in p
    assert b"Host: host.test\r\n" in p


# --------------------------------------------------------------------------- verdict (pure)
def _fast(label):   # a quick response
    return SmuggleProbe(label, elapsed=0.3, timed_out=False, status=200)


def test_verdict_suspected_when_probe_times_out_and_baseline_fast():
    base = _fast("baseline")
    test = SmuggleProbe("smuggling", elapsed=8.0, timed_out=True, status=None)
    v = desync.verdict(base, test)
    assert v["vulnerable"] is True
    assert v["confidence"] == "suspected"
    assert "confirm manually" in v["reason"].lower()


def test_verdict_suspected_when_probe_slow_over_threshold():
    base = _fast("baseline")
    test = SmuggleProbe("smuggling", elapsed=6.0, timed_out=False)
    v = desync.verdict(base, test, threshold=5.0)
    assert v["vulnerable"] is True and v["confidence"] == "suspected"


def test_verdict_unlikely_when_both_fast():
    v = desync.verdict(_fast("baseline"), _fast("smuggling"))
    assert v["vulnerable"] is False and v["confidence"] == "unlikely"


def test_verdict_inconclusive_when_baseline_itself_slow():
    base = SmuggleProbe("baseline", elapsed=7.0, timed_out=False)
    test = SmuggleProbe("smuggling", elapsed=8.0, timed_out=True)
    v = desync.verdict(base, test)
    assert v["vulnerable"] is False
    assert "baseline" in v["reason"].lower()


# --------------------------------------------------------------------------- race condition (pure)
def test_race_requests_withholds_last_byte_and_reconstructs():
    raw = b"POST /redeem HTTP/1.1\r\nHost: x\r\n\r\ncode=ABC"
    staged = desync.race_requests(raw, 20)
    assert len(staged) == 20
    for head, tail in staged:
        assert len(tail) == 1
        assert head + tail == raw
        assert head == raw[:-1]


def test_last_bytes_companion():
    raw = b"GET /x HTTP/1.1\r\n\r\n"
    tails = desync.last_bytes(raw, 5)
    assert tails == [raw[-1:]] * 5


def test_race_requests_rejects_bad_input():
    import pytest
    with pytest.raises(ValueError):
        desync.race_requests(b"x", 0)
    with pytest.raises(ValueError):
        desync.race_requests(b"", 3)


def test_analyze_race_flags_multiple_successes():
    r = desync.analyze_race([200, 200, 403, 200])
    assert r["raced"] is True and r["successes"] == 3


def test_analyze_race_clean_when_exactly_one_success():
    r = desync.analyze_race([200, 403, 409, 429])
    assert r["raced"] is False and r["successes"] == 1


def test_analyze_race_custom_success_codes():
    r = desync.analyze_race([302, 302, 200], success=(302,))
    assert r["raced"] is True and r["successes"] == 2
