#------------------------------------------------------------------------------
# Wyrm — tests/test_smuggle.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Request-smuggling confirmation: non-destructive CL.TE/TE.CL timeout probes + timing classifier."""
import sys

from wyrm.security import smuggle


def test_clte_probe_is_well_formed_and_benign():
    r = smuggle.clte_timeout_probe("app.test", "/login")
    assert r.startswith("POST /login HTTP/1.1\r\nHost: app.test\r\n")
    assert "Content-Length:" in r and "Transfer-Encoding: chunked" in r
    # Content-Length matches the body length actually sent (front-end reads exactly the body)
    head, body = r.split("\r\n\r\n", 1)
    cl = int([ln.split(":", 1)[1] for ln in head.split("\r\n") if ln.lower().startswith("content-length")][0])
    assert cl == len(body)
    # no victim-poisoning smuggled request line in the body - just the hanging chunk
    assert "GET " not in body and "POST " not in body


def test_tecl_probe_cl_exceeds_body():
    r = smuggle.tecl_timeout_probe("app.test")
    head, body = r.split("\r\n\r\n", 1)
    cl = int([ln.split(":", 1)[1] for ln in head.split("\r\n") if ln.lower().startswith("content-length")][0])
    assert cl > len(body)                         # back-end waits for more than arrives -> hang


def test_te_obfuscations_include_known_bypasses():
    obs = smuggle.te_obfuscations()
    assert any(" : chunked" in o for o in obs)     # space-before-colon
    assert any("\t" in o for o in obs)             # tab
    assert any(o.count("Transfer-Encoding") == 2 for o in obs)  # duplicated header


def test_desync_suspected_needs_clear_delay():
    assert smuggle.desync_suspected(control_ms=120, probe_ms=120 + 6000) is True
    assert smuggle.desync_suspected(control_ms=120, probe_ms=300) is False      # normal jitter
    assert smuggle.desync_suspected(control_ms=120, probe_ms=120 + 5000) is True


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
