#------------------------------------------------------------------------------
# Wyrm — tests/test_deser.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""Insecure-deserialization sink detection: identify a serialized blob (raw or base64) and its platform."""
import base64
import sys

from wyrm.security import deser


def test_detects_java_raw_and_base64():
    raw = b"\xac\xed\x00\x05t\x00\x04test"
    assert deser.detect_serialized(raw)["format"] == "java"
    b64 = base64.b64encode(raw).decode()          # 'rO0ABQ...' — the classic Java-in-base64 cookie
    r = deser.detect_serialized(b64)
    assert r["format"] == "java" and r["encoded"] == "base64"


def test_detects_php_dotnet_pickle_ruby_node():
    assert deser.detect_serialized('O:4:"User":1:{s:4:"name";s:3:"bob";}')["format"] == "php"
    assert deser.detect_serialized(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01")["format"] == "dotnet"
    assert deser.detect_serialized(b"\x80\x04\x95\x10\x00")["format"] == "python_pickle"
    assert deser.detect_serialized(b"\x04\x08I\x08")["format"] == "ruby_marshal"
    assert deser.detect_serialized('{"rce":"_$$ND_FUNC$$_function(){}()"}')["format"] == "nodejs"


def test_plain_data_is_not_flagged():
    assert deser.detect_serialized("just a normal string") is None
    assert deser.detect_serialized('{"user":"alice","admin":false}') is None
    assert deser.detect_serialized(b"") is None
    assert deser.detect_serialized(None) is None


# ---- Step 2: benign OOB proof payloads --------------------------------------------------------

def test_oob_command_is_a_benign_fetch():
    c = deser.oob_command("http://10.0.0.5:8000/abc123")
    assert "curl" in c and "http://10.0.0.5:8000/abc123" in c
    # non-destructive: no file/shell mutation verbs
    assert not any(bad in c for bad in ("rm ", "del ", "mkfs", ">", "|| rm"))


def test_python_pickle_payload_embeds_system_and_command_without_executing():
    import base64 as _b64
    import pickletools
    blob = deser.python_pickle_payload("echo WYRM_PROOF")
    raw = _b64.b64decode(blob)
    assert raw[:1] == b"\x80"                      # a real pickle stream
    # Inspect the opcodes (NEVER pickle.loads — that would execute the gadget): it must pull in `system`
    # via a GLOBAL/STACK_GLOBAL and carry our command string, then REDUCE.
    ops = [op.name for op, _arg, _pos in pickletools.genops(raw)]
    assert any(o in ("GLOBAL", "STACK_GLOBAL") for o in ops) and "REDUCE" in ops
    assert b"system" in raw and b"echo WYRM_PROOF" in raw
    # ...and the blob round-trips through detection as a base64 pickle.
    assert deser.detect_serialized(blob)["format"] == "python_pickle"


def test_node_payload_round_trips_through_detection():
    p = deser.node_serialize_payload("curl http://x/y")
    assert "_$$ND_FUNC$$_" in p and "curl http://x/y" in p
    assert deser.detect_serialized(p)["format"] == "nodejs"


def test_proof_payload_native_vs_external():
    url = "http://127.0.0.1:9000/tok42"
    py = deser.proof_payload("python_pickle", url)
    assert py["ready"] and py["encoded"] == "base64" and py["blob"]
    assert "tok42" in deser.oob_command(url) and "tok42" in py["cmd"]
    node = deser.proof_payload("nodejs", url)
    assert node["ready"] and "_$$ND_FUNC$$_" in node["blob"]
    for fmt, tool in (("java", "ysoserial"), ("php", "phpggc"), ("dotnet", "ysoserial.net")):
        r = deser.proof_payload(fmt, url)
        assert not r["ready"] and r["tool"] == tool and "tok42" in r["generator"]
    assert deser.proof_payload("python_pickle", url) and deser.proof_payload("whoknows", url)["ready"] is False


def test_verdict_needs_a_callback():
    assert deser.verdict(True)["confirmed"] is True
    assert deser.verdict(False)["confirmed"] is False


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
