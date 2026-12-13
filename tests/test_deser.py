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
