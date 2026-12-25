#------------------------------------------------------------------------------
# Wyrm — tests/test_filechain.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan, Naly
#------------------------------------------------------------------------------
"""File read/write → RCE chaining: read-candidate generation, content-signature confirmation, RCE leads and
the benign write→RCE OOB proof file."""
import base64
import sys

from wyrm.security import filechain as fc


def test_read_candidates_cover_encodings_and_wrappers():
    c = fc.read_candidates("etc/passwd", depth=3)
    assert "../../../etc/passwd" in c            # plain traversal (reused from exploit)
    assert "/etc/passwd" in c                    # absolute
    assert "file:///etc/passwd" in c             # file wrapper
    assert len(c) == len(set(c))                 # de-duplicated
    # php source gets the base64 filter wrapper
    php = fc.read_candidates("var/www/html/config.php", depth=2)
    assert any("php://filter/convert.base64-encode/resource=" in p for p in php)


def test_read_confirmed_by_signature_direct_and_base64():
    t = next(x for x in fc.RCE_READ_TARGETS if x["key"] == "laravel_env")   # sig APP_KEY
    assert fc.read_confirmed("APP_KEY=base64:abcd\nDB_PASSWORD=x", t) is True
    # php://filter returns base64 — confirmation must decode it
    b64 = base64.b64encode(b"APP_NAME=Laravel\nAPP_KEY=base64:zzz").decode()
    assert fc.read_confirmed(b64, t) is True
    assert fc.read_confirmed("nothing useful here", t) is False
    assert fc.read_confirmed("", t) is False


def test_rce_leads_map_leaked_files_to_escalations():
    leads = fc.rce_leads({"ssh_key", "rails_secret"})
    assert any("SSH" in x for x in leads) and any("Marshal deserialization" in x for x in leads)
    assert fc.rce_leads(set()) == []
    # order follows the curated list (ssh_key before rails_secret)
    assert leads == fc.rce_leads(["rails_secret", "ssh_key"])


def test_write_proof_is_benign_and_calls_back():
    url = "http://10.0.0.5:8000/tokXY"
    p = fc.write_proof("php", url)
    assert p["ext"] == ".php" and p["filename"].endswith(".php")
    assert url in p["content"] and "file_get_contents" in p["content"]
    # benign: no attacker-command execution primitives
    assert not any(bad in p["content"] for bad in ("system(", "exec(", "passthru(", "shell_exec(", "$_"))
    for lang in fc.WRITE_PROOFS:
        q = fc.write_proof(lang, url)
        assert url in q["content"] and q["ext"]
    # unknown language falls back to php, still benign
    assert fc.write_proof("cobol", url)["ext"] == ".php"


def test_build_candidate_and_passwd_signature():
    assert fc.build_candidate("unix", 3, "etc/passwd") == "../../../etc/passwd"
    assert fc.build_candidate("url", 2, "etc/passwd") == "..%2f..%2fetc/passwd"
    assert fc.build_candidate("win", 2, "etc/passwd") == "..\\..\\etc\\passwd"
    assert fc.reads_passwd("root:x:0:0:root:/root:/bin/bash") is True
    assert fc.reads_passwd("root: but no uid here") is False
    assert fc.reads_passwd("") is False


def test_verdict_needs_callback():
    assert fc.verdict(True)["confirmed"] is True
    assert fc.verdict(False)["confirmed"] is False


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
