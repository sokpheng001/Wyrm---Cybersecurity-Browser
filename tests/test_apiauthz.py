#------------------------------------------------------------------------------
# Wyrm — tests/test_apiauthz.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan
#------------------------------------------------------------------------------
"""API authorization: BOLA/IDOR id detection + variant generation, and mass-assignment injection."""
import json
import os
import sys
from urllib.parse import urlsplit, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security import apiauthz as a
from wyrm.security.apispec import ApiRequest


def test_find_id_params_in_path_query_body():
    req = ApiRequest(method="PUT", url="https://api.t/v1/users/1024/orders",
                     query={"account_id": "77"},
                     body=json.dumps({"ownerId": 5, "name": "x", "qty": 3}))
    params = a.find_id_params(req)
    locs = {(p["location"], str(p["where"])) for p in params}
    # path /v1/users/1024/orders → segment '1024' is index 3; plus query account_id, body ownerId
    assert ("path", "3") in locs
    assert ("query", "account_id") in locs
    assert ("body", "ownerId") in locs
    # 'name' (non-id string) and 'qty' (bare int, not an id-ish key) are not identifiers
    assert ("body", "name") not in locs
    assert ("body", "qty") not in locs


def test_id_kind_classification():
    assert a._id_kind("1024") == "int"
    assert a._id_kind("550e8400-e29b-41d4-a716-446655440000") == "uuid"
    assert a._id_kind("deadbeefcafebabe00") == "hex"
    assert a._id_kind("hello") is None


def test_swap_values_int_excludes_original():
    out = a.swap_values("10", "int")
    assert "11" in out and "9" in out
    assert "10" not in out


def test_swap_values_uuid():
    out = a.swap_values("550e8400-e29b-41d4-a716-446655440000", "uuid")
    assert "00000000-0000-0000-0000-000000000000" in out


def test_build_bola_variants_path_swap():
    req = ApiRequest(method="GET", url="https://api.t/users/1024")
    vs = a.build_bola_variants(req)
    swapped_urls = [v["url"] for v in vs]
    assert any(u.endswith("/users/1025") for u in swapped_urls)
    assert any(u.endswith("/users/1023") for u in swapped_urls)
    assert all(v["method"] == "GET" for v in vs)


def test_build_bola_variants_query_swap():
    req = ApiRequest(method="GET", url="https://api.t/orders", query={"id": "50"})
    vs = a.build_bola_variants(req)
    qs = [parse_qs(urlsplit(v["url"]).query)["id"][0] for v in vs]
    assert "51" in qs and "50" not in qs


def test_build_bola_variants_body_swap_keeps_int_type():
    req = ApiRequest(method="PUT", url="https://api.t/profile",
                     body=json.dumps({"user_id": 7, "bio": "hi"}))
    vs = [v for v in a.build_bola_variants(req) if v["location"] == "body"]
    assert vs, "expected a body variant"
    doc = json.loads(vs[0]["body"])
    assert isinstance(doc["user_id"], int)      # numeric type preserved
    assert doc["bio"] == "hi"                    # other fields untouched


def test_build_bola_variants_respects_max():
    req = ApiRequest(method="GET", url="https://api.t/a/1/b/2/c/3")
    vs = a.build_bola_variants(req, max_variants=4)
    assert len(vs) == 4


def test_build_mass_assignment_injects_missing_fields():
    req = ApiRequest(method="POST", url="https://api.t/users",
                     body=json.dumps({"name": "x", "role": "user"}))
    out = a.build_mass_assignment(req)
    doc = json.loads(out["body"])
    assert doc["name"] == "x"
    assert doc["role"] == "user"               # existing field never clobbered
    assert "role" not in out["injected"]
    assert "is_admin" in out["injected"] and doc["is_admin"] is True


def test_build_mass_assignment_none_without_json_body():
    assert a.build_mass_assignment(ApiRequest(method="GET", url="https://api.t/x")) is None
    assert a.build_mass_assignment(ApiRequest(method="POST", url="https://api.t/x", body="not json")) is None


def test_reflected_fields_detects_echoed_keys():
    resp = json.dumps({"id": 9, "name": "x", "data": {"is_admin": True}})
    assert a.reflected_fields(resp, ["is_admin", "role", "balance"]) == ["is_admin"]


def test_reflected_fields_substring_fallback_for_non_json():
    resp = 'role updated: "is_admin" now set'
    assert "is_admin" in a.reflected_fields(resp, ["is_admin"])
