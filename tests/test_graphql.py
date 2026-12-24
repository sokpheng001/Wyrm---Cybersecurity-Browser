#------------------------------------------------------------------------------
# Wyrm — tests/test_graphql.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Kim, Oda, Kwan
#------------------------------------------------------------------------------
"""GraphQL toolkit: schema summary, clairvoyance suggestion parsing, batching/alias amplification, CSRF forms."""
import json
import os
import sys
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wyrm.security import graphql as g


def _schema_resp():
    return {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": [
            {"name": "Query", "fields": [{"name": "me"}, {"name": "users"}]},
            {"name": "Mutation", "fields": [{"name": "login"}, {"name": "deleteUser"}]},
            {"name": "User", "fields": [{"name": "id"}, {"name": "email"}]},
            {"name": "__Schema", "fields": []},
        ]}}}


def test_summarize_enabled_schema():
    s = g.summarize_schema(_schema_resp())
    assert s["enabled"] is True
    assert s["query_fields"] == ["me", "users"]
    assert s["mutation_fields"] == ["login", "deleteUser"]
    assert s["subscription_fields"] == []
    assert "User" in s["type_names"] and "__Schema" not in s["type_names"]  # meta types hidden
    assert s["type_count"] == 3   # Query, Mutation, User (meta __types excluded)


def test_summarize_accepts_raw_json_string():
    s = g.summarize_schema(json.dumps(_schema_resp()))
    assert s["enabled"] is True and s["query_fields"] == ["me", "users"]


def test_summarize_disabled_introspection():
    s = g.summarize_schema({"errors": [{"message": "GraphQL introspection is not allowed"}]})
    assert s["enabled"] is False
    assert s["query_fields"] == [] and s["type_count"] == 0


def test_parse_suggestions_recovers_field_names():
    resp = {"errors": [{"message": 'Cannot query field "usr" on type "Query". '
                                   'Did you mean "user", "users", or "me"?'}]}
    assert g.parse_suggestions(resp) == ["user", "users", "me"]


def test_parse_suggestions_single():
    assert g.parse_suggestions('Did you mean "secretField"?') == ["secretField"]


def test_parse_suggestions_none():
    assert g.parse_suggestions({"data": {"ok": True}}) == []


def test_alias_amplification():
    q = g.build_alias_amplification("login", 3, args='code:"0000"')
    assert q.count("login(") == 3
    assert "a0: login(code:\"0000\")" in q and "a2: login(code:\"0000\")" in q


def test_alias_amplification_clamped():
    assert g.build_alias_amplification("x", 0).count("a0:") == 1          # min 1
    assert g.build_alias_amplification("x", 99999).count(": x") == 1000   # max 1000


def test_json_batch():
    body = g.build_json_batch('{ me { id } }', 5)
    arr = json.loads(body)
    assert isinstance(arr, list) and len(arr) == 5
    assert all(op["query"] == "{ me { id } }" for op in arr)


def test_csrf_get_url_carries_operation():
    url = g.csrf_get_url("https://t/graphql", "mutation { deleteUser(id:1){id} }", operation_name="d")
    qs = parse_qs(urlparse(url).query)
    assert qs["query"][0] == "mutation { deleteUser(id:1){id} }"
    assert qs["operationName"][0] == "d"


def test_csrf_get_url_appends_when_endpoint_has_query():
    url = g.csrf_get_url("https://t/graphql?x=1", "{me}")
    assert "x=1" in url and "query=" in url and url.count("?") == 1


def test_csrf_form_body():
    body = g.csrf_form_body("{me}", variables={"a": 1})
    qs = parse_qs(body)
    assert qs["query"][0] == "{me}"
    assert json.loads(qs["variables"][0]) == {"a": 1}


# --- depth / cost analysis (DoS indicator) ----------------------------------------------------

def test_query_metrics_depth_and_breadth():
    m = g.query_metrics("{ a { b { c } d } e }")
    assert m["depth"] == 3            # { a { b { c } } } → three selection-sets deep
    assert m["max_breadth"] == 2      # widest level: a,e  (or b,d) → 2
    assert "a" and m["selections"] >= 5


def test_query_metrics_ignores_args_and_strings():
    # braces/words inside argument values and string literals must not inflate the metrics
    m = g.query_metrics('{ search(filter: "a { b { c } }", limit: 5) { id } }')
    assert m["depth"] == 2            # search { id } — the string's braces don't count
    assert m["aliases"] == 0


def test_query_metrics_counts_aliases():
    q = g.build_alias_amplification("login", 12, args='code:"0"')
    m = g.query_metrics(q)
    assert m["aliases"] == 12


def test_assess_cost_flags_deep_query():
    deep = g.build_nested_probe("me", "friends", 15)
    a = g.assess_cost(deep, depth_limit=7)
    assert a["risk"] in ("elevated", "high")
    assert any("deep nesting" in f for f in a["flags"])


def test_assess_cost_low_for_small_query():
    a = g.assess_cost("{ me { id name } }")
    assert a["risk"] == "low" and a["flags"] == []


def test_find_cyclic_field():
    resp = {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [
            {"name": "Query", "fields": [
                {"name": "me", "type": {"kind": "OBJECT", "name": "User"}}]},
            {"name": "User", "fields": [
                {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}},
                {"name": "friends", "type": {"kind": "LIST", "name": None,
                                             "ofType": {"kind": "OBJECT", "name": "User"}}}]},
        ]}}}
    cyc = g.find_cyclic_field(resp)
    assert cyc == {"root_field": "me", "type": "User", "cyclic_field": "friends"}


def test_find_cyclic_field_none_when_acyclic():
    resp = {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [
            {"name": "Query", "fields": [{"name": "me", "type": {"name": "User"}}]},
            {"name": "User", "fields": [{"name": "id", "type": {"name": "ID"}}]},
        ]}}}
    assert g.find_cyclic_field(resp) is None


def test_build_nested_probe_shape_and_clamp():
    p = g.build_nested_probe("me", "friends", 3)
    assert p.count("friends") == 3 and "__typename" in p and p.rstrip().endswith("}")
    assert p.startswith("query { me { friends {")
    assert g.build_nested_probe("me", "friends", 9999).count("friends") == 100   # clamp


def test_analyze_depth_response_protected():
    r = {"errors": [{"message": "Query exceeds maximum depth of 10"}]}
    out = g.analyze_depth_response(r)
    assert out["protected"] is True


def test_analyze_depth_response_unprotected():
    r = {"data": {"me": {"friends": {"friends": {"__typename": "User"}}}}}
    out = g.analyze_depth_response(r)
    assert out["protected"] is False and "no depth" in out["detail"]
