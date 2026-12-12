"""API description import — OpenAPI 3 / Swagger 2 / Postman / GraphQL → request templates."""
import json

from wyrm.security import apispec

OPENAPI3 = json.dumps({
    "openapi": "3.0.1",
    "info": {"title": "Shop", "version": "1.0"},
    "servers": [{"url": "https://api.shop.test/v1"}],
    "paths": {
        "/users": {
            "get": {
                "operationId": "listUsers",
                "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "example": 10}}],
            },
            "post": {
                "operationId": "createUser",
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "age": {"type": "integer"}},
                }}}},
            },
        },
    },
})

SWAGGER2 = json.dumps({
    "swagger": "2.0",
    "host": "api.old.test",
    "basePath": "/api",
    "schemes": ["https"],
    "paths": {
        "/ping": {"get": {"operationId": "ping"}},
        "/items": {"post": {"operationId": "addItem", "parameters": [
            {"in": "body", "name": "body", "schema": {"type": "object",
                                                      "properties": {"sku": {"type": "string"}}}},
        ]}},
    },
})

POSTMAN = json.dumps({
    "info": {"name": "Demo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "item": [
        {"name": "health", "request": {"method": "GET", "url": {"raw": "https://api.demo.test/health"}}},
        {"name": "Admin", "item": [
            {"name": "login", "request": {
                "method": "POST",
                "header": [{"key": "Content-Type", "value": "application/json"}],
                "url": {"raw": "https://api.demo.test/admin/login"},
                "body": {"mode": "raw", "raw": "{\"u\":\"admin\"}"},
            }},
        ]},
    ],
})

GRAPHQL = json.dumps({"data": {"__schema": {
    "queryType": {"name": "Query"},
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "me", "type": {"kind": "OBJECT", "name": "User", "ofType": None}},
            {"name": "version", "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
        ]},
        {"name": "User", "kind": "OBJECT", "fields": [
            {"name": "id", "type": {"kind": "SCALAR", "name": "ID", "ofType": None}},
            {"name": "email", "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
        ]},
    ],
}}})


def test_detect():
    assert apispec.detect(OPENAPI3) == "openapi3"
    assert apispec.detect(SWAGGER2) == "openapi2"
    assert apispec.detect(POSTMAN) == "postman"
    assert apispec.detect(GRAPHQL) == "graphql-introspection"
    assert apispec.detect("not a spec at all") == "unknown"


def test_openapi3_parse():
    reqs = apispec.parse(OPENAPI3)
    by = {(r.method, r.name): r for r in reqs}
    assert len(reqs) == 2
    get = next(r for r in reqs if r.method == "GET")
    assert get.url == "https://api.shop.test/v1/users"
    assert get.query.get("limit") == 10
    post = next(r for r in reqs if r.method == "POST")
    assert post.body and "name" in post.body and "age" in post.body
    assert post.headers.get("Content-Type") == "application/json"


def test_openapi3_base_url_override():
    reqs = apispec.parse(OPENAPI3, base_url="http://localhost:8080")
    assert all(r.url.startswith("http://localhost:8080/") for r in reqs)


def test_swagger2_parse():
    reqs = apispec.parse(SWAGGER2)
    assert len(reqs) == 2
    ping = next(r for r in reqs if r.name == "ping")
    assert ping.url == "https://api.old.test/api/ping"
    add = next(r for r in reqs if r.method == "POST")
    assert add.body and "sku" in add.body


def test_postman_parse_nested():
    reqs = apispec.parse(POSTMAN)
    names = {r.name for r in reqs}
    assert {"health", "login"} <= names
    login = next(r for r in reqs if r.name == "login")
    assert login.method == "POST"
    assert login.url == "https://api.demo.test/admin/login"
    assert login.body == '{"u":"admin"}'


def test_graphql_parse_and_samples():
    reqs = apispec.parse(GRAPHQL, base_url="https://api.gql.test/graphql")
    assert reqs and reqs[0].method == "POST"
    assert all(r.url == "https://api.gql.test/graphql" for r in reqs)
    intro = json.loads(reqs[0].body)
    assert "IntrospectionQuery" in intro["query"]
    qs = apispec.graphql_sample_queries(json.loads(GRAPHQL)["data"]["__schema"])
    assert len(qs) >= 1 and "IntrospectionQuery" in qs[0]
    # a sample query for the scalar root field 'version' should appear
    assert any("version" in q for q in qs)


def test_to_raw():
    get = next(r for r in apispec.parse(OPENAPI3) if r.method == "GET")
    raw = get.to_raw()
    assert raw.startswith("GET /v1/users?limit=10 HTTP/1.1")
    assert "Host: api.shop.test" in raw
    post = next(r for r in apispec.parse(OPENAPI3) if r.method == "POST")
    raw2 = post.to_raw()
    assert raw2.startswith("POST /v1/users HTTP/1.1")
    assert "Content-Length:" in raw2 and raw2.rstrip().endswith("}")


def test_empty_and_garbage():
    import pytest
    with pytest.raises(ValueError):
        apispec.parse("")
    with pytest.raises(ValueError):
        apispec.parse("{}")   # valid JSON object but not a recognised spec
