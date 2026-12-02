#!/usr/bin/env python3
"""Exercise the SCIM service over HTTP or HTTPS using only Python's standard library."""
import argparse
import base64
import http.client
import json
import secrets
import ssl
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from uuid import UUID

CORE = "urn:ietf:params:scim:schemas:core:2.0:"
MESSAGES = "urn:ietf:params:scim:api:messages:2.0:"
TENANT = "https://github.com/Bpoe/scim-apiserver/scim/schemas/extension/tenant/1.0/User"
SCIM = "application/scim+json"


def verify(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def patch(*operations):
    return {"schemas": [MESSAGES + "PatchOp"], "Operations": operations}


def run(origin, base, ca, operator):
    context = ssl.create_default_context(cafile=ca) if origin.scheme == "https" else None

    def call(method, route, want, credentials=None, data=None, scim=True, headers=None):
        prefix = base if scim else "/admin/v1"
        request_headers = {"Accept": SCIM if scim else "application/json"}
        raw = None
        if data is not None:
            raw = json.dumps(data).encode("utf-8")
            request_headers["Content-Type"] = SCIM if scim else "application/json"
        token = None
        if credentials is not None:
            token = base64.b64encode(":".join(credentials).encode("utf-8")).decode()
            request_headers["Authorization"] = "Basic " + token
        if headers:
            request_headers.update(headers)
        if origin.scheme == "https":
            connection = http.client.HTTPSConnection(origin.hostname, origin.port, context=context, timeout=15)
        else:
            connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=15)
        try:
            connection.request(method, prefix + route, body=raw, headers=request_headers)
            response = connection.getresponse()
            body = response.read()
            reply_headers = response.headers
            verify(response.status == want, f"{method} {prefix + route}: HTTP {response.status}, expected {want}")
        finally:
            connection.close()
        verify(reply_headers.get("Cache-Control") == "no-store", "missing no-store")
        if credentials and body:
            verify(credentials[1].encode() not in body and token.encode() not in body, "credential in HTTP body")
        verify(b"$argon2id" not in body, "password hash in HTTP body")
        if body and scim:
            verify(reply_headers.get_content_type() == SCIM, "unexpected SCIM content type")
        doc = json.loads(body) if body else None
        if scim and want >= 400:
            verify(doc["schemas"] == [MESSAGES + "Error"] and doc["status"] == str(want), "invalid SCIM error")
        return doc, reply_headers

    _, headers = call("GET", "/ServiceProviderConfig", 401)
    verify(headers.get("WWW-Authenticate") == 'Basic realm="Identity", charset="UTF-8"', "incorrect challenge")
    config, _ = call("GET", "/ServiceProviderConfig", 200, operator)
    verify([x["type"] for x in config["authenticationSchemes"]] == ["httpbasic"], "Basic discovery")
    verify(config["filter"] == {"supported": True, "maxResults": 200}, "filter discovery")
    verify(all(config[k]["supported"] for k in ("patch", "changePassword")), "enabled capabilities")
    verify(all(not config[k]["supported"] for k in ("bulk", "sort", "etag")), "deferred capabilities")
    types, _ = call("GET", "/ResourceTypes", 200, operator)
    verify({x["endpoint"] for x in types["Resources"]} == {"/Users", "/Groups"}, "resource types")
    schema, _ = call("GET", "/Schemas/" + quote(TENANT, safe=""), 200, operator)
    verify(schema["id"] == TENANT and schema["attributes"][0]["returned"] == "always", "tenant discovery")

    suffix = secrets.token_hex(5)
    records = []
    for tag in ("a", "b"):
        domain = f"harness-{tag}-{suffix}.example"
        admin = ("admin@" + domain, secrets.token_urlsafe(24))
        consumer = ("alex@" + domain, secrets.token_urlsafe(24))
        tenant, _ = call("POST", "/tenants", 201, operator, {
            "name": "Protocol harness " + tag, "domain": domain,
            "administrator": {"userName": admin[0], "password": admin[1]},
        }, scim=False)
        user, headers = call("POST", "/Users", 201, admin, {
            "schemas": [CORE + "User"], "userName": consumer[0], "displayName": "Alex",
            "password": consumer[1], "emails": [{"value": "alex@example.invalid", "type": "work"}],
        })
        user_id = str(UUID(user["id"]))
        tenant_id = str(UUID(tenant["tenant"]["id"]))
        canonical = f"{origin.geturl()}{base}/Users/{user_id}"
        verify(headers["Location"] == canonical == user["meta"]["location"], "user location")
        me, headers = call("GET", "/Me", 200, consumer, headers={
            "X-Tenant-ID": str(UUID(int=1)), "X-Forwarded-Host": "foreign.invalid",
        })
        verify(me["id"] == user_id and me[TENANT]["tenantId"] == tenant_id, "/Me returned wrong identity")
        verify(headers["Location"] == canonical, "/Me location")
        records.append((tenant_id, admin, consumer, user_id))

    (a, admin, consumer, user), (b, _, _, other) = records
    verify(a != b and user != other, "tenant and user IDs must be distinct")
    call("GET", "/Users", 403, consumer)
    call("PUT", "/tenant-admins/" + user, 403, consumer, scim=False)
    for method in ("GET", "PUT", "PATCH", "DELETE"):
        call(method, "/Users/" + other, 404, admin)
    call("POST", "/Groups", 400, admin, {
        "schemas": [CORE + "Group"], "displayName": "Blocked", "members": [{"value": other}],
    })
    group, _ = call("POST", "/Groups", 201, admin, {
        "schemas": [CORE + "Group"], "displayName": "Example", "members": [{"value": user, "type": "User"}],
    })
    group_id = group["id"]
    verify(group["members"][0]["$ref"] == origin.geturl() + base + "/Users/" + user, "group member reference")
    me, _ = call("GET", "/Me", 200, consumer)
    verify(me["groups"][0]["value"] == group_id, "missing derived group membership")
    total, _ = call("GET", "/Users?" + urlencode({"count": 0, "filter": 'emails[type eq "WORK"]'}), 200, admin)
    verify(total["totalResults"] == 1 and total["itemsPerPage"] == 0 and total["Resources"] == [], "count-only filter")
    both, _ = call("POST", "/.search", 200, admin, {
        "schemas": [MESSAGES + "SearchRequest"], "filter": 'displayName eq "Alex" or displayName eq "Example"',
        "attributes": ["displayName", "password"],
    })
    verify(both["totalResults"] == 2, "mixed search")
    verify(all("password" not in x for x in both["Resources"]), "write-only projection")
    failed, _ = call("PATCH", "/Me", 400, consumer, patch(
        {"op": "replace", "path": "displayName", "value": "Rolled back"},
        {"op": "replace", "path": TENANT + ":tenantId", "value": b},
    ))
    verify(failed["scimType"] == "mutability", "read-only extension was writable")
    me, _ = call("GET", "/Me", 200, consumer)
    verify(me["displayName"] == "Alex", "failed PATCH was not atomic")
    rotated = (consumer[0], secrets.token_urlsafe(24))
    call("PATCH", "/Me", 200, consumer, patch({"op": "replace", "path": "password", "value": rotated[1]}))
    call("GET", "/Me", 401, consumer)
    call("GET", "/Me", 200, rotated)
    call("PUT", "/tenant-admins/" + user, 204, admin, scim=False)
    call("GET", "/Users", 200, rotated)
    call("DELETE", "/tenant-admins/" + user, 204, admin, scim=False)
    call("PATCH", "/Users/" + user, 200, admin, patch({"op": "replace", "path": "active", "value": False}))
    call("GET", "/Me", 401, rotated)
    call("DELETE", "/Users/" + user, 204, admin)
    group, _ = call("GET", "/Groups/" + group_id, 200, admin)
    verify(not group.get("members"), "deleted user still in group")
    call("DELETE", "/Groups/" + group_id, 204, admin)
    for tenant, *_ in records:
        call("PATCH", "/tenants/" + tenant, 200, operator, {"active": False}, scim=False)
        call("DELETE", "/tenants/" + tenant, 204, operator, scim=False)
    print(origin.scheme.upper() + " SCIM protocol checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", default="https://localhost:8443")
    parser.add_argument("--allow-http", action="store_true", help="allow HTTP to loopback for a disposable test")
    parser.add_argument("--base", default="/v2")
    parser.add_argument("--ca", default="local/tls.crt")
    parser.add_argument("--operator-file", default="local/operator.json")
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    loopback_http = (args.allow_http and origin.scheme == "http" and
                     origin.hostname in ("localhost", "127.0.0.1", "::1"))
    verify((origin.scheme == "https" or loopback_http) and origin.hostname and origin.username is None
           and not (origin.path or origin.query or origin.fragment),
           "--origin must be an HTTPS origin or explicit loopback HTTP test")
    identity = json.loads(Path(args.operator_file).read_text())
    run(origin, args.base, args.ca, (identity["userName"], identity["password"]))
