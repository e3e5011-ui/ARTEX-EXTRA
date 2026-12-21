# @name api_schema_fuzz
# @lang python
# @tags web,api,openapi,swagger,graphql,fuzz,wrapper
# @risk medium
# @purpose Discover and parse an API schema (OpenAPI/Swagger JSON or GraphQL introspection) and emit each operation as a ready-to-test request line (method, path, params). Read-only discovery; does not fire the operations.
# @params env TARGET=http(s)://host (required); SCHEMA_URL=explicit schema path (optional); TIMEOUT=secs (default 10)
# @output jsonl
import json, os, sys, ssl, urllib.request, urllib.error
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
t = (os.environ.get("TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")).rstrip("/")
if not t: jline(error="TARGET required"); sys.exit(2)
if not t.startswith(("http://", "https://")): t = "http://" + t
timeout = float(os.environ.get("TIMEOUT", "10"))
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def get(u, data=None, ct=None):
    h = {"User-Agent": "Mozilla/5.0"}
    if ct: h["Content-Type"] = ct
    try:
        r = urllib.request.urlopen(urllib.request.Request(u, data=data, headers=h), timeout=timeout, context=ctx)
        return r.status, r.read(3000000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, (e.read(100000).decode("utf-8", "replace") if hasattr(e, "read") else "")
    except Exception:
        return None, ""
cands = [os.environ.get("SCHEMA_URL")] if os.environ.get("SCHEMA_URL") else []
cands += [t + p for p in ("/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs",
          "/api/openapi.json", "/api-docs", "/swagger/v1/swagger.json")]
schema = None; schema_url = None
for u in cands:
    if not u: continue
    st, body = get(u)
    if st == 200 and body.strip().startswith("{"):
        try:
            schema = json.loads(body); schema_url = u; break
        except Exception: pass
if schema and "paths" in schema:
    jline(kind="openapi", url=schema_url, title=schema.get("info", {}).get("title", ""),
          version=schema.get("info", {}).get("version", ""))
    n = 0
    for path, ops in schema["paths"].items():
        for method, op in (ops.items() if isinstance(ops, dict) else []):
            if method.lower() not in ("get", "post", "put", "patch", "delete"): continue
            params = [p.get("name") for p in op.get("parameters", []) if isinstance(p, dict)]
            jline(kind="op", method=method.upper(), path=path, params=params,
                  summary=str(op.get("summary", ""))[:120], auth=bool(op.get("security")))
            n += 1
    jline(summary=True, kind="openapi", operations=n, hint="test authz per op (BOLA/BFLA), mass-assignment on POST/PUT")
    sys.exit(0)
# GraphQL introspection
gql = {"query": "query{__schema{queryType{name} types{name kind fields{name}}}}"}
for gu in [t + "/graphql", t + "/api/graphql", t + "/query"]:
    st, body = get(gu, data=json.dumps(gql).encode(), ct="application/json")
    if st == 200 and "__schema" in body:
        try:
            d = json.loads(body)["data"]["__schema"]
            types = [ty for ty in d.get("types", []) if ty.get("fields")]
            jline(kind="graphql", url=gu, introspection="ENABLED", type_count=len(types))
            for ty in types[:40]:
                jline(kind="gql_type", name=ty["name"], fields=[f["name"] for f in (ty.get("fields") or [])][:30])
            jline(summary=True, kind="graphql", hint="introspection on = map every query/mutation; test authz + injection on args")
            sys.exit(0)
        except Exception: pass
jline(summary=True, found=False, note="no OpenAPI/Swagger/GraphQL schema discovered at common paths")
