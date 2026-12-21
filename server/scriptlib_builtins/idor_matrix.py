# @name idor_matrix
# @lang python
# @tags web,authz,idor,bola,access-control
# @risk high
# @purpose Authorization matrix for IDOR/BOLA: replay one request template with two identities' tokens across a set of object ids and report where a low-priv identity reads another's object. You provide the token(s) and id list. Authorized targets only.
# @params env URL_TEMPLATE=http(s)://host/api/obj/{id} (required, {id} placeholder); IDS=comma list (required); TOKEN_A=header value (required, low-priv); TOKEN_B=header value (optional, owner); HEADER=Authorization (default); TIMEOUT=secs (default 10)
# @output jsonl
import json, os, sys, ssl, urllib.request, urllib.error
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
tmpl = os.environ.get("URL_TEMPLATE", ""); ids = os.environ.get("IDS", "")
if "{id}" not in tmpl or not ids: jline(error="URL_TEMPLATE with {id} and IDS required"); sys.exit(2)
tok_a = os.environ.get("TOKEN_A", ""); tok_b = os.environ.get("TOKEN_B", "")
hdr = os.environ.get("HEADER", "Authorization"); timeout = float(os.environ.get("TIMEOUT", "10"))
ua = os.environ.get("UA", "Mozilla/5.0 Chrome/157.0.0.0")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def req(u, token):
    h = {"User-Agent": ua, "Connection": "close"}
    if token: h[hdr] = token
    try:
        r = urllib.request.urlopen(urllib.request.Request(u, headers=h), timeout=timeout, context=ctx)
        return r.status, r.read(50000)
    except urllib.error.HTTPError as e:
        return e.code, (e.read(50000) if hasattr(e, "read") else b"")
    except Exception as e:
        return None, str(e).encode()
flagged = 0
for oid in [x.strip() for x in ids.split(",") if x.strip()]:
    u = tmpl.replace("{id}", oid)
    sa, ba = req(u, tok_a)
    row = {"id": oid, "url": u, "A_status": sa, "A_len": len(ba) if isinstance(ba, bytes) else 0}
    if tok_b:
        sb, bb = req(u, tok_b)
        row["B_status"] = sb; row["B_len"] = len(bb) if isinstance(bb, bytes) else 0
        if sa == 200 and sb == 200 and ba != bb and len(ba) > 0:
            row["idor"] = True; flagged += 1
    else:
        if sa == 200 and len(ba) > 0:
            row["idor_candidate"] = True; flagged += 1
    jline(**row)
jline(summary=True, tested=len(ids.split(",")), flagged=flagged,
      hint="A low-priv identity getting 200 with another object's data = IDOR/BOLA")
