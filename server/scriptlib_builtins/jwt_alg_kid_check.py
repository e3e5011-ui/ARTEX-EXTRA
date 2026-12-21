# @name jwt_alg_kid_check
# @lang python
# @tags web,jwt,auth,token
# @risk low
# @purpose Decode a JWT and report structural weaknesses: alg=none acceptance surface, weak HS256 (brute candidate), kid header injection surface, missing exp, and sensitive claims. Decode/analyze only; does not forge or send.
# @params env JWT=token (required)
# @output jsonl
import json, os, sys, base64, time
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
def b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())
tok = os.environ.get("JWT") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not tok: jline(error="JWT required"); sys.exit(2)
parts = tok.split(".")
if len(parts) < 2: jline(error="not a JWT (need header.payload[.sig])"); sys.exit(0)
try:
    header = json.loads(b64d(parts[0])); payload = json.loads(b64d(parts[1]))
except Exception as e:
    jline(error="decode failed: %s" % e); sys.exit(0)
jline(kind="header", **header)
jline(kind="payload", claims=payload)
findings = []
alg = str(header.get("alg", "")).lower()
if alg in ("none", ""): findings.append(("high", "alg=none — test whether the server accepts an unsigned token"))
if alg.startswith("hs"): findings.append(("medium", "HMAC alg (%s) — if the secret is weak it is brute-forceable (hash_lookup/hashcat jwt mode)" % header.get("alg")))
if alg.startswith("rs") or alg.startswith("es"): findings.append(("medium", "asymmetric alg — test alg-confusion (sign with public key as HMAC secret)"))
if "kid" in header: findings.append(("medium", "kid header present (%r) — test path traversal / SQLi in kid to control the signing key" % header.get("kid")))
if "jku" in header or "x5u" in header: findings.append(("high", "jku/x5u present — test pointing it at an attacker-controlled key set"))
if "exp" not in payload: findings.append(("medium", "no exp claim — token may never expire"))
else:
    if payload["exp"] < time.time(): findings.append(("info", "token already expired"))
for claim in ("role", "admin", "is_admin", "scope", "permissions", "user_id", "uid"):
    if claim in payload: findings.append(("info", "authorization-relevant claim %r=%r — candidate for tampering once signing is bypassed" % (claim, payload[claim])))
for sev, msg in findings: jline(kind="finding", severity=sev, detail=msg)
jline(summary=True, alg=header.get("alg"), findings=len(findings))
