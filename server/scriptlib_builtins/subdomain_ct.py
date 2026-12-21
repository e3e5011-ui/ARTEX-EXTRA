# @name subdomain_ct
# @lang python
# @tags recon,subdomain,passive,crt
# @risk low
# @purpose Passive subdomain enumeration via Certificate Transparency (crt.sh). No traffic to the target; just queries public CT logs.
# @params env DOMAIN=example.com (required); TIMEOUT=secs (default 20)
# @output jsonl
import json, os, sys, ssl, urllib.request, urllib.parse as up
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
dom = os.environ.get("DOMAIN") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not dom: jline(error="DOMAIN required"); sys.exit(2)
timeout = float(os.environ.get("TIMEOUT", "20"))
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
url = "https://crt.sh/?q=%25." + up.quote(dom) + "&output=json"
try:
    r = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=timeout, context=ctx)
    data = json.loads(r.read().decode("utf-8", "replace") or "[]")
except Exception as e:
    jline(error="crt.sh query failed: %s" % e); sys.exit(0)
subs = set()
for row in data:
    for nm in str(row.get("name_value", "")).split("\n"):
        nm = nm.strip().lower().lstrip("*.")
        if nm.endswith(dom.lower()) and nm:
            subs.add(nm)
for s in sorted(subs): jline(subdomain=s)
jline(summary=True, domain=dom, count=len(subs))
