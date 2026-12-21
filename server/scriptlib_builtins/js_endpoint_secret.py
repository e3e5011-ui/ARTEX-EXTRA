# @name js_endpoint_secret
# @lang python
# @tags web,recon,javascript,endpoints,secrets
# @risk low
# @purpose Download a page, pull its <script src> JS, and extract API endpoints/paths and likely secrets (API keys, tokens, bearer, AWS, Google) via regex. Read-only.
# @params env TARGET=http(s)://host/page (required); TIMEOUT=secs (default 10); MAX_JS=int (default 30)
# @output jsonl
import json, os, sys, ssl, re, urllib.request, urllib.error, urllib.parse as up
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
target = os.environ.get("TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not target: jline(error="TARGET required"); sys.exit(2)
if not target.startswith(("http://", "https://")): target = "http://" + target
timeout = float(os.environ.get("TIMEOUT", "10")); max_js = int(os.environ.get("MAX_JS", "30"))
ua = os.environ.get("UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def get(u):
    try:
        r = urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": ua, "Connection": "close"}), timeout=timeout, context=ctx)
        return r.read(2000000).decode("utf-8", "replace")
    except Exception: return ""
html = get(target)
if not html: jline(error="fetch failed", url=target); sys.exit(0)
base = re.match(r"^(https?://[^/]+)", target).group(1)
srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)
js_urls = []
for s in srcs:
    js_urls.append(up.urljoin(target, s))
js_urls = js_urls[:max_js]
SECRET_PATS = {
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "google_api": r"AIza[0-9A-Za-z_\-]{35}",
    "bearer": r"(?i)bearer\s+[a-z0-9._\-]{20,}",
    "generic_key": r'(?i)(?:api[_-]?key|secret|token|passwd|password)["\']?\s*[:=]\s*["\'][a-z0-9_\-]{12,}["\']',
    "jwt": r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "slack": r"xox[baprs]-[0-9A-Za-z\-]{10,}",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
}
EP = r'["\'`](/[A-Za-z0-9_\-./]{2,}(?:\?[^"\'`]*)?)["\'`]'
API = r'["\'`](https?://[A-Za-z0-9_\-.]+/[A-Za-z0-9_\-./?=&]+)["\'`]'
seen_ep, seen_secret = set(), set()
for ju in [target] + js_urls:
    body = get(ju) if ju != target else html
    if not body: continue
    for m in re.findall(EP, body):
        if m not in seen_ep and not m.endswith((".png",".jpg",".svg",".css",".woff",".gif",".ico")):
            seen_ep.add(m); jline(kind="endpoint", path=m, from_url=ju)
    for m in re.findall(API, body):
        if m not in seen_ep: seen_ep.add(m); jline(kind="endpoint", path=m, from_url=ju)
    for name, pat in SECRET_PATS.items():
        for m in re.findall(pat, body):
            key = (name, m[:60])
            if key not in seen_secret:
                seen_secret.add(key); jline(kind="secret", type=name, match=m[:120], from_url=ju)
jline(summary=True, js_files=len(js_urls), endpoints=len(seen_ep), secrets=len(seen_secret))
