# @name web_fingerprint
# @lang python
# @tags web,recon,fingerprint,headers,tech
# @risk low
# @purpose Fingerprint a web target: final URL, status, server/powered-by/tech headers, title, and favicon mmh3-free hash. One GET, no probing.
# @params env TARGET=http(s)://host (required); TIMEOUT=secs (default 10); UA=override
# @output jsonl
import json, os, sys, ssl, hashlib, re, urllib.request, urllib.error

def jline(**k): print(json.dumps(k, ensure_ascii=False))

target = os.environ.get("TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not target:
    jline(error="TARGET required (env TARGET or argv[1])"); sys.exit(2)
if not target.startswith(("http://", "https://")):
    target = "http://" + target
timeout = float(os.environ.get("TIMEOUT", "10"))
ua = os.environ.get("UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

def fetch(u):
    req = urllib.request.Request(u, headers={"User-Agent": ua, "Accept": "*/*", "Connection": "close"})
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        return r.status, dict(r.headers), r.read(400000), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), (e.read(400000) if hasattr(e, "read") else b""), u

status, hdrs, body, final = fetch(target)
interesting = {k: v for k, v in hdrs.items() if k.lower() in (
    "server", "x-powered-by", "x-aspnet-version", "x-generator", "via",
    "x-backend-server", "set-cookie", "content-type", "x-frame-options",
    "strict-transport-security", "content-security-policy")}
title = ""
m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
if m:
    title = m.group(1).decode("utf-8", "replace").strip()[:200]
tech = []
for sig, name in [(rb"wp-content", "WordPress"), (rb"Drupal", "Drupal"),
                  (rb"X-Drupal", "Drupal"), (rb"/_next/", "Next.js"),
                  (rb"jsessionid", "Java/Servlet"), (rb"laravel_session", "Laravel"),
                  (rb"csrf-token", "CSRF-token-app"), (rb"__cfduid|cf-ray", "Cloudflare")]:
    if re.search(sig, body, re.I) or any(re.search(sig, str(v).encode(), re.I) for v in hdrs.values()):
        tech.append(name)
jline(url=final, status=status, title=title, headers=interesting,
      tech=sorted(set(tech)), body_sha256=hashlib.sha256(body).hexdigest(), body_len=len(body))
# favicon
try:
    base = re.match(r"^(https?://[^/]+)", final).group(1)
    fs, _, fb, _ = fetch(base + "/favicon.ico")
    if fs == 200 and fb:
        jline(favicon="/favicon.ico", favicon_sha256=hashlib.sha256(fb).hexdigest(), favicon_len=len(fb))
except Exception:
    pass
