# @name wp_plugin_enum
# @lang python
# @tags web,wordpress,cms,enum
# @risk low
# @purpose Enumerate a WordPress site: version (meta generator / readme), active plugins (from HTML + common plugin paths) and their readme versions. Read-only GETs.
# @params env TARGET=http(s)://host (required); TIMEOUT=secs (default 10); PLUGINS=comma list to check (optional, adds to common set)
# @output jsonl
import json, os, sys, ssl, re, urllib.request, urllib.error
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
t = (os.environ.get("TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")).rstrip("/")
if not t: jline(error="TARGET required"); sys.exit(2)
if not t.startswith(("http://", "https://")): t = "http://" + t
timeout = float(os.environ.get("TIMEOUT", "10"))
ua = os.environ.get("UA", "Mozilla/5.0 Chrome/157.0.0.0")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def get(u):
    try:
        r = urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": ua}), timeout=timeout, context=ctx)
        return r.status, r.read(400000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, (e.read(4000).decode("utf-8", "replace") if hasattr(e, "read") else "")
    except Exception:
        return None, ""
st, html = get(t)
ver = ""
m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', html)
if m: ver = m.group(1)
else:
    s2, rd = get(t + "/readme.html")
    m2 = re.search(r"Version ([0-9.]+)", rd)
    if m2: ver = m2.group(1)
jline(wordpress=True if ("wp-content" in html or ver) else "maybe", version=ver or "unknown")
found = set(re.findall(r"/wp-content/plugins/([a-z0-9\-_]+)/", html, re.I))
for p in found: jline(plugin=p, source="html")
COMMON = ["contact-form-7", "woocommerce", "elementor", "yoast", "wordpress-seo", "akismet",
          "wpforms-lite", "jetpack", "wp-file-manager", "duplicator", "all-in-one-wp-migration",
          "revslider", "wp-super-cache", "updraftplus", "really-simple-ssl"]
COMMON += [p.strip() for p in os.environ.get("PLUGINS", "").split(",") if p.strip()]
for p in COMMON:
    if p in found: continue
    sc, rd = get(t + "/wp-content/plugins/%s/readme.txt" % p)
    if sc == 200 and ("=== " in rd or "Stable tag" in rd):
        mv = re.search(r"Stable tag:\s*([0-9.]+)", rd)
        jline(plugin=p, source="readme", version=mv.group(1) if mv else "?")
jline(summary=True, target=t, version=ver or "unknown", plugins_found=len(found))
