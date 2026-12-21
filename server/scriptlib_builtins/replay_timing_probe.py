# @name replay_timing_probe
# @lang python
# @tags web,replay,timing,nonce,signature,authz
# @risk high
# @purpose Measure a server's request freshness window before you replay a captured signed request. Detects nonce/timestamp/signature params and a short TTL (the "500ms replay window" defense), by sending the SAME request twice with a measured delay and comparing acceptance. Authorized targets only; sends only the request you captured.
# @params env URL=full request URL (required); METHOD=GET|POST (default GET); BODY=raw body (optional); HEADERS=JSON object of headers (optional); DELAYS=comma secs to test (default 0,1,3); TIMEOUT=secs (default 12)
# @output jsonl
import json, os, sys, ssl, time, re, urllib.request, urllib.error
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
url = os.environ.get("URL") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not url: jline(error="URL required"); sys.exit(2)
method = os.environ.get("METHOD", "GET").upper()
body = os.environ.get("BODY", "").encode() if os.environ.get("BODY") else None
try:
    headers = json.loads(os.environ.get("HEADERS", "{}"))
except Exception:
    headers = {}
headers.setdefault("User-Agent", "Mozilla/5.0 Chrome/157.0.0.0")
delays = [float(x) for x in os.environ.get("DELAYS", "0,1,3").split(",") if x.strip()]
timeout = float(os.environ.get("TIMEOUT", "12"))
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
# Flag freshness params in the request itself.
fresh = []
for pat in (r"(?i)nonce", r"(?i)timestamp|[?&]ts=|x-timestamp", r"(?i)signature|x-sign|hmac", r"(?i)expire|ttl"):
    if re.search(pat, url) or any(re.search(pat, k + str(v)) for k, v in headers.items()):
        fresh.append(pat.replace("(?i)", ""))
jline(freshness_params=fresh, note="these imply a replay window" if fresh else "no obvious freshness params")
def send():
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    t0 = time.time()
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        return r.status, len(r.read(50000)), time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, len(e.read(50000) if hasattr(e, "read") else b""), time.time() - t0
    except Exception as e:
        return None, 0, time.time() - t0
base = send()
jline(test="first_send", status=base[0], length=base[1], seconds=round(base[2], 3))
accepted_window = None
for d in sorted(delays):
    time.sleep(d)
    st, ln, sec = send()
    ok = st == base[0] and abs(ln - base[1]) < 50 and st not in (401, 403, 409, 419)
    jline(test="replay_after_%.1fs" % d, status=st, length=ln, accepted=ok)
    if ok:
        accepted_window = d
jline(summary=True, freshness=fresh,
      replay_window_seconds=accepted_window,
      verdict=("tight replay window — replays must land within ~%ss; capture-and-fire fast or recompute the signature"
               % accepted_window if (accepted_window is not None and fresh) else
               "no tight window observed (or no freshness params)"))
