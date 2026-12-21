# @name tls_ja3_self
# @lang python
# @tags opsec,tls,ja3,ja4,fingerprint,egress
# @risk low
# @purpose OPSEC self-check: ask a public TLS-fingerprint echo what JA3/JA4 + HTTP2 fingerprint our egress presents, and flag when it does NOT look like the browser our User-Agent claims. Catches the JA3-vs-UA mismatch that trips modern WAFs. Talks only to the echo service, never the target.
# @params env ECHO=url returning JSON fingerprint (default https://tls.peet.ws/api/all); UA=the UA we intend to use for the target (optional); TIMEOUT=secs (default 12)
# @output jsonl
import json, os, sys, ssl, urllib.request, urllib.error
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
echo = os.environ.get("ECHO", "https://tls.peet.ws/api/all")
ua = os.environ.get("UA", "")
timeout = float(os.environ.get("TIMEOUT", "12"))
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
hdrs = {"User-Agent": ua or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36",
        "Accept": "application/json", "Connection": "close"}
try:
    r = urllib.request.urlopen(urllib.request.Request(echo, headers=hdrs), timeout=timeout, context=ctx)
    data = json.loads(r.read(200000).decode("utf-8", "replace"))
except Exception as e:
    jline(error="echo query failed: %s" % e, echo=echo); sys.exit(0)
tls = data.get("tls", data)
ja3 = tls.get("ja3") or tls.get("ja3_hash") or data.get("ja3")
ja3_text = tls.get("ja3_text") or tls.get("ja3_string")
ja4 = tls.get("ja4") or data.get("ja4")
peet = tls.get("peetprint") or tls.get("peetprint_hash")
h2 = (data.get("http2") or {}).get("akamai_fingerprint") or data.get("akamai_fingerprint")
cipher = tls.get("tls_version_negotiated") or tls.get("tls_version")
jline(ja3=ja3, ja4=ja4, peetprint=peet, http2_akamai=h2, tls_version=cipher, ja3_text=ja3_text)
# heuristic: real browsers present a GREASE value and a long cipher list. urllib/openssl
# ClientHello is short and GREASE-free, so a WAF easily tells us from Chrome.
flags = []
if ja3_text:
    ciphers = ja3_text.split(",")[1] if len(ja3_text.split(",")) > 1 else ""
    n = len([c for c in ciphers.split("-") if c])
    if n and n < 12:
        flags.append("short cipher list (%d) — looks like a scripting client, not a browser" % n)
    if "GREASE" not in str(tls) and "-21930-" not in ja3_text and "0a0a" not in ja3_text.lower():
        flags.append("no GREASE value — browsers always send one; a WAF can fingerprint this as a bot")
if ua and ("Chrome" in ua or "Firefox" in ua or "Safari" in ua):
    flags.append("UA claims a browser but this egress is a Python/OpenSSL TLS stack — JA3 will not match the UA")
for f in flags: jline(mismatch=True, detail=f)
jline(summary=True, ja3=ja3, ja4=ja4, browser_consistent=(len(flags) == 0),
      hint="If mismatched, route target-facing requests through the real Chromium (playwright) path, "
           "or a uTLS-backed transport — a forged UA over an OpenSSL ClientHello is a WAF tell.")
