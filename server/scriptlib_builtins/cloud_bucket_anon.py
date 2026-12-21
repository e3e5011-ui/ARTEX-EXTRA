# @name cloud_bucket_anon
# @lang python
# @tags cloud,storage,s3,gcs,azure,misconfig
# @risk medium
# @purpose Check whether a cloud storage bucket allows anonymous listing/read (AWS S3, GCS, Azure Blob). Read-only, unauthenticated GETs against public endpoints only.
# @params env BUCKET=name (required); PROVIDERS=comma of aws,gcs,azure (default all); TIMEOUT=secs (default 10)
# @output jsonl
import json, os, sys, ssl, urllib.request, urllib.error
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
b = os.environ.get("BUCKET") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not b: jline(error="BUCKET required"); sys.exit(2)
provs = [p.strip() for p in os.environ.get("PROVIDERS", "aws,gcs,azure").split(",") if p.strip()]
timeout = float(os.environ.get("TIMEOUT", "10"))
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
endpoints = {
    "aws": "https://%s.s3.amazonaws.com/?list-type=2" % b,
    "gcs": "https://storage.googleapis.com/%s?list-type=2" % b,
    "azure": "https://%s.blob.core.windows.net/?comp=list" % b,
}
for p in provs:
    u = endpoints.get(p)
    if not u: continue
    try:
        r = urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"}), timeout=timeout, context=ctx)
        body = r.read(8000).decode("utf-8", "replace"); st = r.status
    except urllib.error.HTTPError as e:
        body = (e.read(4000).decode("utf-8", "replace") if hasattr(e, "read") else ""); st = e.code
    except Exception as e:
        jline(provider=p, url=u, error=str(e)); continue
    listable = st == 200 and ("<ListBucketResult" in body or "<EnumerationResults" in body or "<Contents>" in body)
    exists = st in (200, 403)
    jline(provider=p, url=u, status=st, exists=exists, anonymous_list=listable,
          note="PUBLIC LISTING" if listable else ("exists, access denied" if st == 403 else "no"))
jline(summary=True, bucket=b)
