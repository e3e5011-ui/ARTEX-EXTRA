# @name dir_backup_fuzz
# @lang python
# @tags web,fuzz,content-discovery,backup
# @risk medium
# @purpose Probe a base URL for common directories and backup/config files (.git/HEAD, .env, web.config, backup.zip, etc). Read-only GET/HEAD, concurrency-limited.
# @params env TARGET=http(s)://host/base (required); WORDLIST=path (optional, one path per line); TIMEOUT=secs (default 8); CONCURRENCY=int (default 10)
# @output jsonl
import json, os, sys, ssl, urllib.request, urllib.error, concurrent.futures as cf

def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
base = (os.environ.get("TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")).rstrip("/")
if not base:
    jline(error="TARGET required"); sys.exit(2)
if not base.startswith(("http://", "https://")): base = "http://" + base
timeout = float(os.environ.get("TIMEOUT", "8"))
conc = int(os.environ.get("CONCURRENCY", "10"))
ua = os.environ.get("UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36")
DEFAULT = [".git/HEAD", ".git/config", ".env", ".env.bak", "web.config", "config.php.bak",
    "backup.zip", "backup.tar.gz", "db.sql", "dump.sql", "wp-config.php.bak", ".svn/entries",
    ".DS_Store", "robots.txt", "sitemap.xml", "server-status", "actuator/health", "actuator/env",
    "phpinfo.php", "admin/", "api/", "test/", ".well-known/security.txt", "composer.lock", "package.json"]
wl = os.environ.get("WORDLIST")
paths = [l.strip() for l in open(wl, encoding="utf-8", errors="replace")] if wl and os.path.isfile(wl) else DEFAULT
paths = [p for p in paths if p]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def probe(p):
    u = base + "/" + p
    req = urllib.request.Request(u, method="GET", headers={"User-Agent": ua, "Connection": "close"})
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        b = r.read(2048)
        return (u, r.status, len(b), r.headers.get("Content-Type", ""))
    except urllib.error.HTTPError as e:
        return (u, e.code, 0, e.headers.get("Content-Type", "") if e.headers else "")
    except Exception:
        return None
hits = 0
with cf.ThreadPoolExecutor(max_workers=conc) as ex:
    for res in ex.map(probe, paths):
        if res and res[1] not in (404, 400, 0):
            hits += 1
            jline(url=res[0], status=res[1], length=res[2], content_type=res[3])
jline(summary=True, tested=len(paths), hits=hits)
