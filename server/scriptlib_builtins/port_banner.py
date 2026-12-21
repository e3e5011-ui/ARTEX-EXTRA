# @name port_banner
# @lang python
# @tags recon,network,ports,banner
# @risk medium
# @purpose Lightweight TCP connect scan + banner grab for a host over a given port list. Not a replacement for nmap; for quick reachable-service checks.
# @params env HOST=ip-or-host (required); PORTS=comma list (default common); TIMEOUT=secs per port (default 3); CONCURRENCY=int (default 20)
# @output jsonl
import json, os, sys, socket, concurrent.futures as cf
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
host = os.environ.get("HOST") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not host: jline(error="HOST required"); sys.exit(2)
timeout = float(os.environ.get("TIMEOUT", "3")); conc = int(os.environ.get("CONCURRENCY", "20"))
DEFAULT = "21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9200,11211,27017"
ports = [int(p) for p in (os.environ.get("PORTS", DEFAULT)).split(",") if p.strip().isdigit()]
def scan(p):
    try:
        s = socket.create_connection((host, p), timeout=timeout)
    except Exception:
        return None
    banner = ""
    try:
        s.settimeout(timeout)
        if p in (80, 8080, 8000): s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(256).decode("latin-1", "replace").strip()
    except Exception: pass
    finally: s.close()
    return (p, banner)
openp = 0
with cf.ThreadPoolExecutor(max_workers=conc) as ex:
    for res in ex.map(scan, ports):
        if res:
            openp += 1; jline(port=res[0], state="open", banner=res[1][:200])
jline(summary=True, host=host, scanned=len(ports), open=openp)
