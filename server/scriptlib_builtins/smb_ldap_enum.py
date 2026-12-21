# @name smb_ldap_enum
# @lang python
# @tags network,smb,ldap,ad,enum,wrapper
# @risk medium
# @purpose Wrapper around nmap SMB NSE scripts and anonymous LDAP rootDSE enumeration. Uses nmap when present (sandbox has it); LDAP via raw socket (stdlib). Authorized internal targets only.
# @params env HOST=ip (required); MODE=smb|ldap|both (default both); TIMEOUT=secs (default 60)
# @output jsonl
import json, os, sys, socket, subprocess, shutil
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
host = os.environ.get("HOST") or (sys.argv[1] if len(sys.argv) > 1 else "")
if not host: jline(error="HOST required"); sys.exit(2)
mode = os.environ.get("MODE", "both"); timeout = int(os.environ.get("TIMEOUT", "60"))
if mode in ("smb", "both"):
    if shutil.which("nmap"):
        scripts = "smb-os-discovery,smb-security-mode,smb-enum-shares,smb-enum-users,smb2-security-mode"
        try:
            r = subprocess.run(["nmap", "-Pn", "-p", "139,445", "--script", scripts, host],
                               capture_output=True, text=True, timeout=timeout)
            jline(tool="nmap-smb", output=(r.stdout or "")[:8000], err=(r.stderr or "")[:500])
        except subprocess.TimeoutExpired:
            jline(tool="nmap-smb", error="timed out after %ss" % timeout)
    else:
        jline(tool="nmap-smb", error="nmap not found in PATH")
if mode in ("ldap", "both"):
    # anonymous LDAP rootDSE query (stdlib raw BER) — best-effort
    try:
        s = socket.create_connection((host, 389), timeout=min(timeout, 10))
        # BIND anonymous + SearchRequest for rootDSE (baseObject, filter objectClass=*)
        bind = bytes.fromhex("300c020101600702010304008000")
        s.sendall(bind); br = s.recv(4096)
        bound = len(br) > 0 and br[0] == 0x30
        search = bytes.fromhex("30250201026320040004000a01000a010002010002010001010087046f626a656374a0003000")
        s.sendall(search); sr = s.recv(8192); s.close()
        text = sr.decode("latin-1", "replace")
        attrs = [a for a in ("namingContexts", "defaultNamingContext", "dnsHostName",
                             "domainFunctionalLevel", "supportedLDAPVersion", "rootDomainNamingContext")
                 if a in text]
        jline(tool="ldap", port=389, anonymous_bind=bound, rootdse_attrs=attrs,
              excerpt="".join(c if 32 <= ord(c) < 127 else "." for c in text)[:600])
    except Exception as e:
        jline(tool="ldap", port=389, error=str(e))
jline(summary=True, host=host, mode=mode)
