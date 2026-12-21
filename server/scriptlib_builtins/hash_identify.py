# @name hash_identify
# @lang python
# @tags crypto,hash,identify
# @risk low
# @purpose Identify a hash's likely algorithm(s) from length, charset and prefix ($2y$, $6$, aad3b435..., etc). Pure heuristic; routes you to hash_lookup (fast unsalted) or hashcat (salted/slow). No network.
# @params env HASH=digest (required); or argv[1]
# @output jsonl
import json, os, sys, re
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
h = (os.environ.get("HASH") or (sys.argv[1] if len(sys.argv) > 1 else "")).strip()
if not h: jline(error="HASH required"); sys.exit(2)
cands = []
if h.startswith("$2") and h[3] == "$": cands.append(("bcrypt", "hashcat -m 3200", "slow"))
if h.startswith("$6$"): cands.append(("sha512crypt", "hashcat -m 1800", "slow"))
if h.startswith("$5$"): cands.append(("sha256crypt", "hashcat -m 7400", "slow"))
if h.startswith("$1$"): cands.append(("md5crypt", "hashcat -m 500", "slow"))
if h.startswith("$apr1$"): cands.append(("apache-md5", "hashcat -m 1600", "slow"))
if h.startswith("$argon2"): cands.append(("argon2", "argon2 (not in hashcat default)", "slow"))
if h.startswith("{SSHA}"): cands.append(("ldap-ssha1", "hashcat -m 111", "fast-salted"))
if re.fullmatch(r"[0-9a-fA-F]{32}", h):
    cands += [("MD5", "hash_lookup / hashcat -m 0", "fast-unsalted"),
              ("NTLM", "hash_lookup / hashcat -m 1000", "fast-unsalted"),
              ("MD4", "hashcat -m 900", "fast-unsalted"),
              ("LM", "hashcat -m 3000", "fast-unsalted")]
if re.fullmatch(r"[0-9a-fA-F]{40}", h):
    cands += [("SHA1", "hash_lookup / hashcat -m 100", "fast-unsalted"),
              ("MySQL4.1+", "hashcat -m 300 (strip leading *)", "fast-unsalted")]
if re.fullmatch(r"\*[0-9A-Fa-f]{40}", h):
    cands.append(("MySQL5 (*SHA1(SHA1(pw)))", "hashcat -m 300", "fast"))
if re.fullmatch(r"[0-9a-fA-F]{64}", h): cands.append(("SHA256", "hashcat -m 1400", "fast-unsalted"))
if re.fullmatch(r"[0-9a-fA-F]{128}", h): cands.append(("SHA512", "hashcat -m 1700", "fast-unsalted"))
if re.fullmatch(r"[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", h): cands.append(("NTLMv1-ish or salted md5", "hashcat", "varies"))
if ":" in h and re.search(r"aad3b435b51404eeaad3b435b51404ee", h, re.I):
    cands.append(("LM:NTLM pwdump line", "hashcat -m 1000 (use NT part)", "fast"))
if re.search(r"\$krb5(tgs|asrep)\$", h): cands.append(("Kerberos", "hashcat -m 13100/18200", "slow"))
if h.startswith("$DCC2$") or h.startswith("$DCC$"): cands.append(("MSCache", "hashcat -m 2100/1100", "slow"))
for name, crack, cls in cands: jline(candidate=name, crack_with=crack, class_=cls)
jline(summary=True, length=len(h), candidates=len(cands),
      hint="fast-unsalted -> try hash_lookup first; slow -> hashcat with a small targeted wordlist")
