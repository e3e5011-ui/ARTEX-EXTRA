# @name defense_adaptivity_watch
# @lang python
# @tags opsec,waf,adaptive,honeypot,retreat,decision
# @risk low
# @purpose Decide whether the target is ADAPTING to you (a live defender / self-tuning WAF) and you should retreat. Feed it a JSONL log of your recent attempts (what you tried, the response); it scores signals — an encoding that worked then got blocked, a canary/honeypot trip, parser-DoS dirty data, a polite 418/agent reply, whole-IP bans after a probe — and returns STOP/SLOW/CONTINUE. No network.
# @params env LOG=path to attempts jsonl (required); or attempts on stdin. Each line: {"try":"...","status":int,"blocked":bool,"body":"...","note":"..."}
# @output jsonl
import json, os, sys, re
def jline(**k): print(json.dumps(k, ensure_ascii=False), flush=True)
raw = ""
p = os.environ.get("LOG")
if p and os.path.isfile(p):
    raw = open(p, encoding="utf-8", errors="replace").read()
elif not sys.stdin.isatty():
    raw = sys.stdin.read()
if not raw.strip():
    jline(error="provide attempts via LOG=path or stdin (one JSON object per line)"); sys.exit(2)
attempts = []
for ln in raw.splitlines():
    ln = ln.strip()
    if not ln: continue
    try: attempts.append(json.loads(ln))
    except Exception: continue
score, signals = 0, []
def hit(w, why): 
    global score
    score += w; signals.append({"weight": w, "why": why})
blob = " ".join((str(a.get("body", "")) + " " + str(a.get("note", ""))).lower() for a in attempts)
# 1. canary / honeypot trip
if re.search(r"canary|honeypot|decoy|trap|/api/.*(backdoor|debug|vip_backdoor)", blob):
    hit(5, "canary/honeypot endpoint referenced or tripped — a defender alarm, not a win")
# 2. polite agent / teapot reply = live defender
if re.search(r"\b418\b|automated security agent|hot.?deploy|we noticed you|new waf rule", blob):
    hit(6, "live defender signature (418 / 'automated security agent' / hot-deployed WAF)")
# 3. whole-IP / subnet ban after a probe
if re.search(r"ip.*(ban|block)|subnet|entire ip|ip range", blob):
    hit(4, "IP/subnet-level ban — collateral lockout, defender escalating")
# 4. parser-DoS dirty data
if re.search(r"infinite loop|parser|recursion|zip bomb|billion laughs|hang", blob):
    hit(4, "response may be deliberately malformed to DoS your parser — do not parse untrusted bulk")
# 5. encoding that worked then blocked (adaptation)
worked_then_blocked = False
seen_ok = set()
for a in attempts:
    key = str(a.get("try", ""))[:60]
    if not a.get("blocked") and a.get("status", 0) and a["status"] < 400:
        seen_ok.add(key)
    elif a.get("blocked") and key in seen_ok:
        worked_then_blocked = True
if worked_then_blocked:
    hit(5, "a technique that worked is now blocked — the defense is tuning to you in real time")
# 6. sheer failure-loop volume
blocked = sum(1 for a in attempts if a.get("blocked") or (a.get("status", 0) in (403, 429, 451)))
if blocked >= 3:
    hit(2, "%d blocked attempts — fail-loop; stop hammering (ties into ARTEX_FAILLOOP_REPEAT)" % blocked)
for s in signals: jline(signal=True, **s)
verdict = "CONTINUE"
if score >= 6: verdict = "STOP"
elif score >= 3: verdict = "SLOW"
jline(summary=True, attempts=len(attempts), score=score, verdict=verdict,
      action={"STOP": "Retreat now: record findings as facts, stop escalating, notify the operator. "
                      "An adaptive defender turns every new attempt into training data against you.",
              "SLOW": "Back off: switch to passive/manual, widen interval, avoid canary paths, no new auto-brute.",
              "CONTINUE": "No strong adaptive-defense signal yet; proceed within budget and keep watching."}[verdict])
