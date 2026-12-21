#!/usr/bin/env python3
"""Import the merged arsenal custom-tools and set skill visibility on a running
ARTEX instance. Intercept rules are NOT imported here: the six arsenal safety
rules are seeded natively by db.seedDefaultInterceptRulesV4 on startup.

Usage:
    ARTEX_BASE=http://127.0.0.1:8080 ARTEX_TOKEN=... python3 import_arsenal.py

Idempotent: a custom tool whose key already exists is skipped (not overwritten).
Set ARTEX_FORCE=1 to PUT-update existing tools instead of skipping.
"""
import json, os, sys, urllib.request, urllib.error, glob

BASE = os.environ.get("ARTEX_BASE", "http://127.0.0.1:8080").rstrip("/")
TOKEN = os.environ.get("ARTEX_TOKEN", "")
FORCE = os.environ.get("ARTEX_FORCE", "") not in ("", "0")
HERE = os.path.dirname(os.path.abspath(__file__))

# Skills to make visible per agent. These are the 11 newly merged skill dirs;
# edit the agent list to taste. Visibility is a per-(agent, skill) DB row.
NEW_SKILLS = [
    "ad-engagement-contract", "c2-operations", "end-to-end-pentest",
    "exploit-development", "pentest-internal-network", "pentest-mobile",
    "pentest-web-methodology", "post-exploitation", "red-team-operations",
    "redirector-operations", "web-exploitation",
]
SKILL_AGENTS = ["worker", "pentest", "mainagent", "auto", "retester"]


def call(method, path, body=None):
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if TOKEN:
        req.add_header("Authorization", "Bearer " + TOKEN)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, str(e)


def existing_tool_keys():
    st, body = call("GET", "/api/tools/custom")
    if st != 200:
        st, body = call("GET", "/api/tools")
    try:
        d = json.loads(body)
        items = d if isinstance(d, list) else d.get("tools") or d.get("items") or []
        return {t.get("key") for t in items if isinstance(t, dict)}
    except Exception:
        return set()


def main():
    tools = sorted(glob.glob(os.path.join(HERE, "custom-tools", "*.json")))
    have = existing_tool_keys()
    for f in tools:
        spec = json.load(open(f))
        key = spec["key"]
        if key in have and not FORCE:
            print("skip (exists):", key); continue
        if key in have and FORCE:
            st, body = call("PUT", "/api/tools/custom/" + key, spec)
        else:
            st, body = call("POST", "/api/tools/custom", spec)
        print(("ok  " if 200 <= st < 300 else "FAIL %d " % st) + key,
              "" if 200 <= st < 300 else body[:200])

    # Skill visibility: enable each new skill for each agent.
    for ag in SKILL_AGENTS:
        for sk in NEW_SKILLS:
            st, body = call("POST", "/api/agents/%s/skills/%s/toggle" % (ag, sk),
                            {"enabled": True})
            tag = "ok  " if 200 <= st < 300 else "note %d " % st
            print("%svisible %s/%s" % (tag, ag, sk),
                  "" if 200 <= st < 300 else "(set in UI if route differs)")
    print("\nIntercept rules: seeded natively on startup (intercept_default_rules_v4).")


if __name__ == "__main__":
    main()
