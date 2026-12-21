---
name: hash-cracking
description: "Invoke this skill when you recover password hashes on an authorized target (NTLM/NTDS dumps, MD5/SHA1 app hashes, /etc/shadow, DB leaks). It routes a hash to the fastest path that still respects the budget: instant offline lookup for unsalted fast hashes, then hashcat/john wordlist+rules, then registering every recovered password into the credential-reuse chain for spraying and lateral movement."
---

# Hash cracking and credential reuse

Authorized targets only. A recovered hash is a lead; a recovered **password that
is registered and reused** is the impact. Never crack hashes you were not
authorized to obtain, and keep cracking inside the engagement's compute budget.

## Decision order (cheapest first)

1. **Identify the hash.** Use `hash_identify` (length, charset, prefix like
   `$2y$`, `$6$`, `aad3b435...`). Record algo + whether it is salted/slow.
2. **Unsalted fast hash (MD5 / NTLM / SHA1)? Look it up first.** Call the
   `hash_lookup` tool with the digest(s). It answers in milliseconds from a
   precomputed wordlist DB — the modern rainbow-table replacement. Every hit is
   a free crack; skip straight to step 5.
3. **Miss, or salted/slow hash → hashcat/john.** Run in the sandbox with a
   budget cap (see below). Fast hashes (`-m 1000` NTLM, `-m 0` MD5, `-m 100`
   SHA1) run rockyou + rules in minutes. Slow hashes (bcrypt `-m 3200`, sha512crypt
   `-m 1800`, Kerberos `-m 13100/19700`) only get a **small** targeted wordlist —
   never burn hours on bcrypt+rockyou.
4. **Still uncracked?** Record the hash as a fact with its algo and stop; do not
   loop. A denied/over-budget crack is a lead for later, not a blocker.
5. **Register every recovered password into the reuse chain** (this is the point):
   - `record_fact` the `(identity, hash, plaintext, source)`.
   - Add it to the credential store as a `CredentialAccount`
     (`username`/`password`, plus `endpoint`/`protocol` when known) so the
     spray/lateral/pivot steps consume it automatically.
   - Note password **patterns** (season+year, company name) — they seed rule-based
     cracking and spraying of the *other* accounts.

## hash_lookup (offline DB)

- Tool `hash_lookup` reads a prebuilt SQLite at `$ARTEX_HASHDB`
  (default `/opt/hashdb/hashes.sqlite`). Pass `hash` or `hashes` (hex); `algo`
  defaults to `auto` (32 hex → tries MD5 then NTLM, 40 hex → SHA1). `user:hash`
  and `LM:NT` forms are accepted.
- Build/refresh the DB with `arsenal/hashkit/wordlist_to_hashdb.py`:
  ```
  python3 wordlist_to_hashdb.py rockyou.txt -o /opt/hashdb/hashes.sqlite --algos md5,ntlm,sha1
  ```
  Raw-digest BLOB keys + `WITHOUT ROWID` keep rockyou×3-algo around a few hundred
  MB — two orders of magnitude smaller than classic rainbow tables, and a lookup
  is a single index seek. Mount `/opt/hashdb` read-only into the sandbox; do not
  bake large DBs into the image.

## hashcat / john budget discipline

- Both are in the sandbox image. Launch **async** with an explicit cap: a runtime
  limit (`--runtime=900` for hashcat) and a scoped wordlist/ruleset. Poll the
  job; write cracks back to the graph as they land via the potfile/`--show`.
- Prefer rockyou + `best64.rule` / `OneRuleToRuleThemAll` for fast hashes. For
  slow hashes, use a curated short list (observed patterns, OSINT terms, company
  words) only.
- Keep the potfile per-engagement; a repeat `--show` re-emits previously cracked
  hashes for free. Never upload target hashes to an online cracking service.

## OPSEC / scope

- Cracking is offline and quiet, but obtaining the hashes (DCSync, NTDS, shadow)
  is not — that noise belongs to the step that dumped them.
- Treat recovered passwords as sensitive engagement data: store in the credential
  store, report in findings, never echo them outside ARTEX's evidence gates.
