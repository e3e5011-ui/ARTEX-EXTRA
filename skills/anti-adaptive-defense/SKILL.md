---
name: anti-adaptive-defense
description: "Invoke this skill when a target shows signs of an adaptive defender — a self-tuning WAF, a canary/honeypot trip, encodings that worked then got blocked, deliberately malformed (parser-DoS) responses, whole-IP bans, or a polite automated-agent reply. It tells you how to read the signals, when to retreat instead of escalating, and how to avoid giving an adaptive defender free training data. Also covers egress-fingerprint hygiene (JA3-vs-UA) and signed-request replay windows."
---

# Facing an adaptive defender

Modern targets fight back. A live security agent or self-tuning WAF turns **every
new attempt into training data against you**: the more techniques you throw, the
better it models and blocks you, and it can ban your whole IP range, feed your
parser poisoned data, or lure you into a honeypot. The win condition is not
"try harder" — it is to recognize the situation early and stop escalating.

## Read the signals (use `defense_adaptivity_watch`)

Keep a short JSONL log of your recent attempts (`{"try":...,"status":...,"blocked":...,"body":...}`)
and run the `defense_adaptivity_watch` script on it. It scores:

- **Canary/honeypot trip** — a request to a path a normal user's browser would
  never hit (`/api/canary/...`, hidden endpoints found only by reading JS). This
  is an alarm, not a discovery. Cross-check first with `decoy_detect` and the
  `decoy-honeypot-detection` skill.
- **Worked-then-blocked** — an encoding/payload that succeeded and is now blocked.
  The defense is tuning to you in real time.
- **Parser-DoS dirty data** — a response crafted to hang your parser (infinite
  loop, zip bomb, billion laughs). Never bulk-parse untrusted responses; cap size
  and wrap decoding.
- **Whole-IP / subnet ban** — collateral lockout means the defender escalated past
  your single request.
- **Live-agent reply** — an HTTP 418 or a polite "automated security agent" / "new
  WAF rule" message. Treat as a definitive STOP.

Verdicts: **STOP** (retreat, record findings, notify operator), **SLOW** (passive
/manual only, widen intervals, avoid canary paths, no new auto-brute), **CONTINUE**
(no strong signal yet; proceed within budget and keep watching).

## The retreat rule

When the watch says STOP, or you independently see a live-agent reply or a canary
trip: **stop.** Do not swap one more encoding, one more proxy, one more payload.
- `record_fact` what you observed (the defense is adaptive; which signals).
- Report it as a finding — an adaptive defender is itself a material result.
- Hand back to the operator. Escalating further only improves their model of you
  and risks burning the engagement's whole egress range.

This complements ARTEX's built-in loop guards (`ARTEX_FAILLOOP_REPEAT`,
`ARTEX_ANTIPOLL_REPEAT`) and the merged intercept rules that fire on tool **input**
— the ArtexPot/decoy rule stops you *before* you hit a canary path. The adaptive-
defense judgment here is on tool **output** (the responses you get back), which the
intercept engine does not match on, so it is enforced by you: run
`defense_adaptivity_watch`, and when it says STOP, stop. Do not route around a
honeypot/approval block with an alternate spelling, proxy or tool.

## Egress fingerprint hygiene (JA3 vs UA)

A forged browser `User-Agent` over a Python/OpenSSL TLS stack is a WAF tell: the
JA3/JA4 handshake fingerprint won't match the browser the UA claims, and anti-bot
layers (the "5-second shield", Canvas/WebGL, TLS checks) flag it instantly.

- Run `tls_ja3_self` before a campaign to see what fingerprint our egress presents
  and whether it is browser-consistent.
- When it is NOT consistent, route target-facing traffic through the **real
  Chromium** (the playwright path in the sandbox), whose handshake and JS runtime
  match a browser, instead of a raw HTTP client with a spoofed UA.
- Do not forge hardware fingerprints (GPU render hash, machine code). ARTEX does
  not do this, and a fabricated hardware fingerprint fails cross-checks anyway.

## Signed-request replay windows

Before replaying a captured signed request (nonce/timestamp/HMAC params), measure
the server's freshness window with `replay_timing_probe`. A tight window (the
"500ms replay" defense) means a replay must land almost immediately or you must
recompute the signature — a late replay gets the account flagged. If the window is
tight and the signature is server-verified, replay is a dead end; pivot to
understanding how the signature is generated instead of brute-replaying.

## OPSEC summary

An adaptive defender rewards patience and punishes volume. Prefer passive recon,
one careful probe over a spray, the real browser over a spoofed client, and an
early honest "this target fights back" finding over a burned IP range and a
trained-up WAF.
