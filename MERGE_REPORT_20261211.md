# ARTEX 5-lane merge report — 2026-12-11 (A2 + B2 + B3 + B4 + B5)

Date: 2026-12-11 17:10–17:40 UTC (2026-12-12 01:10–01:40 CST).
Base: `b-base` @ `6e702e8` (Lane A accepted token bundle + Lane B slice-1 postex plumbing).
Merge target: `/home/hatch/workspace/artex-improve/` (candidate copy only).
Status: **all 5 lanes ACCEPTED and merged. Nothing deployed, nothing uploaded, no Drive/Instabox/ying touched.**

## Verdicts

| Lane | Verdict | Independent verification (re-run by merge watcher, not taken from DONE) |
|---|---|---|
| A2 ContextWindowK pilot | **ACCEPT** | Zero production code change (tracked diff empty for A2; only `server/lane_a2_ctxwin_test.go` opt-in harness + `logs/lane-a2/`). `defaultWindowK` still 200 (`agent/provider.go:110`). Saved-fixture resolution recheck `TestLaneA2SavedRuntimeResolution` re-run **PASS** in the merged tree; its 4 evidence files byte-identical after the run. The 32×32 main experiment was not re-run (the harness itself refuses when evidence exists; relies on DONE evidence + prior management verification). No planner/worker change. |
| B2 PrivEsc | **ACCEPT** | 12/12 files hash-match `logs/lane-b2-files.json`. Shared diffs privesc-only (`postex/policy.go`, `postex/shell.go`, `server/assembly.go`, `server/postex.go`, `server/postex_test.go`). Main-copy `go build` 0, `go vet` 0, `go test -race ./postex` **34 top-level / 162 total PASS, 0 FAIL** (19 base + 15 new = 34, matches DONE's 17-new-tests claim). Server/intercept/traffic gates ok. |
| B3 Lateral | **ACCEPT** | 7/7 file hashes match DONE exactly. Diff scope = exactly the 3 allowed shared files, additive. Worktree `go build` 0, `go vet` 0, lateral race **22 top-level / 125 total PASS**, full postex **41/175**, 0 FAIL, 0 race. One transient `link: mapping output file failed: no space left on device` on the first lateral run (2 GiB `/var/tmp` tmpfs); re-run passed. |
| B4 Persist | **ACCEPT** | Diff purely additive: `policy.go` +20/-0, `server/postex.go` +22/-0, `server/assembly.go` +3/-0; forbidden files clean. Worktree `go build` 0, `go vet` 0, `TestPersist` **21 top-level / 95 total PASS** (21+74, matches DONE), full postex **40/145**, 0 FAIL. |
| B5 C2 | **ACCEPT** | 7/7 file hashes match DONE exactly. Diff purely additive: `policy.go` +20/-0, `server/postex.go` +27/-0, `server/assembly.go` +3/-0; forbidden files clean. Worktree `go build` 0, `go vet` 0, `TestC2` **17 top-level / 85 total PASS** (17+68, matches DONE), full postex **36/135**, gates ok, 0 FAIL, 0 race. |

No lane was rejected. No DONE claim failed verification.

## B2 cyber_policy flag — checked

The parent note said B2's log showed a xingchi `cyber_policy` flag near the end. Correction:
`cyber_policy` flag errors are in `logs/lane-b2-glm.log` (the earlier GLM run, lines 406/950), not in
the xingchi run. The xingchi `logs/lane-b2.log` (10 lines) ends with two opencode
`Failed to execute statement` errors after the DONE file was written (15:22 UTC); the session then
stopped. The flag did not touch the delivered code: all 12 B2 files hash-match and all B2 checks
were independently re-run green above. No action needed.

## B5 DONE false-positive — what happened

At 17:02 UTC the first watcher recorded BOTH DONE and exited, but `TASK_LANE_B5_DONE.md` was
gone by 17:04. Cause: the B5 session wrote DONE after its first verification round, then
self-found a data-retention issue (registration state kept a full policy snapshot that could
carry other capabilities' approved commands), removed DONE, changed the code to store only the
policy SHA-256 + endpoint metadata, added
`TestC2RegistrationRetainsPolicyFingerprintWithoutCommandText`, re-ran the full suite green
(C2 17/68, postex 36/99), and rewrote DONE at 17:05 UTC. The session stopped at ~17:06 UTC.
A B5-only watcher was restarted; it confirmed the rewritten DONE at 17:10:14 UTC and exited.
The merged B5 is the corrected version (hashes above match the rewritten DONE).

## Merge method and conflicts resolved

Order: A2, B2 (already in the main copy — verified in place), then B3, B4, B5.
Each of B3/B4/B5 was committed to its lane branch first (DONE marker and `docs/` excluded):
`lane-b3` cc3f73c, `lane-b4` 5870316, `lane-b5` 4cf6c05. Patches via
`git diff b-base <lane-branch>`; `git apply --check` then `git apply` in the main copy.

`git apply` failed on the shared files every time (each lane's patch is diffed against b-base,
while the main copy already carries the earlier lanes), so all shared-file hunks were merged
by hand. Every conflicting hunk was purely additive; nothing was forced, nothing dropped:

| File | Conflict / resolution |
|---|---|
| `postex/policy.go` (B3) | B2's PrivEsc fields occupy the same struct/switch regions. Added by hand: `net/http` import, `Lateral` const + `Policy.Lateral` + `LateralCommands`/`PivotAgents` maps, `Enabled` case, `Validate` `!p.Lateral` + `validateLateral()` block, `pivots`/`lateralOps` maps + `Pivot`/`SMBExec`/`WinRM`/`WinRMTransport`/`TaskFiles` factories, `New()` init, `CloseTask` pivot collection + `closePivot`, `Close()` pivot/op ids, `Reap` `reapLateral` + pivot-lease skips. Verified afterwards: merged `policy.go` differs from B3's copy only by B2 lines (plus gofmt alignment). |
| `postex/policy.go` (B4) | Added by hand: `Persist` const/field, `PersistCommands` map + comment, `Enabled` case, `Validate` `validatePersistPolicy` block (first), `persist` map, `PersistApply` factory + comment, `CloseTask` `queuePersistTask`, `Close()` persist ids, `Reap` `reapPersist`. |
| `postex/policy.go` (B5) | Added by hand: `C2` field (const lives in `postex/c2.go:23`), `Enabled` case, `Validate` C2 endpoint-policy recursion block (placed first, before B4's Persist block, so a C2-only policy cannot slip past the all-off early return), `c2Agents` map, `CloseTask` `closeC2Task`, `Reap` `reapC2` + `c2Protocol` lease skips in both lease loops. Verified afterwards: merged `policy.go` differs from B5's copy only by B2/B3/B4 lines (plus gofmt alignment). |
| `server/assembly.go` (B4) | B3's Lateral block sits where B4's patch expected the Persist block. Added `if policy.Persist { PersistTools... }` after the Lateral block. |
| `server/assembly.go` (B5) | Added `if policy.C2 { C2Tools... }` before the MSF block (B5's placement). |
| `server/postex.go` (B4) | Added `persistApproval` handling in the `Approve` closure (before B3's lateral redaction), the `PersistApply = nil` comment block, and the `if p.Persist` live-task gate in `putPostexPolicy`. |
| `server/postex.go` (B5) | Added `C2ApprovalActivity` redaction in the `Approve` closure and the `if p.C2` gate block (endpoint + port guard checks) in `putPostexPolicy` before the guard-validation comment. |
| `docs/postex-lab.md` | Gitignored in all copies; merged by hand. Main copy had B1 + B2 (204 lines). Appended each lane's own section verbatim from its worktree copy: B3 lines 110–151, B4 lines 110–140, B5 lines 110–158. Final file 326 lines, SHA-256 `f6993e154844c7f36ad3547503b4d44e77ea309dae496a067af8d42917f08358`, sections B1/B2/B3/B4/B5 in order. (Base sections differ slightly between copies — B2 edited the switch-count line and the table — but only the lane sections were copied, so this is unaffected.) |

Non-shared files (new `postex/*.go`, `*_test.go`, `skills/*/`) applied cleanly via `git apply`
with `--exclude` of the three shared files, and their hashes still match the DONE reports
after the merge (`lateral.go` 13c6fdf1…, `lateral_test.go` c5e0a55d…, `c2.go` b6efead8…,
`c2_test.go` c9c55f29…).

Incident during merge: a blanket `go fmt ./server/` reformatted 11 upstream server files that
were not gofmt-clean at b-base. All 11 were reverted with `git checkout` (only `assembly.go`
and `postex.go` were kept, as intentionally edited); afterwards only the intended files are
modified. Lesson: run `gofmt -w` on single files only.

## Final merged checks (main copy, Go 1.26.10)

Toolchain note: `/usr/local/go/bin/go` disappeared during this run (B4/B5 DONEs report the same);
verification used the module-cache toolchain
`/var/tmp/gomodcache/golang.org/toolchain@v0.0.1-go1.26.10.linux-amd64/bin/go`
(`go version go1.26.10 linux/amd64`, `GOTOOLCHAIN=local`). `/var/tmp` is a 2 GiB tmpfs that
hit ~98% during B3/B4/B5 runs and broke linking once; final runs used
`GOCACHE=/var/cache/artex-lane-b5/gocache`, `GOTMPDIR=/var/cache/artex-lane-b5/gotmp`
(root disk). Shared caches were not deleted.

| Check | Result |
|---|---|
| `go build ./...` | EXIT 0 (after each lane merge and final) |
| `go vet ./postex ./intercept ./traffic ./server` | EXIT 0 |
| `go test -race -count=1 ./postex` (final) | EXIT 0; **94 top-level / 467 total PASS, 0 FAIL, 0 DATA RACE** (19 base + 15 B2 + 22 B3 + 21 B4 + 17 B5 = 94 ✓) |
| `go test -race -count=1 -p=1 ./intercept ./traffic ./server -run 'TestRequiredApproval\|TestPostAccessGuard\|TestPostexPolicy'` | EXIT 0; all three packages ok |
| `TestLaneA2SavedRuntimeResolution` (opt-in, `ARTEX_LANE_A2_FIXTURE=1`) | PASS in the merged tree |

## Merged tree state

- Branch `b-base` @ `6e702e8`, merge left **uncommitted in the working tree** (candidate delivery
  convention; committing is a management decision).
- Tracked modifications (5 files): `postex/policy.go` (+130/-29, mostly gofmt realignment
  of the struct/factory blocks),
  `postex/shell.go` (B2 only, +18/-1), `server/assembly.go` (+12/-0), `server/postex.go` (+91/-2),
  `server/postex_test.go` (B2 only, +2/-2). `git diff --stat`: 253 insertions, 34 deletions.
- New files (13 + 3 skill dirs): `postex/privesc.go`, `privesc_evidence.go`,
  `privesc_policy.go`, `privesc_test.go`, `postex/lateral.go`, `lateral_test.go`,
  `postex/persist.go`, `persist_test.go`, `postex/c2.go`, `c2_test.go`,
  `server/lane_a2_ctxwin_test.go`, `server/postex_privesc.go`, `server/postex_privesc_test.go`,
  `skills/lateral/`, `skills/persist/`, `skills/c2/`.
- `docs/postex-lab.md`: 326 lines, B1 + B2 + B3 + B4 + B5 sections (gitignored, hand-merged).
- Lane branches committed for the record: `lane-b3` cc3f73c, `lane-b4` 5870316, `lane-b5` 4cf6c05.
  Their DONE markers were excluded from the commits and remain untracked in the worktrees.
- Cross-checks: merged `assembly.go` wires all five capabilities (`MSFTools`, `CallbackTools`,
  `LateralTools`, `PersistTools`, `C2Tools`, `ShellSessionTools` + `PrivEscTools`);
  merged `postex.go` carries `PersistApply = nil`, `PersistApprovalAudit`,
  `C2ApprovalActivity`, `IsLateralTool` redaction and the per-capability `putPostexPolicy` gates.

## EVIDENCE_GAPs carried forward (unchanged by the merge)

- **A2**: EG-PG (no isolated PG/full ARTEX service), EG-QUALITY (no real-model finding quality),
  EG-EXHAUSTED (no engine/worker run), EG-BILL-CACHE (no real tokenizer/prices/bill),
  EG-REPRESENTATIVENESS (marker summarizer + non-MicroCompact tool are constructed-easy samples),
  EG-VARIATION (single对照 pair). Planner 100K pilot **not** recommended on this evidence.
- **B2**: B2-P1 (no real PTY/target binding/process-tree reaping), B2-P2 (ten enumerations
  unverified on real Linux/Windows/containers), B2-P3 (no real PG+service integration),
  B2-P4 (no real privesc-mechanism success evidence; container UID 0 ≠ host root).
  Lane B slice-1 B1–B5 gaps not closed by this lane.
- **B3**: no real ligolo agent/proxy (production Pivot factory empty), Impacket not
  installed (production SMBExec empty), no real SMB/WinRM target or test account,
  no real PG+service integration, and no real remote reclamation/network evidence.
- **B4**: no real target; no real platform persistence validation (schtasks/sc/Run key/cron/
  systemd); server keeps `PersistApply=nil` (no real executor); no real PG+service integration;
  removal queue is in-process only (no crash/VM-restart recovery, no standalone operator
  removal channel after task end/service shutdown).
- **B5**: no real agent; no real channel (no real HTTP/TLS/agent auth/NAT); no real PG+service
  integration; explicitly **not a complete C2 server** (no payload/implant/stager/shellcode,
  evasion, encrypted channel, domain fronting, UI, multi-tenancy, agent persistence control);
  queue does not survive process restart, no auto-retry after take; no cross-system atomic
  transaction between PG audit and memory.

## Notes for management

- All five lanes are mock/local-verified candidates only. No real target, real payload,
  real agent, real PTY, real PG+service integration anywhere in the merged tree.
- Next lane per B5 DONE: cloud post-exploitation (needs its own task book scoping cloud
  accounts/authorization). Not started.
