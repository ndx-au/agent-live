# Phase Fix Ledger — P10

- **Phase:** `P10` — Operational Qualification, Live `ndx-netd` Federation (`B01` / `Game 02`), Outbound Broker Setup & Template Adoption
- **Pass:** 1
- **Reviewed UTC:** 2026-12-30T15:44:12Z
- **Reviewed revision:** `0ff174e17b8fce66b1bd350a4ddcf0db8473063d` (`main`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 2 open · 0 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P10-S01` | `#43` | OPEN (reopened) | `0ff174e1` | FAIL | Code, Section 10 runbook, wizard parity, and Control `5b`/`5e` all PASS; Minor `F02` broken Section 10 anchor in `docs/subagent-workflow.md:228` introduced by `808cc66`. |
| `P10-S02` | `#44` | CLOSED | `09a01d27` / `0ff174e1` | PASS | Native 4-OS `Game 01.1` bootstrap/reruns, honest real-harness inventory, authenticated mesh, and separately verified SSH-independent remote watchdogs (`0` orphans, Control `5c`) verified; PyYAML and `SEC-06` clean. |
| `P10-S03` | `#45` | OPEN (reopened) | `270fe1d0` / `0ff174e1` | FAIL | Live two-host Mode 0/1/2 `B01` drill, Controls `5a`/`5d`/`5e`, and OpenBSD `unveil(2)` fix + seeded mutation PASS; Minor `F01` 6 references in `games/game-02.md` cite unpushed worktree SHA `c8733c04...` instead of `main` `270fe1d0...` (production code & `docs/` proven identical; no re-drill needed). |
| `P10-S04` | `#46` | CLOSED | `0ff174e1` / `1487fba9` | PASS | 5/5 three-way byte-for-byte SHA-256 parity (`deploy/skills` == offline embedded binary bundle == `ndx-dev-template` PR #2 `1487fba9`), deprecated `alchat/` absent, `8/8` template tests, 3/3 CodeQL `SUCCESS`, `check-docs-flags.sh`, PyYAML, and `SEC-06` clean. |
| `P10-S05` | `#47` | OPEN | `0ff174e1` | OPEN | Pass 1 gate review posted; held open pending `F01` & `F02` fixes and Pass 2 verification. |

## Open findings

- [ ] **F01** (`Minor`) — **Slice:** `P10-S03` (`#45`) · **Ref:** `games/game-02.md:6,44,53,112,114,115` (Gate 3)
  - **First seen:** Pass `1` (`0ff174e17b8fce66b1bd350a4ddcf0db8473063d`) · **Last checked:** Pass `1` (`0ff174e17b8fce66b1bd350a4ddcf0db8473063d`)
  - **Defect:** `games/game-02.md` records `tested_revision: "c8733c0434885007f22f2a36288e472a3b81a69a"` and cites `c8733c0` / `c8733c0434885007f22f2a36288e472a3b81a69a` in six locations (lines 6, 44, 53, 112, 114, 115). That commit SHA was an unpushed local worktree commit superseded by the cherry-picked `main` commit `270fe1d0f2cfe9790bdda83f73e217b7f0373a46`, so the SHA cited in the public `B01` qualification report does not exist on `main` or GitHub.
  - **Reproduce:** Run `git branch -a --contains c8733c0434885007f22f2a36288e472a3b81a69a` and `gh api repos/ndx-au/agent-live/commits/c8733c0434885007f22f2a36288e472a3b81a69a`.
  - **Expected vs observed:** Expected `tested_revision` and `interop_fixes_committed` in `games/game-02.md` to reference a published `main` revision (`270fe1d0f2cfe9790bdda83f73e217b7f0373a46` / `270fe1d`, matching `#45`); observed empty `git branch --contains` output and `HTTP 422: No commit found for SHA: c8733c0434885007f22f2a36288e472a3b81a69a`.
  - **Required to close:** Replace the six `c8733c0...` references in `games/game-02.md` with `270fe1d0f2cfe9790bdda83f73e217b7f0373a46` (`270fe1d`), re-verify PyYAML `yaml.safe_load`, `scripts/check-docs-flags.sh`, and `SEC-06` hygiene, and record the fix commit on `#45`. *(No live `B01` re-drill required: `git diff c8733c0 270fe1d` across production Go source, `docs/`, and `deploy/` is empty.)*

- [ ] **F02** (`Minor`) — **Slice:** `P10-S01` (`#43`) · **Ref:** `docs/subagent-workflow.md:228` (Gate 1 docs sync)
  - **First seen:** Pass `1` (`0ff174e17b8fce66b1bd350a4ddcf0db8473063d`) · **Last checked:** Pass `1` (`0ff174e17b8fce66b1bd350a4ddcf0db8473063d`)
  - **Defect:** Commit `808cc662e056e6e92c53655c8ad237af8114c93f` renamed `docs/install.md` Section 10 from ``## 10. M3 `ndx-ip` Sovereign Overlay Federation (`--peer` & `--direct-broker`)`` to ``## 10. M3 `ndx-ip` Sovereign Overlay Federation (`--peer`, `--ndx-broker-socket` & `--ndx-ingress-socket`)``, breaking the cross-document anchor link in `docs/subagent-workflow.md:228`.
  - **Reproduce:** Run `git grep -n 'install\.md#' -- .` and compare against `docs/install.md:427`.
  - **Expected vs observed:** Expected anchor `install.md#10-m3-ndx-ip-sovereign-overlay-federation---peer---ndx-broker-socket----ndx-ingress-socket`; observed stale anchor `install.md#10-m3-ndx-ip-sovereign-overlay-federation---peer----direct-broker`.
  - **Required to close:** Update the Section 10 anchor in `docs/subagent-workflow.md:228`, re-run `scripts/check-docs-flags.sh` and `python3 -m unittest discover -s tests -v`, and record the fix commit on `#43`.

## Verified fixed (awaiting full phase clearance)

*(None yet — Pass 1)*
