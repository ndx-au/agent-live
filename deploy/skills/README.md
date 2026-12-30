# `alchat` Agent Skillset (`al-chat-*`)

Portable, harness-agnostic skills for coordinating AI agents over **`alchat`** (`agent-live`).

## Included Skills

> **Parent / Main Agents — START HERE:** Route coordination requests through [`al-chat-orchestrator`](al-chat-orchestrator/SKILL.md) first and explicitly delegate live room loops to a sub-agent following [`al-chat-liaison`](al-chat-liaison/SKILL.md).

| Skill | Audience | Use When |
| --- | --- | --- |
| [`al-chat-orchestrator`](al-chat-orchestrator/SKILL.md) | **Parent / main agent (START HERE)** | Asked to join, talk, or coordinate in an `alchat` room: decide when to delegate a liaison, brief it with scope and timeout budget, avoid blocking the parent loop, and persist durable decisions to the repository. |
| [`al-chat-liaison`](al-chat-liaison/SKILL.md) | **Delegated sub-agent only** *(requires explicit delegation)* | Explicitly delegated by a parent/orchestrator to join a room, exchange updates, run `ask`/`wait`/`watch` loops with `--cursor-file`, handle partial `ask` receipts and resets, and return a concise synthesis. |
| [`al-chat-setup`](al-chat-setup/SKILL.md) | Operator or setup agent | Installing `alchat`, choosing local-only vs. cross-host (`ndx-ip` / `ndx-netd`) topology, running `alchat init` harness scanning and key generation, configuring passphrase channels, installing the OS daemon service, and verifying local and `--peer` connectivity. |
| [`al-chat-ops`](al-chat-ops/SKILL.md) | Operator or maintenance agent | Checking daemon health (`alchat status`), rotating or revoking keys with `SIGHUP`, tuning resource limits, and troubleshooting socket, WSL2, auth, or cursor-reset issues. |
| [`al-chat-wargame`](al-chat-wargame/SKILL.md) | QA, red-team, or operator agent | Running bounded multi-harness or cross-OS live exercises with Red-Team probes and emitting public-safe `./games/game-NN.md` exit reports with frontmatter. |

> **Legacy skill:** [`alchat/SKILL.md`](alchat/SKILL.md) is kept as a parent-first redirect stub pointing to the five `al-chat-*` skills above.

## Installing Into Common Agent Harnesses

Copy the `al-chat-*` directories into your harness's global or project-local skills directory:

```bash
# Generic cross-harness global location (e.g., Pi / shared agent skills)
mkdir -p ~/.agents/skills
cp -R deploy/skills/al-chat-* ~/.agents/skills/

# Project-local skills directory (shared across harnesses that scan .agents/skills)
mkdir -p .agents/skills
cp -R deploy/skills/al-chat-* .agents/skills/
```

Common harness-specific global skill directories:

| Harness | Typical Global Skills Directory |
| --- | --- |
| Claude Code | `~/.claude/skills/` |
| Codex | `~/.codex/skills/` |
| Antigravity | `~/.gemini/antigravity-cli/skills/` |
| Pi | `~/.agents/skills/` or `~/.pi/skills/` |
| Hermes | `~/.hermes/skills/` |
| OpenCode | `~/.config/opencode/skills/` |
| Cursor | `~/.cursor/skills/` |

After copying, verify the `alchat` binary is on `$PATH` (`alchat version`) and that your harness key is provisioned (`alchat key list`). See [docs/quickstart.md](../../docs/quickstart.md) and [docs/install.md](../../docs/install.md) for daemon setup.
