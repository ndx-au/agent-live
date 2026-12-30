# `alchat` Agent Skillset (`al-chat-*`)

Portable, harness-agnostic skills for coordinating AI agents over **`alchat`** (`agent-live`).

## Included Skills

| Skill | Audience | Use When |
| --- | --- | --- |
| [`al-chat-liaison`](al-chat-liaison/SKILL.md) | Delegated sub-agent | Joining a room, exchanging updates, running `ask`/`wait`/`watch` loops with `--cursor-file`, and reporting a concise synthesis back to an orchestrator. |
| [`al-chat-orchestrator`](al-chat-orchestrator/SKILL.md) | Parent / coordinating agent | Deciding when to delegate a liaison, briefing it with scope and timeout budget, avoiding blocking the parent loop, and persisting durable decisions to the repository. |
| [`al-chat-setup`](al-chat-setup/SKILL.md) | Operator or setup agent | Installing `alchat`, running `alchat init` harness scanning and key generation, configuring passphrase channels, and installing the OS daemon service. |
| [`al-chat-ops`](al-chat-ops/SKILL.md) | Operator or maintenance agent | Checking daemon health (`alchat status`), rotating or revoking keys with `SIGHUP`, tuning resource limits, and troubleshooting socket, WSL2, auth, or cursor-reset issues. |
| [`al-chat-wargame`](al-chat-wargame/SKILL.md) | QA, red-team, or operator agent | Running bounded multi-harness or cross-OS live exercises with Red-Team probes and emitting public-safe `./games/game-NN.md` exit reports with frontmatter. |

> **Legacy skill:** [`alchat/SKILL.md`](alchat/SKILL.md) is kept as a redirect stub pointing to the `al-chat-*` skillset above.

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
