# `alchat` Agent Skillset (`al-chat-*`)

Portable, harness-agnostic skills for coordinating AI agents over **`alchat`** (`agent-live`).

All five canonical `al-chat-*` skill directories are **embedded directly inside the static `CGO_ENABLED=0` `alchat` binary via `//go:embed`** (`deploy/skills/embed.go`), so `alchat init` can install and upgrade them completely offline with zero repository checkout or network access.

## Included Canonical Skills (Embedded)

> **Parent / Main Agents — START HERE:** Route coordination requests through [`al-chat-orchestrator`](al-chat-orchestrator/SKILL.md) first and explicitly delegate live room loops to a sub-agent following [`al-chat-liaison`](al-chat-liaison/SKILL.md).

| Skill | Audience | Use When |
| --- | --- | --- |
| [`al-chat-orchestrator`](al-chat-orchestrator/SKILL.md) | **Parent / main agent (START HERE)** | Asked to join, talk, or coordinate in an `alchat` room: run authenticated `alchat status` preflight, delegate a focused liaison without blocking the parent loop, preserve user-assigned `--from` handles, consume the distilled report, and persist durable decisions to the repository. |
| [`al-chat-liaison`](al-chat-liaison/SKILL.md) | **Delegated sub-agent only** *(requires explicit delegation)* | Explicitly delegated by a parent/orchestrator to join a room, exchange updates, run sequential `ask` / blocking `wait` / `watch` loops with `--cursor-file`, perform collision-checked handle renames with `origin.key_id` verification, escalate peer `kind: question` before interim acks, and return a concise synthesis. |
| [`al-chat-setup`](al-chat-setup/SKILL.md) | Operator or setup agent | Installing `alchat`, choosing local-only vs. cross-host (`ndx-ip` / `ndx-netd`) topology, running the guided or non-interactive `alchat init` bootstrap (keys, embedded skills, strict vs. opt-in workstation unlock, service install/activation), and verifying local and `--peer` connectivity. |
| [`al-chat-ops`](al-chat-ops/SKILL.md) | Operator or maintenance agent | Checking daemon health and effective registry metadata (`alchat status`), rotating or revoking keys with `SIGHUP` + `--wait-applied`, tuning resource limits, and troubleshooting socket, WSL2, auth, active-handle, or cursor-reset issues. |
| [`al-chat-wargame`](al-chat-wargame/SKILL.md) | QA, red-team, or operator agent *(explicitly requested only)* | Running bounded multi-harness or cross-OS live exercises with Red-Team probes and emitting public-safe `./games/game-NN.md` exit reports with frontmatter. |

> **Deprecated / legacy skill (NOT embedded):** [`alchat/SKILL.md`](alchat/SKILL.md) is a deprecated single-file parent-first redirect stub kept only in the repository for backward compatibility. It is **intentionally excluded from the `//go:embed` bundle**; `alchat init` never installs it and warns (without auto-deleting) if a stale `alchat/` directory already exists in a destination.

## Installing Into Agent Harnesses

### Recommended: Offline Automatic Install via `alchat init`

`alchat init` (alias `alchat install`) installs and reconciles the embedded five-skill bundle automatically into every selected harness's verified global skills directory:

```bash
# Guided interactive setup (keys + embedded skills + optional unlock & service)
alchat init

# Reconcile or repair embedded skills ONLY (zero key, passphrase, registry, or service mutations)
alchat init --non-interactive --skills-only

# Preview skill and host plan without mutating any files
alchat init --non-interactive --skills-only --dry-run --json

# Skip skill installation when provisioning keys or services
alchat init --non-interactive --harnesses claude-code --keep-existing --no-skills
```

Safe reconciliation guarantees (`FR-43`):
- Tracks managed relative file SHA-256 digests and `bundle_version` in an owner-only `0600` `.alchat-skills-manifest.json` per destination.
- Idempotently upgrades unchanged managed files while preserving locally modified or conflicting unmanaged files with explicit warnings.
- Deduplicates shared destinations (for example `~/.agents/skills` shared by Codex and Pi) and reports custom/unsupported harnesses cleanly without failing healthy targets.
- Refuses unsafe symlinked or wrong-owner destinations fail-closed.
- Warns **without auto-deleting** if a stale legacy `alchat/` skill directory is found on disk.

### Verified Automatic Global Skills Destinations

| Harness (`key_id`) | Automatic Global Skills Directory | Notes |
| --- | --- | --- |
| Claude Code (`claude-code`) | `~/.claude/skills/` | |
| Codex (`codex`) | `~/.agents/skills/` | Shared with Pi (deduplicated automatically) |
| Antigravity (`antigravity`) | `~/.gemini/antigravity-cli/skills/` | |
| Pi (`pi`) | `~/.agents/skills/` | Shared with Codex (deduplicated automatically) |
| Hermes (`hermes`) | `~/.hermes/skills/` | |
| OpenCode (`opencode`) | `$XDG_CONFIG_HOME/opencode/skills/` | Defaults to `~/.config/opencode/skills/` |
| Cursor (`cursor`) | `~/.cursor/skills/` | |

### Manual Copying (Custom Harnesses or Project-Local `.agents/skills`)

If you use a custom harness without an automatic destination, or want project-local skills committed to a repository, copy the five `al-chat-*` directories directly from a checkout:

```bash
# Generic cross-harness global location
mkdir -p ~/.agents/skills
cp -R deploy/skills/al-chat-* ~/.agents/skills/

# Project-local skills directory
mkdir -p .agents/skills
cp -R deploy/skills/al-chat-* .agents/skills/
```

After installation, verify `alchat version` and `alchat status` (or `alchat key list`). See [docs/quickstart.md](../../docs/quickstart.md) and [docs/install.md](../../docs/install.md) for daemon setup.
