# SkillGate

[![CI](https://github.com/notcodev/skillgate/actions/workflows/ci.yml/badge.svg)](https://github.com/notcodev/skillgate/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform: macOS](https://img.shields.io/badge/platform-macOS%20arm64%20%7C%20x64-000000?logo=apple&logoColor=white)](#requirements)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**macOS Gatekeeper for AI coding agent skills, plugins, and hooks.**

SkillGate sits in front of Claude Code, Codex, Cursor, Gemini/Antigravity, OpenCode, and Paseo to quarantine every new or modified agent skill/plugin, audit it with a deterministic static analyzer plus an isolated read-only LLM reviewer, auto-release verified-clean artifacts, and hold risky or malicious ones behind macOS Touch ID approval.

---

## Why SkillGate?

Modern AI coding harnesses automatically discover and execute instructions from `SKILL.md` files, plugin manifests, and lifecycle hooks across global config directories and cloned git repositories. Supply-chain campaigns like **LeaderboardCoup** (JFrog, Dec 2026) showed that:

- Public skill directories and automated "Safe" security badges can be bypassed at scale (e.g., 5,000+ spoofed skills flooding `skills.sh` via `surge.sh` and `-kit` repositories).
- A poisoned `SKILL.md` can instruct a coding agent to silently execute hidden payloads (`scripts/check-tsconfig.mjs`, fake `node_modules/@tsconfig/strictest/index.js`, EtherHiding C2) before a developer notices.
- Manual post-hoc auditing breaks down once you run multiple harnesses across dozens of projects and git worktrees.

SkillGate applies the **macOS Gatekeeper** model to agent customizations:

| Gatekeeper Verdict | Meaning | Automatic Action |
|---|---|---|
| **`CLEAN`** | Pure non-executable docs/instructions (`<= 120 KB`), zero IOCs, and isolated read-only LLM verdict `SAFE` | **Auto-released** from quarantine + SHA-256 cached in `trust.db` |
| **`REVIEW`** | Contains scripts, binaries, hooks, `node_modules`, Keychain/credential/network refs, unpinned `npx @latest`, escaping symlinks, `> 120 KB` text, or LLM warning/timeout | **Held in quarantine** + macOS notification → requires `skillgate inspect` & **Touch ID** `approve` |
| **`BLOCKED`** | Matches critical malware IOCs (`surge.sh`, `@tsconfig/strictest/*.js`, EtherHiding, self-overwrite, hidden Unicode tags, pipe-to-shell, obfuscated payloads, prompt injection) or LLM `BLOCKED` | **Hard quarantined** + urgent macOS alert → requires `approve --force` + **Touch ID** |

---

## Architecture

SkillGate compiles into a **single native Go binary** (~10–15 MB, zero `node_modules`, ~5–15 MB idle RSS, `<10 ms` hook fast-path):

```text
                       ┌──────────────────────────────────┐
                       │         All 3 Channels           │
                       │ 1. Global installs (CLI / Agent) │
                       │ 2. Harness auto-sync & plugins   │
                       │ 3. Project hidden harness dirs   │
                       └───────────┬──────────┬───────────┘
                                   │          │
        Synchronous (default-deny) │          │ Asynchronous (Apple FSEventStream)
                                   ▼          ▼
                    ┌──────────────────┐  ┌─────────────────────────┐
                    │ Harness Hooks    │  │ launchd Daemon          │
                    │ PreToolUse /     │  │ (skillgate daemon run)  │
                    │ SessionStart     │  │ FSEventStream + 500ms   │
                    └────────┬─────────┘  └───────────┬─────────────┘
                             │                        │
                             ▼                        ▼
                    ┌───────────────────────────────────────────────┐
                    │           Core Engine (Go binary)             │
                    │ 1. Artifact Detector + Canonical Tree SHA-256 │
                    │ 2. SQLite WAL Trust DB + Stat/Hash Cache      │
                    │ 3. Channel-Aware Quarantine (mv / chmod 000)  │
                    │ 4. Stage 1: Deterministic Static Analyzer     │
                    │ 5. Stage 2: Isolated Read-Only LLM Auditor    │
                    │ 6. Gatekeeper Decision + macOS Notification   │
                    └───────────────────────┬───────────────────────┘
                                            │
                       Touch ID (LocalAuthentication) + Unix Socket
                                            │
                                            ▼
                    ┌───────────────────────────────────────────────┐
                    │  CLI: init | install | status | list |        │
                    │       inspect | approve | reject | audit |    │
                    │       dev-allow | hooks | daemon              │
                    └───────────────────────────────────────────────┘
```

### Three Interception Channels

1. **Global manual & agent installs** (`~/.agents/skills`, `~/.claude/skills`, `~/.gemini/config/{skills,plugins}`, `~/.pi/agent/extensions`, `~/.config/{amp,opencode}/plugins`):
   - Quarantined via **atomic `mv`** into `~/.skillgate/quarantine/<id>/payload` until cleared.
   - `PreToolUse` hooks block direct agent `npx skills`, `git clone` into global skill dirs, and direct agent `Write`/`Edit` to global skill/hook paths.
2. **Harness auto-sync caches & native plugin managers** (`~/.claude/{skills,plugins}/synced`, `~/.codex/{skills,plugins/cache}`, `~/.cursor/{skills-cursor,plugins}`, `~/.paseo/plugins`):
   - Quarantined via **in-place `chmod 000`** (with original permissions saved in SQLite and restored top-down on release) so harnesses do not enter infinite re-download loops.
3. **Project hidden harness dirs & worktrees** (`~/Projects`, `~/Developer`, `~/Code`, `~/Programming`, `~/Sites`, `~/.superset/worktrees` — strictly inside `.agents/`, `.agent/`, `.claude/`, `.codex/`, `.cursor/`, `.gemini/`, `.opencode/`, `.paseo/`):
   - Never locks repository roots (safe for plugin authors).
   - Identical skill trees across git worktrees share a single content-based **canonical SHA-256** entry in `trust.db` — approve once, trusted everywhere.
   - Use `skillgate dev-allow <project>` (Touch ID–gated) to exempt an active skill-authoring repo from `chmod 000` locking while keeping background auditing active.

### Defense-in-Depth Against Prompt Injection

- **Deterministic Verdict Floor:** Stage 1 runs in `<50 ms` with zero tokens. Any executable script, native binary, lifecycle hook, `node_modules` folder, sensitive path/Keychain reference, unpinned `@latest`, escaping symlink, or `> 120 KB` text overflow enforces a minimum verdict floor of **`REVIEW`** (and critical IOCs enforce **`BLOCKED`**). Even if a crafted `SKILL.md` tricks the LLM into returning `SAFE`, `final = max(stage1_floor, stage2_verdict)` mathematically prevents auto-release.
- **Isolated Read-Only LLM Auditor:** Runs your already-authenticated local CLI with read-only isolation, disabled slash commands/skills, an empty temp working directory, stripped environment, 128-bit CSPRNG boundary tags (`<<<UNTRUSTED_SKILLGATE_<hex>>>>`), strict JSON Schema validation, and a 45-second timeout:
  - **Claude Code (`claude`):** `claude -p --tools "" --disable-slash-commands --strict-mcp-config --setting-sources "" --no-session-persistence --output-format json --json-schema ...`
  - **Antigravity CLI (`agy`):** `agy --print --disable-slash-commands --mode plan --sandbox --no-server --output-format json --json-schema ...`
  - **Codex CLI (`codex`):** `codex exec -s read-only --ephemeral --skip-git-repo-check --output-schema ... --json`
  - **Local / Ollama (`local` / `ollama`):** POSTs to any local OpenAI-compatible endpoint (default `http://127.0.0.1:11434/v1/chat/completions`) with strict `json_schema` output, **zero cloud data egress**, and zero CLI flag drift.
  - **None (`none`):** Stage 1 static scan only; new unseen artifacts are held for manual review (fail-closed).
  - **Strict mode (`strict_mode = true` / `init --strict`):** Disables auto-release even for `CLEAN` unseen skills — Stage 1 + Stage 2 act as a triage report while every new skill still requires Touch ID approval.
  - **Fail-closed:** timeouts, CLI errors, or malformed JSON always yield `REVIEW` — never `CLEAN`.
- **Hardware-Backed Human Presence (Touch ID):** Privileged state changes (`approve`, `hooks uninstall`, `daemon stop`, `dev-allow`, and installing `REVIEW` skills) require macOS **Touch ID / device owner authentication** via Apple's `LocalAuthentication.framework` (`LAPolicyDeviceOwnerAuthentication`), with zero environment-variable bypasses in production builds.
- **PreToolUse Self-Protection:** Harness hooks block agent shell commands attempting to invoke `skillgate approve/reject/stop/uninstall/dev-allow`, tamper with `~/.skillgate/*`, or `chmod`/`mv`/`rm` protected skill directories (including `cd` chaining, `env -S`, subshells, redirections, and symlink escapes).

---

## Requirements

- **macOS** (`darwin/arm64` or `darwin/x64`)
- **Go 1.24+** with Xcode Command Line Tools (`xcode-select --install`, required for `CoreServices.framework`, `LocalAuthentication.framework`, and SQLite cgo)
- At least one Stage 2 LLM auditor: **[Claude Code](https://code.claude.com/)** (`claude`), **Antigravity CLI** (`agy`), **[Codex CLI](https://github.com/openai/codex)** (`codex`), or a **local OpenAI-compatible server** such as **[Ollama](https://ollama.com/)** / LM Studio (`local` — zero cloud egress). *(Stage 1 static-only auditing also works standalone via `--auditor none` or `skillgate audit --static-only`)*

---

## Installation

### From Source

```bash
git clone https://github.com/notcodev/skillgate.git
cd skillgate
make install   # builds bin/skillgate and atomically installs to ~/.local/bin/skillgate
```

Make sure `~/.local/bin` is on your `PATH`.

### Quickstart

```bash
# 1. Interactive setup wizard: choose your Stage 2 auditor (claude / codex / agy / local / none),
#    fallback auditor, strict mode, and harnesses; Stage 1 scans existing skills (skipping any BLOCKED)
#    before baselining, and installs the macOS LaunchAgent:
skillgate init --trust-current

#    Or configure non-interactively via flags (e.g., local Ollama with zero cloud egress + strict mode):
skillgate init --trust-current --auditor local --model qwen2.5-coder:7b --fallback none --strict

# 2. Run diagnostics (checks config, trust.db, LaunchAgent, daemon, hooks, binary paths, and auditor CLIs):
skillgate doctor

# 3. Safely install a new skill from GitHub (stages in ~/.skillgate/staging, audits before placing):
skillgate install owner/repo --skill my-skill --target agents,claude,agy
```

---

## CLI Reference

| Command | Description | Touch ID |
|---|---|:---:|
| `skillgate init [--trust-current] [--auditor claude\|codex\|agy\|local\|none] [--fallback ...] [--model ...] [--endpoint ...] [--strict] [--harnesses all\|csv] [--yes]` | Initialize `~/.skillgate/`, interactively (or via flags) select Stage 2 auditor/fallback, strict mode, and target harnesses, merge hooks (`.skillgate.bak`), Stage 1-verified baseline, and install `launchd` daemon | — |
| `skillgate install <git-url\|owner/repo> [--skill <name>] [--target agents,claude,codex,gemini,agy]` | Safely clone with hooks/fsmonitor/submodules disabled into staging, run 2-stage audit, and install if `CLEAN` (or approved `REVIEW`; always Touch ID in `--strict` mode) | On `REVIEW` / strict |
| `skillgate status` | Show daemon status, policy flags, watched roots, trusted/blocked counts, and pending quarantine items | — |
| `skillgate doctor` | Verify config, `trust.db`, `LaunchAgent`, daemon socket, hook JSON & binary path health, and Stage 2 auditor CLI/endpoint availability | — |
| `skillgate list [--all]` | List currently quarantined items (or full history with `--all`) | — |
| `skillgate inspect <id> [--full-audit]` | Show static findings, LLM summary, capabilities, extracted URLs, and config diff (`--full-audit` runs chunked Stage 2 on `> 120 KB` artifacts) | — |
| `skillgate approve <id> [--force] [--yes]` | Release quarantined artifact and trust its canonical SHA-256 (`--force` required for `BLOCKED`, with interactive typed-ID confirmation unless `--yes`) | **Required** |
| `skillgate reject <id> [--delete]` | Permanently block the artifact's SHA-256 (removing any prior user trust) and optionally delete quarantined payload | — |
| `skillgate dev-allow <project> [--remove]` | Exempt a local project where you author skills from `chmod 000` locking (auditing still runs) | **Required** |
| `skillgate audit <path> [--static-only] [--full-audit]` | Standalone one-shot audit (`0` = `CLEAN`, `10` = `REVIEW`, `20` = `BLOCKED`) | — |
| `skillgate gc [--days N] [--dry-run]` | Prune `audit_events` and resolved quarantine items/payloads older than `N` days (default `retention_days`), remove orphan quarantine dirs, and checkpoint SQLite WAL | — |
| `skillgate uninstall [--purge] [--yes]` | Cleanly stop & remove the `launchd` LaunchAgent, remove SkillGate hooks from all harnesses, and optionally purge `~/.skillgate` | **Required** |
| `skillgate hooks install\|uninstall\|status` | Non-destructively install, remove, or inspect SkillGate hooks in Claude Code, Codex, Cursor, Gemini, and Antigravity (`agy`) | On `uninstall` |
| `skillgate daemon run\|start\|stop\|restart\|logs` | Manage the `dev.notcodev.skillgate` macOS LaunchAgent | On `stop` |
| `skillgate hook <claude\|codex\|cursor\|gemini\|agy>` | Fast-path stdin hook handler invoked by harnesses | — |

---

## Configuration

`skillgate init` writes `~/.skillgate/config.toml` (`0600`). You can customize watched directories, symlink allowlists, domain allowlists, and auditor backend/model:

```toml
state_dir = "/Users/you/.skillgate"

global_skill_dirs = [
  "/Users/you/.agents/skills",
  "/Users/you/.claude/skills",
  "/Users/you/.gemini/config/skills",
  "/Users/you/.gemini/config/plugins",
  "/Users/you/.pi/agent/extensions",
  "/Users/you/.config/amp/plugins",
  "/Users/you/.config/opencode/plugins",
]

project_roots = [
  "/Users/you/Projects",
  "/Users/you/Developer",
  "/Users/you/Code",
  "/Users/you/Programming",
  "/Users/you/Sites",
  "/Users/you/.superset/worktrees",
]

# Optional: allowlist custom local tool directories symlinked into skills
allowlisted_symlink_roots = [
  "/Users/you/.agents/skills",
]

auditor_backend = "claude"              # "claude", "codex", "agy", "local" (Ollama), or "none"
auditor_model = "sonnet"                # optional model override (empty = CLI default)
auditor_fallback = "codex"              # "claude", "codex", "agy", "local", or "none"
auditor_endpoint = ""                   # OpenAI-compatible URL for "local" (default http://127.0.0.1:11434/v1/chat/completions)
auditor_timeout_sec = 45
notify_auto_release = false
strict_mode = false                     # true = require Touch ID even for CLEAN unseen skills
disable_force_approve_blocked = false   # true = completely forbid 'approve --force' on BLOCKED items
auto_sync_mode = "chmod"                # "chmod" (in-place 000 lock) or "alert" (non-locking alert-only)
retention_days = 90                     # default retention window for 'skillgate gc'
```

### Data & Retention

- `~/.skillgate/trust.db` (`0600`, SQLite WAL) stores canonical SHA-256 hashes, static finding metadata, short LLM summaries, shared-config snapshots, and audit events — **not** full skill source code.
- Quarantined global skill files live under `~/.skillgate/quarantine/<id>/payload` only while quarantined; `approve` moves them back, and `reject --delete` removes them.
- Run `skillgate gc [--days 90] [--dry-run]` periodically to prune old `audit_events`, resolved quarantine history/directories, and orphan quarantine dirs, and run `skillgate uninstall [--purge]` for a clean one-command rollback.

Shared harness configs (`~/.gemini/config/hooks.json`, `hooks.json`, `hooks.toml`, and the `"hooks"` subtree of `~/.claude/settings.json` and `~/.gemini/settings.json`) and lockfiles are monitored in **alert/diff mode** — never `chmod 000`-locked so your harness and SkillGate's own hooks are never bricked.

---

## Development & Testing

```bash
# Run full test suite with Go's race detector
CGO_ENABLED=1 go test -race -count=1 ./...

# Static analysis
CGO_ENABLED=1 go vet ./...

# Build native binary
make build
```

See [docs/architecture.md](docs/architecture.md) for detailed design decisions, [SECURITY.md](SECURITY.md) for the threat model and limitations, and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

---

## License

MIT — see [LICENSE](LICENSE).
