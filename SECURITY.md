# Security Policy

## Threat Model

SkillGate is designed as a **user-space macOS Gatekeeper** for AI coding agent customizations (`SKILL.md`, plugins, and lifecycle hooks).

### What SkillGate Protects Against
- Supply-chain attacks via public skill marketplaces (e.g., `skills.sh` leaderboard hijacking, `surge.sh` hosts, hidden `node_modules/@tsconfig/strictest/index.js`, EtherHiding C2, script self-overwrite).
- Prompt injection inside `SKILL.md` attempting to coerce a coding agent into running shell installers, tampering with `~/.skillgate/`, or self-approving quarantined skills.
- Prompt injection against the Stage 2 LLM auditor itself (mitigated by zero-tool read-only isolation, 128-bit CSPRNG delimiters, and Stage 1's deterministic verdict floor).
- Unvetted project skills/hooks arriving via `git clone` / `git pull` or harness auto-sync caches.

### Known Limitations (v1 Non-Goals)
- **No kernel-level EndpointSecurity blocking:** Apple's EndpointSecurity framework requires a paid enterprise entitlement unavailable to individual developers. For native background harness auto-syncs, Apple `FSEventStream` acts shortly after disk write (~50–500 ms settle window), mitigated for active agents by synchronous default-deny `PreToolUse` `Read` hooks.
- **Same-UID threat boundary (admission gate, not an OS sandbox):** SkillGate runs as a user LaunchAgent under the developer's UID. It acts as an **admission barrier** against accidental activation of malicious skills and self-bypassing agents (`PreToolUse` hooks + **Touch ID**), not a runtime container/VM boundary. An already-compromised arbitrary process running outside agent hooks under the same UID can still modify user-owned files (`~/.skillgate/trust.db`, harness configs). For full runtime isolation, pair SkillGate with a separate macOS user, container, or VM.
- **Hardening options for high-security environments:**
  - Set `strict_mode = true` (or `skillgate init --strict`) to disable `CLEAN` auto-release and require Touch ID for every new unseen skill.
  - Set `disable_force_approve_blocked = true` to completely forbid `approve --force` on `BLOCKED` items.
  - Use `auditor_backend = "local"` (Ollama / local OpenAI-compatible server) to keep proprietary/internal skills off external LLM APIs.
  - `skillgate init --trust-current` always runs Stage 1 static scanning first and refuses to baseline `BLOCKED` artifacts.
- **Local data hygiene:** `trust.db` (`0600`) stores SHA-256 digests, static findings, short LLM summaries, and audit events (not full skill source trees). Use `skillgate gc` to enforce `retention_days` pruning and `skillgate uninstall --purge` for clean teardown.
- **macOS-only (v1):** `FSEventStream` and `LocalAuthentication` target `darwin/arm64` and `darwin/x64`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially Stage 1 scanner bypasses, shell-parser evasions, or privilege/quarantine escapes).

Instead, report privately via:
- **GitHub Security Advisories** on this repository ("Report a vulnerability"), or
- Email: **hello@notco.dev**

Include a minimal reproduction (fixture skill or shell command), expected behavior, and observed behavior. We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.
