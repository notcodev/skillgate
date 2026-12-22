# Security Policy

## Threat Model

SkillGate is designed as a **user-space macOS Gatekeeper** for AI coding agent customizations (`SKILL.md`, plugins, and lifecycle hooks).

### What SkillGate Protects Against
- Supply-chain attacks via public skill marketplaces (e.g., `skills.sh` leaderboard hijacking, `surge.sh` hosts, hidden `node_modules/@tsconfig/strictest/index.js`, EtherHiding C2, script self-overwrite).
- Prompt injection inside `SKILL.md` attempting to coerce a coding agent into running shell installers, tampering with `~/.skillgate/`, or self-approving quarantined skills.
- Prompt injection against the Stage 2 LLM auditor itself (mitigated by zero-tool read-only isolation, 128-bit CSPRNG delimiters, and Stage 1's deterministic verdict floor).
- Unvetted project skills/hooks arriving via `git clone` / `git pull` or harness auto-sync caches.

### Known Limitations (v1 Non-Goals)
- **No kernel-level EndpointSecurity blocking:** Apple's EndpointSecurity framework requires a paid enterprise entitlement unavailable to individual developers. For native background harness auto-syncs, Apple `FSEventStream` acts shortly after disk write (~50–200 ms), mitigated for active agents by synchronous default-deny `PreToolUse` `Read` hooks.
- **Same-UID threat boundary:** SkillGate runs as a user LaunchAgent under the developer's UID. `PreToolUse` hooks block common shell evasion vectors (`cd` chaining, `env -S`, subshells, redirections, symlinks), and **Touch ID (`LocalAuthentication`)** enforces human presence on privileged `skillgate` operations, though an arbitrary already-compromised native binary running outside agent hooks under the same UID could still interact with user-owned files.
- **macOS-only (v1):** `FSEventStream` and `LocalAuthentication` target `darwin/arm64` and `darwin/x64`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially Stage 1 scanner bypasses, shell-parser evasions, or privilege/quarantine escapes).

Instead, report privately via:
- **GitHub Security Advisories** on this repository ("Report a vulnerability"), or
- Email: **hello@notco.dev**

Include a minimal reproduction (fixture skill or shell command), expected behavior, and observed behavior. We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.
