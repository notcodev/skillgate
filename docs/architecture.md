# Architecture

This document summarizes SkillGate's security model, package structure, and design trade-offs.

## Core Design Principles

1. **Gatekeeper tiered release:**
   - Trusted canonical SHA-256 hashes pass in milliseconds via SQLite `path_cache`.
   - Unseen non-executable pure-text artifacts (`<= 120 KB`) with zero static findings and Stage 2 `SAFE` verdict auto-release automatically.
   - Anything executable (scripts, binaries, hooks, `node_modules`), sensitive (Keychain/credentials/browser/wallet references), unpinned (`npx -y ...@latest`), or oversized (`> 120 KB`) cannot auto-release — Stage 1 enforces a deterministic `REVIEW` or `BLOCKED` verdict floor.
2. **Fail-closed everywhere:**
   - LLM timeouts, malformed JSON, missing verdict fields, store errors, and unreachable daemon sockets on unknown reads all fail closed (`REVIEW` or deny).
3. **Zero-`EMFILE` macOS watching:**
   - Uses Apple's recursive `FSEventStream` API (`github.com/fsnotify/fsevents`) with an O(1) pure-string `IsInterestingPath` filter (zero `stat` syscalls per event), a 500 ms per-artifact settle debouncer, and a TTL suppress set to prevent self-triggering loops.
4. **Channel-specific quarantine mechanics:**
   - **Channel 1 (Global user skills/plugins):** atomic `mv` into `~/.skillgate/quarantine/<id>/payload` + `meta.json` (preserving payload safely if a rollback move fails).
   - **Channel 2 (Harness auto-sync caches):** in-place `chmod 000` with saved original modes in SQLite and top-down `0700` → child → dir restore on release, avoiding infinite re-download loops.
   - **Channel 3 (Project hidden harness directories):** in-place `chmod 000` strictly inside hidden harness subdirectories (`.agents`, `.agent`, `.claude`, `.codex`, `.cursor`, `.gemini`, `.opencode`, `.paseo`), never on repository roots.
   - **Shared hook configs & lockfiles:** audit + unified diff alerting only (never locked or moved).
5. **Hardware-backed human presence:**
   - Privileged actions (`approve`, `hooks uninstall`, `daemon stop`, `dev-allow`, and `install` on `REVIEW`) invoke macOS `LocalAuthentication.framework` (`LAPolicyDeviceOwnerAuthentication`, Touch ID with macOS password fallback) with no environment-variable bypass in production builds.

## Package Map

| Package | Responsibility |
|---|---|
| `cmd/skillgate` | CLI entrypoint (`flag`-based, zero extra CLI framework deps) and dependency wiring |
| `internal/config` | TOML config defaults, atomic `0600` persistence, `dev_allowed_projects` matching |
| `internal/artifact` | Channel/Kind detection, Channel 3 hidden-dir & lockfile scoping, canonical SHA-256 tree hash, symlink cycle/escape detection, `settings.json` `"hooks"` subtree hashing |
| `internal/store` | SQLite WAL persistence (`trusted_hashes`, `blocked_hashes`, `quarantine_items`, `path_cache`, `config_snapshots`, `audit_events`) |
| `internal/scanner` | Stage 1 deterministic IOC/risk scanner (LeaderboardCoup IOCs, binary magic headers, UTF-16/NUL bypass protection, UGC pipe-to-shell guard, 120 KB text cap) |
| `internal/auditor` | Stage 2 isolated read-only LLM auditor (`claude -p`, `agy --print --mode plan --sandbox`, `codex exec`, and zero-egress `local`/Ollama OpenAI-compatible HTTP backend), 128-bit CSPRNG delimiters, prioritized 120 KB packer + `--full-audit` chunker, bounded stdout/stderr & `WaitDelay` |
| `internal/quarantine` | Atomic `mv`, top-down `chmod 000` lock/restore with symlink-root protection, unified diff for alert-only configs |
| `internal/notify` | Injection-safe macOS notifications via constant `osascript` + `--` argv passing |
| `internal/auth` | Objective-C/cgo bridge (`-fobjc-arc`) to Apple `LocalAuthentication.framework` |
| `internal/ipc` | Local Unix domain socket (`~/.skillgate/skillgate.sock`, mode `0600`) for `suppress`, `wait_audit`, and `status` |
| `internal/engine` | End-to-end Gatekeeper orchestrator, SHA-256 audit deduplication, max-2 LLM concurrency semaphore, TOCTOU post-move/post-release rehashing, baseline seeding |
| `internal/watcher` | Apple `FSEventStream` daemon, O(1) noise filter (with LeaderboardCoup `node_modules/@tsconfig/strictest` exception), 500 ms debouncer, `launchd` LaunchAgent plist generator |
| `internal/hooks` | `<10 ms` `PreToolUse`/`SessionStart` handler (including Antigravity protojson contract, shell parser with `cd`/subshell/wrapper tracking, symlink-aware default-deny `Read`, Decision 3A `Write`/`Edit` policy) + idempotent non-destructive JSON hook installer with `.skillgate.bak` |
| `internal/installer` | Safe staged `git clone` (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `submodule.recurse=false`, `protocol.ext.allow=never`), `blocked_hashes` check, pre-trust + pre-suppress installation |
