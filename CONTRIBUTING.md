# Contributing to SkillGate

Thanks for your interest in contributing to SkillGate!

## Development Setup

- **Platform:** macOS (`darwin/arm64` or `darwin/x64`)
- **Go:** 1.24+
- **Xcode Command Line Tools:** `xcode-select --install` (for cgo `CoreServices`, `LocalAuthentication`, and SQLite)

```bash
git clone https://github.com/notcodev/skillgate.git
cd skillgate
CGO_ENABLED=1 go test -race -count=1 ./...
CGO_ENABLED=1 go vet ./...
make build
```

## Guidelines

- **Follow TDD for security rules and parsers:** Every new Stage 1 IOC rule (`internal/scanner`), shell-evasion guard (`internal/hooks`), or quarantine edge case (`internal/quarantine`, `internal/engine`) must include both positive (malicious/blocked) and negative (benign/no false positive) tests.
- **Never trigger live OS dialogs or external CLIs in unit tests:** Mock `auth.Authenticator`, `auditor.Runner`, and `osascript` command hooks so `go test ./...` runs cleanly headlessly and in CI.
- **Keep dependencies minimal:** SkillGate intentionally avoids heavy frameworks and runtime bloat. Discuss new third-party dependencies in an issue before adding them.
- **Never weaken fail-closed invariants:** Any error, timeout, or ambiguous parse in audit or hook paths must default to `REVIEW` or deny.
- **Security bugs:** Please report vulnerabilities privately per [SECURITY.md](SECURITY.md) rather than opening a public PR with an exploit.
