# Changelog

All notable changes to conch are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Full interactive TTY on `conch attach`: the PTY upgrade now prefers an
  interactive `/bin/bash` (falling back to `/bin/sh`), and attach forwards the
  operator's terminal size and live `SIGWINCH` resizes to the remote PTY and
  exports a sane `TERM`. Job control, Ctrl-C to the remote, tab-completion and
  full-screen programs (vim/less/top) work. New `resize` control op.

### Changed
- `conch attach` relay rewritten for a genuine full TTY: the local terminal is
  always restored on detach, exit, a terminating signal or a panic (RAII guard),
  and interactive stdin is read on a dedicated thread with per-keystroke
  forwarding, no line buffering and a flush after every write for near-instant
  (sub-millisecond on loopback) latency.

## [0.1.0] - 2026-12-28

### Added
- Initial public release of **conch**, an AI-native reverse shell handler written
  in Rust with a privilege-escalation copilot exposed over MCP.
- `conch listen`: multi-listener TCP handler with automatic session tracking
  (`s1`, `s2`, …), connect-time probing (OS, user, host, cwd), best-effort Unix
  PTY upgrade (`python3` → `python` → `script`), per-session transcript ring
  buffers, per-session log files and a newline-delimited JSON control API on
  loopback (`ping`, `list`, `get`, `run`, `read`, `upload`, `download`, `kill`,
  `attach`).
- Sentinel-based command capture (`conch run`) that works on a plain `/bin/sh`
  without a TTY, with per-session serialization, timeout and partial output.
- Raw interactive relay (`conch attach`, detach with `Ctrl-]`) that leaves the
  session running and logging.
- Base64 file transfer (`conch upload`, `conch download`) with decoder fallbacks
  (`base64 -d`, `base64 -D`, `openssl base64 -d`).
- Privilege-escalation engine (`conch enum`, `conch analyze`, `conch report`):
  13 bounded POSIX-sh checks, structured summary parsing, an embedded
  GTFOBins/LOLBAS-style knowledge base with ranked candidates (evidence, command,
  why, confidence, reference), kernel/sudo version hints and a Markdown report.
- `conch mcp`: stdio Model Context Protocol server (JSON-RPC 2.0) with 10 tools —
  `list_sessions`, `get_session`, `run_command`, `read_output`, `enumerate`,
  `analyze_privesc`, `session_report`, `upload_file`, `download_file`,
  `generate_payloads` — and a per-session enumeration cache.
- Reverse-shell payload generator (`conch payloads`) for Unix (bash, sh, nc,
  ncat, socat, python3, perl, php, ruby, node, busybox, curl) and Windows
  (PowerShell, PowerShell base64, ncat, nc).
- Unit tests for every module plus a loopback end-to-end CLI/MCP test suite
  (`tests/cli_e2e.rs`) and GitHub Actions CI (rustfmt, clippy, tests, release
  build, release-binary smoke test).
- Prebuilt v0.1.0 binaries for macOS (arm64, amd64) and Linux (amd64, arm64,
  static musl) with SHA-256 checksums on the GitHub release.
- Visual identity shared with github.com/giuskywalkerxyz (brand assets in
  `docs/brand/`, architecture diagrams in `docs/diagrams/`).

[0.1.0]: https://github.com/giuskywalkerxyz/conch/releases/tag/v0.1.0
