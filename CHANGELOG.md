# Changelog

All notable changes to conch are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Running `conch` with no arguments prints the CONCH wordmark figlet (the teal->green `conch`
  banner with tagline and version) above the help text on a terminal, exit code 0. Piped or
  redirected help stays plain with no ANSI escapes, and `conch --help` / `conch version` show no
  banner.
- `conch root` has its own banner: a red `ROOT` figlet (classic figlet "Standard" typeface, accent
  red -> deep blade red) with the caption `)))  ROOT · autonomous privilege escalation  █`. It is
  different from the teal->green `conch` wordmark printed by `conch listen` and from the `PWNED`
  figlet shown when root is obtained; hidden with `--quiet`, `--json` or when stderr is not a TTY.
- Faster `conch root`: cheap plan checks (sudo, capabilities, writable, groups) run first and their
  exploits are tried before the filesystem-wide SUID/SGID scan; the first working method wins.
  Spinner + timers on stderr for `root`, `enum`, `analyze` and `report`. `conch ls` renders each
  session as a colored rounded box. The CONCH wordmark banner is printed only by `conch listen`.

## [0.2.0] - 2026-12-29

### Added
- **fail2ban-client sudo privesc.** A `(ALL) NOPASSWD: /usr/bin/fail2ban-client` rule is now in the
  analyze knowledge base (high confidence) and in the autonomous root engine: it writes a config
  dir whose jail `actionstart` runs as root, restarts `fail2ban-client -c <dir> -v restart` to prove
  `id` -> `uid=0(root)` and leave a SUID bash copy, then execs it as the root shell (normalised to
  uid=0 and upgraded to a full bash TTY). The session's `user` is refreshed after a PTY upgrade so
  `conch ls` shows the root shell. Verified on Ubuntu with fail2ban 0.11.2.
- **Root shells are full TTYs.** After `conch root` or `conch listen --auto-root` obtains root, the
  handler runs its PTY upgrade inside the new root shell: an existing PTY whose shell was replaced
  by a rootify recipe (e.g. `/bin/sh`) is re-exec'd as interactive `bash` on the same PTY, and a
  non-PTY root shell gets the full `python3/script/socat`/static-helper PTY upgrade. `conch root`
  reports `full TTY (pty)` in its JSON (`root_tty`) and human output; `--auto-root` logs
  `session is now root (full TTY)` and `conch ls` shows `user: root`, `shell: pty`.
- **PWNED figlet.** When `conch root` actually obtains root it prints a colored ASCII `PWNED`
  figlet (one conch-palette color per letter: teal → green → accent red → blade red) before the
  report. Colors are only used on a terminal (`NO_COLOR` / `TERM=dumb` respected); piped output gets
  the plain figlet and `--json` stays machine-only. `conch listen --auto-root` prints the same art on
  stderr when it roots a session.
- `conch root <SESSION>` now drops you straight into the root shell: after a successful escalation it
  attaches to the session interactively (same raw relay as `conch attach`, `Ctrl-]` detaches). Use
  `--no-attach` (or `--json`) to only print the report. SUID python/perl rootify recipes and a
  post-rootify normalisation step now call `setgid(0)` + `setuid(0)`, so the resulting shell is a real
  `uid=0(root)` shell instead of only `euid=0(root)`.
- `conch --update` rebuilds the binary from the latest release tag pushed to the repository: it finds
  the source checkout (or clones into `~/.conch/src`), resolves the newest `vX.Y.Z` tag with
  `git ls-remote --tags`, fetches it, runs `cargo build --release --locked` and installs the fresh
  binary over the running executable.
- **Full-TTY upgrade for every Unix shell.** The connect-time upgrade now prefers `bash`, forces a
  usable `TERM` (`xterm-256color` instead of `dumb`), tries python3/python → `script` → busybox
  `script` → `socat`, and falls back to an embedded static PTY helper (`src/pty/`, x86_64 + aarch64)
  uploaded to `/tmp` for minimal targets with no python/script/socat (e.g. bare Alpine). Sessions that
  already have a PTY are detected and normalised instead of re-spawned.
- `conch upgrade <SESSION>` and the control-API `upgrade` op retry the upgrade on demand;
  `resize` op + automatic terminal-size sync in `conch attach` keep the remote PTY matched to the
  operator's window.
- **Autonomous root escalation.** `conch root <SESSION>` enumerates, builds a concrete exploit plan
  (NOPASSWD sudo, SUID, `cap_setuid` interpreters, writable `/etc/passwd`/sudoers, docker group),
  executes each candidate, verifies euid 0 from the output and runs the matching rootify command so
  the interactive session itself becomes a root shell. Reports every attempt (`--json`, `--out`).
- `conch listen --auto-root` escalates every new Unix session automatically on connect and writes
  `<log-dir>/<id>-root.json`.
- MCP tool `get_root` (11 tools total) for autonomous escalation from an AI client.

### Fixed
- Connect-time probe on interactive shells (`bash -i`, PTY line disciplines) no longer mistakes the
  echoed probe command for its output marker, so OS/user/host/cwd are filled in reliably.
- Root-shell normalisation now also zeroes the gid (`setgid(0)`) and falls back to ruby, php and
  `setpriv --reuid=0 --regid=0` when a SUID recipe leaves an `euid=0`-only shell; `cap_setuid`
  recipes only call `setuid(0)` (the capability does not grant `setgid`).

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

[0.2.0]: https://github.com/giuskywalkerxyz/conch/releases/tag/v0.2.0
[0.1.0]: https://github.com/giuskywalkerxyz/conch/releases/tag/v0.1.0
