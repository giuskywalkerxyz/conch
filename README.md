<p align="center">
  <a href="https://github.com/giuskywalkerxyz/conch">
    <img src="assets/logo/conch.svg" alt="conch — AI-native reverse shell handler" width="100%">
  </a>
</p>

<p align="center">
  <em>The shell that listens.</em>
</p>

---

`conch` catches reverse shells and keeps them organized. It listens on one or more TCP ports, probes
every shell, auto-upgrades Unix shells to a full PTY, captures commands and transcripts, and moves
files — all behind one loopback JSON control API. On top of that API, **`conch mcp`** is a Model
Context Protocol server that enumerates a target and ranks privilege-escalation paths — each with
evidence, a ready-to-run command and a confidence level — so an AI client (Claude Code, Cursor, …)
can help you escalate.

Think `netcat`, but with organized sessions, automatic PTY upgrades and an AI-native privesc
workflow — in one fast Rust binary with no runtime dependencies.

## Install

Requires **Rust 1.85+**.

```console
root@giuskywalker:~# git clone https://github.com/giuskywalkerxyz/conch.git && cd conch
root@giuskywalker:~# cargo build --release        # → target/release/conch
```

## Usage

```console
root@giuskywalker:~# conch listen --listen 0.0.0.0:4444   # catch shells + serve control API
root@giuskywalker:~# conch ls                             # live sessions
root@giuskywalker:~# conch run s1 'id'                    # run a command, capture output
root@giuskywalker:~# conch attach s1                      # raw interactive shell · Ctrl-] detaches
root@giuskywalker:~# conch enum s1                        # 13 privilege-escalation checks
root@giuskywalker:~# conch analyze s1                     # ranked escalation candidates
root@giuskywalker:~# conch report s1 --out s1.md          # Markdown session report
root@giuskywalker:~# conch payloads --host 10.10.14.5 --port 4444
```

Let an AI client drive it — register the MCP server, then ask it to find a path to root on `s1`:

```console
root@giuskywalker:~# claude mcp add conch -- conch mcp --connect 127.0.0.1:31337
```

Run `conch help` for the full command reference; `--quiet` silences the startup banner. Architecture
diagrams and the brand kit live in [`docs/`](docs/).

<p align="center">
  <img src="docs/demo/conch-demo.gif" alt="Split view: a www-data reverse shell from websrv01 lands on the conch operator while the victim client holds it open; conch ranks the privilege-escalation paths, attaches (id shows uid=33 www-data), then auto-escalates the session to a full-TTY root shell (id shows uid=0 root, tty shows a real pty on websrv01)" width="100%">
</p>

## Authorized use only

`conch` handles real reverse shells and reads target data. Use it **only** against systems you own or
are explicitly authorized to test, within the scope of that authorization. The control API binds to
loopback by default — do not expose it on untrusted networks. You are responsible for lawful use.

## License

[MIT](LICENSE) © 2026 giuskywalkerxyz
