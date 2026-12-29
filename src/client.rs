//! Control-API client used by the CLI and the MCP server.
//!
//! Every control request is one newline-delimited JSON object sent over a fresh TCP connection to
//! `conch listen`'s control address; the answer is one JSON line. [`ControlClient::attach`] is the
//! exception: after the acknowledgement line the connection becomes a raw byte relay.

use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::protocol::{
    ControlRequest, ControlResponse, DownloadResult, RunResult, SessionInfo, UploadResult,
    DEFAULT_CONTROL,
};

/// How long to wait for the control-API TCP connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound for reading a single response line (large downloads are base64 in one line).
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Overall patience for one response; `Run` can legitimately take up to 600 s.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(900);

/// Resolve the default control address: `CONCH_CONTROL` env var, else `127.0.0.1:31337`.
pub fn default_addr() -> String {
    match std::env::var("CONCH_CONTROL") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => DEFAULT_CONTROL.to_string(),
    }
}

/// Client for the local control API of a running `conch listen`.
#[derive(Debug, Clone)]
pub struct ControlClient {
    pub addr: String,
}

impl ControlClient {
    /// Build a client for the control address `addr` (e.g. `127.0.0.1:31337`).
    pub fn new(addr: impl Into<String>) -> Self {
        Self { addr: addr.into() }
    }

    /// Build a client for the default address (`CONCH_CONTROL` or `127.0.0.1:31337`).
    pub fn with_default_addr() -> Self {
        Self::new(default_addr())
    }

    /// Open one TCP connection to the control API.
    async fn connect(&self) -> Result<TcpStream, String> {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Ok(Err(e)) => Err(format!(
                "cannot connect to conch control API at {}: {e} (is `conch listen` running?)",
                self.addr
            )),
            Err(_) => Err(format!(
                "timed out connecting to conch control API at {} (is `conch listen` running?)",
                self.addr
            )),
        }
    }

    /// Send one request and return the raw response. Transport failures are `Err`; an
    /// application-level failure is `Ok(ControlResponse { ok: false, .. })`.
    pub async fn request(&self, req: &ControlRequest) -> Result<ControlResponse, String> {
        let mut line = serde_json::to_string(req).map_err(|e| format!("encode request: {e}"))?;
        line.push('\n');

        let stream = self.connect().await?;
        let (rd, mut wr) = stream.into_split();
        wr.write_all(line.as_bytes())
            .await
            .map_err(|e| format!("send request to {}: {e}", self.addr))?;
        wr.flush()
            .await
            .map_err(|e| format!("send request to {}: {e}", self.addr))?;

        let mut rd = BufReader::new(rd);
        let mut buf = Vec::new();
        let n = tokio::time::timeout(RESPONSE_TIMEOUT, read_bounded_line(&mut rd, &mut buf))
            .await
            .map_err(|_| format!("timed out waiting for a response from {}", self.addr))?
            .map_err(|e| format!("read response from {}: {e}", self.addr))?;
        if n == 0 {
            return Err(format!(
                "conch control API at {} closed the connection without answering",
                self.addr
            ));
        }
        parse_response_line(&buf)
    }

    /// Send a request and unwrap `data`, turning `ok: false` into `Err(error)`.
    async fn call(&self, req: &ControlRequest) -> Result<Value, String> {
        self.request(req).await?.into_result()
    }

    // ------------------------------------------------------------ typed helpers

    /// `Ping` → `{"pong": true, "version": "..."}`.
    pub async fn ping(&self) -> Result<Value, String> {
        self.call(&ControlRequest::Ping).await
    }

    /// `List` → live sessions (accepts a bare array or `{"sessions": [...]}`).
    pub async fn list(&self) -> Result<Vec<SessionInfo>, String> {
        let data = self.call(&ControlRequest::List).await?;
        sessions_from_value(data)
    }

    /// `Get` → `{session: SessionInfo, transcript: "..."}` (plus any extra fields the handler adds).
    pub async fn get(&self, session: &str) -> Result<Value, String> {
        self.call(&ControlRequest::Get {
            session: session.to_string(),
            transcript_bytes: None,
        })
        .await
    }

    /// `Get` with an explicit transcript tail size in bytes.
    pub async fn get_with_transcript(
        &self,
        session: &str,
        transcript_bytes: Option<usize>,
    ) -> Result<Value, String> {
        self.call(&ControlRequest::Get {
            session: session.to_string(),
            transcript_bytes,
        })
        .await
    }

    /// `Run` → captured command output.
    pub async fn run(
        &self,
        session: &str,
        command: &str,
        timeout_ms: Option<u64>,
    ) -> Result<RunResult, String> {
        let data = self
            .call(&ControlRequest::Run {
                session: session.to_string(),
                command: command.to_string(),
                timeout_ms,
            })
            .await?;
        serde_json::from_value(data).map_err(|e| format!("unexpected Run response shape: {e}"))
    }

    /// `Read` → the transcript tail as text.
    pub async fn read(&self, session: &str, lines: Option<usize>) -> Result<String, String> {
        let data = self
            .call(&ControlRequest::Read {
                session: session.to_string(),
                lines,
            })
            .await?;
        Ok(text_from_read_value(&data))
    }

    /// `Read` → the raw `data` value (for `--json` output).
    pub async fn read_raw(&self, session: &str, lines: Option<usize>) -> Result<Value, String> {
        self.call(&ControlRequest::Read {
            session: session.to_string(),
            lines,
        })
        .await
    }

    /// `Upload` → bytes written on the target.
    pub async fn upload(
        &self,
        session: &str,
        local_path: &str,
        remote_path: &str,
    ) -> Result<UploadResult, String> {
        let data = self
            .call(&ControlRequest::Upload {
                session: session.to_string(),
                local_path: local_path.to_string(),
                remote_path: remote_path.to_string(),
            })
            .await?;
        serde_json::from_value(data).map_err(|e| format!("unexpected Upload response shape: {e}"))
    }

    /// `Download` → bytes saved locally.
    pub async fn download(
        &self,
        session: &str,
        remote_path: &str,
        local_path: &str,
    ) -> Result<DownloadResult, String> {
        let data = self
            .call(&ControlRequest::Download {
                session: session.to_string(),
                remote_path: remote_path.to_string(),
                local_path: local_path.to_string(),
            })
            .await?;
        serde_json::from_value(data).map_err(|e| format!("unexpected Download response shape: {e}"))
    }

    /// `Kill` → `{"session": ..., "killed": true}`.
    pub async fn kill(&self, session: &str) -> Result<Value, String> {
        self.call(&ControlRequest::Kill {
            session: session.to_string(),
        })
        .await
    }

    /// `Upgrade` → force a full-TTY upgrade attempt and return the resulting session state.
    pub async fn upgrade(&self, session: &str) -> Result<Value, String> {
        self.call(&ControlRequest::Upgrade {
            session: session.to_string(),
        })
        .await
    }

    /// `Resize` → set the target PTY size (`stty rows R cols C`).
    pub async fn resize(&self, session: &str, rows: u16, cols: u16) -> Result<Value, String> {
        self.call(&ControlRequest::Resize {
            session: session.to_string(),
            rows,
            cols,
        })
        .await
    }

    /// Push the local terminal size to a session's PTY (best effort; opens a short-lived
    /// control connection so it can be called from the attach relay loop).
    pub async fn push_resize(&self, session: &str, rows: u16, cols: u16) {
        let req = ControlRequest::Resize {
            session: session.to_string(),
            rows,
            cols,
        };
        if let Ok(Ok(mut stream)) =
            tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.addr)).await
        {
            let mut line = match serde_json::to_string(&req) {
                Ok(s) => s,
                Err(_) => return,
            };
            line.push('\n');
            if stream.write_all(line.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            let mut rd = BufReader::new(stream);
            let mut resp = Vec::new();
            let _ = tokio::time::timeout(
                Duration::from_secs(6),
                read_bounded_line(&mut rd, &mut resp),
            )
            .await;
        }
    }

    /// `Attach`: switch the control connection to a raw interactive relay with `session`.
    ///
    /// * Reads and validates the acknowledgement line first.
    /// * With a TTY on stdin: enables crossterm raw mode, forwards stdin → session and session →
    ///   stdout, and detaches on `Ctrl-]` (byte `0x1d`). The terminal is always restored.
    /// * Without a TTY: plain byte copy until stdin or the session closes.
    pub async fn attach(&self, session: &str) -> Result<(), String> {
        let stream = self.connect().await?;
        let (rd, mut wr) = stream.into_split();
        let mut req = serde_json::to_string(&ControlRequest::Attach {
            session: session.to_string(),
        })
        .map_err(|e| format!("encode request: {e}"))?;
        req.push('\n');
        wr.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("send attach request: {e}"))?;
        wr.flush()
            .await
            .map_err(|e| format!("send attach request: {e}"))?;

        let mut rd = BufReader::new(rd);
        let mut ack = Vec::new();
        let n = tokio::time::timeout(
            Duration::from_secs(10),
            read_bounded_line(&mut rd, &mut ack),
        )
        .await
        .map_err(|_| "timed out waiting for attach acknowledgement".to_string())?
        .map_err(|e| format!("read attach acknowledgement: {e}"))?;
        if n == 0 {
            return Err("control API closed the connection during attach".into());
        }
        let resp = parse_response_line(&ack)?;
        if !resp.ok {
            return Err(resp
                .error
                .unwrap_or_else(|| format!("could not attach to session {session}")));
        }

        let tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
        if !tty {
            relay_plain(rd, wr).await
        } else {
            relay_tty(rd, wr, &self.addr, session).await
        }
    }
}

/// Read up to the next `\n` into `buf`, capping memory at [`MAX_RESPONSE_BYTES`].
/// Returns the number of bytes read (0 = EOF before any byte).
async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = rd.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        let (chunk_len, done) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        if total + chunk_len > MAX_RESPONSE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control response line exceeds size limit",
            ));
        }
        buf.extend_from_slice(&available[..chunk_len]);
        rd.consume(chunk_len);
        total += chunk_len;
        if done {
            return Ok(total);
        }
    }
}

/// Parse one response line (tolerating `\r\n` and leading blank space).
fn parse_response_line(buf: &[u8]) -> Result<ControlResponse, String> {
    let text = String::from_utf8_lossy(buf);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty response from conch control API".into());
    }
    serde_json::from_str::<ControlResponse>(trimmed).map_err(|e| {
        let preview: String = trimmed.chars().take(160).collect();
        format!("invalid response from conch control API ({e}): {preview}")
    })
}

/// Extract the session list from a `List` payload: a bare array or `{"sessions": [...]}`.
pub fn sessions_from_value(data: Value) -> Result<Vec<SessionInfo>, String> {
    let arr = match data {
        Value::Array(a) => a,
        Value::Object(mut m) => match m.remove("sessions") {
            Some(Value::Array(a)) => a,
            _ => return Err("unexpected List response: missing `sessions` array".into()),
        },
        _ => return Err("unexpected List response shape".into()),
    };
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        out.push(
            serde_json::from_value::<SessionInfo>(v)
                .map_err(|e| format!("unexpected session entry in List response: {e}"))?,
        );
    }
    Ok(out)
}

/// Extract the text from a `Read` payload: a bare string or an object with a text field.
pub fn text_from_read_value(data: &Value) -> String {
    match data {
        Value::String(s) => s.clone(),
        Value::Object(m) => {
            for key in ["output", "transcript", "text", "data", "content"] {
                if let Some(Value::String(s)) = m.get(key) {
                    return s.clone();
                }
            }
            // Fall back to the whole object so the caller still sees something useful.
            serde_json::to_string_pretty(data).unwrap_or_default()
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Extract the transcript string from a `Get` payload (`{session, transcript}` or bare string).
pub fn transcript_from_get(data: &Value) -> String {
    match data {
        Value::String(s) => s.clone(),
        Value::Object(m) => match m.get("transcript") {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// Extract the [`SessionInfo`] from a `Get` payload.
///
/// Accepts the handler's shape (`SessionInfo` fields at the top level plus `transcript`, with the
/// same metadata nested under `session`) as well as a bare session object. Missing `SessionInfo`
/// fields fall back to their defaults, so partial payloads from older handlers still work.
pub fn session_from_get(data: &Value) -> Result<SessionInfo, String> {
    let obj = data
        .as_object()
        .ok_or_else(|| "unexpected Get response shape".to_string())?;
    let src = match obj.get("session") {
        Some(Value::Object(m)) => m,
        _ => obj,
    };
    if !src.contains_key("id") && !src.contains_key("peer") {
        return Err("unexpected Get response: no session metadata found".into());
    }
    let mut base = serde_json::to_value(SessionInfo::default())
        .map_err(|e| format!("cannot build session defaults: {e}"))?;
    if let Some(b) = base.as_object_mut() {
        for (k, v) in src {
            if b.contains_key(k) {
                b.insert(k.clone(), v.clone());
            }
        }
    }
    serde_json::from_value::<SessionInfo>(base)
        .map_err(|e| format!("unexpected session metadata in Get response: {e}"))
}

// ---------------------------------------------------------------- attach relays

/// After piped stdin reaches EOF, keep draining session output until it has been idle this long.
const DRAIN_IDLE: Duration = Duration::from_millis(400);
/// Upper bound on draining after stdin EOF (long-running command output).
const DRAIN_MAX: Duration = Duration::from_millis(3000);

/// Plain (non-TTY) relay: byte copy in both directions until stdin EOF or the session closes.
///
/// The handler ends the relay as soon as the control socket closes, so after piped stdin hits EOF
/// we do not half-close immediately: we keep printing output until the session has been idle for
/// [`DRAIN_IDLE`] (capped at [`DRAIN_MAX`] total), then detach. This keeps
/// `printf 'id\n' | conch attach s1` from losing the output of its last command.
async fn relay_plain(
    mut rd: BufReader<tokio::net::tcp::OwnedReadHalf>,
    mut wr: tokio::net::tcp::OwnedWriteHalf,
) -> Result<(), String> {
    let mut out = tokio::io::stdout();
    let mut stdin = tokio::io::stdin();
    let mut in_buf = [0u8; 8192];
    let mut out_buf = [0u8; 8192];
    let mut stdin_open = true;
    let mut idle_deadline: Option<tokio::time::Instant> = None;
    let mut hard_deadline: Option<tokio::time::Instant> = None;
    loop {
        let wake = match (idle_deadline, hard_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        tokio::select! {
            biased;
            r = rd.read(&mut out_buf) => {
                let n = r.map_err(|e| format!("read from session: {e}"))?;
                if n == 0 { break; }
                out.write_all(&out_buf[..n]).await.map_err(|e| format!("write stdout: {e}"))?;
                out.flush().await.map_err(|e| format!("flush stdout: {e}"))?;
                if !stdin_open {
                    idle_deadline = Some(tokio::time::Instant::now() + DRAIN_IDLE);
                }
            }
            r = stdin.read(&mut in_buf), if stdin_open => {
                let n = r.map_err(|e| format!("read stdin: {e}"))?;
                if n == 0 {
                    stdin_open = false;
                    let now = tokio::time::Instant::now();
                    idle_deadline = Some(now + DRAIN_IDLE);
                    hard_deadline = Some(now + DRAIN_MAX);
                } else {
                    wr.write_all(&in_buf[..n]).await.map_err(|e| format!("write to session: {e}"))?;
                    wr.flush().await.map_err(|e| format!("write to session: {e}"))?;
                }
            }
            _ = async {
                match wake {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            }, if !stdin_open => {
                break;
            }
        }
    }
    Ok(())
}

/// TTY relay: raw mode, stdin bytes → session, session bytes → stdout, detach on `Ctrl-]`.
/// Raw mode is always disabled again before returning, on every path.
async fn relay_tty(
    mut rd: BufReader<tokio::net::tcp::OwnedReadHalf>,
    mut wr: tokio::net::tcp::OwnedWriteHalf,
    ctrl_addr: &str,
    session: &str,
) -> Result<(), String> {
    crossterm::terminal::enable_raw_mode()
        .map_err(|e| format!("could not enable terminal raw mode: {e}"))?;
    let result = relay_tty_inner(&mut rd, &mut wr, ctrl_addr, session).await;
    let restore = crossterm::terminal::disable_raw_mode();
    match (result, restore) {
        (Err(e), _) => Err(e),
        (Ok(()), Err(e)) => Err(format!("could not restore terminal mode: {e}")),
        (Ok(()), Ok(())) => Ok(()),
    }
}

async fn relay_tty_inner(
    rd: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    wr: &mut tokio::net::tcp::OwnedWriteHalf,
    ctrl_addr: &str,
    session: &str,
) -> Result<(), String> {
    let mut out = tokio::io::stdout();
    let mut stdin = tokio::io::stdin();
    let mut in_buf = [0u8; 4096];
    let mut out_buf = [0u8; 8192];
    // Sync the target PTY with the operator's real terminal: push the current size now and
    // whenever the local window changes while attached.
    let resize_client = ControlClient::new(ctrl_addr.to_string());
    let mut last_size = crossterm::terminal::size().ok();
    if let Some((cols, rows)) = last_size {
        resize_client.push_resize(session, rows, cols).await;
    }
    let mut resize_tick = tokio::time::interval(Duration::from_millis(300));
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = resize_tick.tick() => {
                if let Ok((cols, rows)) = crossterm::terminal::size() {
                    if Some((cols, rows)) != last_size {
                        last_size = Some((cols, rows));
                        resize_client.push_resize(session, rows, cols).await;
                    }
                }
            }
            r = rd.read(&mut out_buf) => {
                let n = r.map_err(|e| format!("read from session: {e}"))?;
                if n == 0 {
                    // Session side closed: leave raw mode and tell the user on stderr.
                    let _ = crossterm::terminal::disable_raw_mode();
                    eprintln!("\n[conch] session closed");
                    return Ok(());
                }
                out.write_all(&out_buf[..n]).await.map_err(|e| format!("write stdout: {e}"))?;
                out.flush().await.map_err(|e| format!("flush stdout: {e}"))?;
            }
            r = stdin.read(&mut in_buf) => {
                let n = r.map_err(|e| format!("read stdin: {e}"))?;
                if n == 0 {
                    // Stdin EOF (e.g. terminal went away): detach cleanly.
                    return Ok(());
                }
                // Ctrl-] (0x1d) detaches. Bytes before it are still forwarded.
                if let Some(pos) = in_buf[..n].iter().position(|&b| b == 0x1d) {
                    if pos > 0 {
                        let _ = wr.write_all(&in_buf[..pos]).await;
                        let _ = wr.flush().await;
                    }
                    let _ = crossterm::terminal::disable_raw_mode();
                    eprintln!("\n[conch] detached (session keeps running)");
                    return Ok(());
                }
                wr.write_all(&in_buf[..n]).await.map_err(|e| format!("write to session: {e}"))?;
                wr.flush().await.map_err(|e| format!("write to session: {e}"))?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::SessionInfo;
    use serde_json::json;
    use tokio::net::TcpListener;

    #[test]
    fn default_addr_prefers_env_override() {
        // Serialise env mutation with the other env test in this module.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("CONCH_CONTROL");
        assert_eq!(default_addr(), DEFAULT_CONTROL);
        std::env::set_var("CONCH_CONTROL", "127.0.0.1:40000");
        assert_eq!(default_addr(), "127.0.0.1:40000");
        std::env::set_var("CONCH_CONTROL", "   ");
        assert_eq!(default_addr(), DEFAULT_CONTROL);
        std::env::remove_var("CONCH_CONTROL");
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn parses_response_lines() {
        let ok = parse_response_line(b"{\"ok\":true,\"data\":{\"pong\":true}}\r\n").unwrap();
        assert!(ok.ok);
        assert_eq!(ok.data.unwrap()["pong"], json!(true));
        let bad = parse_response_line(b"{\"ok\":false,\"error\":\"no such session\"}\n").unwrap();
        assert!(!bad.ok);
        assert_eq!(bad.error.as_deref(), Some("no such session"));
        assert!(parse_response_line(b"not json").is_err());
        assert!(parse_response_line(b"  \n").is_err());
    }

    #[test]
    fn session_list_accepts_array_and_wrapped_object() {
        let s = SessionInfo {
            id: "s1".into(),
            os: "unix".into(),
            user: "bob".into(),
            ..Default::default()
        };
        let arr = sessions_from_value(json!([s.clone()])).unwrap();
        assert_eq!(arr, vec![s.clone()]);
        let wrapped = sessions_from_value(json!({"sessions": [s.clone()]})).unwrap();
        assert_eq!(wrapped, vec![s]);
        assert!(sessions_from_value(json!({"nope": []})).is_err());
    }

    #[test]
    fn read_and_get_value_extraction() {
        assert_eq!(text_from_read_value(&json!("hello")), "hello");
        assert_eq!(
            text_from_read_value(&json!({"session":"s1","output":"abc"})),
            "abc"
        );
        assert_eq!(text_from_read_value(&json!({"transcript":"xyz"})), "xyz");
        assert_eq!(text_from_read_value(&Value::Null), "");

        let get =
            json!({"session": {"id": "s2", "os": "unix", "user": "root"}, "transcript": "hi"});
        assert_eq!(transcript_from_get(&get), "hi");
        let info = session_from_get(&get).unwrap();
        assert_eq!(info.id, "s2");
        assert_eq!(info.user, "root");
    }

    /// Spawn a one-shot mock control server that records the request line and replies `reply`.
    async fn mock_server(reply: String) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut rd = BufReader::new(rd);
            let mut line = String::new();
            rd.read_line(&mut line).await.unwrap();
            wr.write_all(reply.as_bytes()).await.unwrap();
            wr.write_all(b"\n").await.unwrap();
            wr.flush().await.unwrap();
            line
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn request_round_trips_against_a_mock_control_server() {
        let (addr, handle) = mock_server(
            json!({"ok": true, "data": {"pong": true, "version": "0.1.0"}}).to_string(),
        )
        .await;
        let client = ControlClient::new(&addr);
        let v = client.ping().await.unwrap();
        assert_eq!(v["pong"], json!(true));
        let seen = handle.await.unwrap();
        assert_eq!(seen.trim(), r#"{"op":"ping"}"#);
    }

    #[tokio::test]
    async fn error_responses_surface_as_err() {
        let (addr, handle) =
            mock_server(json!({"ok": false, "error": "no such session: s9"}).to_string()).await;
        let client = ControlClient::new(&addr);
        let err = client.run("s9", "id", None).await.unwrap_err();
        assert!(err.contains("no such session: s9"), "{err}");
        let seen = handle.await.unwrap();
        assert!(seen.contains(r#""op":"run""#) && seen.contains(r#""session":"s9""#));
    }

    #[tokio::test]
    async fn unreachable_control_api_is_a_clean_error() {
        // Bind then drop to get a port that is almost certainly closed.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        let client = ControlClient::new(addr);
        let err = client.ping().await.unwrap_err();
        assert!(err.contains("cannot connect to conch control API"), "{err}");
    }

    #[tokio::test]
    async fn typed_helpers_parse_handler_payloads() {
        // list
        let info = json!({"id":"s1","peer":"127.0.0.1:5000","listener":"0.0.0.0:4444","os":"unix",
            "user":"alice","host":"box","cwd":"/home/alice","shell":"basic","tty":false,
            "upgraded":false,"connected_at":1,"last_activity":2,"bytes_rx":3,"bytes_tx":4,"commands":0});
        let (addr, _h) =
            mock_server(json!({"ok": true, "data": {"sessions": [info]}}).to_string()).await;
        let list = ControlClient::new(&addr).list().await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "s1");

        // run
        let (addr, _h) = mock_server(
            json!({"ok": true, "data": {"session":"s1","command":"id","output":"uid=1000(alice)",
                "duration_ms":12,"timed_out":false}})
            .to_string(),
        )
        .await;
        let r = ControlClient::new(&addr)
            .run("s1", "id", Some(1000))
            .await
            .unwrap();
        assert_eq!(r.output, "uid=1000(alice)");
        assert!(!r.timed_out);

        // read
        let (addr, _h) = mock_server(
            json!({"ok": true, "data": {"session":"s1","output":"line1\nline2"}}).to_string(),
        )
        .await;
        let text = ControlClient::new(&addr)
            .read("s1", Some(10))
            .await
            .unwrap();
        assert_eq!(text, "line1\nline2");

        // upload / download / kill
        let (addr, _h) = mock_server(
            json!({"ok": true, "data": {"session":"s1","local_path":"/tmp/a","remote_path":"/tmp/b","bytes":5}})
                .to_string(),
        )
        .await;
        let u = ControlClient::new(&addr)
            .upload("s1", "/tmp/a", "/tmp/b")
            .await
            .unwrap();
        assert_eq!(u.bytes, 5);

        let (addr, _h) = mock_server(
            json!({"ok": true, "data": {"session":"s1","remote_path":"/tmp/b","local_path":"/tmp/c","bytes":7}})
                .to_string(),
        )
        .await;
        let d = ControlClient::new(&addr)
            .download("s1", "/tmp/b", "/tmp/c")
            .await
            .unwrap();
        assert_eq!(d.bytes, 7);

        let (addr, _h) =
            mock_server(json!({"ok": true, "data": {"session":"s1","killed":true}}).to_string())
                .await;
        let k = ControlClient::new(&addr).kill("s1").await.unwrap();
        assert_eq!(k["killed"], json!(true));
    }

    #[tokio::test]
    async fn attach_rejects_failed_ack() {
        let (addr, _h) =
            mock_server(json!({"ok": false, "error": "no such session: s7"}).to_string()).await;
        let err = ControlClient::new(&addr).attach("s7").await.unwrap_err();
        assert!(err.contains("no such session: s7"), "{err}");
    }
}
