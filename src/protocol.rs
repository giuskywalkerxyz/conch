//! Wire protocol shared by the handler (`conch listen`), the CLI client and the MCP server.
//!
//! The control API is local TCP with one JSON object per line: a [`ControlRequest`] line is
//! answered by one [`ControlResponse`] line. The only exception is `Attach`: after the
//! acknowledgement line the connection switches to a raw bidirectional byte relay.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Default control API address (`conch listen --control`).
pub const DEFAULT_CONTROL: &str = "127.0.0.1:31337";
/// Default reverse-shell listener (`conch listen --listen`).
pub const DEFAULT_LISTEN: &str = "0.0.0.0:4444";
/// Default directory for per-session logs.
pub const DEFAULT_LOG_DIR: &str = "conch-logs";

/// Default timeout for `Run` when the request does not specify one.
pub const DEFAULT_RUN_TIMEOUT_MS: u64 = 15_000;
/// Smallest accepted `Run` timeout.
pub const MIN_RUN_TIMEOUT_MS: u64 = 100;
/// Largest accepted `Run` timeout.
pub const MAX_RUN_TIMEOUT_MS: u64 = 600_000;

/// Requests accepted by the control API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Health check; answers with `{"pong": true, "version": ...}`.
    Ping,
    /// List every live session.
    List,
    /// Session metadata plus a transcript tail.
    Get {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transcript_bytes: Option<usize>,
    },
    /// Run one command and capture its output between sentinels.
    Run {
        session: String,
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    /// Return the last `lines` lines of a session's transcript.
    Read {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lines: Option<usize>,
    },
    /// Upload a local file to the target through the shell (base64 chunks).
    Upload {
        session: String,
        local_path: String,
        remote_path: String,
    },
    /// Download a remote file through the shell (base64 capture).
    Download {
        session: String,
        remote_path: String,
        local_path: String,
    },
    /// Disconnect a session.
    Kill { session: String },
    /// Forward the operator terminal size (and optionally `TERM`) to an upgraded PTY session.
    ///
    /// Applied by writing a `stty rows R cols C` line (optionally preceded by `export TERM=...`)
    /// to the shell, so the remote PTY and full-screen programs render at the right size. A no-op
    /// on sessions that are not a PTY.
    Resize {
        session: String,
        rows: u16,
        cols: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        term: Option<String>,
    },
    /// Switch this connection to a raw interactive relay with the session.
    Attach { session: String },
}

/// One-line response to a [`ControlRequest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ControlResponse {
    /// Successful response carrying `data`.
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// Failed response carrying an error message.
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(message.into()),
        }
    }

    /// Convert into `Result<Value, String>`.
    pub fn into_result(self) -> Result<Value, String> {
        if self.ok {
            Ok(self.data.unwrap_or(Value::Null))
        } else {
            Err(self.error.unwrap_or_else(|| "unknown control error".into()))
        }
    }
}

/// Metadata for one connected reverse shell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SessionInfo {
    /// Short id (`s1`, `s2`, ...).
    pub id: String,
    /// Remote peer address (`ip:port`).
    pub peer: String,
    /// Listener address that accepted the connection.
    pub listener: String,
    /// `"unix"`, `"windows"` or `"unknown"`.
    pub os: String,
    /// Remote user name when known.
    pub user: String,
    /// Remote host name when known.
    pub host: String,
    /// Remote working directory when known.
    pub cwd: String,
    /// `"pty"` once a PTY upgrade succeeded, otherwise `"basic"`.
    pub shell: String,
    /// Whether the shell appears to have a TTY.
    pub tty: bool,
    /// Whether conch upgraded the shell to a PTY.
    pub upgraded: bool,
    /// Unix seconds when the session connected.
    pub connected_at: u64,
    /// Unix seconds of the last output or command.
    pub last_activity: u64,
    /// Bytes received from the target.
    pub bytes_rx: u64,
    /// Bytes sent to the target.
    pub bytes_tx: u64,
    /// Commands sent through `Run`.
    pub commands: u64,
}

/// Result of `Run`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunResult {
    pub session: String,
    pub command: String,
    /// Captured output with sentinels and the echoed command removed.
    pub output: String,
    pub duration_ms: u64,
    /// True when the command did not finish before the timeout.
    pub timed_out: bool,
}

/// Result of `Upload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadResult {
    pub session: String,
    pub local_path: String,
    pub remote_path: String,
    pub bytes: u64,
}

/// Result of `Download`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadResult {
    pub session: String,
    pub remote_path: String,
    pub local_path: String,
    pub bytes: u64,
}

/// Convenience constructor for the `Ping` response payload.
pub fn pong(version: &str) -> Value {
    json!({ "pong": true, "version": version })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip_as_tagged_json() {
        let req = ControlRequest::Run {
            session: "s1".into(),
            command: "id".into(),
            timeout_ms: Some(500),
        };
        let line = serde_json::to_string(&req).unwrap();
        assert!(line.contains("\"op\":\"run\""));
        let back: ControlRequest = serde_json::from_str(&line).unwrap();
        assert_eq!(back, req);

        let ping: ControlRequest = serde_json::from_str(r#"{"op":"ping"}"#).unwrap();
        assert_eq!(ping, ControlRequest::Ping);
        let list: ControlRequest = serde_json::from_str(r#"{"op":"list"}"#).unwrap();
        assert_eq!(list, ControlRequest::List);

        let resize = ControlRequest::Resize {
            session: "s1".into(),
            rows: 40,
            cols: 120,
            term: Some("xterm-256color".into()),
        };
        let line = serde_json::to_string(&resize).unwrap();
        assert!(line.contains("\"op\":\"resize\""));
        assert_eq!(
            serde_json::from_str::<ControlRequest>(&line).unwrap(),
            resize
        );
        // `term` is optional on the wire.
        let bare: ControlRequest =
            serde_json::from_str(r#"{"op":"resize","session":"s1","rows":24,"cols":80}"#).unwrap();
        assert_eq!(
            bare,
            ControlRequest::Resize {
                session: "s1".into(),
                rows: 24,
                cols: 80,
                term: None
            }
        );
    }

    #[test]
    fn optional_fields_may_be_omitted() {
        let run: ControlRequest =
            serde_json::from_str(r#"{"op":"run","session":"s1","command":"id"}"#).unwrap();
        assert_eq!(
            run,
            ControlRequest::Run {
                session: "s1".into(),
                command: "id".into(),
                timeout_ms: None
            }
        );
        let read: ControlRequest = serde_json::from_str(r#"{"op":"read","session":"s1"}"#).unwrap();
        assert_eq!(
            read,
            ControlRequest::Read {
                session: "s1".into(),
                lines: None
            }
        );
    }

    #[test]
    fn response_helpers_encode_ok_and_error() {
        let ok = ControlResponse::ok(json!({"sessions": []}));
        let s = serde_json::to_string(&ok).unwrap();
        assert!(s.contains("\"ok\":true"));
        assert!(!s.contains("error"));
        assert_eq!(ok.into_result().unwrap(), json!({"sessions": []}));

        let err = ControlResponse::err("boom");
        assert_eq!(err.clone().into_result(), Err("boom".to_string()));
        assert!(serde_json::to_string(&err)
            .unwrap()
            .contains("\"ok\":false"));
    }

    #[test]
    fn session_info_defaults_are_serialisable() {
        let info = SessionInfo::default();
        let v = serde_json::to_value(&info).unwrap();
        let back: SessionInfo = serde_json::from_value(v).unwrap();
        assert_eq!(info, back);
    }
}
