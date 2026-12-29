//! conch — AI-native reverse shell handler with a privilege-escalation copilot over MCP.
//!
//! * [`handler`] — listeners, sessions, PTY upgrade, transcripts, file transfer, control API.
//! * [`client`] — control-API client and interactive attach used by the CLI and MCP server.
//! * [`privesc`] — enumeration checks, ranked privilege-escalation analysis and Markdown reports.
//! * [`autopwn`] — autonomous escalation: executes exploit candidates and gets root.
//! * [`mcp`] — Model Context Protocol server over stdio (tools for AI clients).
//! * [`payloads`] — reverse-shell one-liner generator.
//! * [`cli`] — command-line front end.
//! * [`banner`] — colored startup wordmark printed to stderr.
//! * [`update`] — `conch --update`: rebuild the binary from the latest pushed release.
//! * [`progress`] — single-line spinner + timer for long-running CLI actions.

pub mod autopwn;
pub mod banner;
pub mod cli;
pub mod client;
pub mod handler;
pub mod mcp;
pub mod payloads;
pub mod privesc;
pub mod progress;
pub mod protocol;
pub mod update;
pub mod util;
pub mod version;
