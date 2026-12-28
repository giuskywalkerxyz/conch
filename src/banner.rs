//! Startup banner — a colored figlet rendering of the `conch` wordmark.
//!
//! Printed to **stderr** once per CLI invocation so it never pollutes machine output on stdout.
//! It is suppressed when `--quiet` is set, and skipped entirely when stderr is not a terminal, so
//! piped/redirected output and the `conch mcp` stdio stream stay free of banner chrome and ANSI
//! escape sequences.

use std::io::{IsTerminal, Write};

use crate::version::VERSION;

/// The `conch` wordmark (same mark as the README banner / `assets/logo/conch.svg`), rendered as a
/// figlet-style block ASCII art.
const WORDMARK: [&str; 6] = [
    r" ██████╗ ██████╗ ███╗   ██╗ ██████╗██╗  ██╗",
    r"██╔════╝██╔═══██╗████╗  ██║██╔════╝██║  ██║",
    r"██║     ██║   ██║██╔██╗ ██║██║     ███████║",
    r"██║     ██║   ██║██║╚██╗██║██║     ██╔══██║",
    r"╚██████╗╚██████╔╝██║ ╚████║╚██████╗██║  ██║",
    r" ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝╚═╝  ╚═╝",
];

const TAGLINE: &str = "AI-native reverse shell handler · privesc copilot over MCP";

// Brand palette (giuskywalkerxyz / giullianoamaral.com), as 24-bit ANSI foreground colors.
const HUD: &str = "\x1b[38;2;143;245;223m"; // #8ff5df — cyan-green
const TERM: &str = "\x1b[38;2;61;220;132m"; // #3ddc84 — green
const ACCENT: &str = "\x1b[38;2;255;74;95m"; // #ff4a5f — red (single accent: the cursor)
const MUTED: &str = "\x1b[38;2;122;146;139m"; // muted ink for the tagline
const RESET: &str = "\x1b[0m";

/// Render the colored banner (with ANSI escapes) as a single string ending in a blank line.
///
/// The wordmark fades from cyan-green (`#8ff5df`) at the top to green (`#3ddc84`) at the bottom; the
/// only warm accent is the red block cursor, tying `conch` to the wider tool family while keeping
/// its own cyan-green / sonar identity.
fn render_ansi() -> String {
    let mut s = String::from("\n");
    for (i, line) in WORDMARK.iter().enumerate() {
        let color = if i < 3 { HUD } else { TERM };
        s.push_str(color);
        s.push_str(line);
        s.push_str(RESET);
        s.push('\n');
    }
    s.push_str(&format!(
        "{TERM}  )))  {RESET}{MUTED}{TAGLINE}{RESET}  {MUTED}v{VERSION}{RESET} {ACCENT}█{RESET}\n\n"
    ));
    s
}

/// Print the startup banner to stderr.
///
/// Does nothing when `quiet` is `true` or when stderr is not a terminal (piped, redirected, or the
/// MCP stdio stream) — in those cases no bytes are written at all, so machine consumers never see a
/// banner or a stray escape sequence.
pub fn print_startup(quiet: bool) {
    if quiet {
        return;
    }
    let stderr = std::io::stderr();
    if !stderr.is_terminal() {
        return;
    }
    let mut lock = stderr.lock();
    let _ = lock.write_all(render_ansi().as_bytes());
    let _ = lock.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_wordmark_tagline_and_brand_colors() {
        let banner = render_ansi();
        // The full block wordmark is present, row by row.
        for row in WORDMARK {
            assert!(banner.contains(row), "missing wordmark row: {row}");
        }
        // Tagline and version.
        assert!(banner.contains(TAGLINE));
        assert!(banner.contains(VERSION));
        // Brand cyan-green and the single red accent, plus a trailing reset (no dangling color).
        assert!(banner.contains(HUD) && banner.contains(TERM));
        assert!(banner.contains(ACCENT));
        assert!(banner.ends_with("\x1b[0m\n\n"));
    }
}
