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

/// `PWNED` in ANSI Shadow block letters (6 rows, 48 columns), printed when `conch root`
/// actually gets root. Each letter is painted in its own conch palette color (teal → green →
/// accent red → blade red → deep blade red) so the word reads as a heat gradient.
const PWNED_FIGLET: [&str; 6] = [
    r"██████╗  ██╗    ██╗ ███╗   ██╗ ███████╗ ██████╗ ",
    r"██╔══██╗ ██║    ██║ ████╗  ██║ ██╔════╝ ██╔══██╗",
    r"██████╔╝ ██║ █╗ ██║ ██╔██╗ ██║ █████╗   ██║  ██║",
    r"██╔═══╝  ██║███╗██║ ██║╚██╗██║ ██╔══╝   ██║  ██║",
    r"██║      ╚███╔███╔╝ ██║ ╚████║ ███████╗ ██████╔╝",
    r"╚═╝       ╚══╝╚══╝  ╚═╝  ╚═══╝ ╚══════╝ ╚═════╝ ",
];

/// Column spans `[start, end)` of the P, W, N, E and D glyphs inside [`PWNED_FIGLET`].
const PWNED_SPANS: [(usize, usize); 5] = [(0, 8), (9, 19), (20, 30), (31, 39), (40, 48)];

// Brand palette (giuskywalkerxyz / giullianoamaral.com), as 24-bit ANSI foreground colors.
const HUD: &str = "\x1b[38;2;143;245;223m"; // #8ff5df — cyan-green
const TERM: &str = "\x1b[38;2;61;220;132m"; // #3ddc84 — green
const ACCENT: &str = "\x1b[38;2;255;74;95m"; // #ff4a5f — red (single accent: the cursor)
const MUTED: &str = "\x1b[38;2;122;146;139m"; // muted ink for the tagline
const RESET: &str = "\x1b[0m";
// Blade reds for the PWNED gradient (same ramp as the conch sonar mark).
const PWNED_COLORS: [&str; 5] = [
    "\x1b[1;38;2;143;245;223m", // P — #8ff5df HUD teal
    "\x1b[1;38;2;61;220;132m",  // W — #3ddc84 terminal green
    "\x1b[1;38;2;255;74;95m",   // N — #ff4a5f accent red
    "\x1b[1;38;2;255;51;80m",   // E — #ff3350 blade red
    "\x1b[1;38;2;255;31;61m",   // D — #ff1f3d deep blade red
];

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

/// Should ANSI color be used for the PWNED art on a stream whose terminal status is `is_tty`?
///
/// Colors are only emitted for a terminal, and are disabled by `NO_COLOR` (any non-empty value)
/// or `TERM=dumb`, so redirected output and CI logs stay plain text.
pub fn pwned_color_enabled(is_tty: bool) -> bool {
    if !is_tty {
        return false;
    }
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    !std::env::var("TERM").is_ok_and(|t| t == "dumb")
}

/// Render the `PWNED` celebration figlet for `session`, optionally colored.
///
/// The returned string starts with a blank line, paints each letter of PWNED in its own palette
/// color (teal → green → red → blade red) and ends with a conch-style caption line
/// (`)))  PWNED · uid=0(root) · session s1  █`) and a trailing blank line.
pub fn render_pwned(session: &str, color: bool) -> String {
    let mut s = String::from("\n");
    for row in PWNED_FIGLET {
        if color {
            // Spans are character columns; the glyphs are multi-byte, so slice by `char`.
            let glyphs: Vec<char> = row.chars().collect();
            let mut at = 0usize;
            for (span, paint) in PWNED_SPANS.iter().zip(PWNED_COLORS.iter()) {
                let start = span.0.min(glyphs.len());
                let end = span.1.min(glyphs.len());
                // Spaces between the letters stay uncolored.
                if start > at {
                    s.extend(&glyphs[at..start]);
                }
                s.push_str(paint);
                s.extend(&glyphs[start..end]);
                s.push_str(RESET);
                at = end;
            }
            if at < glyphs.len() {
                s.extend(&glyphs[at..]);
            }
        } else {
            s.push_str(row);
        }
        s.push('\n');
    }
    let caption = format!("  )))  PWNED · uid=0(root) · session {session}");
    if color {
        s.push_str(&format!(
            "{TERM}  )))  {RESET}{HUD}PWNED{RESET}{MUTED} · uid=0(root) · session {session}{RESET} {ACCENT}█{RESET}\n\n"
        ));
    } else {
        s.push_str(&caption);
        s.push_str(" █\n\n");
    }
    s
}

/// Print the `PWNED` figlet to stdout (used by `conch root` once root is actually obtained).
pub fn print_pwned(session: &str, color: bool) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(render_pwned(session, color).as_bytes());
    let _ = out.flush();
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

    /// Strip SGR escape sequences (`ESC [ ... m`) from `s`.
    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for d in chars.by_ref() {
                    if d == 'm' {
                        break;
                    }
                }
                continue;
            }
            out.push(c);
        }
        out
    }

    #[test]
    fn pwned_figlet_is_aligned_and_says_pwned() {
        // Every row has the same width and the color spans cover the glyphs without overlap.
        let width = PWNED_FIGLET[0].chars().count();
        for row in PWNED_FIGLET {
            assert_eq!(row.chars().count(), width, "ragged row: {row}");
        }
        for pair in PWNED_SPANS.windows(2) {
            assert!(pair[0].1 < pair[1].0, "spans overlap: {pair:?}");
        }
        assert_eq!(PWNED_SPANS[4].1, width);
        let plain = render_pwned("s7", false);
        // "PWNED" is spelled out by the five glyphs, one color per letter.
        assert!(plain.contains("██████╗ ")); // P
        assert!(plain.contains("██╗    ██╗")); // W
        assert!(plain.contains("███╗   ██╗")); // N
        assert!(plain.contains("███████╗")); // E
        assert!(plain.contains("██████╗ ")); // D
        assert!(plain.contains(")))  PWNED · uid=0(root) · session s7 █"));
        assert!(
            !plain.contains('\x1b'),
            "plain variant must not contain ANSI escapes"
        );
        assert!(plain.starts_with('\n'));
        assert!(plain.ends_with("\n\n"));
    }

    #[test]
    fn pwned_figlet_colors_each_letter_and_resets() {
        let colored = render_pwned("s1", true);
        // Same art as the plain version once escapes are removed (gaps preserved, columns aligned).
        assert_eq!(strip_ansi(&colored), render_pwned("s1", false));
        // One palette color per letter of PWNED, in order, and the teal caption + red cursor.
        let mut last = 0usize;
        for paint in PWNED_COLORS {
            let pos = colored[last..]
                .find(paint)
                .unwrap_or_else(|| panic!("missing color {paint:?}"));
            last += pos + paint.len();
        }
        assert!(colored.contains(HUD));
        assert!(colored.contains(TERM));
        assert!(colored.contains(ACCENT));
        assert!(colored.contains(&format!("session s1{RESET} {ACCENT}█{RESET}\n\n")));
        // Every colored glyph span is closed with a reset before the next letter starts.
        for row in PWNED_FIGLET {
            let glyphs: Vec<char> = row.chars().collect();
            let mut painted = String::new();
            let mut at = 0usize;
            for (span, paint) in PWNED_SPANS.iter().zip(PWNED_COLORS.iter()) {
                painted.extend(&glyphs[at..span.0]);
                painted.push_str(paint);
                painted.extend(&glyphs[span.0..span.1]);
                painted.push_str(RESET);
                at = span.1;
            }
            painted.extend(&glyphs[at..]);
            assert!(
                colored.contains(&painted),
                "row not painted as expected: {row}"
            );
        }
    }

    #[test]
    fn pwned_color_is_off_for_non_tty_streams() {
        assert!(!pwned_color_enabled(false));
    }
}
