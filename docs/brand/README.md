# conch — visual identity · **The Shell That Listens**

A shell that listens, and a copilot that thinks in privilege escalation — wearing the
**giuskywalkerxyz** system (near-black canvas, red blade, green code, teal HUD, JetBrains Mono +
Inter, the `root@giuskywalker:~#` prompt) with a conch-only concept: **the shell that listens** —
the blade-red spiral at the centre of teal sonar echo rings, caught-session nodes, a live
"listening" waveform and the MCP escalation pipeline. No wind streaks, no skewed motion type, no
vector chips: those belong to squall.

![conch brand sheet](conch-brand-sheet.png)

Shared tokens with [github.com/giuskywalkerxyz](https://github.com/giuskywalkerxyz) and
[giullianoamaral.com](https://giullianoamaral.com); the composition is conch's own.

## The concept — the shell that listens

| Motif | What it is |
|---|---|
| **Spiral shell** | The mark: a blade-red spiral (`#ff1f3d → #ff4a5f → #ff9254`) with a white-hot centre eye and teal HUD / terminal-green echo arcs. On banners and cards it appears tileless and large, glowing at the centre of the rings. |
| **Echo rings + sweep** | Concentric sonar rings around the spiral — thin teal/green rings, dashed tick rings, a soft radar sweep wedge and short bright "returning echo" arcs. |
| **Session nodes** | Small labelled dots (`s1`, `s2`, `s3`, `s4`) caught on the rings: the reverse shells the handler is listening to. |
| **Listening waveform** | A row of small teal/green bars with two blade-red peaks under the prompt — the handler is always listening. |
| **Cursor block** | A blade-red block cursor after the wordmark and commands — conch is a live terminal, never a static label. |
| **MCP pipeline strip** | `enumerate → analyze_privesc → run_command → session_report` in teal/green mono: the AI escalation loop. |
| **Echo rule** (`echo.svg`) | conch's own divider: four concentric arcs (red, green, teal, teal-2) opening from a red dot, plus a thin HUD line. |

## The mark

A single spiral — the shell — with a white-hot centre eye and echo arcs. The blade-red spiral is the
reverse shell landing; the teal HUD and terminal-green arcs are the handler listening, and the AI
copilot reading the spiral of evidence. It sits in a near-black rounded tile with a faint red glow
and a hairline border.

| File | Use |
|---|---|
| `conch-mark.svg` / `conch-mark-1024.png` | master mark (vector + 1024 px raster) |
| `conch-mark-512.png` · `-256` · `-128` · `-64` · `-32` | raster sizes for apps, docs and avatars |
| `conch-favicon.ico` | 16 / 24 / 32 / 48 / 64 px favicon |
| `conch-mark-mono-white.svg` / `.png` | one-colour mark for dark or busy backgrounds |
| `conch-mark-mono-ink.svg` / `.png` | one-colour mark for paper / light backgrounds |
| `echo.svg` | conch's own divider — an echo pulse |
| `saber.svg` | the owner's red-blade divider (profile signature, used under the README hero) |

## Lockups, banner and cards

| File | Use |
|---|---|
| `conch-logo-dark.svg` / `.png` | primary lockup on the near-black canvas (`1600×560`) with echo rings around the mark |
| `conch-logo-light.svg` / `.png` | lockup on paper `#edf3f0` (`1600×560`) |
| `conch-wordmark-dark.svg` / `.png` | wordmark only, for dark backgrounds |
| `conch-wordmark-light.svg` / `.png` | wordmark only, for paper / light backgrounds |
| `conch-banner.svg` / `.png` | README banner (`1280×400`): prompt → title + red cursor → red subtitle → MCP pipeline → prompt → listening waveform, spiral + echo rings on the right |
| `conch-social-card.svg` / `.png` | social / Open Graph card (`1280×640`) |
| `conch-brand-sheet.svg` / `.png` | one-page overview (`1600×1340`) with the spiral anatomy and MCP pipeline |

The banner is dark-native (one file for both GitHub themes) and 1280×400 like the owner's profile
banner, but its layout is conch's own: no diagonal blade, no glitch bars, no wind streaks.

## Colour

| Token | Hex | Role |
|---|---|---|
| Canvas | `#05090b` | primary background (site `--bg` is `#06090b`) |
| Surface | `#0b1113` | raised panels, brand-sheet cards (`--bg-2` `#0e1517`) |
| Ink | `#edf3f0` | primary text on dark (`#f4f7f5` headline white) |
| Ink 2 / Muted | `#aab8b3` / `#7b8b86` | secondary text, captions |
| Line | `#182220` / `#24322f` | hairlines and borders |
| Blade | `#ff4a5f` | primary accent — spiral, cursor, subtitle, tagline |
| Blade hot / soft | `#ff1f3d` / `#ff6e7f` | spiral start / secondary red |
| Blade core | `#fff3f5` | white-hot eye and cursor core |
| Term | `#3ddc84` | terminal green — prompt, echo arcs, waveform, `run_command` / `session_report` |
| HUD | `#8ff5df` | teal HUD — echo rings, sweep, links, `enumerate` / `analyze_privesc` |
| HUD 2 | `#2de2c6` | secondary teal (outer arcs) |
| Acid / Magenta | `#e8f24a` / `#ff2bd6` | voice bullets only |

The signature **echo gradient** runs `#ff1f3d → #ff4a5f → #ff9254` on the spiral, and
`#ff4a5f → #3ddc84 → #8ff5df → #2de2c6` across the echo arcs.

## Typography

- **JetBrains Mono** — Regular / Medium / Bold / ExtraBold for the wordmark, headings, prompts,
  terminal output, flags and data.
- **Inter** — Regular / Medium / SemiBold / Bold for body copy, captions and UI.

Both are open-source fonts (SIL OFL). The SVGs declare them by name; the PNG exports are rendered with
them so they look the same everywhere.

## Usage rules

- Keep clear space of at least one spiral-width around the mark.
- Use the blade spiral on Canvas; use the one-colour marks when contrast or reproduction is limited.
- Wordmark: Ink on dark, Canvas on paper. Never stretch, rotate, outline or recolour the mark.
- Minimum icon size: 24 px (use `conch-mark-32.png` or larger for favicons).
- Tagline: **AI-native reverse shell handler**; the name is always lowercase: `conch`.
- Prompt motif: `root@giuskywalker:~#` in Term green, command in Ink soft, block cursor.
- conch's unique motifs (echo rings + sweep, session nodes, listening waveform, red cursor block,
  MCP pipeline strip, echo rule) are conch-only — do not reuse them for another tool.

All files are generated from the SVG sources in this directory and ship under the repository's MIT
license. Generator sources: `Agents/…/conch-brand/` (imports the shared identity module
`Shared/offsec-tools/brand/sith.py`).
