# conch — visual identity

A shell that listens, and a copilot that thinks in privilege escalation.

![conch brand sheet](conch-brand-sheet.png)

## The mark

A single gradient **spiral** — the shell — with a centre eye and two echo arcs: a reverse shell lands,
conch listens, and the AI copilot reads the shell's spiral of evidence to suggest the next step up.
It lives in a deep-ink rounded tile and shares the OffSecForge storm palette with its sibling
[squall](https://github.com/giuskywalkerxyz/squall).

| File | Use |
|---|---|
| `conch-mark.svg` / `conch-mark-1024.png` | master mark (vector + 1024 px raster) |
| `conch-mark-512.png` · `-256` · `-128` · `-64` · `-32` | raster sizes for apps, docs and avatars |
| `conch-favicon.ico` | 16 / 24 / 32 / 48 / 64 px favicon |
| `conch-mark-mono-white.svg` / `.png` | one-colour mark for dark or busy backgrounds |
| `conch-mark-mono-ink.svg` / `.png` | one-colour mark for light backgrounds |

## Lockups and banners

| File | Use |
|---|---|
| `conch-logo-dark.svg` / `.png` | primary lockup on Ink (`1600×560`) |
| `conch-logo-light.svg` / `.png` | primary lockup on Mist (`1600×560`) |
| `conch-wordmark-dark.svg` / `.png` | wordmark only, for dark backgrounds |
| `conch-wordmark-light.svg` / `.png` | wordmark only, for light backgrounds |
| `conch-banner-dark.svg` / `.png` | README / docs banner on dark (`1600×480`) |
| `conch-banner-light.svg` / `.png` | README / docs banner on light (`1600×480`) |
| `conch-social-card.svg` / `.png` | social / Open Graph card (`1280×640`) |
| `conch-brand-sheet.svg` / `.png` | one-page overview of the whole identity (`1600×1340`) |

The README banner uses `<picture>` with `prefers-color-scheme`, so GitHub serves the dark or light
banner to match the reader's theme.

## Colour

| Name | Hex | Role |
|---|---|---|
| Ink | `#0A101A` | primary dark background |
| Navy | `#101B2E` | raised dark surfaces |
| Mist | `#F4F8FC` | primary light background |
| White | `#F0F6FC` | wordmark / primary text on dark |
| Cyan | `#56D4DD` | shell gradient start · listen / healthy |
| Blue | `#6FB6FF` | shell gradient middle · run |
| Violet | `#BC8CFF` | shell gradient end · attach |
| Pink | `#F778BA` | transfer accent |
| Amber | `#E3B341` | enumeration / warnings |
| Mint | `#56D364` | MCP / success |

The signature **shell gradient** runs `#56D4DD → #6FB6FF → #BC8CFF` (spiral, rules, accents).

## Typography

- **Avenir Next** — Heavy / Bold for the wordmark and headings, Demi Bold / Medium for UI and body.
- **Menlo** — Regular / Bold for terminal output, flags, identifiers and data.

## Usage rules

- Keep clear space of at least one spiral-width around the mark.
- Use the gradient mark on Ink or Mist; use the one-colour marks when contrast or reproduction is limited.
- Wordmark: white on dark, Ink on light. Never stretch, rotate, outline or recolour the mark.
- Minimum icon size: 24 px (use `conch-mark-32.png` or larger for favicons).
- Tagline: **AI-native reverse shell handler**; the name is always lowercase: `conch`.

All files are generated from the SVG sources in this directory and ship under the repository's MIT
license.
