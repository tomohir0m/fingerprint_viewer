# FPSCOPE

Monochrome Rust desktop studio for inspecting, visualizing, and verifying cryptographic & system fingerprints.

```text
+---[ FPSCOPE ]---+
|   .o+=*BOX@     |
|  ..o+==*B       |
|   S . +E        |
+----[ SHA256 ]---+
```

## Features

| Module | Capabilities |
|---|---|
| **`SYSTEM`** | Hardware & OS composite SHA-256, CPU/GPU/RAM/Disk/NIC telemetry, privacy mask |
| **`CRYPTO`** | SSH public keys (`~/.ssh` scan), X.509 PEM/DER, remote TLS fetch, arbitrary files, hash verification |
| **`DIR SEAL`** | Recursive Merkle directory fingerprint & tamper detection (`ADDED` / `MODIFIED` / `REMOVED`) |
| **`TLS WATCH`** | Multi-domain parallel TLS monitoring, expiry countdown, certificate change detection |
| **`VAULT`** | Local trusted fingerprint registry with automatic `TRUSTED` / `CHANGED` evaluation |
| **`CLIP WATCH`** | Background clipboard monitor for auto-matching copied hashes & parsing SSH/PEM keys |

## Art Modes

All specimens render in a unified monochrome plate with vector `SVG` poster export and `ASCII` copy:

| Mode | Style |
|---|---|
| `01 ASCII` | Framed 17×9 Drunken Bishop glyphs with optional walk trail |
| `02 CUI` | 32-byte `xxd` hexdump + raw OpenSSH box + blinking cursor |
| `03 RIDGE` | 9-layer occluded monochrome ridgeline waves |
| `04 WEAVE` | 16×8 bijective 256-bit Truchet double-ribbon labyrinth |
| `05 CONTOUR` | 8-tier Marching Squares topographic isolines |
| `06 PCB` | Octilinear copper trace layout with vias & edge contacts |

## Quick Start

```bash
cargo run --release
```

Or run the prebuilt binary:

```powershell
.\target\release\fingerprint-viewer.exe
```

## Shortcuts & Interaction

- **Drag & Drop**: Drop any file (`CRYPTO`) or folder (`DIR SEAL`) anywhere on the window.
- **`Ctrl+,`**: Open / close Settings modal (`NOIR` / `PAPER`, embedded fonts `IBM Plex Mono` / `Space Mono` / `JetBrains Mono`, ignore patterns, TLS warning threshold).
- **`Esc`**: Close Settings modal.
- **Click Digest**: Click the grouped SHA-256 block or hash rows to copy to clipboard.

## Local Persistence

Settings, Trust Vault entries, TLS Watchlist hosts, and Directory Seal baselines are automatically saved to:

- Windows: `%APPDATA%\fpscope\state.json`
