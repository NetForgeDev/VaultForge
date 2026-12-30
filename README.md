<p align="center">
  <img src="assets/vaultforge-app.svg" width="96" height="96" alt="VaultForge icon" />
</p>

<h1 align="center">VaultForge</h1>

<p align="center">
  A lightweight, cross-platform file, folder, and application locker written in Rust.
</p>

<p align="center">
  <a href="https://github.com/NetForgeDev/VaultForge/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/NetForgeDev/VaultForge/ci.yml?branch=main&label=CI" alt="CI status" /></a>
  <a href="https://github.com/NetForgeDev/VaultForge/releases/latest"><img src="https://img.shields.io/github/v/release/NetForgeDev/VaultForge?label=release" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg" alt="License" /></a>
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-informational" alt="Platforms" />
  <img src="https://img.shields.io/badge/rust-1.95%2B-orange" alt="Rust 1.95+" />
</p>

---

## Features

- **Self-contained `.vfg` containers:** Every locked file, directory, or multi-item bundle stores its own encrypted metadata (`VAULTFG\0` header, salt, wrapped DEK, original filename, and type). Containers unlock on **any** Windows, macOS, or Linux machine with VaultForge—no registry or local database dependency.
- **Strong authenticated encryption:** Streaming **`AES-256-GCM`** across chunks (with strict chunk ordering, truncation, and trailing-byte tamper checks) paired with **`Argon2id`** key derivation, **Key Wrapping**, and OS CSPRNG (`getrandom`).
- **Printable Recovery Keys:** Optional 120-bit Crockford Base32 recovery key generated per lock (legacy 160-bit hex keys remain supported) so you can still unlock your data if a password is forgotten.
- **Optional Quick Lock mode:** Fast header-only encryption (configurable 1–64 MB) for very large media files when instant locking matters more than full-body secrecy.
- **Hide modes (optional layer on top of encryption):** Choose between `Visible`, `Hidden`, `Hidden + System` (hidden even when Explorer shows hidden items), `Stealth` (hidden same-drive `.vaultforge-data` folder), and random hex filename obfuscation.
- **Context menu & double-click unlock:** Lock single or multiple selected items at once (via single-instance IPC batching), either individually or packed into one `.vfg` container. Double-click any `.vfg` file to open the unlock dialog.
- **Password profiles & Master Password:** Protect the management dashboard with an independent Master Password that encrypts the local `vault-db.vdb` index. Cached profile secrets are refused on disk unless a Master Password is enabled.
- **On-demand Auto-Lock agent:** Invisible headless user-session agent (`vault-agent`) that runs **only** when Auto-Lock is enabled and an unlocked item awaits relock—0 MB RAM while idle.
- **Encrypted backups:** Export and restore profiles, settings, and tracked item metadata as an `AES-256-GCM` encrypted file or copyable `VFBAK1:` text.
- **Built-in verified updater:** Quiet optional startup check against GitHub Releases, minimal header update badge, and mandatory **`SHA-256`** verification against `SHA256SUMS.txt`.

## Security Model & Honest Notes

| Mode | Confidentiality | Speed | Best For |
| :--- | :--- | :--- | :--- |
| **Full Encryption (`FullStream`)** | High (entire payload encrypted & authenticated) | Fast on SSD (disk I/O bound) | Documents, archives, sensitive folders |
| **Quick Vault (`QuickHeader`)** | Moderate (first N MB encrypted in-place + ACL for folders) | Instant | Very large media files and folders |
| **Shield Lock (`ShieldAcl`)** | Low–Moderate (zero-copy access lock + NTFS ACL; not forensic encryption) | Instant | Everyday privacy on NTFS drives |
| **OS Hide Modes (`Hidden` / `SuperHidden` / `Stealth`)** | Low alone (obfuscation only) | Instant | Convenience layered on top of `.vfg` encryption |

- Losing **both** the container password **and** its Recovery Key results in permanent, unrecoverable data loss—there are no backdoors.
- Your dashboard **Master Password** encrypts only the local index; it is never required to unlock an individual `.vfg` file.
- When Master Password is enabled, `vault-presets.json` still caches non-secret settings, profile names/hints, and unsalted SHA-256 path hashes so context-menu locking works before unlocking the dashboard.
- Same-volume invariant: VaultForge never moves your data off its original drive when locking or unlocking.

## Installation

### Pre-built Releases (Recommended)

Download the latest package for your platform from [GitHub Releases](https://github.com/NetForgeDev/VaultForge/releases/latest) and verify its checksum against `SHA256SUMS.txt`:

- **Windows Installer:** `VaultForge-<version>-windows-x86_64-setup.exe` (with optional right-click menu & `.vfg` association)
- **Windows Portable:** `VaultForge-<version>-windows-x86_64-portable.exe` (single standalone executable)
- **Linux:** `VaultForge-<version>-linux-x86_64.tar.gz`
- **macOS (Apple Silicon):** `VaultForge-<version>-macos-aarch64.dmg`

After extracting, run `VaultForge` and click **Register Context Menu & .vfg Icon** under **Settings** to enable file associations and context menu integration.

### Build from Source

Requires Rust **`1.95+`** (on Linux, install `pkg-config`, `libfontconfig1-dev`, `libxkbcommon-dev`, `libwayland-dev`, `libxcb-shape0-dev`, `libxcb-xfixes0-dev`, and `libx11-dev`).

```bash
git clone https://github.com/NetForgeDev/VaultForge.git
cd VaultForge
cargo build --release --workspace
```

The single release binary will be placed in `target/release/VaultForge` (`VaultForge.exe` on Windows); pass `--agent` for the headless Auto-Lock worker.

## CLI Usage

| Command | Description |
| :--- | :--- |
| `VaultForge` / `VaultForge --dashboard` | Open the Management Dashboard |
| `VaultForge --unlock <file.vfg>` | Open the quick Unlock popup for a container |
| `VaultForge --context <path...>` | Context-menu entry point (batches multi-selection via IPC) |
| `VaultForge --register` | Register `.vfg` file association and context menu |
| `VaultForge --unregister` | Remove shell integration cleanly |

## Architecture

```text
crates/
  vault-core/      # Pure Rust crypto, .vfg binary format, streaming archive & lock engine
  vault-db/        # Encrypted atomic local store (profiles, items, settings, VFBAK1 backups)
  vault-ipc/       # Cross-platform single-instance collector & UI <-> Agent protocol
  vault-platform/  # Windows / macOS / Linux adapters (registry/XDG/LaunchAgent, idle, hide flags)
  vault-agent/     # Headless on-demand Auto-Lock background agent
  vault-app/       # Slint 1.19 UI (popup, dashboard, About) & SHA-256-verified updater
```

See [AGENTS.md](AGENTS.md) for engineering invariants and contributor guidelines.

## Development & Versioning

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

VaultForge follows [Semantic Versioning](https://semver.org/) (`MAJOR.MINOR.PATCH`) and documents releases in [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under the [GNU General Public License v3.0 or later](LICENSE).