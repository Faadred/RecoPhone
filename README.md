# RecoPhone

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release v0.1.0](https://img.shields.io/badge/Release-v0.1.0-10b981.svg)](https://github.com/Faadred/RecoPhone/releases/latest)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0ea5e9.svg)](https://github.com/Faadred/RecoPhone/releases/latest)
[![Built with Rust + Tauri v2](https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri%20v2-orange.svg)](https://tauri.app)

Free, open-source (**MIT License**), offline, read-only **iPhone data recovery** desktop app and CLI written in pure **Rust** + **Tauri v2**.

Works with **any iPhone** over USB (or offline against existing local iTunes / Apple Devices / iMazing backups) — no subscriptions, no paywalled previews, no cloud uploads, and strictly read-only on your device.

![RecoPhone Screenshot](docs/screenshot.png)

---

## Download (`v0.1.0` — Windows x64)

Download either edition from **[GitHub Releases](https://github.com/Faadred/RecoPhone/releases/latest)**:

| Edition | File | Best For |
| :--- | :--- | :--- |
| **Installer (Setup)** | `RecoPhone-v0.1.0-Windows-x64-Setup.exe` | Standard Windows install with **English & Arabic** setup wizard, Start Menu & Desktop shortcuts, and uninstaller. |
| **Portable (ZIP)** | `RecoPhone-v0.1.0-Windows-x64-Portable.zip` | Zero installation — extract anywhere (including a USB flash drive). Includes `RecoPhone.exe`, `recophone-cli.exe`, and `portable.txt` (stores snapshots locally in `.\RecoPhone-Vaults`). |
| **Checksums** | `SHA256SUMS.txt` | Verify download integrity via `Get-FileHash`. |

> **Windows SmartScreen Note / تنبيه Windows SmartScreen:**  
> Because this is a free, unsigned open-source release, Windows Defender SmartScreen may show *"Windows protected your PC"*. Click **More info → Run anyway** (**مزيد من المعلومات ← تشغيل على أي حال**), and feel free to verify the file hash against `SHA256SUMS.txt` or build directly from source below.

---

## Features

- **Universal iPhone Support:** Detects and names iPhone models from **iPhone 4 through iPhone 18 Pro Max & iPhone Duo** (including `iPhone 16e`, `iPhone Air`, `iPhone 17e`, `iPhone 18`, `iPhone 18 Air`, `iPhone 18 Pro`, `iPhone 18 Pro Max`, and `iPhone SE` 1st–3rd gen), with future-proof fallback labels for newer `iPhone`, `iPad`, and `iPod touch` models.
- **Bilingual UI (`EN + عربي`):** Displays Arabic beside English across the desktop app (with an instant **`EN + عربي | EN | عربي`** switcher saved between sessions), built-in step-by-step **Instructions / التعليمات**, and hover tooltips explaining every button and control.
- **Larger Preview & Expand Viewer:** Generously sized preview pane (scaling up to `37vw` with flex-filling media/text space) plus an **Expand Preview / تكبير المعاينة** full-window modal (`Esc` to close).
- **Non-Destructive Folder Management:** Add custom backup folders, remove individual folders from the sidebar with **`×`** or clear the whole list with **Clear / مسح** (without deleting any files on disk), and restore auto-discovered PC backups anytime.
- **Two Read-Only USB Capture Modes (`idevice` in pure Rust):**
  - **Quick USB Triage (`AFC` + `HouseArrest`):** Fast direct pull of accessible Downloads, Recordings, Photo Thumbnails, and App `Documents` (`.zip` archives, PDFs, etc.).
  - **Full USB Snapshot (`MobileBackup2`):** Freezes user-space databases, `-wal` files, app containers, and attachments onto your PC disk so offline carving runs safely without touching your phone.
- **Deleted Data & File Carving:**
  - **SQLite3 Binary Carver:** Extracts deleted rows from `.sqlite-wal` frames, freelist pages, and B-tree leaf freeblocks/slack (iMessage/SMS, WhatsApp/Telegram chats, Apple Notes, Contacts, Call History, Safari, Photos metadata).
  - **`.ZIP` & Damaged Local-Header Salvager:** Lists internal archive entries, salvages damaged `.zip` headers, and lets you extract individual files from inside recovered archives.
  - **Files App (`On My iPhone`) & `.Trash`:** Surfaces files from `FileProvider.LocalStorage`, app `Documents`/`Downloads`, orphaned attachments, and photo thumbnails.
  - **Magic-Byte Carver:** Recovers files by raw binary signatures even when extensions or metadata are missing.
- **Encrypted Backup Support (`iOS 10.2+`):** Pure-Rust `BackupKeyBag` double-PBKDF2 (`SHA256 → SHA1`), RFC 3394 AES-KW, and AES-256-CBC decryption (password stays strictly local).
- **Cross-Snapshot Backup Diffing:** Discovers local iTunes / Apple Devices (`MobileSync\Backup`) and `RecoPhone-Vaults` folders and diffs older backups against newer snapshots to surface files that were later deleted.
- **Safe Export & Verification:** Exports recovered files and carved DB records with a JSON manifest, SHA-256 hashes, and standalone HTML recovery report.
- **True Portable Mode:** Place an empty `portable.txt` next to `RecoPhone.exe` to keep snapshots inside `.\RecoPhone-Vaults` (override anytime via `RECOPHONE_VAULTS_DIR`). Otherwise defaults to `<USERPROFILE>\RecoPhone-Vaults`.

---

## العربية — نبذة سريعة وطريقة الاستخدام

**RecoPhone** برنامج مجاني ومفتوح المصدر (رخصة MIT) لاستعادة بيانات الآيفون يعمل **بدون إنترنت** وبوضع **القراءة فقط** (لا يمسح ولا يعدّل أي شيء على الهاتف)، ومبني بلغة **Rust** و **Tauri v2**.

- متوفر بنسختين من **[صفحة الإصدارات](https://github.com/Faadred/RecoPhone/releases/latest)**:
  - **مثبّت ويندوز (Installer):** معالج تثبيت يدعم العربية والإنجليزية.
  - **نسخة محمولة (Portable ZIP):** تعمل مباشرة بدون تثبيت (حتى من فلاش USB) وتخزن النسخ محلياً في `.\RecoPhone-Vaults`.
- يدعم جميع أجهزة الآيفون من **iPhone 4 حتى iPhone 18 Pro Max و iPhone Duo**.
- واجهة **ثنائية اللغة (EN + عربي)** مع زر للتبديل بين (`EN + عربي` / `EN` / `عربي`).
- زر **التعليمات (Instructions)** لشرح الخطوات بالتفصيل، وتلميحات فورية عند تمرير المؤشر فوق أي زر أو خيار.
- أزرار لإضافة المجلدات أو إزالتها (`×`) أو مسح القائمة (**مسح**) بدون حذف أي ملفات من جهازك.
- نافذة معاينة كبيرة مع زر **تكبير المعاينة (Expand Preview)** لعرض الصور والفيديو والنصوص المسترجعة بحجم كامل.

**خطوات الاستخدام السريعة:**
1. تأكد من تثبيت **Apple Devices** أو **iTunes** على ويندوز لتفعيل تعريف USB.
2. شغّل **وضع الطيران** على الآيفون، وصّله بكابل USB، وافتح شاشة الهاتف واضغط **وثوق (Trust)** عند الطلب.
3. شغّل **RecoPhone** ثم اختر **فحص سريع (Quick USB Triage)** أو **نسخة كاملة USB (Capture Full Snapshot)**.
4. حدد النسخة في القائمة الجانبية واضغط **فحص النسخ المحددة (Scan Selected Vaults)** ثم عاين الملفات وصدّرها بأمان مع تقرير `SHA-256`.

---

## Quick Start (Windows)

### Prerequisites
- Windows 10/11 (64-bit) with Apple's USB driver installed (**Apple Devices** from Microsoft Store or **iTunes** so `usbmuxd` runs on `127.0.0.1:27015`).
- A data-capable USB cable (Lightning or USB-C).

### Using the Desktop App
1. Install **`RecoPhone-v0.1.0-Windows-x64-Setup.exe`** or extract **`RecoPhone-v0.1.0-Windows-x64-Portable.zip`** and run `RecoPhone.exe`.
2. *(Optional but recommended)* Enable **Airplane Mode** on your iPhone to prevent iOS from overwriting deleted SQLite records.
3. Connect your iPhone via USB, unlock it, and tap **Trust** if prompted.
4. Click **Quick USB Triage** or **Capture Full Snapshot** — or click **Add** to choose an existing backup folder and click **Scan Selected Vaults**.
5. Preview items (use **Expand Preview** for a large view or extract files from inside `.zip` archives) and click **Export** to save them with a SHA-256 manifest and HTML report.

### Using the CLI
```powershell
# Check USB muxer status, connected iPhone(s), and discovered local backup vaults
recophone-cli.exe status

# Pair / Trust a USB-connected iPhone
recophone-cli.exe pair

# Fast read-only AFC + HouseArrest triage pull
recophone-cli.exe triage

# Capture a full MobileBackup2 snapshot
recophone-cli.exe snapshot

# Scan vaults (optionally filter to deleted/salvaged + .zip, and export)
recophone-cli.exe scan --deleted-only --export-to .\recovered-output
```

---

## Project Architecture

```text
recophone/
├── Cargo.toml                         # Workspace root (Rust 2024 edition, MIT, stripped release profile)
├── LICENSE                            # MIT License
├── .gitignore                         # Ignores build outputs, node_modules, local vaults, releases
├── .github/workflows/ci.yml           # Windows CI tests + tag-triggered Installer & Portable releases
├── Start-RecoPhone.bat                # One-click local dev/release launcher
├── docs/screenshot.png                # Clean bilingual UI screenshot
├── README.md                          # User docs, downloads, architecture, changelog & roadmap
├── crates/
│   ├── recophone-types/               # Shared models, categories, origins, universal iPhone model map
│   ├── recophone-device/              # Pure-Rust `idevice` (v0.1.68): usbmuxd, Pair, AFC, HouseArrest, MobileBackup2
│   ├── recophone-crypto/              # iOS 10.2+ BackupKeyBag double-PBKDF2, RFC 3394 AES-KW, AES-256-CBC
│   ├── recophone-manifest/            # Read-only Manifest.db + NSKeyedArchiver MBFile VFS + shard fallback
│   ├── recophone-carver-files/        # .ZIP central dir + damaged local-header salvager, magic-byte carver, .Trash
│   ├── recophone-sqlite-carver/       # Raw binary SQLite3 carver (.sqlite-wal, freelist, B-tree slack) + iOS decoders
│   ├── recophone-vault-diff/          # Read-only local MobileSync / RecoPhone-Vaults discovery & diffing
│   ├── recophone-engine/              # Unified scan orchestrator, previewer, ZIP member extractor, HTML/JSON exporter
│   └── recophone-cli/                 # Companion CLI (`recophone status | pair | triage | snapshot | scan`)
└── apps/
    └── desktop/                       # Tauri v2 + React 18 + TypeScript + Vite desktop app
        ├── src/                       # 3-pane workbench, bilingual i18n, hover tooltips, Instructions & enlarged preview
        │   ├── App.tsx                # Main UI + vault remove/clear + Instructions & Expanded Preview modals
        │   ├── i18n.ts                # EN + Arabic translations, tooltips & step-by-step instructions
        │   ├── HintTooltip.tsx        # Viewport-clamped hover tooltip component
        │   └── styles.css             # Responsive layout with widened preview pane & RTL Arabic support
        └── src-tauri/                 # Tauri v2 IPC commands, NSIS English/Arabic installer config & progress events
```

---

## Building & Testing from Source

Requirements: **Rust** (2024 edition), **Node.js**, **Bun** (for installing frontend packages), and MSVC Build Tools on Windows.

```powershell
# Run all unit & end-to-end recovery tests
cargo test --workspace

# Install frontend dependencies & build production UI
cd apps\desktop
bun install
node node_modules/typescript/bin/tsc
node node_modules/vite/bin/vite.js build

# Build Windows NSIS installer (English + Arabic setup wizard)
node node_modules/@tauri-apps/cli/tauri.js build --bundles nsis

# Build standalone CLI executable
cd ..\..
cargo build --release -p recophone-cli
```

---

## Developer / AI Session Notes & Changelog

### Windows Live-Binary Safety Check
Before running `cargo build --release`, `cargo clean`, or stopping processes:
1. Run `Get-Process recophone* -ErrorAction SilentlyContinue` first.
2. **Never kill or restart `recophone-desktop.exe`** while a user's USB snapshot or scan is actively running.
3. Because Windows file-locks running `.exe` binaries, use an isolated target dir if you need to compile/test while the app is open:
   ```powershell
   cargo test --workspace --target-dir target-dev
   ```

### Recent Changes (`2026-12-26`) — `v0.1.0` Public GitHub Release
- **Vault list management:** Added non-destructive **Remove (`×`)**, **Clear (`مسح`)**, and **Restore PC Backups** actions (`cmd_remove_vault`, `cmd_restore_vaults`) persisted in `localStorage`, plus `RECOPHONE_CLEAN_DEMO=1` for clean demo/screenshot launches.
- **True Portable Mode & zero hardcoded drive letters:** Replaced hardcoded drive paths with `RECOPHONE_VAULTS_DIR` → `<exe_dir>\RecoPhone-Vaults` (when `portable.txt` is present) → `<USERPROFILE>\RecoPhone-Vaults`, and updated `recophone-vault-diff` to discover vaults dynamically across common roots.
- **Release hardening & dual packaging:** Enabled `[profile.release]` stripping (`strip = true`, `lto = "thin"`, `codegen-units = 1`) and path-remapping (`--remap-path-prefix` + `/PDBALTPATH:%_PDB%`) so zero local usernames/paths are embedded in binaries. Configured Tauri v2 NSIS bilingual (`English` + `Arabic`) installer and GitHub Actions CI/Release workflow (`.github/workflows/ci.yml`).
- **Clean screenshot & public docs:** Captured `docs/screenshot.png` in clean demo mode (`Snapshots & PC Vaults (0)`), added Download table, SmartScreen note, Apple trademark disclaimer, and published `v0.1.0` Installer + Portable + `SHA256SUMS.txt`.

### Earlier Changes (`2026-12-26`)
- **iPhone 18 & Duo support:** Added `iPhone18,5` (`iPhone 17e`), `iPhone19,1` (`iPhone 18`), `iPhone19,2`/`iPhone19,6` (`iPhone 18 Pro`), `iPhone19,3`/`iPhone19,7` (`iPhone 18 Pro Max`), `iPhone19,4`/`iPhone19,8` (`iPhone Duo`), and `iPhone19,5` (`iPhone 18 Air`) + unit tests in `recophone-types`.
- **Larger preview, Instructions, Hover Tooltips & Arabic (`EN + عربي`):** Widened preview pane (`minmax(490px, 37vw)`), flex-filling `.preview-box`, full-window **Expand Preview** modal, `HintTooltip.tsx` hover explanations on every control, built-in **Instructions / التعليمات** modal, and `EN + عربي | EN | عربي` switcher (`i18n.ts`).
- **Open-source rebrand:** Simplified window title/header to **`RecoPhone`**, updated identifier to `com.recophone.app`, removed personal test fixture data, added MIT `LICENSE` and `.gitignore`.

---

## How iOS Recovery Works (Technical Reference)

Every iPhone since iPhone 4 uses hardware **File-Based Encryption (FBE)**: each file has a unique 256-bit AES key wrapped by a Protection Class key inside the **Secure Enclave Processor (SEP)**. When a file is permanently unlinked on APFS (after emptying `.Trash` / `Recently Deleted`), its per-file key is wiped immediately—so raw disk sector carving does not exist on modern iPhones.

| Generation | Devices Covered | Extraction Approach |
| :--- | :--- | :--- |
| **Modern Hardware (`A12` → `A19/A20+`)** | iPhone XS/XR, 11, 12, 13, 14, 15, 16, 17, 18, Duo, SE 2/3 | **Logical+ (`usbmuxd`):** Encrypted `MobileBackup2` + `AFC` + `HouseArrest` + SQLite `.wal`/freelist/freeblock carving, `.Trash`, orphaned attachments, thumbnails, and backup diffs. |
| **Legacy BootROM (`A7` → `A11`)** | iPhone 5s, 6, 6s, 7, 8, X | Everything above, plus potential future DFU ramdisk read-only FFS extraction on supported hardware. |

---

## Roadmap (`v2.0`)

### Phase A — Universal Compatibility & Resilience
1. Auto-detect USB link speed (USB 2.0 Lightning vs. USB 3 10 Gbps USB-C) and show ETA + required free disk space before snapshot capture.
2. Add legacy binary `Manifest.mbdb` parser in `recophone-manifest` for iOS 5–9 backups.
3. Add per-chunk `tokio::time::timeout`, a Stop/Cancel button (`CancellationToken`), screen-lock detection banner, and a **"Skip Camera Roll (`/DCIM`)"** option for ultra-fast Quick USB Triage.

### Phase B — Deep Logical+ Auto-Encryption Option
- Optional temporary backup password mode (`MobileBackup2Client::change_password_from_path`) so iOS includes protected domains (`CallHistory.storedata`, Safari `History.db`, Health, etc.), then decrypts locally and removes the temporary password cleanly (with crash-safe recovery metadata).

### Phase C — Case Manager & Privacy Workflow
1. Per-person named case workspaces (helpful when assisting family/friends).
2. Optional guided 3-step Recovery Wizard alongside the full workbench.
3. One-click **"Wipe Temporary Vault"** cleanup button after exporting recovered files.

### Phase D — Decoders, Converters & Expanded App Parsers
1. Built-in `.ithmb` / `.ktx` decoders and optional `HEIC → JPG` export conversion.
2. Chat bubble HTML/PDF transcript export, Contacts `.vcf` (vCard), and Calendar `.ics` export.
3. Expanded SQLite + cache parsers for Snapchat, Instagram, TikTok, Discord, Signal, Messenger, Telegram, Gmail, and Google Photos.
4. `crashreportcopymobile` diagnostic pull and optional direct restore back into app `Documents` via `HouseArrest`.

---

## License & Disclaimer

Released under the [MIT License](LICENSE). Use RecoPhone only on devices and backups you own or have explicit permission to inspect.  
RecoPhone is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Apple Inc. `iPhone`, `iPad`, `iPod touch`, `iOS`, `iTunes`, and `Safari` are trademarks of Apple Inc.
