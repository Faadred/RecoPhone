# RecoPhone

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release v0.2.3](https://img.shields.io/badge/Release-v0.2.3-10b981.svg)](https://github.com/Faadred/RecoPhone/releases/latest)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0ea5e9.svg)](https://github.com/Faadred/RecoPhone/releases/latest)
[![Built with Rust + Tauri v2](https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri%20v2-orange.svg)](https://tauri.app)

Free, open-source (**MIT License**), offline, read-only **iPhone data recovery** desktop app and CLI written in pure **Rust** + **Tauri v2**.

Works with **any iPhone** over USB (or offline against existing local iTunes / Apple Devices / iMazing backups — including legacy **iOS 5–9 `Manifest.mbdb`** backups) — no subscriptions, no paywalled previews, no cloud uploads, and strictly read-only on your device.

![RecoPhone Screenshot](docs/screenshot.png)

---

## Download (`v0.2.3` — Windows x64)

Download either edition from **[GitHub Releases](https://github.com/Faadred/RecoPhone/releases/latest)**:

| Edition | File | Best For |
| :--- | :--- | :--- |
| **Installer (Setup)** | `RecoPhone-v0.2.3-Windows-x64-Setup.exe` | Standard Windows install with **English & Arabic** setup wizard, Start Menu & Desktop shortcuts, and uninstaller. |
| **Portable (ZIP)** | `RecoPhone-v0.2.3-Windows-x64-Portable.zip` | Zero installation — extract anywhere (including a USB flash drive). Includes `RecoPhone.exe`, `recophone-cli.exe`, and `portable.txt` (stores snapshots locally in `.\RecoPhone-Vaults`). |
| **Checksums** | `SHA256SUMS.txt` | Verify download integrity via `Get-FileHash`. |

> **Windows SmartScreen Note / تنبيه Windows SmartScreen:**  
> Because this is a free, unsigned open-source release, Windows Defender SmartScreen may show *"Windows protected your PC"*. Click **More info → Run anyway** (**مزيد من المعلومات ← تشغيل على أي حال**), and verify the file hash against `SHA256SUMS.txt` or build directly from source below.

---

## What's New in `v0.2.3` (Built-In Auto-Update, Exact Vault Sizes & Encryption Indicator)

- **Built-In Update Checker & One-Click Self-Updater (Desktop & CLI):**
  - Silently checks GitHub Releases on launch (offline-safe: zero popups when offline) plus a manual **Check Update / التحديثات** button and version pill (`v0.2.3`) in the header.
  - Shows a clear **Update Available** banner and **What's New** modal (`EN | عربي`) with **Update & Restart Now** — downloads the matching Installer (`.exe`) or Portable (`.zip`) over native Windows WinHTTP, verifies **`SHA-256`** against `SHA256SUMS.txt`, and installs/swaps binaries cleanly (preserving `portable.txt` and `RecoPhone-Vaults`).
  - Also available in the CLI via `recophone-cli.exe update --check` or `recophone-cli.exe update`.
- **Exact Vault Size Calculation (`80+ GB` / `100,000+` Files):**
  - Fixed the `25,000`-file cutoff in `estimate_dir_size_fast()` by summing exact file sizes via Windows `std::fs::read_dir` metadata (`WIN32_FIND_DATAW`), so large snapshots now display their true disk size instantly.
- **Clear iOS Backup Encryption Indicator & Durable Temp Password Logs:**
  - Displays a live **🔒 iOS Backup Encryption is ON on this iPhone** badge (with tooltip explaining how to scan or safely reset a forgotten backup password without losing photos/data) whenever a connected iPhone reports `WillEncrypt = true`.
  - Records Deep Logical+ temporary password history in per-UDID append-only logs (`DEEP_LOGICAL_PASSWORDS_<UDID>.log`) so multi-device sessions never overwrite each other, with automatic recovery fallback if a session ended unexpectedly.

## What's New in `v0.2.2` (Fast Parallel Export, App Folders & Live Progress)

- **Multi-Threaded Streaming Export Engine (`20x–100x` Faster):**
  - Caches unlocked `BackupKeyBag` keys per vault in memory instead of re-running 10M-round PBKDF2 and re-indexing `Manifest.db` per file.
  - Parallel worker pool (`std::thread::scope`) with 1 MiB streaming file copies + in-flight `SHA-256` (zero multi-GB RAM clones on 4K videos), thread-local direct WIC `.HEIC → .JPG` encoding (no `%TEMP%` round-trip), and `O(1)` collision-free filename allocation.
- **Smart Per-App & Media Folder Hierarchy:**
  - Separates **`Images`**, **`Videos`**, **`Audio`**, **`Archives (ZIP)`**, and **`Documents`** and places every app's recovered media into its own named folder (e.g. `Images/Apps/WhatsApp`, `Videos/Apps/WhatsApp`, `Images/Apps/Telegram`, `Images/Camera Roll`, `Images/Camera Roll (Deleted)`, `Images/Thumbnails`).
  - Selectable in the sidebar (**`Images / Videos → App Folders`** or **`App Folders → Images / Videos`**) and CLI (`--folder-mode by-type|by-app`).
- **Real-Time Export Progress Bar & Stop Support:**
  - Live progress strip during export showing completed item count, bytes written, throughput (`MB/s`), current folder/file, percentage, and instant **Stop / إيقاف** cancellation.
- **Zero Flashing Console Popups on Windows:**
  - USB driver preflight now fast-paths active `usbmuxd` connections (`127.0.0.1:27015`) with zero child processes and sets Win32 `CREATE_NO_WINDOW` (`0x08000000`) on fallback driver probes so no black terminal window ever flashes when opening or refreshing the app.

## What's New in `v0.2.1` (UI Update)

- **Clean Single-Language UI (`EN | عربي`):** Replaced the crowded stacked bilingual (`EN + عربي`) layout with a clean **`EN | عربي`** toggle that shows **one language at a time** (**English** by default, or **Arabic** with full native RTL layout).
- **Spacing & Alignment Polish:** Added proper button gaps on sidebar headers (`Snapshot Save Folder` / `Change`), single-column **Instructions** modal & Quick Start card, single-language hover tooltips, and `dir="ltr"` pinning for file paths so Arabic RTL mode never scrambles paths.

## Features in `v0.2.0`+

- **Stop / Cancel + USB Timeouts:** Safely stop running USB captures or offline scans anytime with the red **Stop / إيقاف** button, backed by per-file 20s AFC timeouts.
- **Snapshot Save Folder Picker & Free Disk Space Indicator:** Save large USB snapshots to any drive (e.g. an external SSD/HDD) with live free-space reporting.
- **Fast Quick USB Triage (Skip `/DCIM`):** Skips active Camera Roll photos/videos by default so Quick Triage pulls Downloads, Voice Memos, Thumbnails, and **all user app `Documents/` containers** (`.zip`, PDFs, etc.) in seconds.
- **`.HEIC → .JPG` & `.ITHMB` Photo Decoding:** Previews iPhone `.HEIC`/`.HEIF` photos via Windows Imaging Component (with pure-Rust embedded JPEG fallback), decodes Apple `.ithmb` thumbnail packs into PNG contact sheets, and optionally converts exported photos to standard `.JPG` / unpacked `.PNG`.
- **Ready-to-Use Exports:** Automatically generates **`Contacts_Recovered.vcf`** (vCard 3.0), **`Calendar_Recovered.ics`** (RFC 5545), and **`Chats_Transcript.html`** (chronological chat bubbles highlighting deleted/carved messages) alongside `recovery_manifest.json` (`SHA-256`) and `recovery_report.html`.
- **Safe "Delete Snapshot from Disk" Privacy Button:** Permanently wipe temporary RecoPhone snapshot folders after helping family/friends (with explicit confirmation; refuses to touch external iTunes / Apple Devices / iMazing backups).
- **Legacy iOS 5–9 Backup Support (`Manifest.mbdb`):** Opens older binary iTunes backups natively alongside modern SQLite `Manifest.db` backups.
- **Optional Deep Logical+ Mode:** Temporarily sets a crash-safe session backup password (when an iPhone uses unencrypted backups) so iOS includes Call History and Safari History, decrypts everything locally automatically, and removes the temporary password afterward.

---

## Features

- **Universal iPhone Support:** Detects and names iPhone models from **iPhone 4 through iPhone 18 Pro Max & iPhone Duo** (including `iPhone 16e`, `iPhone Air`, `iPhone 17e`, `iPhone 18`, `iPhone 18 Air`, `iPhone 18 Pro`, `iPhone 18 Pro Max`, and `iPhone SE` 1st–3rd gen), with future-proof fallback labels for newer `iPhone`, `iPad`, and `iPod touch` models.
- **Clean Language Switch (`EN | عربي`):** Defaults to a crisp **English** interface with an instant toggle to switch cleanly to **Arabic (RTL)** — one language at a time, never crowded — saved between sessions, plus built-in **Instructions** and hover tooltips on every control.
- **Larger Preview & Expand Viewer:** Generously sized preview pane (scaling up to `37vw` with flex-filling media/text space) plus an **Expand Preview / تكبير المعاينة** full-window modal (`Esc` to close).
- **Non-Destructive Folder Management:** Add custom backup folders, remove individual folders from the sidebar with **`×`**, clear the list with **Clear / مسح**, restore auto-discovered PC backups anytime, or permanently wipe RecoPhone-created temporary vaults with confirmation.
- **Deleted Data & File Carving:**
  - **SQLite3 Binary Carver:** Extracts deleted rows from `.sqlite-wal` frames, freelist pages, and B-tree leaf freeblocks/slack (iMessage/SMS, WhatsApp/Telegram chats, Apple Notes, Contacts, Calendar, Call History, Safari, Photos metadata).
  - **`.ZIP` & Damaged Local-Header Salvager:** Lists internal archive entries, salvages damaged `.zip` headers, and extracts individual files from inside recovered archives.
  - **Files App (`On My iPhone`) & `.Trash`:** Surfaces files from `FileProvider.LocalStorage`, app `Documents`/`Downloads`, orphaned attachments, and photo thumbnails.
  - **Magic-Byte Carver:** Recovers files by raw binary signatures even when extensions or metadata are missing.
- **Encrypted Backup Support (`iOS 10.2+`):** Pure-Rust `BackupKeyBag` double-PBKDF2 (`SHA256 → SHA1`), RFC 3394 AES-KW, and AES-256-CBC decryption (password stays strictly local).
- **Cross-Snapshot Backup Diffing:** Discovers local iTunes / Apple Devices (`MobileSync\Backup`) and `RecoPhone-Vaults` folders and diffs older backups against newer snapshots to surface files that were later deleted.
- **True Portable Mode:** Place an empty `portable.txt` next to `RecoPhone.exe` to keep snapshots inside `.\RecoPhone-Vaults` (override anytime via `RECOPHONE_VAULTS_DIR`). Otherwise defaults to `<USERPROFILE>\RecoPhone-Vaults`.

---

## العربية — نبذة سريعة وطريقة الاستخدام

**RecoPhone** برنامج مجاني ومفتوح المصدر (رخصة MIT) لاستعادة بيانات الآيفون يعمل **بدون إنترنت** وبوضع **القراءة فقط**، ومبني بلغة **Rust** و **Tauri v2**.

- متوفر بنسختين من **[صفحة الإصدارات](https://github.com/Faadred/RecoPhone/releases/latest)**:
  - **مثبّت ويندوز (Installer):** معالج تثبيت يدعم العربية والإنجليزية.
  - **نسخة محمولة (Portable ZIP):** تعمل مباشرة بدون تثبيت (حتى من فلاش USB) وتخزن النسخ محلياً في `.\RecoPhone-Vaults`.
- يدعم جميع أجهزة الآيفون من **iPhone 4 حتى iPhone 18 Pro Max و iPhone Duo** بالإضافة إلى النسخ القديمة **iOS 5–9 (`Manifest.mbdb`)**.
- **جديد في `v0.2.3` (فحص وتحديث تلقائي من داخل البرنامج):** يتحقق RecoPhone تلقائياً من وجود إصدار أحدث على GitHub ويظهر شريط تحديث مع زر **تحديث الآن** لتنزيل التحديث والتحقق من بصمة `SHA-256` وتثبيته وإعادة تشغيل البرنامج بضغطة واحدة دون الحاجة للذهاب إلى GitHub وإعادة التثبيت يدوياً. كما تم إصلاح حساب الحجم الفعلي للمجلدات الكبيرة (80GB+) وإضافة تنبيه واضح عند تفعيل تشفير النسخ الاحتياطي داخل الآيفون.
- **في `v0.2.2` (تصدير فائق السرعة وتنظيم مجلدات التطبيقات):** محرك تصدير متوازي أسرع عشرات المرات مع شريط تقدّم لحظي وزر إيقاف فوري، وفصل تلقائي للصور (`Images`) والفيديوهات (`Videos`) والصوتيات والمستندات مع وضع ملفات كل تطبيق في مجلده الخاص (مثل `WhatsApp` و `Telegram` و `Safari` و `Camera Roll`).
- **في `v0.2.1` (تحديث الواجهة):** تم إزالة العرض المزدوج المزدحم واستبداله بزر تبديل نظيف (**`EN | عربي`**) يعرض لغة واحدة في كل مرة (الإنجليزية افتراضياً، أو العربية باتجاه RTL كامل ومنظّم).

**خطوات الاستخدام السريعة:**
1. تأكد من تثبيت **Apple Devices** أو **iTunes** على ويندوز لتفعيل تعريف USB.
2. شغّل **وضع الطيران** على الآيفون، وصّله بكابل USB، وافتح شاشة الهاتف واضغط **وثوق (Trust)** عند الطلب.
3. شغّل **RecoPhone**، اختر مجلد الحفظ إذا أردت، ثم اختر **فحص سريع (Quick USB Triage)** أو **نسخة كاملة USB (Capture Full Snapshot)**.
4. حدد النسخة في القائمة الجانبية واضغط **فحص النسخ المحددة (Scan Selected Vaults)** ثم عاين الملفات وصدّرها بأمان مع تقرير `SHA-256`.

---

## Quick Start (Windows)

### Prerequisites
- Windows 10/11 (64-bit) with Apple's USB driver installed (**Apple Devices** from Microsoft Store or **iTunes** so `usbmuxd` runs on `127.0.0.1:27015`).
- A data-capable USB cable (Lightning or USB-C).

### Using the CLI
```powershell
# Check USB muxer status, connected iPhone(s), and discovered local backup vaults
recophone-cli.exe status

# Pair / Trust a USB-connected iPhone
recophone-cli.exe pair

# Fast read-only AFC + HouseArrest triage pull (skips /DCIM by default; pass --include-dcim to include it)
recophone-cli.exe triage

# Capture a full MobileBackup2 snapshot (optional --deep-logical enables temporary encryption)
recophone-cli.exe snapshot --deep-logical

# Scan vaults and export into organized per-app folders (--folder-mode by-type or by-app)
recophone-cli.exe scan --deleted-only --folder-mode by-type --export-to .\recovered-output

# Check for updates (or remove --check to download, verify SHA-256, and update automatically)
recophone-cli.exe update --check
```

---

## Project Architecture

```text
recophone/
├── Cargo.toml                         # Workspace root (Rust 2024 edition, MIT, stripped release profile)
├── LICENSE                            # MIT License
├── .gitignore                         # Ignores build outputs, node_modules, local vaults, releases
├── .github/workflows/ci.yml           # Windows CI tests & build check
├── Start-RecoPhone.bat                # One-click local dev/release launcher
├── docs/screenshot.png                # Clean bilingual UI screenshot
├── README.md                          # User docs, downloads, architecture & changelog
├── crates/
│   ├── recophone-types/               # Shared models, categories, origins, universal iPhone model map
│   ├── recophone-device/              # Pure-Rust `idevice`: usbmuxd, Pair, AFC, HouseArrest, MobileBackup2, Deep Logical+
│   ├── recophone-crypto/              # iOS 10.2+ BackupKeyBag double-PBKDF2, RFC 3394 AES-KW, AES-256-CBC
│   ├── recophone-manifest/            # Read-only Manifest.db + legacy iOS 5-9 Manifest.mbdb + auto temp password
│   ├── recophone-carver-files/        # .ZIP salvager, magic-byte carver, .HEIC fallback, .ithmb PNG decoder, .Trash
│   ├── recophone-sqlite-carver/       # Raw binary SQLite3 carver (.wal, freelist, slack) + iOS Calendar/Contacts/SMS
│   ├── recophone-vault-diff/          # Read-only local MobileSync / RecoPhone-Vaults discovery & diffing
│   ├── recophone-engine/              # Orchestrator, WIC HEIC converter, .vcf/.ics/chat HTML, SHA-256 exporter & WinHTTP updater
│   └── recophone-cli/                 # Companion CLI (`status | pair | triage | snapshot | scan | update`)
└── apps/
    └── desktop/                       # Tauri v2 + React 18 + TypeScript + Vite desktop app
        ├── src/                       # 3-pane workbench, bilingual i18n, tooltips, Instructions & expanded preview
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

### `v0.2.3` (`2026-12-28`) — Built-In Auto-Update, Exact Vault Size & Encryption UX
- Added pure-Rust / native Windows `WinHTTP` updater (`crates/recophone-engine/src/updater.rs`) with zero extra Cargo dependencies: checks GitHub Releases `/releases/latest`, verifies `SHA-256` against `SHA256SUMS.txt`, streams updates with `recophone-progress` & cancellation, and applies NSIS (`/P /UPDATE /R`) or Portable (`portable.txt`) updates cleanly via a detached `CREATE_NO_WINDOW` helper.
- Added silent startup update check (disabled in `RECOPHONE_CLEAN_DEMO=1`), topbar version badge + **Check Update** button, **Update Available** banner, bilingual **Update Modal** (`EN | عربي`), and CLI `update [--check]` command.
- Replaced the `25,000`-file cap in `estimate_dir_size_fast()` (`recophone-vault-diff`) with exact `std::fs::read_dir` byte summation for 80+ GB / 100k+ file vaults (+ unit test).
- Added durable per-UDID `DEEP_LOGICAL_PASSWORDS_<UDID>.log` tracking (`recophone-device`) with unremoved-password fallback lookup (`recophone-manifest`), plus a live **🔒 iOS Backup Encryption is ON on this iPhone** sidebar badge & tooltip (`App.tsx` / `i18n.ts`).

### `v0.2.2` (`2026-12-27`) — Fast Parallel Export, Per-App Folders & Live Export Progress
- Cached unlocked `BackupKeyBag` instances per vault (`load_cached_unlocked_keybag`) and bounded `.ithmb` embedded-stream scanning.
- Replaced single-threaded `Vec<u8>` export loop with a multi-threaded `std::thread::scope` exporter (`export_recovered_items_with_progress`), 1 MiB streaming copy + in-flight `SHA-256`, thread-local direct WIC `.HEIC → .JPG` file encoding, and `O(1)` `PathAllocator` deduplication.
- Added smart source/app folder organizer (`resolve_export_subfolder`) supporting `ByTypeThenSource` (`Images/Apps/<App>`, `Videos/Apps/<App>`, `Images/Camera Roll`) and `BySourceThenType` (`Apps/<App>/Images`, `Apps/<App>/Videos`), mapping 70+ popular iOS apps plus automatic bundle-ID humanization.
- Wired `recophone-progress` events and `cancel_flag` into `cmd_export_items`, added an inline **Stop** button + live speed/percentage readout to `.progress-strip`, and added the localized `Export Folder Structure` selector (`EN | عربي`).
- Eliminated flashing Windows console popups during USB driver checks via `CREATE_NO_WINDOW` (`0x08000000`) and fast-pathing open `usbmuxd` sockets.

### `v0.2.1` (`2026-12-26`) — UI Update
- Replaced the stacked bilingual (`EN + عربي`) UI mode with a clean single-language **`EN | عربي`** switcher (defaults to **English**; auto-migrates any saved `"bi"` preference to `"en"`).
- Added native RTL layout rules (`.rtl-shell`) for Arabic mode while keeping file paths, domains, and technical identifiers left-to-right (`.ltr-mono`).
- Converted tooltips (`HintTooltip.tsx`), empty-state Quick Start card, and Instructions modal to clean single-language views.
- Fixed sidebar header gap so `Change` / `Add` / `Clear` buttons never touch or overlap section titles.

### `v0.2.0` (`2026-12-26`)
- Added **Stop / Cancel** (`AtomicBool` + `tokio::select!`) and 20s per-file AFC timeouts.
- Added **Snapshot Save Folder picker** with live **Free Disk Space** readout (`query_free_disk_space`).
- Made **Quick USB Triage** skip `/DCIM` by default and scan all user apps' `Documents/` (`max_depth = 16`).
- Added **Deep Logical+** optional temporary backup encryption with crash-safe password recovery log and automatic removal (`recophone_vault_meta.json`).
- Added legacy iOS 5–9 binary **`Manifest.mbdb`** parser (`recophone-manifest`) + unit test.
- Added **`.HEIC → .JPG`** conversion (Windows WIC COM + pure-Rust embedded JPEG fallback) and **`.ithmb`** thumbnail pack PNG decoder + contact sheet preview + unit test.
- Added **Calendar (`Calendar.sqlitedb`)** extraction, structured **Contacts (`ABPerson`/`ABMultiValue`)**, **`Contacts_Recovered.vcf`**, **`Calendar_Recovered.ics`**, and **`Chats_Transcript.html`** exports.
- Added safe **Delete Snapshot Vault from Disk** button with confirmation modal (refuses to delete external `MobileSync` / `iMazing` backups).
- Fixed Tauri bundle identifier to `com.recophone.desktop` and bumped workspace version to `0.2.0`.

### `v0.1.0` (`2026-12-26`)
- Initial public open-source release with bilingual `EN + عربي` UI, hover tooltips, built-in Instructions modal, enlarged preview pane + full-window Expand modal, non-destructive Remove/Clear/Restore vault buttons, iPhone 4–18 & Duo model support, stripped NSIS Installer & Portable editions.

---

## How iOS Recovery Works (Technical Reference)

Every iPhone since iPhone 4 uses hardware **File-Based Encryption (FBE)**: each file has a unique 256-bit AES key wrapped by a Protection Class key inside the **Secure Enclave Processor (SEP)**. When a file is permanently unlinked on APFS (after emptying `.Trash` / `Recently Deleted`), its per-file key is wiped immediately—so raw disk sector carving does not exist on modern iPhones.

| Generation | Devices Covered | Extraction Approach |
| :--- | :--- | :--- |
| **Modern Hardware (`A12` → `A19/A20+`)** | iPhone XS/XR, 11, 12, 13, 14, 15, 16, 17, 18, Duo, SE 2/3 | **Logical+ (`usbmuxd`):** Encrypted `MobileBackup2` (incl. Deep Logical+) + `AFC` + `HouseArrest` + SQLite `.wal`/freelist/freeblock carving, `.Trash`, orphaned attachments, thumbnails, and backup diffs. |
| **Legacy Devices (`iOS 5–9` / `A7–A11`)** | iPhone 4, 4s, 5, 5s, 6, 6s, 7, 8, X | Logical+ extraction plus native **`Manifest.mbdb`** support for legacy iOS 5–9 iTunes backups. |

---

## License & Disclaimer

Released under the [MIT License](LICENSE). Use RecoPhone only on devices and backups you own or have explicit permission to inspect.  
RecoPhone is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Apple Inc. `iPhone`, `iPad`, `iPod touch`, `iOS`, `iTunes`, and `Safari` are trademarks of Apple Inc.
