use anyhow::Result;
use clap::{Parser, Subcommand};
use recophone_device::{
    capture_afc_triage, capture_usb_snapshot, check_muxer_status, default_vaults_root,
    list_connected_devices, pair_device,
};
use recophone_engine::{
    ExportOptions, ScanOptions, check_for_github_update, download_and_stage_update,
    export_recovered_items_with_progress, list_all_local_vaults, run_forensic_scan,
    spawn_update_installer_helper,
};
use recophone_types::{ExportFolderMode, ProgressEvent};
use std::path::PathBuf;
use std::sync::{Arc, atomic::AtomicBool};

#[derive(Parser)]
#[command(
    name = "recophone",
    version,
    about = "RecoPhone — Free & Open-Source iPhone Data Recovery CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check Windows Apple USB Muxer (usbmuxd), connected iOS devices, and discovered PC backup vaults
    Status,
    /// Trigger 'Trust This Computer' pairing with a USB-connected iPhone
    Pair {
        #[arg(long)]
        udid: Option<String>,
    },
    /// Fast read-only AFC + HouseArrest triage pull (Downloads, Recordings, Thumbnails, App Documents/.ZIPs)
    Triage {
        #[arg(long)]
        udid: Option<String>,
        #[arg(long, default_value_os_t = default_vaults_root())]
        out: PathBuf,
        /// Include active Camera Roll (/DCIM) — off by default for fast triage
        #[arg(long, default_value_t = false)]
        include_dcim: bool,
    },
    /// Capture a full forensic USB logical snapshot (MobileBackup2) to freeze SQLite WAL/freelist & files
    Snapshot {
        #[arg(long)]
        udid: Option<String>,
        #[arg(long, default_value_os_t = default_vaults_root())]
        out: PathBuf,
        /// Temporarily encrypt unencrypted backups to unlock Call History & Safari History
        #[arg(long, default_value_t = false)]
        deep_logical: bool,
    },
    /// Run deep forensic recovery scan (SQLite WAL/freelist carving, .ZIP salvaging, trash, orphans, historical diff)
    Scan {
        /// Specific vault directory to scan (if omitted, scans all discovered local vaults & snapshots)
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Backup encryption password (if the snapshot/backup is encrypted)
        #[arg(long)]
        password: Option<String>,
        /// Show only deleted, carved, orphaned, or salvaged items (plus all .ZIP archives)
        #[arg(long, default_value_t = false)]
        deleted_only: bool,
        /// Keep raw .HEIC/.ITHMB photos without converting to .JPG/.PNG on export
        #[arg(long, default_value_t = false)]
        no_convert_heic: bool,
        /// Folder hierarchy mode: `by-type` (Images/Apps/WhatsApp) or `by-app` (Apps/WhatsApp/Images)
        #[arg(long, default_value = "by-type")]
        folder_mode: String,
        /// Optional folder to export recovered files, JSON manifest, and HTML report
        #[arg(long)]
        export_to: Option<PathBuf>,
    },
    /// Check GitHub Releases for a newer RecoPhone version and optionally self-update
    Update {
        /// Only check and display release info without downloading or installing
        #[arg(long, default_value_t = false)]
        check: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Status => {
            let mux = check_muxer_status(true).await;
            println!("=== Windows USB Muxer Preflight ===");
            println!("Port 127.0.0.1:27015 Open : {}", mux.port_open);
            println!("Apple Drivers Installed   : {}", mux.apple_devices_installed);
            println!("Muxer Process Running     : {}", mux.muxer_process_running);
            if let Some(bin) = &mux.detected_binary_path {
                println!("Detected Binary           : {bin}");
            }
            println!("Guidance                  : {}\n", mux.guidance);

            if mux.port_open {
                let devices = list_connected_devices().await?;
                if devices.is_empty() {
                    println!("No iOS devices currently plugged into USB.\n");
                } else {
                    println!("=== Connected iOS Devices ({}) ===", devices.len());
                    for d in devices {
                        println!(
                            "- {} ({}) | iOS {} | UDID: {} | Paired: {} | Encrypted Backup: {:?}",
                            d.friendly_model,
                            d.device_name.as_deref().unwrap_or("Unnamed"),
                            d.ios_version.as_deref().unwrap_or("?"),
                            d.udid,
                            d.is_paired,
                            d.backup_encrypted
                        );
                    }
                    println!();
                }
            }

            let vaults = list_all_local_vaults(&[]);
            println!("=== Discovered Local Snapshots & PC Backup Vaults ({}) ===", vaults.len());
            for v in vaults {
                println!(
                    "- [{}] {} ({}) | iOS {} | Encrypted: {} | Date: {} | Path: {}",
                    v.source_kind.label(),
                    v.friendly_model.as_deref().unwrap_or("iOS Device"),
                    v.device_name.as_deref().unwrap_or(&v.udid),
                    v.ios_version.as_deref().unwrap_or("?"),
                    v.is_encrypted,
                    v.last_backup_date.as_deref().unwrap_or("Unknown"),
                    v.path
                );
            }
        }
        Commands::Pair { udid } => {
            println!("Requesting Trust handshake — unlock your iPhone and tap 'Trust'...");
            let dev = pair_device(udid.as_deref()).await?;
            println!(
                "Paired successfully with {} ({}) [UDID: {}]!",
                dev.friendly_model,
                dev.device_name.as_deref().unwrap_or("iPhone"),
                dev.udid
            );
        }
        Commands::Triage {
            udid,
            out,
            include_dcim,
        } => {
            let cb = Arc::new(|ev: ProgressEvent| {
                println!("[{}] {}", ev.phase, ev.message);
            });
            let cancel = Arc::new(AtomicBool::new(false));
            let dir = capture_afc_triage(udid.as_deref(), &out, !include_dcim, cancel, cb).await?;
            println!("AFC triage dump saved to: {}", dir.display());
        }
        Commands::Snapshot {
            udid,
            out,
            deep_logical,
        } => {
            let cb = Arc::new(|ev: ProgressEvent| {
                println!("[{}] {}", ev.phase, ev.message);
            });
            let cancel = Arc::new(AtomicBool::new(false));
            let dir = capture_usb_snapshot(udid.as_deref(), &out, deep_logical, cancel, cb).await?;
            println!("Full USB forensic snapshot saved to: {}", dir.display());
        }
        Commands::Scan {
            vault,
            password,
            deleted_only,
            no_convert_heic,
            folder_mode,
            export_to,
        } => {
            let opts = ScanOptions {
                vault_paths: vault.into_iter().collect(),
                backup_password: password.clone(),
                include_historical_diff: true,
                include_active_items: !deleted_only,
                cancel_flag: None,
            };
            let cb = Arc::new(|ev: ProgressEvent| {
                println!("[{:>5.1}%] {}", ev.overall_percent.max(0.0), ev.message);
            });
            let catalog = run_forensic_scan(&opts, cb)?;

            println!("\n=== Forensic Scan Summary ===");
            println!("Vaults Scanned            : {}", catalog.summary.vaults_scanned.len());
            println!("Total Cataloged Items     : {}", catalog.summary.total_items);
            println!("Deleted / Salvaged Items  : {}", catalog.summary.deleted_or_recovered_items);
            println!("ZIP & Archive Files Found : {}", catalog.summary.zip_archives_found);
            for (cat, cnt) in &catalog.summary.by_category {
                println!("  • {:<24}: {}", cat, cnt);
            }
            if !catalog.summary.warnings.is_empty() {
                println!("\nWarnings:");
                for w in &catalog.summary.warnings {
                    println!("  ! {w}");
                }
            }

            if let Some(dest) = export_to {
                println!("\nExporting {} items to {}...", catalog.items.len(), dest.display());
                let parsed_mode = match folder_mode.trim().to_ascii_lowercase().as_str() {
                    "by-app" | "by_source_then_type" | "app" | "source" => {
                        ExportFolderMode::BySourceThenType
                    }
                    _ => ExportFolderMode::ByTypeThenSource,
                };
                let exp_opts = ExportOptions {
                    password,
                    convert_heic_to_jpg: !no_convert_heic,
                    folder_mode: parsed_mode,
                    cancel_flag: None,
                };
                let exp_cb = Arc::new(|ev: ProgressEvent| {
                    println!("[EXPORT {:>5.1}%] {}", ev.overall_percent.max(0.0), ev.message);
                });
                let rep =
                    export_recovered_items_with_progress(&catalog.items, &dest, &exp_opts, exp_cb)?;
                println!(
                    "Export complete: {} files + {} records + {} converted photos/thumbs ({:.2} MB)\nReport  : {}\nManifest: {}",
                    rep.exported_files_count,
                    rep.exported_records_count,
                    rep.converted_photos_count,
                    rep.total_bytes_written as f64 / (1024.0 * 1024.0),
                    rep.html_report_path,
                    rep.manifest_json_path
                );
                if let Some(vcf) = &rep.vcf_path {
                    println!("Contacts: {vcf}");
                }
                if let Some(ics) = &rep.ics_path {
                    println!("Calendar: {ics}");
                }
                if let Some(chat) = &rep.chat_transcript_path {
                    println!("Chats   : {chat}");
                }
            }
        }
        Commands::Update { check } => {
            println!("Checking GitHub Releases for RecoPhone updates...");
            let info = check_for_github_update()?;
            println!("Current Version : v{}", info.current_version);
            println!("Latest Version  : v{}", info.latest_version);
            println!(
                "Edition         : {}",
                if info.is_portable_install {
                    "Portable (ZIP)"
                } else {
                    "Installed (NSIS Setup)"
                }
            );
            println!("Release Page    : {}", info.html_url);

            if !info.update_available {
                println!("RecoPhone v{} is already up to date!", info.current_version);
                return Ok(());
            }

            println!("\nNew update available: {}", info.release_title);
            if let Some(name) = &info.asset_name {
                println!(
                    "Asset           : {name} ({:.2} MB)",
                    info.asset_size_bytes as f64 / (1024.0 * 1024.0)
                );
            }
            if check {
                if !info.release_notes.trim().is_empty() {
                    println!("\nRelease Notes:\n{}", info.release_notes.trim());
                }
                println!(
                    "\nRun 'recophone-cli update' to download, verify SHA-256, and install automatically."
                );
                return Ok(());
            }

            let cb = Arc::new(|ev: ProgressEvent| {
                println!("[UPDATE {:>5.1}%] {}", ev.overall_percent.max(0.0), ev.message);
            });
            let staged = download_and_stage_update(&info, None, cb)?;
            spawn_update_installer_helper(&staged, false)?;
            println!(
                "Applying update to v{} in background (SHA-256 verified)...",
                info.latest_version
            );
        }
    }

    Ok(())
}
