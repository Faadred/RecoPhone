//! Pure-Rust USB iOS Device Discovery, Windows usbmuxd Preflight, Pairing,
//! AFC / HouseArrest Triage, and MobileBackup2 Forensic Snapshot Engine.
//!
//! Strictly READ-ONLY on the connected iPhone: never invokes restore, erase, or delete RPCs.

use anyhow::{Context, Result, bail};
use chrono::Utc;
use idevice::{
    IdeviceService,
    afc::{AfcClient, opcode::AfcFopenMode},
    house_arrest::HouseArrestClient,
    installation_proxy::InstallationProxyClient,
    lockdown::LockdownClient,
    mobilebackup2::{BackupDelegate, BackupProgress, DirEntryInfo, MobileBackup2Client},
    provider::UsbmuxdProvider,
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdConnection},
};
use recophone_types::{ConnectedDevice, MuxerStatus, ProgressEvent, friendly_ios_model};
use std::future::Future;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub const USBMUXD_PORT: u16 = 27015;

/// Returns the default folder for storing RecoPhone USB snapshots and triage vaults.
/// Priority:
/// 1. `RECOPHONE_VAULTS_DIR` environment variable if set and non-empty.
/// 2. `<exe_dir>\RecoPhone-Vaults` when running in Portable Mode (`portable.txt` next to the executable).
/// 3. `<USERPROFILE>\RecoPhone-Vaults` (fallback `RecoPhone-Vaults`).
pub fn default_vaults_root() -> PathBuf {
    if let Ok(custom) = std::env::var("RECOPHONE_VAULTS_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("portable.txt").is_file() {
                return dir.join("RecoPhone-Vaults");
            }
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(profile).join("RecoPhone-Vaults");
    }
    PathBuf::from("RecoPhone-Vaults")
}

/// Returns free disk space (in bytes) on the volume containing `path` (or its closest existing ancestor).
pub fn query_free_disk_space(path: &Path) -> u64 {
    let mut probe = path;
    while !probe.exists() {
        match probe.parent() {
            Some(parent) => probe = parent,
            None => return 0,
        }
    }
    idevice::mobilebackup2::FsBackupDelegate.get_free_disk_space(probe)
}

/// Safely deletes a RecoPhone-created snapshot or triage vault directory from disk.
/// Explicitly refuses to touch iTunes/Apple Devices `MobileSync` or `iMazing` backups.
pub fn delete_recophone_vault_dir(vault_path: &Path) -> Result<()> {
    if !vault_path.exists() {
        bail!("Vault folder does not exist: {}", vault_path.display());
    }
    if !vault_path.is_dir() {
        bail!("Vault path is not a directory: {}", vault_path.display());
    }

    let lower = vault_path.to_string_lossy().to_lowercase();
    if lower.contains("mobilesync") || lower.contains("imazing") {
        bail!(
            "Safety block: refusing to delete an external iTunes/Apple Devices/iMazing backup folder."
        );
    }

    let looks_like_recophone_vault = vault_path.join("recophone_triage.json").is_file()
        || vault_path.join("recophone_vault_meta.json").is_file()
        || lower.contains("usb-snapshot-")
        || lower.contains("afc-triage-")
        || lower.contains("recophone-vaults");

    if !looks_like_recophone_vault {
        bail!(
            "Safety block: only RecoPhone-created snapshot/triage vaults can be deleted from disk."
        );
    }

    std::fs::remove_dir_all(vault_path)
        .with_context(|| format!("Failed deleting vault folder {}", vault_path.display()))?;

    // If the parent was an empty `usb-snapshot-<timestamp>` wrapper directory, remove it cleanly too
    if let Some(parent) = vault_path.parent() {
        let pname = parent
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if pname.starts_with("usb-snapshot-") {
            if let Ok(mut rd) = std::fs::read_dir(parent) {
                if rd.next().is_none() {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
    }

    Ok(())
}

/// Checks whether TCP `127.0.0.1:27015` (Windows usbmuxd) is listening.
pub async fn is_usbmuxd_port_open() -> bool {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, USBMUXD_PORT));
    tokio::time::timeout(Duration::from_millis(600), tokio::net::TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

/// Inspects the Windows Apple Mobile Device / usbmuxd environment and optionally attempts to wake it.
pub async fn check_muxer_status(try_autostart: bool) -> MuxerStatus {
    let mut port_open = is_usbmuxd_port_open().await;

    // Fast path: if TCP 127.0.0.1:27015 is already listening, usbmuxd is active—no child process probe needed!
    let (apple_installed, mut proc_running, detected_bin) = if port_open {
        (true, true, detect_classic_apple_muxer_path())
    } else {
        detect_windows_apple_muxer()
    };

    if !port_open && try_autostart {
        if let Some(ref bin_path) = detected_bin {
            info!("Attempting to start Apple USB muxer daemon: {bin_path}");
            let mut cmd = Command::new(bin_path);
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let _ = cmd.spawn();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            port_open = is_usbmuxd_port_open().await;
            if port_open {
                proc_running = true;
            }
        }
    }

    let guidance = if port_open {
        "Apple USB Muxer (127.0.0.1:27015) is online and ready for USB iPhone connections."
            .to_string()
    } else if apple_installed {
        "Apple Devices / iTunes is installed, but usbmuxd (port 27015) is asleep. Plug in your iPhone via USB (or briefly open the 'Apple Devices' app once so Windows activates AppleMobileDeviceProcess, then close it)."
            .to_string()
    } else {
        "Apple USB driver not detected. Install 'Apple Devices' or 'iTunes' from Microsoft Store / Apple so Windows can talk to your iPhone over USB."
            .to_string()
    };

    MuxerStatus {
        port_open,
        apple_devices_installed: apple_installed,
        muxer_process_running: proc_running,
        detected_binary_path: detected_bin,
        guidance,
    }
}

fn detect_classic_apple_muxer_path() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let classic_path =
            r"C:\Program Files\Common Files\Apple\Mobile Device Support\AppleMobileDeviceService.exe";
        let classic_proc =
            r"C:\Program Files\Common Files\Apple\Mobile Device Support\AppleMobileDeviceProcess.exe";
        if Path::new(classic_path).exists() {
            return Some(classic_path.to_string());
        }
        if Path::new(classic_proc).exists() {
            return Some(classic_proc.to_string());
        }
    }
    None
}

fn detect_windows_apple_muxer() -> (bool, bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let mut detected_bin = detect_classic_apple_muxer_path();

        let ps_script = r#"
$proc = Get-Process AppleMobileDeviceProcess, AppleMobileDeviceService, AMPDevicesAgent, usbmuxd -ErrorAction SilentlyContinue | Select-Object -First 1
$procRunning = if ($proc) { '1' } else { '0' }
$pkgs = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'AppleInc\.(AppleDevices|iTunes)' }
$pkg = $pkgs | Select-Object -First 1
$installed = if ($pkg) { '1' } else { '0' }
$bin = ''
foreach ($p in $pkgs) {
    if ($p.InstallLocation) {
        $candidate = Join-Path $p.InstallLocation 'AppleMobileDeviceProcess.exe'
        if (Test-Path $candidate) { $bin = $candidate; break }
    }
}
Write-Output "$installed|$procRunning|$bin"
"#;

        if let Ok(out) = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                ps_script,
            ])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let parts: Vec<&str> = text.splitn(3, '|').collect();
            if parts.len() == 3 {
                let installed = parts[0] == "1" || detected_bin.is_some();
                let running = parts[1] == "1";
                let store_bin = parts[2].trim();
                if detected_bin.is_none() && !store_bin.is_empty() {
                    detected_bin = Some(store_bin.to_string());
                }
                return (installed, running, detected_bin);
            }
        }

        (detected_bin.is_some(), false, detected_bin)
    }

    #[cfg(not(target_os = "windows"))]
    {
        (true, true, None)
    }
}

/// Lists all connected iOS devices over `usbmuxd` and queries Lockdown metadata.
pub async fn list_connected_devices() -> Result<Vec<ConnectedDevice>> {
    let mux = check_muxer_status(true).await;
    if !mux.port_open {
        bail!("{}", mux.guidance);
    }

    let addr = UsbmuxdAddr::default();
    let mut conn = addr
        .connect(1)
        .await
        .context("Failed to connect to usbmuxd on 127.0.0.1:27015")?;

    let raw_devices = conn
        .get_devices()
        .await
        .context("Failed to list devices from usbmuxd")?;

    let mut results = Vec::new();
    for dev in raw_devices {
        let conn_str = match &dev.connection_type {
            Connection::Usb => "USB".to_string(),
            Connection::Network(ip) => format!("Wi-Fi ({ip})"),
            Connection::Unknown(u) => u.clone(),
        };

        let provider = UsbmuxdProvider {
            addr: addr.clone(),
            tag: 2,
            udid: dev.udid.clone(),
            device_id: dev.device_id,
            label: "RecoPhone".to_string(),
        };

        let is_paired = if let Ok(mut c) = addr.connect(3).await {
            c.get_pair_record(&dev.udid).await.is_ok()
        } else {
            false
        };

        let mut device_name = None;
        let mut product_type = None;
        let mut ios_version = None;
        let mut build_version = None;
        let mut serial_number = None;
        let mut password_protected = false;
        let mut backup_encrypted = None;
        let mut total_capacity_bytes = None;
        let mut free_capacity_bytes = None;

        if let Ok(mut lockdown) = LockdownClient::connect(&provider).await {
            device_name = lockdown
                .get_value(Some("DeviceName"), None)
                .await
                .ok()
                .and_then(|v| v.as_string().map(String::from));
            product_type = lockdown
                .get_value(Some("ProductType"), None)
                .await
                .ok()
                .and_then(|v| v.as_string().map(String::from));
            ios_version = lockdown
                .get_value(Some("ProductVersion"), None)
                .await
                .ok()
                .and_then(|v| v.as_string().map(String::from));
            build_version = lockdown
                .get_value(Some("BuildVersion"), None)
                .await
                .ok()
                .and_then(|v| v.as_string().map(String::from));
            serial_number = lockdown
                .get_value(Some("SerialNumber"), None)
                .await
                .ok()
                .and_then(|v| v.as_string().map(String::from));
            password_protected = lockdown
                .get_value(Some("PasswordProtected"), None)
                .await
                .ok()
                .and_then(|v| v.as_boolean())
                .unwrap_or(false);

            if is_paired {
                if let Ok(mut c) = addr.connect(4).await {
                    if let Ok(pair_file) = c.get_pair_record(&dev.udid).await {
                        if lockdown.start_session(&pair_file).await.is_ok() {
                            backup_encrypted = lockdown
                                .get_value(Some("WillEncrypt"), Some("com.apple.mobile.backup"))
                                .await
                                .ok()
                                .and_then(|v| v.as_boolean());

                            total_capacity_bytes = lockdown
                                .get_value(
                                    Some("TotalDataCapacity"),
                                    Some("com.apple.disk_usage"),
                                )
                                .await
                                .ok()
                                .and_then(|v| v.as_unsigned_integer());

                            free_capacity_bytes = lockdown
                                .get_value(
                                    Some("TotalDataAvailable"),
                                    Some("com.apple.disk_usage"),
                                )
                                .await
                                .ok()
                                .and_then(|v| v.as_unsigned_integer());
                        }
                    }
                }
            }
        }

        let friendly_model = friendly_ios_model(product_type.as_deref());

        results.push(ConnectedDevice {
            udid: dev.udid,
            device_id: dev.device_id,
            connection_type: conn_str,
            device_name,
            product_type,
            friendly_model,
            ios_version,
            build_version,
            serial_number,
            is_paired,
            password_protected,
            backup_encrypted,
            total_capacity_bytes,
            free_capacity_bytes,
        });
    }

    Ok(results)
}

/// Initiates Lockdown pairing ("Trust This Computer?" dialog on the iPhone) and saves the pair record in usbmuxd.
pub async fn pair_device(udid: Option<&str>) -> Result<ConnectedDevice> {
    let addr = UsbmuxdAddr::default();
    let mut mux: UsbmuxdConnection = addr
        .connect(10)
        .await
        .context("Cannot connect to usbmuxd on 127.0.0.1:27015")?;

    let devices = mux.get_devices().await?;
    if devices.is_empty() {
        bail!("No iPhone detected over USB. Make sure your iPhone is unlocked and connected via a data-capable USB cable.");
    }

    let target = match udid {
        Some(u) => devices
            .into_iter()
            .find(|d| d.udid.eq_ignore_ascii_case(u))
            .context("Requested iPhone UDID is not connected")?,
        None => devices
            .into_iter()
            .find(|d| d.connection_type == Connection::Usb)
            .or_else(|| None)
            .context("No USB-connected iPhone found")?,
    };

    let system_buid = mux
        .get_buid()
        .await
        .unwrap_or_else(|_| Uuid::new_v4().to_string().to_uppercase());
    let host_id = Uuid::new_v4().to_string().to_uppercase();

    let provider = UsbmuxdProvider {
        addr: addr.clone(),
        tag: 11,
        udid: target.udid.clone(),
        device_id: target.device_id,
        label: "RecoPhone".to_string(),
    };

    let mut lockdown = LockdownClient::connect(&provider)
        .await
        .context("Failed to connect to Lockdown service on iPhone")?;

    info!(
        "Sending Trust/Pair request to {} — unlock your iPhone and tap 'Trust' + enter passcode!",
        target.udid
    );
    let pair_file = lockdown
        .pair(host_id, system_buid, Some("RecoPhone"))
        .await
        .context("Pairing failed. Ensure your iPhone screen is unlocked and tap 'Trust' when prompted.")?;

    let serialized = pair_file
        .serialize()
        .context("Failed to serialize generated pairing record")?;
    mux.save_pair_record(&target.udid, serialized)
        .await
        .context("Failed to save pairing record to usbmuxd")?;

    let updated = list_connected_devices().await?;
    updated
        .into_iter()
        .find(|d| d.udid == target.udid)
        .context("Paired device disappeared after pairing")
}

/// Custom BackupDelegate wrapping `tokio::fs` that streams live progress events to CLI/Tauri.
struct ForensicFsDelegate {
    inner: idevice::mobilebackup2::FsBackupDelegate,
    on_progress_cb: Arc<dyn Fn(ProgressEvent) + Send + Sync>,
    files_counter: std::sync::atomic::AtomicU64,
}

impl ForensicFsDelegate {
    fn new(on_progress_cb: Arc<dyn Fn(ProgressEvent) + Send + Sync>) -> Self {
        Self {
            inner: idevice::mobilebackup2::FsBackupDelegate,
            on_progress_cb,
            files_counter: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl BackupDelegate for ForensicFsDelegate {
    fn get_free_disk_space(&self, path: &Path) -> u64 {
        self.inner.get_free_disk_space(path)
    }

    fn open_file_read<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn Read + Send>, idevice::IdeviceError>> + Send + 'a>>
    {
        self.inner.open_file_read(path)
    }

    fn create_file_write<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn Write + Send>, idevice::IdeviceError>> + Send + 'a>>
    {
        self.inner.create_file_write(path)
    }

    fn create_dir_all<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), idevice::IdeviceError>> + Send + 'a>> {
        self.inner.create_dir_all(path)
    }

    fn remove<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), idevice::IdeviceError>> + Send + 'a>> {
        self.inner.remove(path)
    }

    fn rename<'a>(
        &'a self,
        from: &'a Path,
        to: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), idevice::IdeviceError>> + Send + 'a>> {
        self.inner.rename(from, to)
    }

    fn copy<'a>(
        &'a self,
        src: &'a Path,
        dst: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), idevice::IdeviceError>> + Send + 'a>> {
        self.inner.copy(src, dst)
    }

    fn exists<'a>(&'a self, path: &'a Path) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        self.inner.exists(path)
    }

    fn is_dir<'a>(&'a self, path: &'a Path) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        self.inner.is_dir(path)
    }

    fn list_dir<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<DirEntryInfo>, idevice::IdeviceError>> + Send + 'a>>
    {
        self.inner.list_dir(path)
    }

    fn on_file_received(&self, path: &str, _file_count: u32) {
        let total = self
            .files_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if total % 25 == 0 {
            (self.on_progress_cb)(ProgressEvent {
                phase: "mobilebackup2".to_string(),
                current_item: Some(path.to_string()),
                items_done: total,
                bytes_done: 0,
                bytes_total: 0,
                overall_percent: -1.0,
                message: format!("Received {total} snapshot files..."),
            });
        }
    }

    fn on_progress(&self, progress: BackupProgress) {
        let files = self
            .files_counter
            .load(std::sync::atomic::Ordering::Relaxed);
        let pct = if progress.overall_progress >= 0.0 {
            progress.overall_progress
        } else {
            0.0
        };
        (self.on_progress_cb)(ProgressEvent {
            phase: "mobilebackup2".to_string(),
            current_item: None,
            items_done: files,
            bytes_done: progress.session_bytes_done,
            bytes_total: progress.session_bytes_total,
            overall_percent: pct,
            message: format!(
                "Streaming USB snapshot: {:.1}% ({:.1} MB transferred, {} files)",
                pct,
                progress.session_bytes_done as f64 / (1024.0 * 1024.0),
                files
            ),
        });
    }
}

/// Performs a fast read-only AFC + HouseArrest triage pull before or independent of full MobileBackup2.
/// Pulls accessible media thumbnails, mutations, Voice Memos, Downloads, and shared app `Documents` (including `.zip` archives!).
/// When `skip_dcim` is `true`, skips `/DCIM` (the active Camera Roll) so triage finishes in seconds instead of copying tens of GBs.
pub async fn capture_afc_triage(
    udid: Option<&str>,
    output_root: &Path,
    skip_dcim: bool,
    cancel_flag: Arc<AtomicBool>,
    on_progress: Arc<dyn Fn(ProgressEvent) + Send + Sync>,
) -> Result<PathBuf> {
    let devices = list_connected_devices().await?;
    let target = select_target_device(&devices, udid)?;

    if !target.is_paired {
        bail!(
            "Device {} ({}) is not paired yet. Run pairing first and tap 'Trust' on your iPhone.",
            target.friendly_model,
            target.udid
        );
    }

    if cancel_flag.load(Ordering::Relaxed) {
        bail!("Operation cancelled by user.");
    }

    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let triage_dir = output_root.join(format!("afc-triage-{}-{}", stamp, target.udid));
    tokio::fs::create_dir_all(&triage_dir).await?;

    let provider = UsbmuxdProvider {
        addr: UsbmuxdAddr::default(),
        tag: 20,
        udid: target.udid.clone(),
        device_id: target.device_id,
        label: "RecoPhone-AFC".to_string(),
    };

    (on_progress)(ProgressEvent {
        phase: "afc_triage".to_string(),
        current_item: Some("/".to_string()),
        items_done: 0,
        bytes_done: 0,
        bytes_total: 0,
        overall_percent: 5.0,
        message: format!(
            "Connected to {} AFC conduit — scanning downloads, recordings, thumbnails & app documents{}...",
            target.friendly_model,
            if skip_dcim { " (skipping /DCIM)" } else { " (including /DCIM)" }
        ),
    });

    let mut afc = AfcClient::connect(&provider)
        .await
        .context("Failed to open AFC service on iPhone")?;

    let mut counters = TriageCounters::default();
    let mut priority_afc_roots = vec![
        "/Downloads",
        "/Recordings",
        "/PhotoData/Mutations",
        "/PhotoData/Thumbnails",
        "/Books",
    ];
    if !skip_dcim {
        priority_afc_roots.push("/DCIM");
    }

    let media_dest = triage_dir.join("MediaDomain");
    for remote_dir in priority_afc_roots {
        if cancel_flag.load(Ordering::Relaxed) {
            bail!("Operation cancelled by user.");
        }
        pull_afc_tree_readonly(
            &mut afc,
            remote_dir,
            &media_dest,
            0,
            16,
            &mut counters,
            &cancel_flag,
            &on_progress,
        )
        .await?;
    }

    // Enumerate ALL user apps with accessible Documents containers via HouseArrest (catches .zip files in LocalSend, VLC, Documents, iZip, Chrome, etc.)
    if let Ok(mut inst) = InstallationProxyClient::connect(&provider).await {
        if let Ok(apps) = inst.get_apps(Some("User"), None).await {
            for (bundle_id, _info) in apps {
                if cancel_flag.load(Ordering::Relaxed) {
                    bail!("Operation cancelled by user.");
                }
                if let Ok(ha) =
                    tokio::time::timeout(Duration::from_secs(10), HouseArrestClient::connect(&provider))
                        .await
                        .unwrap_or_else(|_| Err(idevice::IdeviceError::UnexpectedResponse("HouseArrest timeout".into())))
                {
                    if let Ok(mut app_afc) =
                        tokio::time::timeout(Duration::from_secs(10), ha.vend_documents(&bundle_id))
                            .await
                            .unwrap_or_else(|_| Err(idevice::IdeviceError::UnexpectedResponse("vend_documents timeout".into())))
                    {
                        let app_dest = triage_dir.join("AppContainers").join(&bundle_id);
                        pull_afc_tree_readonly(
                            &mut app_afc,
                            "/Documents",
                            &app_dest,
                            0,
                            16,
                            &mut counters,
                            &cancel_flag,
                            &on_progress,
                        )
                        .await?;
                    }
                }
            }
        }
    }

    // Write triage metadata file so vault scanner recognizes this dump cleanly
    let meta = serde_json::json!({
        "kind": "afc_triage_dump",
        "udid": target.udid,
        "device_name": target.device_name,
        "product_type": target.product_type,
        "friendly_model": target.friendly_model,
        "ios_version": target.ios_version,
        "captured_at": Utc::now().to_rfc3339(),
        "skip_dcim": skip_dcim,
        "files_pulled": counters.files_pulled,
        "bytes_pulled": counters.bytes_pulled,
    });
    tokio::fs::write(
        triage_dir.join("recophone_triage.json"),
        serde_json::to_vec_pretty(&meta)?,
    )
    .await?;

    (on_progress)(ProgressEvent {
        phase: "completed".to_string(),
        current_item: None,
        items_done: counters.files_pulled,
        bytes_done: counters.bytes_pulled,
        bytes_total: counters.bytes_pulled,
        overall_percent: 100.0,
        message: format!(
            "AFC Triage complete: pulled {} files ({:.2} MB) into {}",
            counters.files_pulled,
            counters.bytes_pulled as f64 / (1024.0 * 1024.0),
            triage_dir.display()
        ),
    });

    Ok(triage_dir)
}

#[derive(Default)]
struct TriageCounters {
    files_pulled: u64,
    bytes_pulled: u64,
}

#[allow(clippy::too_many_arguments)]
fn pull_afc_tree_readonly<'a>(
    afc: &'a mut AfcClient,
    remote_path: &'a str,
    local_base: &'a Path,
    depth: usize,
    max_depth: usize,
    counters: &'a mut TriageCounters,
    cancel_flag: &'a Arc<AtomicBool>,
    on_progress: &'a Arc<dyn Fn(ProgressEvent) + Send + Sync>,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if cancel_flag.load(Ordering::Relaxed) {
            bail!("Operation cancelled by user.");
        }
        if depth > max_depth {
            return Ok(());
        }
        let entries = match tokio::time::timeout(Duration::from_secs(20), afc.list_dir(remote_path)).await {
            Ok(Ok(e)) => e,
            _ => return Ok(()),
        };

        for name in entries {
            if cancel_flag.load(Ordering::Relaxed) {
                bail!("Operation cancelled by user.");
            }
            if name == "." || name == ".." {
                continue;
            }
            let child_remote = if remote_path == "/" {
                format!("/{name}")
            } else {
                format!("{remote_path}/{name}")
            };

            let info = match tokio::time::timeout(
                Duration::from_secs(20),
                afc.get_file_info(&child_remote),
            )
            .await
            {
                Ok(Ok(i)) => i,
                _ => continue,
            };

            if info.st_ifmt == "S_IFDIR" {
                pull_afc_tree_readonly(
                    afc,
                    &child_remote,
                    local_base,
                    depth + 1,
                    max_depth,
                    counters,
                    cancel_flag,
                    on_progress,
                )
                .await?;
            } else if info.st_ifmt == "S_IFREG" {
                let rel = child_remote.trim_start_matches('/');
                let local_file = local_base.join(rel);
                if let Some(parent) = local_file.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }

                if let Ok(Ok(mut fd)) = tokio::time::timeout(
                    Duration::from_secs(20),
                    afc.open(&child_remote, AfcFopenMode::RdOnly),
                )
                .await
                {
                    if let Ok(mut out) = tokio::fs::File::create(&local_file).await {
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            if cancel_flag.load(Ordering::Relaxed) {
                                let _ = fd.close().await;
                                bail!("Operation cancelled by user.");
                            }
                            match tokio::time::timeout(Duration::from_secs(20), fd.read(&mut buf))
                                .await
                            {
                                Ok(Ok(0)) => break,
                                Ok(Ok(n)) => {
                                    if tokio::io::AsyncWriteExt::write_all(&mut out, &buf[..n])
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    counters.bytes_pulled += n as u64;
                                }
                                _ => break,
                            }
                        }
                    }
                    let _ = fd.close().await;
                    counters.files_pulled += 1;

                    if counters.files_pulled % 15 == 0 {
                        (on_progress)(ProgressEvent {
                            phase: "afc_triage".to_string(),
                            current_item: Some(child_remote.clone()),
                            items_done: counters.files_pulled,
                            bytes_done: counters.bytes_pulled,
                            bytes_total: 0,
                            overall_percent: -1.0,
                            message: format!(
                                "AFC triage pulled {} files ({:.1} MB)...",
                                counters.files_pulled,
                                counters.bytes_pulled as f64 / (1024.0 * 1024.0)
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    })
}

/// Captures a full forensic logical snapshot via `com.apple.mobilebackup2` into `<output_root>/usb-snapshot-<timestamp>/<udid>/`.
/// When `enable_deep_logical_encryption` is `true` and the device currently has unencrypted backups,
/// temporarily sets a crash-safe session password before capture so iOS includes Call History, Safari History, and protected domains,
/// records the password inside `recophone_vault_meta.json` for automatic local unlocking, and unconditionally removes the temporary password afterwards.
pub async fn capture_usb_snapshot(
    udid: Option<&str>,
    output_root: &Path,
    enable_deep_logical_encryption: bool,
    cancel_flag: Arc<AtomicBool>,
    on_progress: Arc<dyn Fn(ProgressEvent) + Send + Sync>,
) -> Result<PathBuf> {
    let devices = list_connected_devices().await?;
    let target = select_target_device(&devices, udid)?;

    if !target.is_paired {
        bail!(
            "Device {} ({}) is not paired yet. Pair first and tap 'Trust' on your iPhone.",
            target.friendly_model,
            target.udid
        );
    }

    if cancel_flag.load(Ordering::Relaxed) {
        bail!("Operation cancelled by user.");
    }

    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let session_root = output_root.join(format!("usb-snapshot-{stamp}"));
    tokio::fs::create_dir_all(&session_root)
        .await
        .with_context(|| format!("Failed to create snapshot directory {}", session_root.display()))?;

    let delegate = ForensicFsDelegate::new(on_progress.clone());

    // Preflight disk space check if device reported used bytes
    let host_free = query_free_disk_space(&session_root);
    if let (Some(total), Some(free)) = (target.total_capacity_bytes, target.free_capacity_bytes) {
        let approx_used = total.saturating_sub(free);
        debug!(
            "Device used ~{:.2} GB, Host free {:.2} GB",
            approx_used as f64 / 1e9,
            host_free as f64 / 1e9
        );
        if host_free > 0 && approx_used > host_free {
            warn!(
                "Host drive has {:.1} GB free, while iPhone uses ~{:.1} GB. Snapshot may need another drive.",
                host_free as f64 / 1e9,
                approx_used as f64 / 1e9
            );
        }
    }

    let provider = UsbmuxdProvider {
        addr: UsbmuxdAddr::default(),
        tag: 30,
        udid: target.udid.clone(),
        device_id: target.device_id,
        label: "RecoPhone-Snapshot".to_string(),
    };

    let mut temp_pw_opt: Option<String> = None;
    let pw_log_session = session_root.join("DEEP_LOGICAL_TEMP_PASSWORD.txt");
    let per_udid_log_name = format!("DEEP_LOGICAL_PASSWORDS_{}.log", target.udid);
    let pw_log_udid_out = output_root.join(&per_udid_log_name);
    let pw_log_udid_default = default_vaults_root().join(&per_udid_log_name);

    if enable_deep_logical_encryption && target.backup_encrypted == Some(false) {
        let short_id = Uuid::new_v4().simple().to_string();
        let temp_pw = format!("Reco{}", &short_id[..8]);
        let now_rfc = Utc::now().to_rfc3339();
        let recovery_note = format!(
            "RecoPhone Deep Logical+ Temporary Backup Password\n\
             UDID: {}\n\
             Started: {}\n\
             TemporaryPassword: {}\n\
             Status: PENDING_REMOVAL (RecoPhone will automatically remove this password when the snapshot finishes.)\n",
            target.udid, now_rfc, temp_pw
        );
        tokio::fs::write(&pw_log_session, &recovery_note).await?;

        // Append to per-UDID durable log (never overwritten or deleted by other devices!)
        let log_line = format!("[{now_rfc}] SET udid={} password={temp_pw}\n", target.udid);
        append_text_best_effort(&pw_log_udid_out, &log_line);
        if pw_log_udid_default != pw_log_udid_out {
            append_text_best_effort(&pw_log_udid_default, &log_line);
        }

        (on_progress)(ProgressEvent {
            phase: "deep_logical".to_string(),
            current_item: None,
            items_done: 0,
            bytes_done: 0,
            bytes_total: 0,
            overall_percent: 0.5,
            message: "Deep Logical+: Enabling temporary backup encryption — enter your iPhone passcode if prompted...".to_string(),
        });

        let mut mb2_pw = MobileBackup2Client::connect(&provider)
            .await
            .context("Failed to connect to MobileBackup2 for Deep Logical+ temporary password setup.")?;

        let set_res = tokio::time::timeout(
            Duration::from_secs(90),
            mb2_pw.change_password_from_path(&session_root, None, Some(&temp_pw), &delegate),
        )
        .await;
        let _ = mb2_pw.disconnect().await;

        match set_res {
            Ok(Ok(())) => {
                temp_pw_opt = Some(temp_pw);
            }
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_file(&pw_log_session).await;
                bail!(
                    "Could not enable Deep Logical+ temporary backup password: {e}. You can retry with Deep Logical+ unchecked."
                );
            }
            Err(_) => {
                bail!(
                    "Timed out waiting for iPhone passcode confirmation during Deep Logical+ setup. Check {} if a password was set.",
                    pw_log_session.display()
                );
            }
        }
    }

    (on_progress)(ProgressEvent {
        phase: "mobilebackup2".to_string(),
        current_item: None,
        items_done: 0,
        bytes_done: 0,
        bytes_total: 0,
        overall_percent: 1.0,
        message: format!(
            "Negotiating MobileBackup2 session with {} ({}) — unlock passcode on iPhone if prompted...",
            target.friendly_model, target.udid
        ),
    });

    let backup_outcome: Result<Option<plist::Dictionary>> = async {
        let mut mb2 = MobileBackup2Client::connect(&provider)
            .await
            .context("Failed to start MobileBackup2 service on iPhone. Ensure the iPhone is unlocked.")?;

        let mut opts = plist::Dictionary::new();
        opts.insert("ForceFullBackup".into(), plist::Value::Boolean(true));

        let cancel_waiter = cancel_flag.clone();
        let cancel_fut = async move {
            loop {
                if cancel_waiter.load(Ordering::Relaxed) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };

        let res = tokio::select! {
            r = mb2.backup_from_path(&session_root, Some(&target.udid), Some(opts), &delegate) => {
                r.context("MobileBackup2 stream interrupted. Keep the iPhone unlocked with Airplane Mode ON and prevent screen sleep.")
            }
            _ = cancel_fut => {
                let _ = mb2.disconnect().await;
                bail!("USB snapshot cancelled by user.");
            }
        };

        let _ = mb2.disconnect().await;
        res
    }
    .await;

    // Unconditionally remove temporary Deep Logical+ password if we set one
    let mut pw_removal_warning: Option<String> = None;
    if let Some(ref temp_pw) = temp_pw_opt {
        (on_progress)(ProgressEvent {
            phase: "deep_logical".to_string(),
            current_item: None,
            items_done: delegate.files_counter.load(Ordering::Relaxed),
            bytes_done: 0,
            bytes_total: 0,
            overall_percent: 98.0,
            message: "Deep Logical+: Removing temporary backup password from iPhone...".to_string(),
        });

        let remove_res: Result<()> = async {
            let mut mb2_rm = MobileBackup2Client::connect(&provider).await?;
            tokio::time::timeout(
                Duration::from_secs(90),
                mb2_rm.change_password_from_path(&session_root, Some(temp_pw), None, &delegate),
            )
            .await
            .context("Timed out removing temporary password")??;
            let _ = mb2_rm.disconnect().await;
            Ok(())
        }
        .await;

        match remove_res {
            Ok(()) => {
                let now_done = Utc::now().to_rfc3339();
                let done_note = format!(
                    "RecoPhone Deep Logical+ Temporary Backup Password\n\
                     UDID: {}\n\
                     Completed: {}\n\
                     Status: REMOVED_SUCCESSFULLY\n",
                    target.udid, now_done
                );
                let _ = tokio::fs::write(&pw_log_session, done_note).await;
                let done_line = format!(
                    "[{now_done}] REMOVED_SUCCESSFULLY udid={} password={temp_pw}\n",
                    target.udid
                );
                append_text_best_effort(&pw_log_udid_out, &done_line);
                if pw_log_udid_default != pw_log_udid_out {
                    append_text_best_effort(&pw_log_udid_default, &done_line);
                }
            }
            Err(e) => {
                let warn_msg = format!(
                    "WARNING: Could not automatically remove temporary backup password ({e}). Your temporary password is '{temp_pw}' — also saved in {}",
                    pw_log_session.display()
                );
                warn!("{warn_msg}");
                pw_removal_warning = Some(warn_msg);
            }
        }
    }

    let final_dict = match backup_outcome {
        Ok(d) => d,
        Err(e) => {
            if let Some(w) = pw_removal_warning {
                bail!("{e} | {w}");
            }
            return Err(e);
        }
    };

    if let Some(ref dict) = final_dict {
        if let Some(code) = dict.get("ErrorCode").and_then(|v| v.as_unsigned_integer()) {
            if code != 0 {
                let desc = dict
                    .get("ErrorDescription")
                    .and_then(|v| v.as_string())
                    .unwrap_or("Unknown MobileBackup2 error");
                if let Some(w) = pw_removal_warning {
                    bail!("iPhone reported backup error {code}: {desc} | {w}");
                }
                bail!("iPhone reported backup error {code}: {desc}");
            }
        }
    }

    let vault_dir = session_root.join(&target.udid);
    if vault_dir.is_dir() {
        let mut meta = serde_json::json!({
            "kind": "live_usb_snapshot",
            "udid": target.udid,
            "friendly_model": target.friendly_model,
            "captured_at": Utc::now().to_rfc3339(),
            "deep_logical_used": temp_pw_opt.is_some(),
        });
        if let Some(ref temp_pw) = temp_pw_opt {
            meta["auto_temp_password"] = serde_json::Value::String(temp_pw.clone());
        }
        let _ = tokio::fs::write(
            vault_dir.join("recophone_vault_meta.json"),
            serde_json::to_vec_pretty(&meta)?,
        )
        .await;
    }

    let final_msg = match pw_removal_warning {
        Some(w) => format!(
            "USB snapshot saved to {} | {w}",
            vault_dir.display()
        ),
        None => format!("Forensic USB snapshot saved to {}", vault_dir.display()),
    };

    (on_progress)(ProgressEvent {
        phase: "completed".to_string(),
        current_item: None,
        items_done: delegate.files_counter.load(Ordering::Relaxed),
        bytes_done: 0,
        bytes_total: 0,
        overall_percent: 100.0,
        message: final_msg,
    });

    Ok(vault_dir)
}

fn select_target_device<'a>(
    devices: &'a [ConnectedDevice],
    udid: Option<&str>,
) -> Result<&'a ConnectedDevice> {
    if devices.is_empty() {
        bail!(
            "No iOS devices detected over USB. Plug in your iPhone, unlock the screen, and ensure Apple USB drivers are active."
        );
    }
    match udid {
        Some(u) => devices
            .iter()
            .find(|d| d.udid.eq_ignore_ascii_case(u))
            .with_context(|| format!("Connected device with UDID '{u}' not found")),
        None => Ok(&devices[0]),
    }
}

fn append_text_best_effort(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}
