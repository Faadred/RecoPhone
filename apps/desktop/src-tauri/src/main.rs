#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use recophone_device::{
    capture_afc_triage, capture_usb_snapshot, check_muxer_status, default_vaults_root,
    delete_recophone_vault_dir, list_connected_devices, pair_device, query_free_disk_space,
};
use recophone_engine::{
    ExportOptions, GITHUB_RELEASES_PAGE, ItemPreviewData, ScanOptions, check_for_github_update,
    current_app_version, download_and_stage_update, export_recovered_items_with_progress,
    export_single_zip_member, generate_item_preview, is_portable_installation,
    list_all_local_vaults, open_release_url_in_browser, run_forensic_scan,
    spawn_update_installer_helper,
};
use recophone_types::{
    ConnectedDevice, DiscoveredVault, ExportFolderMode, ExportReport, ProgressEvent, RecoveredItem,
    ScanCatalog, UpdateCheckInfo, VaultSourceKind,
};
use recophone_vault_diff::{discover_local_vaults, inspect_vault_metadata};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tauri::{AppHandle, Emitter, State};

#[derive(Default)]
struct AppState {
    items_by_id: Mutex<HashMap<String, RecoveredItem>>,
    custom_roots: Mutex<Vec<PathBuf>>,
    excluded_paths: Mutex<HashSet<String>>,
    active_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

fn start_cancel_token(state: &State<'_, AppState>) -> Arc<AtomicBool> {
    let token = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.active_cancel.lock() {
        *guard = Some(token.clone());
    }
    token
}

fn clear_cancel_token(state: &State<'_, AppState>) {
    if let Ok(mut guard) = state.active_cancel.lock() {
        *guard = None;
    }
}

#[derive(Serialize)]
struct SystemStatusResponse {
    muxer: recophone_types::MuxerStatus,
    devices: Vec<ConnectedDevice>,
    vaults: Vec<DiscoveredVault>,
    default_vaults_root: String,
    free_disk_bytes: u64,
    clean_demo: bool,
    app_version: String,
    is_portable: bool,
}

#[tauri::command]
async fn cmd_check_status(
    state: State<'_, AppState>,
    excluded_paths: Option<Vec<String>>,
) -> Result<SystemStatusResponse, String> {
    if let Some(paths) = excluded_paths {
        if let Ok(mut excl) = state.excluded_paths.lock() {
            for p in paths {
                let norm = p.trim().to_lowercase();
                if !norm.is_empty() {
                    excl.insert(norm);
                }
            }
        }
    }

    let clean_demo = std::env::var("RECOPHONE_CLEAN_DEMO").ok().as_deref() == Some("1");
    let muxer = check_muxer_status(!clean_demo).await;
    let devices = if !clean_demo && muxer.port_open {
        list_connected_devices().await.unwrap_or_default()
    } else {
        Vec::new()
    };

    let vaults = if clean_demo {
        Vec::new()
    } else {
        let extras = state
            .custom_roots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let excluded = state
            .excluded_paths
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        list_all_local_vaults(&extras)
            .into_iter()
            .filter(|v| !excluded.contains(&v.path.to_lowercase()))
            .collect()
    };

    let default_root = default_vaults_root();
    let free_disk_bytes = if clean_demo {
        0
    } else {
        query_free_disk_space(&default_root)
    };

    Ok(SystemStatusResponse {
        muxer,
        devices,
        vaults,
        default_vaults_root: default_root.to_string_lossy().to_string(),
        free_disk_bytes,
        clean_demo,
        app_version: current_app_version().to_string(),
        is_portable: is_portable_installation(),
    })
}

#[tauri::command]
async fn cmd_set_output_root(folder_path: String) -> Result<u64, String> {
    let pb = if folder_path.trim().is_empty() {
        default_vaults_root()
    } else {
        PathBuf::from(&folder_path)
    };
    Ok(query_free_disk_space(&pb))
}

#[tauri::command]
async fn cmd_cancel_operation(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(guard) = state.active_cancel.lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[tauri::command]
async fn cmd_pair_device(udid: Option<String>) -> Result<ConnectedDevice, String> {
    pair_device(udid.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_register_custom_vault(
    state: State<'_, AppState>,
    folder_path: String,
) -> Result<Vec<DiscoveredVault>, String> {
    let pb = PathBuf::from(&folder_path);
    let mut found = Vec::new();
    if let Some(direct) = inspect_vault_metadata(&pb, VaultSourceKind::LiveUsbSnapshot) {
        found.push(direct);
    } else {
        for v in discover_local_vaults(std::slice::from_ref(&pb)) {
            if v.path
                .to_lowercase()
                .starts_with(&folder_path.to_lowercase())
            {
                found.push(v);
            }
        }
    }
    if !found.is_empty() {
        if let Ok(mut excl) = state.excluded_paths.lock() {
            excl.remove(&folder_path.to_lowercase());
            for v in &found {
                excl.remove(&v.path.to_lowercase());
            }
        }
        if let Ok(mut guard) = state.custom_roots.lock() {
            if !guard.contains(&pb) {
                guard.push(pb);
            }
        }
    }
    Ok(found)
}

#[tauri::command]
async fn cmd_remove_vault(state: State<'_, AppState>, vault_path: String) -> Result<(), String> {
    let norm = vault_path.trim().to_lowercase();
    if let Ok(mut guard) = state.custom_roots.lock() {
        guard.retain(|p| {
            let ps = p.to_string_lossy().to_lowercase();
            ps != norm && !norm.starts_with(&ps)
        });
    }
    if !norm.is_empty() {
        if let Ok(mut excl) = state.excluded_paths.lock() {
            excl.insert(norm);
        }
    }
    Ok(())
}

#[tauri::command]
async fn cmd_delete_vault_from_disk(
    state: State<'_, AppState>,
    vault_path: String,
) -> Result<(), String> {
    let pb = PathBuf::from(&vault_path);
    tokio::task::spawn_blocking(move || delete_recophone_vault_dir(&pb))
        .await
        .map_err(|e| format!("Delete task failed: {e}"))?
        .map_err(|e| e.to_string())?;

    let norm = vault_path.trim().to_lowercase();
    if let Ok(mut guard) = state.custom_roots.lock() {
        guard.retain(|p| {
            let ps = p.to_string_lossy().to_lowercase();
            ps != norm && !norm.starts_with(&ps)
        });
    }
    if let Ok(mut excl) = state.excluded_paths.lock() {
        excl.remove(&norm);
    }
    Ok(())
}

#[tauri::command]
async fn cmd_restore_vaults(state: State<'_, AppState>) -> Result<Vec<DiscoveredVault>, String> {
    if let Ok(mut excl) = state.excluded_paths.lock() {
        excl.clear();
    }
    let extras = state
        .custom_roots
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    Ok(list_all_local_vaults(&extras))
}

#[tauri::command]
async fn cmd_capture_triage(
    app: AppHandle,
    state: State<'_, AppState>,
    udid: Option<String>,
    output_root: String,
    skip_dcim: bool,
) -> Result<String, String> {
    let cancel_flag = start_cancel_token(&state);
    let cb = Arc::new(move |ev: ProgressEvent| {
        let _ = app.emit("recophone-progress", ev);
    });
    let out_dir = if output_root.trim().is_empty() {
        default_vaults_root()
    } else {
        PathBuf::from(&output_root)
    };
    let res = capture_afc_triage(udid.as_deref(), &out_dir, skip_dcim, cancel_flag, cb).await;
    clear_cancel_token(&state);
    res.map(|dir| dir.to_string_lossy().to_string())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_capture_snapshot(
    app: AppHandle,
    state: State<'_, AppState>,
    udid: Option<String>,
    output_root: String,
    enable_deep_logical: bool,
) -> Result<String, String> {
    let cancel_flag = start_cancel_token(&state);
    let cb = Arc::new(move |ev: ProgressEvent| {
        let _ = app.emit("recophone-progress", ev);
    });
    let out_dir = if output_root.trim().is_empty() {
        default_vaults_root()
    } else {
        PathBuf::from(&output_root)
    };
    let res = capture_usb_snapshot(
        udid.as_deref(),
        &out_dir,
        enable_deep_logical,
        cancel_flag,
        cb,
    )
    .await;
    clear_cancel_token(&state);
    res.map(|dir| dir.to_string_lossy().to_string())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_run_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_paths: Vec<String>,
    password: Option<String>,
    include_historical_diff: bool,
    include_active_items: bool,
) -> Result<ScanCatalog, String> {
    let cancel_flag = start_cancel_token(&state);
    let opts = ScanOptions {
        vault_paths: vault_paths.into_iter().map(PathBuf::from).collect(),
        backup_password: password,
        include_historical_diff,
        include_active_items,
        cancel_flag: Some(cancel_flag),
    };

    let cb = Arc::new(move |ev: ProgressEvent| {
        let _ = app.emit("recophone-progress", ev);
    });

    let res = tokio::task::spawn_blocking(move || run_forensic_scan(&opts, cb))
        .await
        .map_err(|e| format!("Scan task join failed: {e}"))?;
    clear_cancel_token(&state);
    let catalog = res.map_err(|e| e.to_string())?;

    if let Ok(mut map) = state.items_by_id.lock() {
        map.clear();
        for item in &catalog.items {
            map.insert(item.id.clone(), item.clone());
        }
    }

    Ok(catalog)
}

#[tauri::command]
async fn cmd_preview_item(
    state: State<'_, AppState>,
    item_id: String,
    password: Option<String>,
) -> Result<ItemPreviewData, String> {
    let item = state
        .items_by_id
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?
        .get(&item_id)
        .cloned()
        .ok_or_else(|| format!("Item '{item_id}' not found in active catalog"))?;

    tokio::task::spawn_blocking(move || generate_item_preview(&item, password.as_deref()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_extract_zip_member(
    state: State<'_, AppState>,
    item_id: String,
    member_name: String,
    dest_file: String,
    password: Option<String>,
) -> Result<u64, String> {
    let item = state
        .items_by_id
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?
        .get(&item_id)
        .cloned()
        .ok_or_else(|| format!("ZIP item '{item_id}' not found"))?;

    tokio::task::spawn_blocking(move || {
        export_single_zip_member(&item, &member_name, Path::new(&dest_file), password.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_export_items(
    app: AppHandle,
    state: State<'_, AppState>,
    item_ids: Vec<String>,
    destination_dir: String,
    password: Option<String>,
    convert_heic_to_jpg: bool,
    folder_mode: Option<ExportFolderMode>,
) -> Result<ExportReport, String> {
    let selected: Vec<RecoveredItem> = {
        let guard = state
            .items_by_id
            .lock()
            .map_err(|_| "State lock poisoned".to_string())?;
        item_ids
            .iter()
            .filter_map(|id| guard.get(id).cloned())
            .collect()
    };

    let cancel_flag = start_cancel_token(&state);
    let opts = ExportOptions {
        password,
        convert_heic_to_jpg,
        folder_mode: folder_mode.unwrap_or_default(),
        cancel_flag: Some(cancel_flag),
    };

    let cb = Arc::new(move |ev: ProgressEvent| {
        let _ = app.emit("recophone-progress", ev);
    });

    let res = tokio::task::spawn_blocking(move || {
        export_recovered_items_with_progress(&selected, Path::new(&destination_dir), &opts, cb)
    })
    .await
    .map_err(|e| e.to_string())?;
    clear_cancel_token(&state);
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_check_update() -> Result<UpdateCheckInfo, String> {
    tokio::task::spawn_blocking(check_for_github_update)
        .await
        .map_err(|e| format!("Update check task failed: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_install_update(
    app: AppHandle,
    state: State<'_, AppState>,
    update_info: UpdateCheckInfo,
) -> Result<(), String> {
    {
        let guard = state
            .active_cancel
            .lock()
            .map_err(|_| "State lock poisoned".to_string())?;
        if guard.is_some() {
            return Err(
                "Please wait for the active scan, snapshot, or export to finish before updating."
                    .to_string(),
            );
        }
    }

    let cancel_flag = start_cancel_token(&state);
    let app_for_progress = app.clone();
    let cb = Arc::new(move |ev: ProgressEvent| {
        let _ = app_for_progress.emit("recophone-progress", ev);
    });

    let staged_res = tokio::task::spawn_blocking(move || {
        download_and_stage_update(&update_info, Some(cancel_flag.as_ref()), cb)
    })
    .await
    .map_err(|e| format!("Update download task failed: {e}"));
    clear_cancel_token(&state);

    let staged = staged_res?.map_err(|e| e.to_string())?;
    spawn_update_installer_helper(&staged, true).map_err(|e| e.to_string())?;

    // Give the IPC reply a moment to reach the frontend before exiting so the installer can swap binaries.
    let app_to_exit = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        app_to_exit.exit(0);
    });

    Ok(())
}

#[tauri::command]
async fn cmd_open_release_page(url: Option<String>) -> Result<(), String> {
    let target = url.unwrap_or_else(|| GITHUB_RELEASES_PAGE.to_string());
    open_release_url_in_browser(&target).map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            cmd_check_status,
            cmd_set_output_root,
            cmd_cancel_operation,
            cmd_pair_device,
            cmd_register_custom_vault,
            cmd_remove_vault,
            cmd_delete_vault_from_disk,
            cmd_restore_vaults,
            cmd_capture_triage,
            cmd_capture_snapshot,
            cmd_run_scan,
            cmd_preview_item,
            cmd_extract_zip_member,
            cmd_export_items,
            cmd_check_update,
            cmd_install_update,
            cmd_open_release_page,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RecoPhone desktop application");
}
