import React, { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Archive,
  ArrowUpCircle,
  CheckSquare,
  Database,
  Download,
  ExternalLink,
  FileArchive,
  FileText,
  FolderPlus,
  Globe,
  HardDrive,
  HelpCircle,
  Image,
  KeyRound,
  Maximize2,
  MessageCircle,
  MessageSquare,
  Mic,
  Phone,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Square,
  StickyNote,
  Trash2,
  Usb,
  Video,
  X,
} from "lucide-react";
import { HintTooltip } from "./HintTooltip";
import {
  CATEGORY_LABELS,
  INSTRUCTION_STEPS,
  ORIGIN_LABELS,
  TOOLTIPS,
  UI_TEXT,
  formatBi,
  type BiText,
  type LangMode,
} from "./i18n";
import type {
  ConnectedDevice,
  DataCategory,
  DiscoveredVault,
  ExportFolderMode,
  ExportReport,
  ItemPreviewData,
  MuxerStatus,
  ProgressEvent,
  RecoveredItem,
  RecoveryOrigin,
  ScanCatalog,
  SystemStatusResponse,
  UpdateCheckInfo,
} from "./types";

type CategoryFilterKey = "all" | "on_my_iphone" | DataCategory;

function isOnMyIphoneItem(item: RecoveredItem): boolean {
  const ld = item.domain.toLowerCase();
  const lp = item.original_path.toLowerCase();
  return (
    ld.includes("fileprovider.localstorage") ||
    ld.includes("documentsapp") ||
    ld.includes("localsend") ||
    ld.includes("jellyfin") ||
    ld.includes("streamyfin") ||
    ld.includes("vlc") ||
    ld.includes("chrome") ||
    ld.includes("firefox") ||
    ld.includes("adobe") ||
    lp.includes("file provider storage") ||
    lp.startsWith("documents/") ||
    lp.includes("/documents/") ||
    lp.includes("downloads/")
  );
}

const CATEGORY_ORDER: { key: CategoryFilterKey; icon: React.ReactNode }[] = [
  { key: "all", icon: <Sparkles size={15} /> },
  { key: "on_my_iphone", icon: <HardDrive size={15} /> },
  { key: "zip_and_archive", icon: <FileArchive size={15} /> },
  { key: "document", icon: <FileText size={15} /> },
  { key: "photo", icon: <Image size={15} /> },
  { key: "video", icon: <Video size={15} /> },
  { key: "audio_and_voice_memo", icon: <Mic size={15} /> },
  { key: "message", icon: <MessageSquare size={15} /> },
  { key: "whatsapp_and_chat", icon: <MessageCircle size={15} /> },
  { key: "note", icon: <StickyNote size={15} /> },
  { key: "contact_and_call", icon: <Phone size={15} /> },
  { key: "safari_and_web", icon: <Globe size={15} /> },
  { key: "other_file", icon: <Database size={15} /> },
];

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, idx)).toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function isPortableLabel(isPortable: boolean, mode: LangMode): string {
  return formatBi(isPortable ? UI_TEXT.editionPortable : UI_TEXT.editionInstaller, mode);
}

function formatDate(ts: number | null): string {
  if (!ts) return "—";
  try {
    return new Date(ts * 1000).toLocaleString();
  } catch {
    return "—";
  }
}

function originClass(origin: RecoveryOrigin): string {
  switch (origin) {
    case "sqlite_wal_carved":
      return "origin-badge origin-wal";
    case "sqlite_freelist_carved":
      return "origin-badge origin-freelist";
    case "soft_deleted_trash":
      return "origin-badge origin-trash";
    case "orphaned_cache_or_attachment":
    case "thumbnail_derivative":
      return "origin-badge origin-orphan";
    case "magic_byte_carved_blob":
      return "origin-badge origin-magic";
    case "historical_vault_diff":
      return "origin-badge origin-diff";
    case "active_live":
      return "origin-badge origin-live";
  }
}

function BiLabel({
  text,
  mode,
}: {
  text: BiText;
  mode: LangMode;
  inline?: boolean;
  center?: boolean;
}) {
  return <>{mode === "ar" ? text.ar : text.en}</>;
}

function loadSavedLangMode(): LangMode {
  try {
    const saved = window.localStorage.getItem("recophone.langMode");
    if (saved === "ar") return "ar";
  } catch {
    // ignore storage errors
  }
  return "en";
}

function loadRemovedVaultPaths(): string[] {
  try {
    const raw = window.localStorage.getItem("recophone.removedVaults");
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((x): x is string => typeof x === "string");
    }
  } catch {
    // ignore storage errors
  }
  return [];
}

function loadSavedExportFolderMode(): ExportFolderMode {
  try {
    const saved = window.localStorage.getItem("recophone.exportFolderMode");
    if (saved === "by_source_then_type") return "by_source_then_type";
  } catch {
    // ignore storage errors
  }
  return "by_type_then_source";
}

export function App() {
  const [langMode, setLangMode] = useState<LangMode>(loadSavedLangMode);
  const [cleanDemo, setCleanDemo] = useState<boolean>(false);
  const [appVersion, setAppVersion] = useState<string>("0.2.3");
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState<boolean>(false);
  const [updatingApp, setUpdatingApp] = useState<boolean>(false);
  const [updateBannerDismissed, setUpdateBannerDismissed] = useState<boolean>(false);
  const [showUpdateModal, setShowUpdateModal] = useState<boolean>(false);
  const [removedVaultPaths, setRemovedVaultPaths] = useState<string[]>(loadRemovedVaultPaths);
  const [showInstructions, setShowInstructions] = useState<boolean>(false);
  const [expandedPreview, setExpandedPreview] = useState<boolean>(false);

  const [muxer, setMuxer] = useState<MuxerStatus | null>(null);
  const [devices, setDevices] = useState<ConnectedDevice[]>([]);
  const [vaults, setVaults] = useState<DiscoveredVault[]>([]);
  const [selectedVaultPaths, setSelectedVaultPaths] = useState<Set<string>>(new Set());
  const [snapshotOutRoot, setSnapshotOutRoot] = useState<string>("");
  const [freeDiskBytes, setFreeDiskBytes] = useState<number>(0);
  const [backupPassword, setBackupPassword] = useState<string>("");

  const [skipDcim, setSkipDcim] = useState<boolean>(true);
  const [deepLogical, setDeepLogical] = useState<boolean>(false);
  const [convertHeic, setConvertHeic] = useState<boolean>(true);
  const [exportFolderMode, setExportFolderMode] = useState<ExportFolderMode>(
    loadSavedExportFolderMode
  );
  const [vaultPendingDelete, setVaultPendingDelete] = useState<DiscoveredVault | null>(null);

  const [deletedOnly, setDeletedOnly] = useState<boolean>(false);
  const [includeHistoricalDiff, setIncludeHistoricalDiff] = useState<boolean>(true);

  const [busy, setBusy] = useState<boolean>(false);
  const [progress, setProgress] = useState<ProgressEvent | null>(null);
  const [banner, setBanner] = useState<{ kind: "error" | "success"; text: string } | null>(null);

  const [catalog, setCatalog] = useState<ScanCatalog | null>(null);
  const [activeCategory, setActiveCategory] = useState<CategoryFilterKey>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedItemIds, setSelectedItemIds] = useState<Set<string>>(new Set());
  const [focusedItem, setFocusedItem] = useState<RecoveredItem | null>(null);
  const [preview, setPreview] = useState<ItemPreviewData | null>(null);
  const [previewLoading, setPreviewLoading] = useState<boolean>(false);

  useEffect(() => {
    if (cleanDemo) return;
    try {
      window.localStorage.setItem("recophone.langMode", langMode);
    } catch {
      // ignore storage errors
    }
  }, [langMode, cleanDemo]);

  useEffect(() => {
    if (cleanDemo) return;
    try {
      window.localStorage.setItem("recophone.exportFolderMode", exportFolderMode);
    } catch {
      // ignore storage errors
    }
  }, [exportFolderMode, cleanDemo]);

  useEffect(() => {
    if (cleanDemo) return;
    try {
      window.localStorage.setItem("recophone.removedVaults", JSON.stringify(removedVaultPaths));
    } catch {
      // ignore storage errors
    }
  }, [removedVaultPaths, cleanDemo]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setExpandedPreview(false);
        setShowInstructions(false);
        setVaultPendingDelete(null);
        if (!updatingApp) {
          setShowUpdateModal(false);
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [updatingApp]);

  useEffect(() => {
    let unlistenFn: (() => void) | null = null;
    listen<ProgressEvent>("recophone-progress", (ev) => {
      setProgress(ev.payload);
    }).then((fn) => {
      unlistenFn = fn;
    });

    refreshSystemStatus(true);

    return () => {
      if (unlistenFn) unlistenFn();
    };
  }, []);

  async function refreshSystemStatus(initial = false) {
    try {
      const res = await invoke<SystemStatusResponse>("cmd_check_status", {
        excludedPaths: removedVaultPaths,
      });
      setMuxer(res.muxer);
      setDevices(res.devices);
      setVaults(res.vaults);
      if (res.clean_demo) {
        setCleanDemo(true);
        setLangMode("en");
      }
      if (res.app_version) {
        setAppVersion(res.app_version);
      }
      if (initial && !res.clean_demo) {
        window.setTimeout(() => {
          void handleCheckUpdates(false);
        }, 1200);
      }
      if (typeof res.free_disk_bytes === "number") {
        setFreeDiskBytes(res.free_disk_bytes);
      }
      if (initial && res.default_vaults_root && !res.clean_demo) {
        setSnapshotOutRoot(res.default_vaults_root);
      }
      if (initial && res.vaults.length > 0 && selectedVaultPaths.size === 0) {
        setSelectedVaultPaths(new Set(res.vaults.map((v) => v.path)));
      }
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    }
  }

  async function handlePairDevice(udid?: string) {
    setBusy(true);
    setBanner(null);
    try {
      const dev = await invoke<ConnectedDevice>("cmd_pair_device", { udid: udid ?? null });
      setBanner({
        kind: "success",
        text: `Trusted and paired with ${dev.friendly_model} (${dev.device_name ?? dev.udid}). Keep Airplane Mode ON!`,
      });
      await refreshSystemStatus();
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleChooseSaveFolder() {
    const picked = await open({
      directory: true,
      multiple: false,
      title: "Select Folder / Drive to Save USB Snapshots",
    });
    if (typeof picked === "string" && picked.trim().length > 0) {
      setSnapshotOutRoot(picked);
      try {
        const freeBytes = await invoke<number>("cmd_set_output_root", {
          folderPath: picked,
        });
        setFreeDiskBytes(freeBytes);
      } catch (err) {
        setBanner({ kind: "error", text: String(err) });
      }
    }
  }

  async function handleCancelOperation() {
    try {
      await invoke("cmd_cancel_operation");
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    }
  }

  async function handleCheckUpdates(manual = true) {
    if (checkingUpdate || updatingApp) return;
    setCheckingUpdate(true);
    try {
      const info = await invoke<UpdateCheckInfo>("cmd_check_update");
      setUpdateInfo(info);
      if (info.update_available) {
        setUpdateBannerDismissed(false);
        if (manual) setShowUpdateModal(true);
      } else if (manual) {
        setBanner({
          kind: "success",
          text: `${formatBi(UI_TEXT.upToDateMsg, langMode)} (v${info.current_version}).`,
        });
      }
    } catch {
      if (manual) {
        setBanner({
          kind: "error",
          text: formatBi(UI_TEXT.updateOfflineMsg, langMode),
        });
      }
    } finally {
      setCheckingUpdate(false);
    }
  }

  async function handleInstallUpdate() {
    if (!updateInfo || !updateInfo.asset_download_url || updatingApp) return;
    setUpdatingApp(true);
    setBusy(true);
    setBanner(null);
    setProgress({
      phase: "update",
      current_item: updateInfo.asset_name ?? null,
      items_done: 0,
      bytes_done: 0,
      bytes_total: updateInfo.asset_size_bytes || 0,
      overall_percent: 1.0,
      message: `${formatBi(UI_TEXT.updatingInProgressBtn, langMode)} (v${updateInfo.latest_version})`,
    });
    try {
      await invoke("cmd_install_update", { updateInfo });
      setBanner({
        kind: "success",
        text: formatBi(UI_TEXT.updateRestartingMsg, langMode),
      });
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
      setUpdatingApp(false);
      setBusy(false);
      setProgress(null);
    }
  }

  async function handleOpenReleasePage(url?: string) {
    try {
      await invoke("cmd_open_release_page", { url: url ?? null });
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    }
  }

  async function handleConfirmDeleteVault() {
    if (!vaultPendingDelete) return;
    const target = vaultPendingDelete;
    setVaultPendingDelete(null);
    setBusy(true);
    try {
      await invoke("cmd_delete_vault_from_disk", { vaultPath: target.path });
      const norm = target.path.toLowerCase();
      setVaults((prev) => prev.filter((v) => v.path.toLowerCase() !== norm));
      setSelectedVaultPaths((prev) => {
        const next = new Set(prev);
        for (const p of Array.from(next)) {
          if (p.toLowerCase() === norm) next.delete(p);
        }
        return next;
      });
      setBanner({
        kind: "success",
        text: `Deleted temporary snapshot folder from disk: ${target.path}`,
      });
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleCaptureTriage() {
    setBusy(true);
    setBanner(null);
    try {
      const targetUdid = devices[0]?.udid ?? null;
      const savedPath = await invoke<string>("cmd_capture_triage", {
        udid: targetUdid,
        outputRoot: snapshotOutRoot,
        skipDcim,
      });
      setBanner({
        kind: "success",
        text: `Fast AFC & App Documents triage saved to ${savedPath}. Scanning recovered files...`,
      });
      await refreshSystemStatus();
      setSelectedVaultPaths((prev) => new Set([...prev, savedPath]));
      await runScanWithPaths([savedPath, ...selectedVaultPaths]);
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function handleCaptureFullSnapshot() {
    setBusy(true);
    setBanner(null);
    try {
      const targetUdid = devices[0]?.udid ?? null;
      const savedPath = await invoke<string>("cmd_capture_snapshot", {
        udid: targetUdid,
        outputRoot: snapshotOutRoot,
        enableDeepLogical: deepLogical,
      });
      setBanner({
        kind: "success",
        text: `Full USB forensic snapshot frozen to ${savedPath}! Starting deep SQLite & .ZIP carving...`,
      });
      await refreshSystemStatus();
      const nextPaths = [savedPath, ...selectedVaultPaths];
      setSelectedVaultPaths(new Set(nextPaths));
      await runScanWithPaths(nextPaths);
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function handleAddCustomFolder() {
    const picked = await open({
      directory: true,
      multiple: false,
      title: "Select iOS Snapshot or MobileSync Backup Folder",
    });
    if (typeof picked === "string" && picked.trim().length > 0) {
      try {
        const added = await invoke<DiscoveredVault[]>("cmd_register_custom_vault", {
          folderPath: picked,
        });
        if (added.length === 0) {
          setBanner({
            kind: "error",
            text: `No Manifest.db, Manifest.plist, Status.plist, or AFC triage structure found in ${picked}`,
          });
        } else {
          setVaults((prev) => {
            const existing = new Set(prev.map((v) => v.path.toLowerCase()));
            const merged = [...prev];
            for (const v of added) {
              if (!existing.has(v.path.toLowerCase())) merged.push(v);
            }
            return merged;
          });
          const addedLower = new Set([
            picked.toLowerCase(),
            ...added.map((a) => a.path.toLowerCase()),
          ]);
          setRemovedVaultPaths((prev) => prev.filter((p) => !addedLower.has(p.toLowerCase())));
          setSelectedVaultPaths((prev) => new Set([...prev, ...added.map((a) => a.path)]));
        }
      } catch (err) {
        setBanner({ kind: "error", text: String(err) });
      }
    }
  }

  async function handleRemoveVault(vaultPath: string, e: React.MouseEvent) {
    e.stopPropagation();
    const norm = vaultPath.toLowerCase();
    setVaults((prev) => prev.filter((v) => v.path.toLowerCase() !== norm));
    setSelectedVaultPaths((prev) => {
      const next = new Set(prev);
      for (const p of Array.from(next)) {
        if (p.toLowerCase() === norm) next.delete(p);
      }
      return next;
    });
    setRemovedVaultPaths((prev) =>
      prev.some((p) => p.toLowerCase() === norm) ? prev : [...prev, vaultPath]
    );
    try {
      await invoke("cmd_remove_vault", { vaultPath });
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    }
  }

  async function handleClearAllVaults() {
    const toRemove = vaults.map((v) => v.path);
    setVaults([]);
    setSelectedVaultPaths(new Set());
    setRemovedVaultPaths((prev) => {
      const seen = new Set(prev.map((p) => p.toLowerCase()));
      const merged = [...prev];
      for (const p of toRemove) {
        if (!seen.has(p.toLowerCase())) {
          seen.add(p.toLowerCase());
          merged.push(p);
        }
      }
      return merged;
    });
    try {
      for (const vaultPath of toRemove) {
        await invoke("cmd_remove_vault", { vaultPath });
      }
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    }
  }

  async function handleRestoreVaults() {
    setRemovedVaultPaths([]);
    try {
      const restored = await invoke<DiscoveredVault[]>("cmd_restore_vaults");
      setVaults(restored);
      setSelectedVaultPaths(new Set(restored.map((v) => v.path)));
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    }
  }

  async function runScanWithPaths(pathsOverride?: string[]) {
    const paths = pathsOverride ?? Array.from(selectedVaultPaths);
    if (paths.length === 0) {
      setBanner({
        kind: "error",
        text: "Select at least one USB snapshot or PC backup vault in the left sidebar (or capture a live USB snapshot first).",
      });
      return;
    }

    setBusy(true);
    setBanner(null);
    try {
      const res = await invoke<ScanCatalog>("cmd_run_scan", {
        vaultPaths: paths,
        password: backupPassword.trim() ? backupPassword.trim() : null,
        includeHistoricalDiff,
        includeActiveItems: true,
      });
      setCatalog(res);
      setSelectedItemIds(new Set());
      setFocusedItem(res.items[0] ?? null);
      if (res.summary.warnings.length > 0) {
        setBanner({
          kind: "error",
          text: res.summary.warnings.join(" | "),
        });
      } else {
        setBanner({
          kind: "success",
          text: `Cataloged ${res.summary.total_items} items (${res.summary.deleted_or_recovered_items} deleted/salvaged, ${res.summary.zip_archives_found} ZIP/archive files).`,
        });
      }
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  useEffect(() => {
    if (!focusedItem) {
      setPreview(null);
      return;
    }
    let cancelled = false;
    setPreviewLoading(true);
    invoke<ItemPreviewData>("cmd_preview_item", {
      itemId: focusedItem.id,
      password: backupPassword.trim() ? backupPassword.trim() : null,
    })
      .then((p) => {
        if (!cancelled) setPreview(p);
      })
      .catch(() => {
        if (!cancelled) setPreview(null);
      })
      .finally(() => {
        if (!cancelled) setPreviewLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [focusedItem?.id]);

  const onMyIphoneCount = useMemo(
    () => (catalog ? catalog.items.filter(isOnMyIphoneItem).length : 0),
    [catalog]
  );

  const filteredItems = useMemo(() => {
    if (!catalog) return [];
    const q = searchQuery.trim().toLowerCase();

    return catalog.items.filter((item) => {
      if (deletedOnly && !item.is_deleted_or_recovered && item.category !== "zip_and_archive") {
        return false;
      }
      if (activeCategory === "on_my_iphone") {
        if (!isOnMyIphoneItem(item)) return false;
      } else if (activeCategory !== "all" && item.category !== activeCategory) {
        return false;
      }
      if (!q) return true;

      if (
        item.title.toLowerCase().includes(q) ||
        item.original_path.toLowerCase().includes(q) ||
        item.domain.toLowerCase().includes(q) ||
        (item.subtitle && item.subtitle.toLowerCase().includes(q))
      ) {
        return true;
      }

      if (item.payload.kind === "structured_record") {
        return item.payload.body_text.toLowerCase().includes(q);
      }
      if (item.payload.kind === "file_blob" && item.payload.zip_entries) {
        return item.payload.zip_entries.some((ze) => ze.name.toLowerCase().includes(q));
      }
      return false;
    });
  }, [catalog, activeCategory, deletedOnly, searchQuery]);

  async function handleExport(itemsToExport: RecoveredItem[]) {
    if (itemsToExport.length === 0) {
      setBanner({ kind: "error", text: "No items selected to export." });
      return;
    }
    const dest = await open({
      directory: true,
      multiple: false,
      title: "Choose Recovery Export Destination Folder",
    });
    if (typeof dest !== "string" || !dest) return;

    const estBytes = itemsToExport.reduce((acc, it) => acc + (it.size_bytes || 0), 0);
    setBusy(true);
    setBanner(null);
    setProgress({
      phase: "export",
      current_item: dest,
      items_done: 0,
      bytes_done: 0,
      bytes_total: estBytes,
      overall_percent: 0.5,
      message: `${formatBi(UI_TEXT.exportStartingMsg, langMode)} (${itemsToExport.length})`,
    });
    try {
      const rep = await invoke<ExportReport>("cmd_export_items", {
        itemIds: itemsToExport.map((i) => i.id),
        destinationDir: dest,
        password: backupPassword.trim() ? backupPassword.trim() : null,
        convertHeicToJpg: convertHeic,
        folderMode: exportFolderMode,
      });
      const extras: string[] = [];
      if (rep.converted_photos_count > 0) {
        extras.push(`${rep.converted_photos_count} converted photos/thumbs`);
      }
      if (rep.vcf_path) extras.push("Contacts_Recovered.vcf");
      if (rep.ics_path) extras.push("Calendar_Recovered.ics");
      if (rep.chat_transcript_path) extras.push("Chats_Transcript.html");
      const extraSuffix = extras.length > 0 ? ` • Also generated: ${extras.join(", ")}` : "";
      const errorSuffix =
        rep.errors.length > 0 ? ` • (${rep.errors.length} skipped/errors)` : "";
      setBanner({
        kind: "success",
        text: `Exported ${rep.exported_files_count} files + ${rep.exported_records_count} carved DB records (${formatBytes(rep.total_bytes_written)}) into organized folders at ${rep.destination_dir}${extraSuffix}${errorSuffix}`,
      });
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function handleExtractSingleZipMember(item: RecoveredItem, memberName: string) {
    const baseName = memberName.split("/").pop() || "extracted_file";
    const outFile = await save({
      defaultPath: baseName,
      title: `Extract '${baseName}' from Recovered ZIP`,
    });
    if (!outFile) return;

    try {
      const written = await invoke<number>("cmd_extract_zip_member", {
        itemId: item.id,
        memberName,
        destFile: outFile,
        password: backupPassword.trim() ? backupPassword.trim() : null,
      });
      setBanner({
        kind: "success",
        text: `Extracted '${memberName}' (${formatBytes(written)}) to ${outFile}`,
      });
    } catch (err) {
      setBanner({ kind: "error", text: String(err) });
    }
  }

  function toggleVault(path: string) {
    setSelectedVaultPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  }

  function toggleSelectItem(id: string, e: React.MouseEvent) {
    e.stopPropagation();
    setSelectedItemIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAllFiltered() {
    if (selectedItemIds.size === filteredItems.length && filteredItems.length > 0) {
      setSelectedItemIds(new Set());
    } else {
      setSelectedItemIds(new Set(filteredItems.map((i) => i.id)));
    }
  }

  const renderPreviewContent = (inModal = false) => {
    if (previewLoading) {
      return (
        <div style={{ color: "#94a3b8", fontSize: "0.84rem" }}>
          <BiLabel text={UI_TEXT.loadingPreview} mode={langMode} inline />
        </div>
      );
    }
    if (preview?.text_preview) {
      return (
        <pre
          className="preview-pre"
          style={inModal ? { fontSize: "0.86rem", lineHeight: 1.55 } : undefined}
        >
          {preview.text_preview}
        </pre>
      );
    }
    if (preview?.data_base64 && preview.mime_type.startsWith("image/") && focusedItem) {
      return (
        <img
          src={`data:${preview.mime_type};base64,${preview.data_base64}`}
          alt={focusedItem.title}
        />
      );
    }
    if (preview?.data_base64 && preview.mime_type.startsWith("video/")) {
      return (
        <video controls src={`data:${preview.mime_type};base64,${preview.data_base64}`} />
      );
    }
    if (preview?.data_base64 && preview.mime_type.startsWith("audio/")) {
      return (
        <audio
          controls
          style={{ width: "100%", margin: "auto 0" }}
          src={`data:${preview.mime_type};base64,${preview.data_base64}`}
        />
      );
    }
    return (
      <div style={{ color: "#94a3b8", fontSize: "0.82rem", margin: "auto", textAlign: "center" }}>
        <BiLabel text={UI_TEXT.binaryReady} mode={langMode} />
        {focusedItem && (
          <div style={{ marginTop: 6, color: "#cbd5e1", fontWeight: 600 }}>
            ({formatBytes(focusedItem.size_bytes)})
          </div>
        )}
      </div>
    );
  };

  const isAr = langMode === "ar";

  return (
    <div
      className={`app-shell ${isAr ? "rtl-shell" : ""}`}
      dir={isAr ? "rtl" : "ltr"}
    >
      {/* Top Action Header */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Smartphone size={21} />
          </div>
          <h1>RecoPhone</h1>
          <span className="version-pill ltr-mono">v{appVersion}</span>
        </div>

        <div className="topbar-actions">
          <HintTooltip tip={TOOLTIPS.langSwitch} langMode={langMode}>
            <div className="lang-switch" role="group" aria-label="Language mode">
              <button
                className={`lang-btn ${langMode === "en" ? "active" : ""}`}
                onClick={() => setLangMode("en")}
              >
                EN
              </button>
              <button
                className={`lang-btn ${langMode === "ar" ? "active" : ""}`}
                onClick={() => setLangMode("ar")}
              >
                عربي
              </button>
            </div>
          </HintTooltip>

          <HintTooltip tip={TOOLTIPS.instructionsBtn} langMode={langMode}>
            <button className="btn btn-tight" onClick={() => setShowInstructions(true)}>
              <HelpCircle size={15} />
              <BiLabel text={UI_TEXT.instructions} mode={langMode} />
            </button>
          </HintTooltip>

          <HintTooltip tip={TOOLTIPS.checkUpdates} langMode={langMode}>
            <button
              className={`btn btn-tight ${updateInfo?.update_available ? "btn-update-ready" : ""}`}
              disabled={checkingUpdate || updatingApp}
              onClick={() => {
                if (updateInfo?.update_available) {
                  setShowUpdateModal(true);
                } else {
                  void handleCheckUpdates(true);
                }
              }}
            >
              <ArrowUpCircle size={15} />
              <span>
                {checkingUpdate
                  ? formatBi(UI_TEXT.checkingUpdates, langMode)
                  : updateInfo?.update_available
                  ? `${formatBi(UI_TEXT.updateAvailableBtn, langMode)} v${updateInfo.latest_version}`
                  : formatBi(UI_TEXT.checkUpdates, langMode)}
              </span>
            </button>
          </HintTooltip>

          <HintTooltip tip={TOOLTIPS.statusPill} langMode={langMode}>
            <div className="status-pill">
              <span className={`dot ${muxer?.port_open ? "dot-green" : "dot-amber"}`} />
              {devices.length > 0
                ? `${devices[0].friendly_model} (${formatBi(
                    devices[0].is_paired ? UI_TEXT.trusted : UI_TEXT.untrusted,
                    langMode
                  )})`
                : muxer?.port_open
                ? formatBi(UI_TEXT.usbMuxerReady, langMode)
                : formatBi(UI_TEXT.usbStandby, langMode)}
            </div>
          </HintTooltip>

          <HintTooltip tip={TOOLTIPS.refreshUsb} langMode={langMode}>
            <button
              className="btn btn-tight"
              disabled={busy}
              onClick={() => refreshSystemStatus(false)}
            >
              <RefreshCw size={14} />
              <BiLabel text={UI_TEXT.refreshUsb} mode={langMode} />
            </button>
          </HintTooltip>

          <HintTooltip tip={TOOLTIPS.quickTriage} langMode={langMode}>
            <button
              className="btn btn-tight"
              disabled={busy || devices.length === 0}
              onClick={handleCaptureTriage}
            >
              <Usb size={14} />
              <BiLabel text={UI_TEXT.quickTriage} mode={langMode} />
            </button>
          </HintTooltip>

          <HintTooltip tip={TOOLTIPS.fullSnapshot} langMode={langMode}>
            <button
              className="btn btn-primary btn-tight"
              disabled={busy || devices.length === 0}
              onClick={handleCaptureFullSnapshot}
            >
              <HardDrive size={14} />
              <BiLabel text={UI_TEXT.captureSnapshot} mode={langMode} />
            </button>
          </HintTooltip>

          <HintTooltip tip={TOOLTIPS.scanVaults} langMode={langMode}>
            <button
              className="btn btn-emerald btn-tight"
              disabled={busy}
              onClick={() => runScanWithPaths()}
            >
              <Sparkles size={14} />
              <BiLabel text={UI_TEXT.scanVaults} mode={langMode} />
            </button>
          </HintTooltip>

          {busy && (
            <HintTooltip tip={TOOLTIPS.stopOperation} langMode={langMode}>
              <button className="btn btn-danger btn-tight" onClick={handleCancelOperation}>
                <Square size={13} />
                <BiLabel text={UI_TEXT.stopBtn} mode={langMode} />
              </button>
            </HintTooltip>
          )}
        </div>
      </header>

      {/* Update Available Banner */}
      {updateInfo?.update_available && !updateBannerDismissed && (
        <div className="update-banner">
          <div className="update-banner-left">
            <ArrowUpCircle size={17} color="#34d399" />
            <span>
              <strong>
                {formatBi(UI_TEXT.updateBannerTitle, langMode)}: v{updateInfo.latest_version}
              </strong>{" "}
              ({isPortableLabel(updateInfo.is_portable_install, langMode)}
              {updateInfo.asset_size_bytes > 0
                ? ` • ${formatBytes(updateInfo.asset_size_bytes)}`
                : ""}
              )
            </span>
          </div>
          <div className="update-banner-actions">
            {updateInfo.asset_download_url && (
              <button
                className="btn btn-emerald btn-sm"
                disabled={busy || updatingApp}
                onClick={() => void handleInstallUpdate()}
              >
                <Download size={13} />
                <BiLabel
                  text={updatingApp ? UI_TEXT.updatingInProgressBtn : UI_TEXT.updateNowBtn}
                  mode={langMode}
                  inline
                />
              </button>
            )}
            <button className="btn btn-sm" onClick={() => setShowUpdateModal(true)}>
              <BiLabel text={UI_TEXT.whatsNewBtn} mode={langMode} inline />
            </button>
            <button
              className="btn btn-sm"
              disabled={updatingApp}
              onClick={() => setUpdateBannerDismissed(true)}
            >
              <BiLabel text={UI_TEXT.laterBtn} mode={langMode} inline />
            </button>
          </div>
        </div>
      )}

      {/* Live Streaming Progress Bar */}
      {progress && (
        <div className="progress-strip">
          <div className="progress-row">
            <div className="progress-msg-wrap">
              <span className="progress-phase-pill">{progress.phase.toUpperCase()}</span>
              <span className="progress-msg-text">{progress.message}</span>
            </div>
            <div className="progress-right-meta">
              {progress.overall_percent >= 0 && (
                <span className="progress-pct-badge">
                  {progress.overall_percent.toFixed(1)}%
                </span>
              )}
              {busy && (
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={handleCancelOperation}
                >
                  <Square size={11} />
                  <BiLabel text={UI_TEXT.stopBtn} mode={langMode} inline />
                </button>
              )}
            </div>
          </div>
          <div className="progress-track">
            <div
              className="progress-fill"
              style={{
                width: `${Math.max(2, Math.min(100, progress.overall_percent || 5))}%`,
              }}
            />
          </div>
        </div>
      )}

      {/* Notification / Error Banner */}
      {banner && (
        <div className={`alert-bar ${banner.kind === "success" ? "success" : ""}`}>
          <span>{banner.text}</span>
          <button className="btn btn-sm" onClick={() => setBanner(null)}>
            <BiLabel text={UI_TEXT.dismiss} mode={langMode} inline />
          </button>
        </div>
      )}

      {/* Main 3-Pane Workbench */}
      <div className="workbench">
        {/* LEFT SIDEBAR: Device Status, Vault Sources, Password, Categories */}
        <aside className="sidebar">
          <div>
            <div className="section-title">
              <BiLabel text={UI_TEXT.liveUsbDevice} mode={langMode} />
              <ShieldAlert size={13} />
            </div>
            {devices.length === 0 ? (
              <div className="device-card">
                <div style={{ fontWeight: 600, color: "#cbd5e1" }}>
                  <BiLabel text={UI_TEXT.noIphoneDetected} mode={langMode} />
                </div>
                <div className="vault-meta">
                  {langMode === "ar"
                    ? UI_TEXT.defaultDeviceHint.ar
                    : muxer?.guidance ?? UI_TEXT.defaultDeviceHint.en}
                </div>
              </div>
            ) : (
              devices.map((dev) => (
                <div key={dev.udid} className="device-card">
                  <div style={{ display: "flex", justifyContent: "space-between", fontWeight: 700 }}>
                    <span>{dev.friendly_model}</span>
                    <span style={{ color: dev.is_paired ? "#10b981" : "#f59e0b" }}>
                      {formatBi(dev.is_paired ? UI_TEXT.paired : UI_TEXT.needsTrust, langMode)}
                    </span>
                  </div>
                  <div className="vault-meta">
                    {dev.device_name ?? "iPhone"} • iOS {dev.ios_version ?? "?"} •{" "}
                    {dev.connection_type}
                  </div>
                  {dev.total_capacity_bytes && dev.free_capacity_bytes && (
                    <div className="vault-meta">
                      {formatBi(UI_TEXT.usedStorage, langMode)}: ~
                      {formatBytes(dev.total_capacity_bytes - dev.free_capacity_bytes)}
                    </div>
                  )}
                  {dev.backup_encrypted === true && (
                    <HintTooltip
                      tip={TOOLTIPS.deviceEncryptedInfo}
                      langMode={langMode}
                      className="hint-trigger-block"
                    >
                      <div
                        style={{
                          marginTop: "0.25rem",
                          padding: "0.32rem 0.5rem",
                          borderRadius: 6,
                          background: "rgba(245, 158, 11, 0.15)",
                          border: "1px solid rgba(245, 158, 11, 0.4)",
                          color: "#fcd34d",
                          fontSize: "0.71rem",
                          fontWeight: 600,
                          width: "100%",
                        }}
                      >
                        <BiLabel text={UI_TEXT.deviceBackupEncryptedBadge} mode={langMode} />
                      </div>
                    </HintTooltip>
                  )}
                  {!dev.is_paired && (
                    <HintTooltip
                      tip={TOOLTIPS.pairDevice}
                      langMode={langMode}
                      className="hint-trigger-block"
                    >
                      <button
                        className="btn btn-primary btn-sm"
                        disabled={busy}
                        onClick={() => handlePairDevice(dev.udid)}
                        style={{ marginTop: "0.35rem", width: "100%", justifyContent: "center" }}
                      >
                        <BiLabel text={UI_TEXT.pairAndTrust} mode={langMode} inline />
                      </button>
                    </HintTooltip>
                  )}
                </div>
              ))
            )}
          </div>

          {/* Snapshot Save Folder & USB Capture Options */}
          <div>
            <div className="section-title">
              <BiLabel text={UI_TEXT.saveFolderTitle} mode={langMode} />
              <HintTooltip tip={TOOLTIPS.saveFolderChange} langMode={langMode}>
                <button className="btn btn-sm" onClick={handleChooseSaveFolder}>
                  <FolderPlus size={12} />
                  <BiLabel text={UI_TEXT.changeFolder} mode={langMode} inline />
                </button>
              </HintTooltip>
            </div>
            <div className="save-root-card">
              <div className="save-root-path ltr-mono">
                {cleanDemo || !snapshotOutRoot
                  ? "<USERPROFILE>\\RecoPhone-Vaults"
                  : snapshotOutRoot}
              </div>
              {!cleanDemo && freeDiskBytes > 0 && (
                <div className="free-space-pill">
                  <HardDrive size={12} />
                  <span>
                    {formatBi(UI_TEXT.freeSpace, langMode)}: {formatBytes(freeDiskBytes)}
                  </span>
                </div>
              )}
            </div>

            <HintTooltip
              tip={TOOLTIPS.skipDcim}
              langMode={langMode}
              className="hint-trigger-block"
            >
              <label className="toggle-row" style={{ marginTop: "0.45rem", width: "100%" }}>
                <input
                  type="checkbox"
                  checked={skipDcim}
                  onChange={(e) => setSkipDcim(e.target.checked)}
                />
                <BiLabel text={UI_TEXT.skipDcimToggle} mode={langMode} />
              </label>
            </HintTooltip>

            <HintTooltip
              tip={TOOLTIPS.deepLogical}
              langMode={langMode}
              className="hint-trigger-block"
            >
              <label className="toggle-row" style={{ width: "100%" }}>
                <input
                  type="checkbox"
                  checked={deepLogical}
                  onChange={(e) => setDeepLogical(e.target.checked)}
                />
                <BiLabel text={UI_TEXT.deepLogicalToggle} mode={langMode} />
              </label>
            </HintTooltip>
          </div>

          {/* Vaults & Snapshots */}
          <div>
            <div className="section-title">
              <span>
                <BiLabel text={UI_TEXT.snapshotsTitle} mode={langMode} /> ({vaults.length})
              </span>
              <div className="vault-actions-row">
                {vaults.length > 0 && (
                  <HintTooltip tip={TOOLTIPS.clearVaults} langMode={langMode}>
                    <button className="btn btn-sm" onClick={handleClearAllVaults}>
                      <Trash2 size={12} />
                      <BiLabel text={UI_TEXT.clearVaults} mode={langMode} inline />
                    </button>
                  </HintTooltip>
                )}
                <HintTooltip tip={TOOLTIPS.addVault} langMode={langMode}>
                  <button className="btn btn-sm" onClick={handleAddCustomFolder}>
                    <FolderPlus size={12} />
                    <BiLabel text={UI_TEXT.addFolder} mode={langMode} inline />
                  </button>
                </HintTooltip>
              </div>
            </div>
            {vaults.length === 0 ? (
              <div className="vault-empty-card">
                <BiLabel text={UI_TEXT.noVaultsHint} mode={langMode} />
                {!cleanDemo && removedVaultPaths.length > 0 && (
                  <HintTooltip
                    tip={TOOLTIPS.restoreVaults}
                    langMode={langMode}
                    className="hint-trigger-block"
                  >
                    <button
                      className="btn btn-sm"
                      onClick={handleRestoreVaults}
                      style={{ width: "100%", justifyContent: "center" }}
                    >
                      <RefreshCw size={12} />
                      <BiLabel text={UI_TEXT.restoreVaults} mode={langMode} inline />
                    </button>
                  </HintTooltip>
                )}
              </div>
            ) : (
              vaults.map((v) => {
                const checked = selectedVaultPaths.has(v.path);
                return (
                  <HintTooltip
                    key={v.id}
                    tip={TOOLTIPS.vaultCard}
                    langMode={langMode}
                    className="hint-trigger-block"
                  >
                    <div
                      className={`vault-card ${checked ? "selected" : ""}`}
                      style={{ width: "100%", cursor: "pointer" }}
                      onClick={() => toggleVault(v.path)}
                    >
                      <div className="vault-header">
                        <div className="vault-header-left">
                          <input type="checkbox" checked={checked} onChange={() => {}} />
                          <span>
                            {v.friendly_model ?? "iOS Device"} {v.is_encrypted ? "🔒" : ""}
                          </span>
                        </div>
                        <div className="vault-card-actions">
                          {(v.source_kind === "live_usb_snapshot" ||
                            v.source_kind === "afc_triage_dump") && (
                            <HintTooltip tip={TOOLTIPS.deleteVaultDisk} langMode={langMode}>
                              <button
                                type="button"
                                className="vault-remove-btn"
                                aria-label="Delete snapshot from disk"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setVaultPendingDelete(v);
                                }}
                              >
                                <Trash2 size={12} />
                              </button>
                            </HintTooltip>
                          )}
                          <HintTooltip tip={TOOLTIPS.removeVault} langMode={langMode}>
                            <button
                              type="button"
                              className="vault-remove-btn"
                              aria-label="Remove folder from list"
                              onClick={(e) => handleRemoveVault(v.path, e)}
                            >
                              <X size={13} />
                            </button>
                          </HintTooltip>
                        </div>
                      </div>
                      <div className="vault-meta">
                        {v.device_name ?? v.udid} • iOS {v.ios_version ?? "?"} •{" "}
                        {formatBytes(v.total_size_bytes)}
                      </div>
                      <div className="vault-meta">{v.last_backup_date ?? v.path}</div>
                    </div>
                  </HintTooltip>
                );
              })
            )}

            <div style={{ marginTop: "0.5rem" }}>
              <label
                className="vault-meta"
                style={{ display: "flex", alignItems: "center", gap: 5, marginBottom: 4 }}
              >
                <KeyRound size={12} />
                <BiLabel text={UI_TEXT.backupPasswordLabel} mode={langMode} />
              </label>
              <HintTooltip
                tip={TOOLTIPS.passwordInput}
                langMode={langMode}
                className="hint-trigger-block"
              >
                <input
                  type="password"
                  className="input-field"
                  placeholder={
                    langMode === "ar"
                      ? UI_TEXT.backupPasswordPlaceholder.ar
                      : UI_TEXT.backupPasswordPlaceholder.en
                  }
                  value={backupPassword}
                  onChange={(e) => setBackupPassword(e.target.value)}
                />
              </HintTooltip>
            </div>

            <HintTooltip
              tip={TOOLTIPS.deletedOnly}
              langMode={langMode}
              className="hint-trigger-block"
            >
              <label className="toggle-row" style={{ marginTop: "0.45rem", width: "100%" }}>
                <input
                  type="checkbox"
                  checked={deletedOnly}
                  onChange={(e) => setDeletedOnly(e.target.checked)}
                />
                <BiLabel text={UI_TEXT.deletedOnlyToggle} mode={langMode} />
              </label>
            </HintTooltip>

            <HintTooltip
              tip={TOOLTIPS.historicalDiff}
              langMode={langMode}
              className="hint-trigger-block"
            >
              <label className="toggle-row" style={{ width: "100%" }}>
                <input
                  type="checkbox"
                  checked={includeHistoricalDiff}
                  onChange={(e) => setIncludeHistoricalDiff(e.target.checked)}
                />
                <BiLabel text={UI_TEXT.historicalDiffToggle} mode={langMode} />
              </label>
            </HintTooltip>

            <HintTooltip
              tip={TOOLTIPS.convertHeic}
              langMode={langMode}
              className="hint-trigger-block"
            >
              <label className="toggle-row" style={{ width: "100%" }}>
                <input
                  type="checkbox"
                  checked={convertHeic}
                  onChange={(e) => setConvertHeic(e.target.checked)}
                />
                <BiLabel text={UI_TEXT.convertHeicToggle} mode={langMode} />
              </label>
            </HintTooltip>

            <div style={{ marginTop: "0.45rem" }}>
              <label
                className="vault-meta"
                style={{ display: "block", marginBottom: 4 }}
              >
                <BiLabel text={UI_TEXT.exportFolderLayoutLabel} mode={langMode} />
              </label>
              <HintTooltip
                tip={TOOLTIPS.exportFolderMode}
                langMode={langMode}
                className="hint-trigger-block"
              >
                <select
                  className="input-field select-field"
                  value={exportFolderMode}
                  onChange={(e) =>
                    setExportFolderMode(e.target.value as ExportFolderMode)
                  }
                >
                  <option value="by_type_then_source">
                    {formatBi(UI_TEXT.folderModeTypeThenSource, langMode)}
                  </option>
                  <option value="by_source_then_type">
                    {formatBi(UI_TEXT.folderModeSourceThenType, langMode)}
                  </option>
                </select>
              </HintTooltip>
            </div>
          </div>

          {/* Data Categories */}
          <div>
            <div className="section-title">
              <BiLabel text={UI_TEXT.recoveryCategories} mode={langMode} />
            </div>
            <div className="cat-list">
              {CATEGORY_ORDER.map((cat) => {
                const cnt =
                  cat.key === "all"
                    ? catalog?.summary.total_items ?? 0
                    : cat.key === "on_my_iphone"
                    ? onMyIphoneCount
                    : catalog?.summary.by_category[cat.key] ?? 0;
                return (
                  <HintTooltip
                    key={cat.key}
                    tip={TOOLTIPS.categoryItem}
                    langMode={langMode}
                    className="hint-trigger-block"
                  >
                    <button
                      className={`cat-btn ${activeCategory === cat.key ? "active" : ""}`}
                      onClick={() => setActiveCategory(cat.key)}
                    >
                      <span className="cat-left">
                        {cat.icon}
                        <BiLabel text={CATEGORY_LABELS[cat.key]} mode={langMode} />
                      </span>
                      <span className="count-pill">{cnt}</span>
                    </button>
                  </HintTooltip>
                );
              })}
            </div>
          </div>
        </aside>

        {/* CENTER PANE: Searchable Recovery Table */}
        <main className="center-pane">
          <div className="toolbar">
            <HintTooltip
              tip={TOOLTIPS.searchInput}
              langMode={langMode}
              className="hint-trigger-block"
            >
              <div className="search-wrap" style={{ width: "100%" }}>
                <Search size={15} />
                <input
                  type="text"
                  className="search-input"
                  placeholder={
                    langMode === "ar"
                      ? UI_TEXT.searchPlaceholder.ar
                      : UI_TEXT.searchPlaceholder.en
                  }
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
              </div>
            </HintTooltip>

            <HintTooltip tip={TOOLTIPS.selectAll} langMode={langMode}>
              <button
                className="btn btn-tight"
                disabled={filteredItems.length === 0}
                onClick={toggleSelectAllFiltered}
              >
                <CheckSquare size={14} />
                <span>
                  <BiLabel
                    text={
                      selectedItemIds.size === filteredItems.length && filteredItems.length > 0
                        ? UI_TEXT.unselectAll
                        : UI_TEXT.selectAll
                    }
                    mode={langMode}
                  />
                </span>
                <span>({filteredItems.length})</span>
              </button>
            </HintTooltip>

            <HintTooltip tip={TOOLTIPS.exportToolbar} langMode={langMode}>
              <button
                className="btn btn-primary btn-tight"
                disabled={busy || (selectedItemIds.size === 0 && filteredItems.length === 0)}
                onClick={() => {
                  const chosen =
                    selectedItemIds.size > 0
                      ? catalog?.items.filter((i) => selectedItemIds.has(i.id)) ?? []
                      : filteredItems;
                  handleExport(chosen);
                }}
              >
                <Download size={14} />
                <span>
                  <BiLabel
                    text={
                      selectedItemIds.size > 0 ? UI_TEXT.exportSelected : UI_TEXT.exportFiltered
                    }
                    mode={langMode}
                  />
                </span>
                <span>
                  ({selectedItemIds.size > 0 ? selectedItemIds.size : filteredItems.length})
                </span>
              </button>
            </HintTooltip>
          </div>

          <div className="items-scroll">
            {!catalog ? (
              <div className="empty-state">
                <Archive size={44} color="#38bdf8" />
                <h3>
                  <BiLabel text={UI_TEXT.readyTitle} mode={langMode} center />
                </h3>

                <div className="empty-steps-box">
                  {langMode === "en" ? (
                    <div>
                      <strong style={{ color: "#7dd3fc", fontSize: "0.82rem" }}>
                        Quick Start
                      </strong>
                      <ol>
                        <li>
                          Put your iPhone in <strong>Airplane Mode</strong> and plug it into USB.
                        </li>
                        <li>
                          Click <strong>Capture Full Snapshot</strong> (or{" "}
                          <strong>Quick USB Triage</strong> for fast Downloads / .ZIPs / Thumbnails).
                        </li>
                        <li>
                          Or click <strong>Scan Selected Vaults</strong> to scan existing PC backups.
                        </li>
                      </ol>
                    </div>
                  ) : (
                    <div className="ar-col">
                      <strong style={{ color: "#7dd3fc", fontSize: "0.82rem" }}>
                        بداية سريعة
                      </strong>
                      <ol>
                        <li>
                          فعّل <strong>وضع الطيران</strong> على الآيفون ثم وصّله بكابل USB.
                        </li>
                        <li>
                          اضغط <strong>نسخة كاملة USB</strong> (أو <strong>فحص سريع</strong> للتنزيلات
                          وملفات ZIP والمصغرات).
                        </li>
                        <li>
                          أو اضغط <strong>فحص النسخ المحددة</strong> لفحص النسخ الاحتياطية الموجودة على
                          الكمبيوتر.
                        </li>
                      </ol>
                    </div>
                  )}
                </div>

                <HintTooltip tip={TOOLTIPS.instructionsBtn} langMode={langMode}>
                  <button
                    className="btn btn-primary btn-tight"
                    onClick={() => setShowInstructions(true)}
                  >
                    <HelpCircle size={15} />
                    <BiLabel text={UI_TEXT.openFullGuide} mode={langMode} inline />
                  </button>
                </HintTooltip>
              </div>
            ) : filteredItems.length === 0 ? (
              <div className="empty-state">
                <Search size={36} />
                <h4>
                  <BiLabel text={UI_TEXT.noMatchTitle} mode={langMode} center />
                </h4>
                <p style={{ fontSize: "0.8rem" }}>
                  <BiLabel text={UI_TEXT.noMatchHint} mode={langMode} center />
                </p>
              </div>
            ) : (
              <table className="items-table">
                <thead>
                  <tr>
                    <th style={{ width: 36 }}></th>
                    <th>
                      <BiLabel text={UI_TEXT.colItem} mode={langMode} inline />
                    </th>
                    <th>
                      <BiLabel text={UI_TEXT.colSource} mode={langMode} inline />
                    </th>
                    <th>
                      <BiLabel text={UI_TEXT.colSize} mode={langMode} inline />
                    </th>
                    <th>
                      <BiLabel text={UI_TEXT.colTimestamp} mode={langMode} inline />
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {filteredItems.slice(0, 2500).map((item) => {
                    const isChecked = selectedItemIds.has(item.id);
                    const isFocused = focusedItem?.id === item.id;
                    return (
                      <tr
                        key={item.id}
                        className={isFocused ? "active-row" : ""}
                        onClick={() => setFocusedItem(item)}
                      >
                        <td onClick={(e) => toggleSelectItem(item.id, e)}>
                          <input type="checkbox" checked={isChecked} onChange={() => {}} />
                        </td>
                        <td>
                          <div className="item-title-cell">
                            <span className="item-title-text">{item.title}</span>
                            <span className="item-sub-text ltr-mono">
                              {item.domain} • {item.original_path}
                            </span>
                          </div>
                        </td>
                        <td>
                          <span className={originClass(item.origin)}>
                            {formatBi(ORIGIN_LABELS[item.origin], langMode)}
                          </span>
                        </td>
                        <td style={{ whiteSpace: "nowrap", color: "#94a3b8" }}>
                          {item.size_bytes > 0
                            ? formatBytes(item.size_bytes)
                            : formatBi(UI_TEXT.recordLabel, langMode)}
                        </td>
                        <td style={{ whiteSpace: "nowrap", color: "#94a3b8", fontSize: "0.74rem" }}>
                          {formatDate(item.timestamp)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </main>

        {/* RIGHT PANE: Larger Inspector, Media Viewer & Interactive .ZIP Tree Explorer */}
        <aside className="inspector">
          {!focusedItem ? (
            <div className="empty-state">
              <FileArchive size={42} color="#64748b" />
              <p style={{ fontSize: "0.84rem", maxWidth: 360 }}>
                <BiLabel text={UI_TEXT.selectPrompt} mode={langMode} center />
              </p>
            </div>
          ) : (
            <>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "flex-start",
                  gap: 8,
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <h3 style={{ fontSize: "0.96rem", wordBreak: "break-word" }}>
                    {focusedItem.title}
                  </h3>
                  <p style={{ fontSize: "0.74rem", color: "#94a3b8", marginTop: 2 }}>
                    {focusedItem.vault_label}
                  </p>
                </div>
                <HintTooltip tip={TOOLTIPS.exportSingle} langMode={langMode}>
                  <button
                    className="btn btn-primary btn-sm"
                    disabled={busy}
                    onClick={() => handleExport([focusedItem])}
                  >
                    <Download size={13} />
                    <BiLabel text={UI_TEXT.exportBtn} mode={langMode} inline />
                  </button>
                </HintTooltip>
              </div>

              <div className="meta-grid">
                <span className="meta-key">
                  <BiLabel text={UI_TEXT.metaOrigin} mode={langMode} />
                </span>
                <span className="meta-val">
                  {formatBi(ORIGIN_LABELS[focusedItem.origin], langMode)}
                </span>

                <span className="meta-key">
                  <BiLabel text={UI_TEXT.metaConfidence} mode={langMode} />
                </span>
                <span className="meta-val">{(focusedItem.confidence * 100).toFixed(0)}%</span>

                <span className="meta-key">
                  <BiLabel text={UI_TEXT.metaDomain} mode={langMode} />
                </span>
                <span className="meta-val ltr-mono">{focusedItem.domain}</span>

                <span className="meta-key">
                  <BiLabel text={UI_TEXT.metaPath} mode={langMode} />
                </span>
                <span className="meta-val ltr-mono">{focusedItem.original_path}</span>

                <span className="meta-key">
                  <BiLabel text={UI_TEXT.metaSize} mode={langMode} />
                </span>
                <span className="meta-val">{formatBytes(focusedItem.size_bytes)}</span>

                <span className="meta-key">
                  <BiLabel text={UI_TEXT.metaTimestamp} mode={langMode} />
                </span>
                <span className="meta-val">{formatDate(focusedItem.timestamp)}</span>

                {focusedItem.payload.kind === "file_blob" &&
                  focusedItem.payload.magic_signature && (
                    <>
                      <span className="meta-key">
                        <BiLabel text={UI_TEXT.metaMagic} mode={langMode} />
                      </span>
                      <span className="meta-val">{focusedItem.payload.magic_signature}</span>
                    </>
                  )}

                {focusedItem.payload.kind === "structured_record" &&
                  focusedItem.payload.page_or_frame_info && (
                    <>
                      <span className="meta-key">
                        <BiLabel text={UI_TEXT.metaDbLoc} mode={langMode} />
                      </span>
                      <span className="meta-val">{focusedItem.payload.page_or_frame_info}</span>
                    </>
                  )}
              </div>

              {/* Interactive .ZIP Archive Tree Explorer */}
              {focusedItem.payload.kind === "file_blob" && focusedItem.payload.zip_entries && (
                <div>
                  <div className="section-title">
                    <span>
                      <BiLabel text={UI_TEXT.zipContents} mode={langMode} inline /> (
                      {focusedItem.payload.zip_entries.length})
                      {focusedItem.payload.zip_corrupted_salvaged
                        ? ` • ${formatBi(UI_TEXT.zipSalvaged, langMode)}`
                        : ""}
                    </span>
                  </div>
                  <div className="zip-tree">
                    {focusedItem.payload.zip_entries.length === 0 ? (
                      <div style={{ padding: "0.75rem", fontSize: "0.76rem", color: "#94a3b8" }}>
                        <BiLabel text={UI_TEXT.emptyZip} mode={langMode} inline />
                      </div>
                    ) : (
                      focusedItem.payload.zip_entries.map((ze, idx) => (
                        <div key={`${ze.name}-${idx}`} className="zip-row">
                          <div className="zip-name">
                            <div>{ze.name}</div>
                            <div style={{ fontSize: "0.68rem", color: "#94a3b8" }}>
                              {formatBytes(ze.uncompressed_size)}
                              {ze.salvaged_from_local_header
                                ? ` • ${formatBi(UI_TEXT.salvagedLocalHeader, langMode)}`
                                : ""}
                            </div>
                          </div>
                          {!ze.is_dir && (
                            <HintTooltip tip={TOOLTIPS.extractZipMember} langMode={langMode}>
                              <button
                                className="btn btn-sm"
                                onClick={() => handleExtractSingleZipMember(focusedItem, ze.name)}
                              >
                                <BiLabel text={UI_TEXT.extractBtn} mode={langMode} inline />
                              </button>
                            </HintTooltip>
                          )}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {/* Expanded Live Media / Carved Record Text Preview */}
              <div className="preview-section">
                <div className="section-title">
                  <BiLabel text={UI_TEXT.contentPreview} mode={langMode} inline />
                  <HintTooltip tip={TOOLTIPS.expandPreview} langMode={langMode}>
                    <button className="btn btn-sm" onClick={() => setExpandedPreview(true)}>
                      <Maximize2 size={12} />
                      <BiLabel text={UI_TEXT.expandPreview} mode={langMode} inline />
                    </button>
                  </HintTooltip>
                </div>
                <div className="preview-box">{renderPreviewContent(false)}</div>
              </div>
            </>
          )}
        </aside>
      </div>

      {/* Instructions Modal */}
      {showInstructions && (
        <div className="modal-overlay" onClick={() => setShowInstructions(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <HelpCircle size={20} color="#38bdf8" />
                <h2 style={{ fontSize: "1.02rem" }}>
                  <BiLabel text={UI_TEXT.instructions} mode={langMode} inline />
                </h2>
              </div>
              <button className="btn btn-sm" onClick={() => setShowInstructions(false)}>
                <X size={14} />
                <BiLabel text={UI_TEXT.close} mode={langMode} inline />
              </button>
            </div>
            <div className="modal-body">
              <div className="instructions-grid">
                {INSTRUCTION_STEPS.map((step) => (
                  <div key={step.num} className="instruction-card">
                    <div className="step-badge">{step.num}</div>
                    {langMode === "en" ? (
                      <div className="instruction-col">
                        <h4>{step.titleEn}</h4>
                        <p>{step.descEn}</p>
                      </div>
                    ) : (
                      <div className="instruction-col ar-col">
                        <h4>{step.titleAr}</h4>
                        <p>{step.descAr}</p>
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <div
                style={{
                  background: "rgba(56, 189, 248, 0.08)",
                  border: "1px solid rgba(56, 189, 248, 0.3)",
                  borderRadius: 10,
                  padding: "0.75rem 1rem",
                  fontSize: "0.78rem",
                  color: "#bae6fd",
                }}
              >
                {langMode === "en" ? (
                  <div>
                    <strong>Tip:</strong> Hover over any button, toggle, or category in RecoPhone to
                    see a clear explanation of what it does. RecoPhone is strictly read-only on your
                    iPhone and runs 100% offline.
                  </div>
                ) : (
                  <div dir="rtl" style={{ textAlign: "right" }}>
                    <strong>نصيحة:</strong> مرّر المؤشر فوق أي زر أو خيار أو فئة داخل RecoPhone
                    لقراءة شرح وظيفته فوراً. يعمل البرنامج بوضع القراءة فقط ولا يغيّر شيئاً على
                    الآيفون ويعمل بدون إنترنت بالكامل.
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Delete Vault from Disk Confirmation Modal */}
      {vaultPendingDelete && (
        <div className="modal-overlay" onClick={() => setVaultPendingDelete(null)}>
          <div
            className="modal-dialog"
            style={{ width: "min(540px, 92vw)" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <Trash2 size={18} color="#fb7185" />
                <h2 style={{ fontSize: "0.96rem" }}>
                  <BiLabel text={UI_TEXT.deleteVaultTitle} mode={langMode} inline />
                </h2>
              </div>
              <button className="btn btn-sm" onClick={() => setVaultPendingDelete(null)}>
                <X size={14} />
              </button>
            </div>
            <div className="modal-body">
              <div style={{ fontSize: "0.8rem", color: "#cbd5e1", lineHeight: 1.5 }}>
                <BiLabel text={UI_TEXT.deleteVaultWarning} mode={langMode} />
              </div>
              <div className="save-root-card">
                <div className="save-root-path">{vaultPendingDelete.path}</div>
              </div>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                <button className="btn btn-sm" onClick={() => setVaultPendingDelete(null)}>
                  <BiLabel text={UI_TEXT.cancelBtn} mode={langMode} inline />
                </button>
                <button className="btn btn-danger btn-sm" onClick={handleConfirmDeleteVault}>
                  <Trash2 size={13} />
                  <BiLabel text={UI_TEXT.confirmDelete} mode={langMode} inline />
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Full-Window Expanded Preview Modal */}
      {expandedPreview && focusedItem && (
        <div className="modal-overlay" onClick={() => setExpandedPreview(false)}>
          <div className="preview-modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ minWidth: 0 }}>
                <h2 style={{ fontSize: "1rem", wordBreak: "break-word" }}>{focusedItem.title}</h2>
                <p style={{ fontSize: "0.75rem", color: "#94a3b8" }}>
                  {focusedItem.domain} • {focusedItem.original_path} •{" "}
                  {formatBytes(focusedItem.size_bytes)}
                </p>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  className="btn btn-primary btn-sm"
                  disabled={busy}
                  onClick={() => handleExport([focusedItem])}
                >
                  <Download size={14} />
                  <BiLabel text={UI_TEXT.exportBtn} mode={langMode} inline />
                </button>
                <button className="btn btn-sm" onClick={() => setExpandedPreview(false)}>
                  <X size={14} />
                  <BiLabel text={UI_TEXT.close} mode={langMode} inline />
                </button>
              </div>
            </div>
            <div className="expanded-preview-body">{renderPreviewContent(true)}</div>
          </div>
        </div>
      )}

      {/* Built-in Update Details & One-Click Self-Updater Modal */}
      {showUpdateModal && updateInfo && (
        <div
          className="modal-overlay"
          onClick={() => {
            if (!updatingApp) setShowUpdateModal(false);
          }}
        >
          <div
            className="modal-dialog"
            style={{ width: "min(680px, 92vw)" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <ArrowUpCircle size={20} color="#34d399" />
                <h2 style={{ fontSize: "1.02rem" }}>
                  <BiLabel text={UI_TEXT.updateModalTitle} mode={langMode} inline />
                </h2>
                {updateInfo.checksums_url && (
                  <span className="sha-badge">
                    <ShieldCheck size={12} />
                    <BiLabel text={UI_TEXT.sha256VerifiedBadge} mode={langMode} inline />
                  </span>
                )}
              </div>
              <button
                className="btn btn-sm"
                disabled={updatingApp}
                onClick={() => setShowUpdateModal(false)}
              >
                <X size={14} />
                <BiLabel text={UI_TEXT.close} mode={langMode} inline />
              </button>
            </div>
            <div className="modal-body">
              <div className="update-meta-grid">
                <div className="update-stat-card">
                  <span className="update-stat-label">
                    <BiLabel text={UI_TEXT.currentVersionLabel} mode={langMode} inline />
                  </span>
                  <span className="update-stat-value ltr-mono">v{updateInfo.current_version}</span>
                </div>
                <div className="update-stat-card">
                  <span className="update-stat-label">
                    <BiLabel text={UI_TEXT.latestVersionLabel} mode={langMode} inline />
                  </span>
                  <span className="update-stat-value ltr-mono" style={{ color: "#34d399" }}>
                    v{updateInfo.latest_version}
                  </span>
                </div>
                <div className="update-stat-card">
                  <span className="update-stat-label">
                    {isPortableLabel(updateInfo.is_portable_install, langMode)}
                  </span>
                  <span className="update-stat-value ltr-mono">
                    {updateInfo.asset_size_bytes > 0
                      ? formatBytes(updateInfo.asset_size_bytes)
                      : "—"}
                  </span>
                </div>
              </div>

              <div>
                <div className="section-title">
                  <BiLabel text={UI_TEXT.releaseNotesLabel} mode={langMode} inline />
                </div>
                <div className="update-notes-box ltr-mono">
                  {updateInfo.release_notes.trim() || updateInfo.release_title}
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 10,
                  flexWrap: "wrap",
                }}
              >
                <button
                  className="btn btn-sm"
                  onClick={() => void handleOpenReleasePage(updateInfo.html_url)}
                >
                  <ExternalLink size={13} />
                  <BiLabel text={UI_TEXT.viewOnGithubBtn} mode={langMode} inline />
                </button>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    className="btn btn-sm"
                    disabled={updatingApp}
                    onClick={() => setShowUpdateModal(false)}
                  >
                    <BiLabel text={UI_TEXT.laterBtn} mode={langMode} inline />
                  </button>
                  {updateInfo.asset_download_url && (
                    <button
                      className="btn btn-emerald"
                      disabled={busy || updatingApp}
                      onClick={() => void handleInstallUpdate()}
                    >
                      <Download size={14} />
                      <BiLabel
                        text={
                          updatingApp
                            ? UI_TEXT.updatingInProgressBtn
                            : UI_TEXT.updateAndRestartBtn
                        }
                        mode={langMode}
                        inline
                      />
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
