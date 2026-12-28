import type { DataCategory, RecoveryOrigin } from "./types";

export type LangMode = "en" | "ar";

export interface BiText {
  en: string;
  ar: string;
}

export interface TooltipInfo {
  title: BiText;
  desc: BiText;
}

export const UI_TEXT = {
  // Topbar
  instructions: { en: "Instructions", ar: "التعليمات" },
  checkUpdates: { en: "Check Update", ar: "التحديثات" },
  checkingUpdates: { en: "Checking...", ar: "جاري التحقق..." },
  updateAvailableBtn: { en: "Update", ar: "تحديث" },
  updateBannerTitle: { en: "New update available", ar: "يتوفر تحديث جديد" },
  updateNowBtn: { en: "Update Now", ar: "تحديث الآن" },
  whatsNewBtn: { en: "What's New", ar: "الجديد" },
  laterBtn: { en: "Later", ar: "لاحقاً" },
  updateModalTitle: { en: "RecoPhone Update", ar: "تحديث RecoPhone" },
  currentVersionLabel: { en: "Current Version", ar: "الإصدار الحالي" },
  latestVersionLabel: { en: "Latest Version", ar: "أحدث إصدار" },
  editionInstaller: { en: "Windows Installer", ar: "مثبّت ويندوز" },
  editionPortable: { en: "Portable ZIP", ar: "نسخة محمولة" },
  sha256VerifiedBadge: { en: "SHA-256 Verified", ar: "موثّق ببصمة SHA-256" },
  releaseNotesLabel: { en: "Release Notes / What's New", ar: "ملاحظات الإصدار / ما الجديد" },
  updateAndRestartBtn: {
    en: "Update & Restart Now",
    ar: "التحديث وإعادة التشغيل الآن",
  },
  updatingInProgressBtn: {
    en: "Downloading & Installing...",
    ar: "جاري التنزيل والتثبيت...",
  },
  viewOnGithubBtn: { en: "View on GitHub", ar: "عرض على GitHub" },
  upToDateMsg: { en: "You're up to date", ar: "أنت على أحدث إصدار" },
  updateOfflineMsg: {
    en: "Could not check for updates (offline or GitHub unreachable).",
    ar: "تعذر التحقق من التحديثات (لا يوجد اتصال أو GitHub غير متاح).",
  },
  updateRestartingMsg: {
    en: "Verified update downloaded! Restarting to apply...",
    ar: "تم التحقق من التحديث وتنزيله! جاري إعادة التشغيل للتثبيت...",
  },
  refreshUsb: { en: "Refresh USB", ar: "تحديث USB" },
  quickTriage: { en: "Quick USB Triage", ar: "فحص سريع" },
  captureSnapshot: { en: "Capture Full Snapshot", ar: "نسخة كاملة USB" },
  scanVaults: { en: "Scan Selected Vaults", ar: "فحص النسخ المحددة" },
  stopBtn: { en: "Stop", ar: "إيقاف" },
  saveFolderTitle: { en: "Snapshot Save Folder", ar: "مجلد حفظ النسخ" },
  changeFolder: { en: "Change", ar: "تغيير" },
  freeSpace: { en: "Free Space", ar: "المساحة الحرة" },
  skipDcimToggle: {
    en: "Fast Triage: Skip Camera Roll (/DCIM)",
    ar: "فحص سريع: تخطي ألبوم الكاميرا",
  },
  deepLogicalToggle: {
    en: "Deep Logical+ (Temp Backup Encryption)",
    ar: "وضع متقدم (تشفير مؤقت لكشف السجلات)",
  },
  convertHeicToggle: {
    en: "Convert .HEIC & .ITHMB to .JPG / .PNG",
    ar: "تحويل صور HEIC و ITHMB إلى JPG/PNG",
  },
  exportFolderLayoutLabel: {
    en: "Export Folder Structure:",
    ar: "تنظيم مجلدات التصدير:",
  },
  folderModeTypeThenSource: {
    en: "Images / Videos → App Folders",
    ar: "مجلدات الصور والفيديو ← التطبيقات",
  },
  folderModeSourceThenType: {
    en: "App Folders → Images / Videos",
    ar: "مجلدات التطبيقات ← الصور والفيديو",
  },
  exportStartingMsg: {
    en: "Starting parallel export...",
    ar: "بدء التصدير السريع المنظّم...",
  },
  deleteVaultTitle: {
    en: "Delete Snapshot Vault from Disk?",
    ar: "حذف مجلد النسخة نهائياً من القرص؟",
  },
  deleteVaultWarning: {
    en: "This permanently deletes this RecoPhone snapshot folder and all temporary copied files from your PC to protect privacy. Files on your iPhone are never touched.",
    ar: "سيتم حذف مجلد النسخة المؤقتة نهائياً من الكمبيوتر لحماية الخصوصية. لن يتم لمس أي ملفات على الآيفون نفسه.",
  },
  confirmDelete: { en: "Delete Permanently", ar: "حذف نهائي" },
  cancelBtn: { en: "Cancel", ar: "إلغاء" },
  usbStandby: { en: "USB Standby", ar: "وضع الانتظار" },
  usbMuxerReady: { en: "USB Ready — Plug in iPhone", ar: "جاهز — وصّل الآيفون" },
  trusted: { en: "Trusted", ar: "موثوق" },
  untrusted: { en: "Untrusted", ar: "غير موثوق" },
  connected: { en: "Connected", ar: "متصل" },

  // Sidebar
  liveUsbDevice: { en: "Live USB Device", ar: "جهاز USB المتصل" },
  noIphoneDetected: { en: "No iPhone Detected on USB", ar: "لم يتم اكتشاف آيفون" },
  defaultDeviceHint: {
    en: "Enable Airplane Mode on your iPhone, unlock the screen, and connect via USB.",
    ar: "فعّل وضع الطيران على الآيفون، افتح قفل الشاشة، ثم وصّله بكابل USB.",
  },
  paired: { en: "Paired", ar: "مقترن" },
  needsTrust: { en: "Needs Trust", ar: "يحتاج وثوق" },
  pairAndTrust: { en: "Pair & Trust iPhone", ar: "إقران والوثوق بالآيفون" },
  usedStorage: { en: "Used Storage", ar: "المساحة المستخدمة" },
  deviceBackupEncryptedBadge: {
    en: "🔒 iOS Backup Encryption is ON on this iPhone",
    ar: "🔒 تشفير النسخ الاحتياطي مفعّل داخل إعدادات الآيفون",
  },

  snapshotsTitle: { en: "Snapshots & PC Vaults", ar: "النسخ والمحفوظات" },
  addFolder: { en: "Add", ar: "إضافة" },
  clearVaults: { en: "Clear", ar: "مسح" },
  restoreVaults: {
    en: "Restore PC Backups",
    ar: "استعادة نسخ الكمبيوتر",
  },
  noVaultsHint: {
    en: "No folders listed. Click Add to choose a backup folder, or capture a USB snapshot.",
    ar: "لا توجد نسخ في القائمة. اضغط «إضافة» لاختيار مجلد أو التقط نسخة عبر USB.",
  },
  backupPasswordLabel: {
    en: "Encrypted Backup Password (if locked):",
    ar: "كلمة مرور النسخة المشفرة (إن وجدت):",
  },
  backupPasswordPlaceholder: {
    en: "Optional iTunes/iOS backup password",
    ar: "كلمة مرور اختيارية للنسخة المشفرة",
  },
  deletedOnlyToggle: {
    en: "Deleted / Salvaged + .ZIPs Only",
    ar: "المحذوفة والمسترجعة وملفات ZIP فقط",
  },
  historicalDiffToggle: {
    en: "Diff Older PC Vaults for Deleted Files",
    ar: "مقارنة النسخ القديمة لكشف المحذوفات",
  },
  recoveryCategories: { en: "Recovery Categories", ar: "فئات الاستعادة" },

  // Center pane toolbar & table
  searchPlaceholder: {
    en: "Search .zip archives, filenames, deleted messages, notes, phone numbers...",
    ar: "ابحث عن ملفات ZIP، الرسائل المحذوفة، الملاحظات، أو أرقام الهواتف...",
  },
  selectAll: { en: "Select All", ar: "تحديد الكل" },
  unselectAll: { en: "Unselect All", ar: "إلغاء التحديد" },
  exportSelected: { en: "Export Selected", ar: "تصدير المحدد" },
  exportFiltered: { en: "Export Filtered", ar: "تصدير المعروض" },
  dismiss: { en: "Dismiss", ar: "إغلاق" },

  colItem: { en: "Item / Recovered Content", ar: "العنصر / المحتوى المسترجع" },
  colSource: { en: "Source", ar: "المصدر" },
  colSize: { en: "Size", ar: "الحجم" },
  colTimestamp: { en: "Timestamp", ar: "التاريخ والوقت" },
  recordLabel: { en: "Record", ar: "سجل" },

  // Empty states
  readyTitle: {
    en: "Ready to Recover Your iPhone Data",
    ar: "جاهز لاستعادة بيانات الآيفون",
  },
  openFullGuide: {
    en: "Open Full Instructions Guide",
    ar: "فتح دليل التعليمات الكامل",
  },
  noMatchTitle: {
    en: "No matching items in this filter",
    ar: "لا توجد عناصر مطابقة للبحث",
  },
  noMatchHint: {
    en: 'Try switching category to "All Recoverable Data" or clearing the search filter.',
    ar: "جرّب اختيار «كل البيانات القابلة للاستعادة» أو مسح البحث.",
  },
  selectPrompt: {
    en: "Select any recovered file, .zip archive, photo thumbnail, or carved SQLite record to inspect and export it.",
    ar: "اختر أي ملف مسترجع أو أرشيف ZIP أو صورة أو سجل SQLite لمعاينته وتصديره.",
  },

  // Inspector & Preview
  exportBtn: { en: "Export", ar: "تصدير" },
  expandPreview: { en: "Expand Preview", ar: "تكبير المعاينة" },
  close: { en: "Close", ar: "إغلاق" },
  metaOrigin: { en: "Origin", ar: "المصدر" },
  metaConfidence: { en: "Confidence", ar: "نسبة الثقة" },
  metaDomain: { en: "iOS Domain", ar: "نطاق iOS" },
  metaPath: { en: "Original Path", ar: "المسار الأصلي" },
  metaSize: { en: "Size", ar: "الحجم" },
  metaTimestamp: { en: "Timestamp", ar: "التاريخ" },
  metaMagic: { en: "Magic Header", ar: "التوقيع" },
  metaDbLoc: { en: "DB Location", ar: "موقع القاعدة" },
  zipContents: { en: "ZIP Contents", ar: "محتويات الأرشيف" },
  zipSalvaged: { en: "SALVAGED HEADERS", ar: "رؤوس مُرمَّمة" },
  emptyZip: { en: "Empty ZIP archive", ar: "أرشيف ZIP فارغ" },
  extractBtn: { en: "Extract", ar: "استخراج" },
  contentPreview: { en: "Content Preview", ar: "معاينة المحتوى" },
  loadingPreview: { en: "Loading preview...", ar: "جاري تحميل المعاينة..." },
  binaryReady: {
    en: "Binary file ready for export. Click Export above to save intact bytes to disk.",
    ar: "ملف ثنائي جاهز للتصدير. اضغط «تصدير» أعلاه لحفظ الملف كاملاً على جهازك.",
  },
  salvagedLocalHeader: {
    en: "Salvaged Local Header",
    ar: "مُرمَّم من الترويسة المحلية",
  },
} satisfies Record<string, BiText>;

export const CATEGORY_LABELS: Record<"all" | "on_my_iphone" | DataCategory, BiText> = {
  all: { en: "All Recoverable Data", ar: "كل البيانات القابلة للاستعادة" },
  on_my_iphone: { en: "Files App (On My iPhone)", ar: "ملفات على الآيفون" },
  zip_and_archive: { en: "ZIPs & Archives", ar: "الملفات المضغوطة ZIP" },
  document: { en: "Documents & Files", ar: "المستندات والملفات" },
  photo: { en: "Photos & Thumbnails", ar: "الصور والمصغرات" },
  video: { en: "Videos", ar: "الفيديو" },
  audio_and_voice_memo: { en: "Audio & Voice Memos", ar: "الصوتيات والمذكرات" },
  message: { en: "iMessage & SMS", ar: "الرسائل النصية" },
  whatsapp_and_chat: { en: "WhatsApp & Chats", ar: "واتساب والمحادثات" },
  note: { en: "Apple Notes", ar: "الملاحظات" },
  contact_and_call: { en: "Contacts & Call Logs", ar: "جهات الاتصال والمكالمات" },
  safari_and_web: { en: "Safari & Downloads", ar: "سفاري والتنزيلات" },
  other_file: { en: "Other App Files", ar: "ملفات التطبيقات الأخرى" },
};

export const ORIGIN_LABELS: Record<RecoveryOrigin, BiText> = {
  sqlite_wal_carved: { en: "WAL Carved", ar: "مسترجع من WAL" },
  sqlite_freelist_carved: { en: "Freelist / Slack Carved", ar: "مسترجع من المساحة الحرة" },
  soft_deleted_trash: { en: "Deleted / Trash", ar: "محذوف / المهملات" },
  orphaned_cache_or_attachment: { en: "Orphaned Attachment", ar: "مرفق يتيم" },
  magic_byte_carved_blob: { en: "Magic-Byte Salvaged", ar: "مُستخلص بالبصمة" },
  thumbnail_derivative: { en: "Thumbnail Preview", ar: "معاينة مصغرة" },
  historical_vault_diff: { en: "PC Backup Diff", ar: "فرق النسخة القديمة" },
  active_live: { en: "Active on Device", ar: "موجود حالياً" },
};

export const TOOLTIPS = {
  langSwitch: {
    title: { en: "Display Language", ar: "لغة الواجهة" },
    desc: {
      en: "Switch the interface between English and Arabic.",
      ar: "التبديل بين اللغة الإنجليزية والعربية.",
    },
  },
  instructionsBtn: {
    title: { en: "Instructions Guide", ar: "دليل التعليمات" },
    desc: {
      en: "Open step-by-step instructions for connecting your iPhone, capturing backups safely, and recovering deleted files.",
      ar: "افتح خطوات الاستخدام التفصيلية لتوصيل الآيفون وأخذ نسخة آمنة واستعادة الملفات المحذوفة.",
    },
  },
  checkUpdates: {
    title: { en: "Check for Updates", ar: "التحقق من التحديثات" },
    desc: {
      en: "Checks GitHub Releases for newer versions and lets you update & restart in one click with SHA-256 verification — no need to manually download or reinstall.",
      ar: "يتحقق من إصدارات GitHub الجديدة ويتيح لك التحديث وإعادة التشغيل بضغطة واحدة مع فحص SHA-256 دون الحاجة لإعادة التثبيت يدوياً.",
    },
  },
  statusPill: {
    title: { en: "USB Connection Status", ar: "حالة اتصال USB" },
    desc: {
      en: "Shows whether Apple USB Muxer (usbmuxd) is active and if an iPhone is connected and trusted on this PC.",
      ar: "يعرض حالة خدمة Apple USB وما إذا كان الآيفون متصلاً وموثوقاً بهذا الكمبيوتر.",
    },
  },
  refreshUsb: {
    title: { en: "Refresh USB & Vaults", ar: "تحديث USB والنسخ" },
    desc: {
      en: "Re-checks Apple USB drivers, connected iPhones, and local backup folders on your computer.",
      ar: "يعيد فحص تعريفات Apple USB وأجهزة الآيفون المتصلة ومجلدات النسخ الاحتياطي المحلية.",
    },
  },
  quickTriage: {
    title: { en: "Quick USB Triage", ar: "فحص USB سريع" },
    desc: {
      en: "Fast read-only pull of Downloads, Voice Memos, Photo Thumbnails, and App Documents (.ZIP, PDF, etc.) without running a full backup.",
      ar: "سحب سريع للقراءة فقط للتنزيلات والمذكرات الصوتية ومصغرات الصور ومستندات التطبيقات (مثل ZIP و PDF) دون أخذ نسخة كاملة.",
    },
  },
  fullSnapshot: {
    title: { en: "Capture Full USB Snapshot", ar: "أخذ نسخة كاملة عبر USB" },
    desc: {
      en: "Freezes a full read-only MobileBackup2 snapshot onto your PC disk so deleted SQLite WAL records, chats, notes, and .ZIPs can be carved safely offline.",
      ar: "يحفظ نسخة MobileBackup2 كاملة للقراءة فقط على القرص لحماية سجلات SQLite وملفات WAL والمحادثات قبل أن يمسحها النظام.",
    },
  },
  scanVaults: {
    title: { en: "Scan Selected Vaults", ar: "فحص النسخ المحددة" },
    desc: {
      en: "Scans every checked backup/snapshot folder offline for deleted records, .Trash items, orphaned attachments, .ZIP archives, and backup diffs.",
      ar: "يفحص كل النسخ المحددة بدون إنترنت للبحث عن السجلات المحذوفة ومهملات Files والمرفقات وملفات ZIP وفروقات النسخ القديمة.",
    },
  },
  pairDevice: {
    title: { en: "Pair & Trust iPhone", ar: "إقران والوثوق بالآيفون" },
    desc: {
      en: "Sends the 'Trust This Computer?' request to your iPhone. Unlock your screen, tap Trust, and enter your passcode.",
      ar: "يرسل طلب «الوثوق بهذا الكمبيوتر» للآيفون. افتح الشاشة واضغط وثوق وأدخل رمز الدخول.",
    },
  },
  deviceEncryptedInfo: {
    title: {
      en: "Why Does My iPhone Say Encrypted?",
      ar: "لماذا يظهر أن النسخة مشفرة؟",
    },
    desc: {
      en: "iOS currently has 'Encrypt Local Backup' saved ON inside this iPhone (from iTunes, Apple Devices, iMazing, or a work profile), so iOS automatically encrypts every USB backup. Enter that backup password below to scan—or to remove a forgotten backup password on your iPhone without losing any photos/data, go to: Settings → General → Transfer or Reset iPhone → Reset → Reset All Settings.",
      ar: "خيار «تشفير النسخ الاحتياطي» محفوظ ومفعّل داخل نظام iOS في هذا الآيفون مسبقاً (من iTunes أو Apple Devices أو غيره)، لذلك يقوم الآيفون بتشفير أي نسخة USB تلقائياً. أدخل كلمة مرور النسخة بالأسفل للفحص، أو لإلغاء كلمة مرور منسية بدون حذف أي صور أو بيانات من الهاتف افتح: الإعدادات ← عام ← نقل أو إعادة تعيين الآيفون ← إعادة تعيين ← إعادة تعيين جميع الإعدادات.",
    },
  },
  addVault: {
    title: { en: "Add Custom Backup Folder", ar: "إضافة مجلد نسخة مخصص" },
    desc: {
      en: "Browse your PC to add an external iTunes, Apple Devices, iMazing, or RecoPhone snapshot folder.",
      ar: "اختر مجلداً من جهازك لإضافة نسخة iTunes أو Apple Devices أو iMazing أو RecoPhone.",
    },
  },
  removeVault: {
    title: { en: "Remove from List", ar: "إزالة من القائمة" },
    desc: {
      en: "Removes this folder from the RecoPhone sidebar only. Your backup files on disk are NOT deleted.",
      ar: "يزيل هذا المجلد من قائمة RecoPhone فقط. لن يتم حذف أي ملفات من جهازك.",
    },
  },
  clearVaults: {
    title: { en: "Clear List", ar: "مسح القائمة" },
    desc: {
      en: "Hides all listed folders from the sidebar without deleting any files on disk.",
      ar: "يُخفي جميع المجلدات من القائمة دون حذف أي ملفات من جهازك.",
    },
  },
  restoreVaults: {
    title: { en: "Restore Auto-Discovered Backups", ar: "استعادة نسخ الكمبيوتر المكتشفة" },
    desc: {
      en: "Shows local iTunes, Apple Devices, and RecoPhone folders that were previously removed from this list.",
      ar: "يعيد إظهار مجلدات النسخ المحلية التي تمت إزالتها سابقاً من القائمة.",
    },
  },
  stopOperation: {
    title: { en: "Stop / Cancel Active Task", ar: "إيقاف العملية الحالية" },
    desc: {
      en: "Safely stops the running USB transfer, offline scan, or file export. If Deep Logical+ set a temporary password, RecoPhone attempts to remove it automatically.",
      ar: "يوقف النقل عبر USB أو الفحص أو تصدير الملفات بأمان. في حالة الوضع المتقدم يحاول إزالة كلمة المرور المؤقتة تلقائياً.",
    },
  },
  saveFolderChange: {
    title: { en: "Choose Snapshot Save Drive", ar: "اختيار قرص حفظ النسخ" },
    desc: {
      en: "Pick a drive or folder (e.g. an external SSD/HDD) with plenty of free space for storing USB snapshots.",
      ar: "اختر مجلداً أو قرصاً خارجياً بمساحة كافية لحفظ نسخ الآيفون عبر USB.",
    },
  },
  skipDcim: {
    title: { en: "Skip Active Camera Roll (/DCIM)", ar: "تخطي ألبوم الكاميرا النشط" },
    desc: {
      en: "Recommended ON: skips active camera photos/videos so Quick USB Triage grabs Downloads, Voice Memos, Thumbnails, and all App Documents (.ZIPs) in under a minute.",
      ar: "موصى بتفعيله: يتخطى صور الكاميرا العادية لينتهي الفحص السريع بسرعة ويسحب التنزيلات والمذكرات والمصغرات وملفات التطبيقات.",
    },
  },
  deepLogical: {
    title: { en: "Deep Logical+ (Temporary Encryption)", ar: "الوضع المتقدم (تشفير مؤقت)" },
    desc: {
      en: "If your iPhone backup is unencrypted, temporarily sets a session password so iOS includes Call History and Safari History, decrypts locally, then removes the password afterward. Saves a crash-safe recovery note in the vault folder.",
      ar: "إذا كانت النسخة غير مشفرة، يضع كلمة مرور مؤقتة ليتضمن iOS سجل المكالمات وسفاري، ثم يفك التشفير محلياً ويزيل كلمة المرور تلقائياً بعد الانتهاء.",
    },
  },
  convertHeic: {
    title: { en: "Convert .HEIC & .ITHMB Photos", ar: "تحويل صور HEIC و ITHMB" },
    desc: {
      en: "Automatically converts exported .HEIC photos to standard .JPG and unpacks .ITHMB thumbnail packs into PNG/JPG images so they open anywhere on Windows.",
      ar: "يحوّل صور HEIC تلقائياً إلى JPG عند التصدير ويفك حزم المصغرات ITHMB إلى صور PNG/JPG قابلة للفتح على ويندوز.",
    },
  },
  exportFolderMode: {
    title: { en: "Export Folder Organization", ar: "تنظيم مجلدات التصدير" },
    desc: {
      en: "Separates Images, Videos, Audio, Documents, and ZIPs and puts each app's files in its own app folder (e.g. Images/Apps/WhatsApp & Videos/Apps/WhatsApp, or Apps/WhatsApp/Images & Apps/WhatsApp/Videos).",
      ar: "يفصل الصور والفيديوهات والصوتيات والمستندات في مجلدات مستقلة ويضع ملفات كل تطبيق في مجلده الخاص بدلاً من خلط كل الملفات معاً.",
    },
  },
  deleteVaultDisk: {
    title: { en: "Delete Snapshot from Disk", ar: "حذف النسخة من القرص" },
    desc: {
      en: "Permanently deletes this temporary RecoPhone snapshot folder from your PC after finishing a recovery (great for privacy after helping family or friends).",
      ar: "يحذف مجلد النسخة المؤقتة من القرص نهائياً بعد الانتهاء من الاستعادة لحماية الخصوصية.",
    },
  },
  vaultCard: {
    title: { en: "Select / Unselect Vault", ar: "تحديد / إلغاء تحديد النسخة" },
    desc: {
      en: "Click to include or exclude this snapshot/backup folder when running 'Scan Selected Vaults'.",
      ar: "اضغط لتضمين أو استبعاد هذه النسخة عند تشغيل «فحص النسخ المحددة».",
    },
  },
  passwordInput: {
    title: { en: "Encrypted Backup Password", ar: "كلمة مرور النسخة المشفرة" },
    desc: {
      en: "If a backup shows a lock icon, enter its backup password here. Decryption runs 100% locally on your PC and never leaves your machine.",
      ar: "إذا كانت النسخة مشفرة (رمز القفل)، أدخل كلمة المرور هنا. يتم فك التشفير محلياً بالكامل على جهازك.",
    },
  },
  deletedOnly: {
    title: { en: "Deleted / Salvaged + .ZIPs Only", ar: "المحذوفة وملفات ZIP فقط" },
    desc: {
      en: "Hides normal active files and focuses the list on carved SQLite records, .Trash items, orphaned attachments, backup diffs, and all .ZIP archives.",
      ar: "يُخفي الملفات العادية ويركّز العرض على العناصر المحذوفة والمسترجعة وسجلات SQLite وجميع أرشيفات ZIP.",
    },
  },
  historicalDiff: {
    title: { en: "Diff Older PC Vaults", ar: "مقارنة النسخ القديمة" },
    desc: {
      en: "When multiple backups exist for the same iPhone, compares older backups against the newest snapshot to surface files that were later deleted.",
      ar: "عند وجود أكثر من نسخة لنفس الآيفون، يقارن النسخ الأقدم بالأحدث لاستخراج الملفات التي حُذفت لاحقاً.",
    },
  },
  categoryItem: {
    title: { en: "Filter by Category", ar: "تصفية حسب الفئة" },
    desc: {
      en: "Shows only recovered items belonging to this category. Numbers show how many matching items were found.",
      ar: "يعرض العناصر التابعة لهذه الفئة فقط. الرقم يوضح عدد العناصر المكتشفة.",
    },
  },
  searchInput: {
    title: { en: "Search Recovered Items", ar: "البحث في النتائج" },
    desc: {
      en: "Instantly filters by filename, folder path, iOS app domain, text inside deleted messages/notes, or filenames hidden inside .ZIP archives.",
      ar: "يبحث فوراً في أسماء الملفات والمسارات ونطاقات التطبيقات ومحتوى الرسائل والملاحظات وأسماء الملفات داخل أرشيفات ZIP.",
    },
  },
  selectAll: {
    title: { en: "Select / Unselect Visible Items", ar: "تحديد / إلغاء تحديد الكل" },
    desc: {
      en: "Checks or unchecks every item currently visible under your active category and search filters.",
      ar: "يحدد أو يلغي تحديد جميع العناصر الظاهرة حالياً حسب الفئة والبحث.",
    },
  },
  exportToolbar: {
    title: { en: "Export Items to Folder", ar: "تصدير العناصر إلى مجلد" },
    desc: {
      en: "Saves checked items (or all filtered items if none are checked) to a folder along with a JSON SHA-256 manifest and HTML report.",
      ar: "يحفظ العناصر المحددة (أو المعروضة) داخل مجلد مع ملف توثيق JSON وتقرير HTML وبصمات SHA-256.",
    },
  },
  exportSingle: {
    title: { en: "Export This Item", ar: "تصدير هذا العنصر" },
    desc: {
      en: "Saves only the currently selected file or recovered record directly to a folder of your choice.",
      ar: "يحفظ هذا الملف أو السجل المسترجع فقط في المجلد الذي تختاره.",
    },
  },
  expandPreview: {
    title: { en: "Expand Preview Window", ar: "تكبير نافذة المعاينة" },
    desc: {
      en: "Opens this photo, video, audio file, or recovered SQLite text in a large full-window viewer. Press Esc to close.",
      ar: "يفتح هذه الصورة أو الفيديو أو الصوت أو النص المسترجع في نافذة معاينة كبيرة. اضغط Esc للإغلاق.",
    },
  },
  extractZipMember: {
    title: { en: "Extract Single ZIP Entry", ar: "استخراج ملف واحد من الأرشيف" },
    desc: {
      en: "Extracts just this inner file from inside the recovered .ZIP archive without unpacking the rest.",
      ar: "يستخرج هذا الملف الداخلي فقط من داخل أرشيف ZIP دون الحاجة لفك ضغط باقي الملفات.",
    },
  },
} satisfies Record<string, TooltipInfo>;

export interface InstructionStep {
  num: number;
  titleEn: string;
  descEn: string;
  titleAr: string;
  descAr: string;
}

export const INSTRUCTION_STEPS: InstructionStep[] = [
  {
    num: 1,
    titleEn: "Install Apple USB Driver & Protect Data",
    descEn:
      "Make sure Apple Devices (Microsoft Store) or iTunes is installed so Windows detects your iPhone over USB. Turn on Airplane Mode on your iPhone to stop iOS from overwriting deleted SQLite records.",
    titleAr: "تثبيت تعريف Apple وحماية البيانات",
    descAr:
      "تأكد من تثبيت تطبيق Apple Devices (من متجر Microsoft) أو iTunes ليتعرف ويندوز على الآيفون. يُنصح بتشغيل وضع الطيران لمنع النظام من الكتابة فوق السجلات المحذوفة.",
  },
  {
    num: 2,
    titleEn: "Connect, Unlock & Trust",
    descEn:
      "Plug in your iPhone using a data-capable Lightning or USB-C cable, unlock the screen, and click Refresh USB. If it shows 'Needs Trust', click 'Pair & Trust iPhone' and tap Trust on the phone.",
    titleAr: "التوصيل وفك القفل والوثوق",
    descAr:
      "وصّل الآيفون بكابل USB أصلي داعم لنقل البيانات، افتح الشاشة، واضغط «تحديث USB». إذا ظهرت «يحتاج وثوق» اضغط «إقران والوثوق بالآيفون» ثم وافق على الهاتف.",
  },
  {
    num: 3,
    titleEn: "Capture a Read-Only Snapshot (or Triage)",
    descEn:
      "Use 'Quick USB Triage' for fast access to Downloads, Voice Memos, Thumbnails, and App .ZIP files. Use 'Capture Full Snapshot' to freeze all databases (Messages, Notes, WhatsApp, Photos) safely onto your PC.",
    titleAr: "أخذ نسخة للقراءة فقط أو فحص سريع",
    descAr:
      "استخدم «فحص سريع» للوصول السريع للتنزيلات والمذكرات والمصغرات وملفات ZIP، أو «نسخة كاملة USB» لحفظ جميع قواعد البيانات (الرسائل، الملاحظات، واتساب، الصور) بأمان على الكمبيوتر.",
  },
  {
    num: 4,
    titleEn: "Scan, Preview & Export Safely",
    descEn:
      "Select your vault(s) in the left panel, enter a backup password if encrypted, and click 'Scan Selected Vaults'. Click any item to preview (use Expand Preview for a large view) and click Export to save intact copies with SHA-256 verification.",
    titleAr: "الفحص والمعاينة والتصدير بأمان",
    descAr:
      "حدد النسخة من القائمة الجانبية وأدخل كلمة المرور إذا كانت مشفرة ثم اضغط «فحص النسخ المحددة». اضغط على أي عنصر لمعاينته (أو «تكبير المعاينة» لشاشة أكبر) ثم «تصدير» لحفظ نسخة سليمة مع تقرير SHA-256.",
  },
];

export function formatBi(text: BiText, mode: LangMode): string {
  return mode === "ar" ? text.ar : text.en;
}
