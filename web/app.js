"use strict";

(function () {
  const I18N = {
    en: {
      tagline: "100% Local · Zero Telemetry · Verified Safety",
      modeSimple: "Simple",
      modeExpert: "Expert",
      navCheckup: "Disk Checkup",
      navCleanup: "Cleanup Advisor",
      navMover: "Safe Mover",
      navPolicy: "AI Rules & MCP",
      navLedger: "Undo Ledger",
      navLicense: "Open Source & Audit",
      editionSimple: "MIT · Open Source",
      policyTitle: "AI Governance, Storage Tiering & MCP Guardrail",
      policySubtitle: "Compile ~/.dingslim/policy.json into ultra-compact rules across Claude Code, Codex, Cursor, Windsurf, Gemini CLI & Antigravity — backed by read-only dingslim mcp.",
      refreshPolicy: "Refresh Policy",
      policyDiffBtn: "Dry-Run Diff",
      policySyncBtn: "Sync Enabled Clients",
      policyModulesTitle: "5-in-1 Policy Modules & Watermarks",
      modDisk: "1. Disk Watermarks & Cloud Tiering",
      modHygiene: "2. Workspace & Writing Hygiene (No .bak sprawl)",
      modMutation: "3. Mutation & SHA-256 Dedup Iron Laws",
      modSecurity: "4. Security & Privacy Boundary",
      modScope: "5. Anti-Drift & Anti-Slop Guard (~65 tok · Parking Lot)",
      policyLangLabel: "Compiled Language",
      savePolicyBtn: "Save policy.json",
      mcpCardTitle: "Read-Only MCP Guardrail (dingslim mcp)",
      mcpCardHint: "4 read-only tools (~712 tokens total schema). Never deletes or mutates files via MCP.",
      copyMcpBtn: "Copy JSON",
      syncTargetsTitle: "Multi-AI Client Sync Status (Non-Destructive Marker Merge)",
      cloudAuditTitle: "Cloud-Sync Misplacement & AI Bloat Audit (Dry-Run · Zero Hydration)",
      runCloudAuditBtn: "Audit Cloud Drives",
      runAiAuditBtn: "Audit AI Bloat",
      runPurgeableAuditBtn: "Purgeable Space",
      runLinksAuditBtn: "Broken Links",
      runDeltaAuditBtn: "Disk Delta",
      v2AuditEmpty: "Run a read-only Cloud-Sync or AI Bloat audit to spot .git/SQLite WAL in cloud drives, Ollama/HF weights, stale .venv, and .bak sprawl.",
      policyHistoryTitle: "Policy Sync History (1-Click Rollback)",
      policyBatchesEmpty: "No policy sync batches yet. Every sync snapshots target files to SQLite before writing.",
      rollbackBtn: "Rollback",
      editionPro: "Pro · Licensed",
      editionTeam: "Team · Licensed",
      licenseTitle: "Open Source & Local Audit",
      licenseSubtitle: "100% MIT Open Source · Zero Feature Locks · Zero Telemetry · Pure Python 3.9+ Standard Library.",
      refreshLicense: "Refresh Status",
      btnTeamAudit: "Export Local Audit JSON",
      ossCardTitle: "All Capabilities Unlocked (MIT License)",
      ossCardHint: "Every DingSlim capability — AI bloat & cloud-sync audits, 4-in-1 multi-agent policy sync, read-only dingslim mcp, SHA-256 Safe Mover, and 1-Click SQLite Undo Ledger — runs 100% locally with zero paywalls.",
      projectRootsLabel: "Project Roots for Project-Scoped Rules (one path per line, optional)",
      feat_ai_bloat_audit: "AI Bloat & Sparse VM Audit",
      feat_cloud_misplacement_audit: "Cloud-Sync Misplacement & Zero-Hydration Audit",
      feat_policy_compiler: "4-in-1 Unified Policy Compiler (EN/ZH)",
      feat_policy_sync: "Multi-Client Non-Destructive Rule Sync",
      feat_mcp_guardrail: "Read-Only Stdio MCP Guardrail (4 Tools)",
      tierSimpleName: "Simple",
      tierSimpleSub: "Free · MIT Open Source",
      tierSimpleDesc: "Everyday Disk Doctor, exact SHA-256 duplicate detection, Traffic-Light advice, and read-only migration planning.",
      tierProName: "Pro",
      tierProSub: "One-Time DS2 · or DK2 Bundle",
      tierProDesc: "Everything in Simple, plus SHA-256 verified Safe Mover execution, 1-Click Undo Ledger, batch duplicate trash, and native macOS app.",
      tierTeamName: "Team",
      tierTeamSub: "DS2 Team · or DK2 Bundle",
      tierTeamDesc: "Everything in Pro, plus team cleanup policy templates, compliance audit reports, and multi-host migration presets.",
      tierCurrent: "Current",
      licenseCardTitle: "Offline Ed25519 License Activation",
      licenseCardHint: "Accepts DingSlim (DS2.*) and DingKit Bundle (DK2.*) keys. Verified 100% locally using embedded Ed25519 public key (k1) with zero network requests.",
      licenseKeyLabel: "Offline License Key (DS2.* or DK2.*)",
      activateLicense: "Activate Offline Key",
      teamAuditTitle: "Team Audit Report Snapshot",
      feat_disk_scan: "Disk Scan & Volume Headroom",
      feat_duplicate_finder: "Two-Stage SHA-256 Duplicate Finder",
      feat_traffic_light_advice: "Traffic-Light Cleanup Advisor",
      feat_migration_plan: "Read-Only Dry-Run Migration Plan",
      feat_safe_trash_single: "Safe Single-Item OS Trash",
      feat_safe_mover_execute: "SHA-256 Verified Safe Mover Execute",
      feat_undo_ledger: "1-Click SQLite Undo Ledger",
      feat_batch_dedup_trash: "Batch Duplicate OS Trash",
      feat_macos_app: "Native macOS Menu-Bar App",
      feat_scheduled_disk_watch: "Scheduled Disk Headroom Watch",
      feat_team_cleanup_policy: "Team Cleanup Policy Templates",
      feat_team_audit_report: "Team Audit Report Export",
      feat_multi_host_migration_preset: "Multi-Host Migration Presets",
      featIncluded: "Included",
      featLocked: "Locked",
      enforceDev: "Dev Mode (Unrestricted)",
      enforceStrict: "Enforced (Signed Key Required)",
      licKvEdition: "Active Edition",
      licKvSource: "License Key / Prefix",
      licKvSub: "Licensed To",
      licKvExp: "Expiry",
      licKvSeats: "Seats",
      licKvMode: "Enforcement Mode",
      safetyTitle: "Safety Iron Laws",
      lawDryRun: "Dry-Run preview before disk writes",
      lawTrash: "OS Trash only — never rm -rf",
      lawVerify: "SHA-256 verify before removing source",
      lawUndo: "1-click Undo Ledger rollback",
      checkupTitle: "Disk Checkup",
      checkupSubtitle: "See where your storage went, inspect volume headroom, and find exact SHA-256 duplicates.",
      refreshVolumes: "Refresh Volumes",
      scanCardTitle: "Scan a Folder",
      scanPathLabel: "Target Folder Path",
      maxDepthLabel: "Max Depth",
      largeMbLabel: "Large File (MB)",
      runScan: "Run Disk Scan",
      scanning: "Scanning…",
      kpiTotalSize: "Scanned Size",
      kpiFiles: "Files / Folders",
      kpiGreen: "Safe Reclaimable (Green)",
      kpiDuplicates: "Exact Duplicates",
      largestFolders: "Largest Folders",
      largestFiles: "Largest Files",
      emptyScanHint: "Run a folder scan above to inspect storage breakdown.",
      colPath: "Path",
      colFiles: "Files",
      colSize: "Size",
      colStatus: "Status",
      colTier: "Tier",
      colReason: "Reason & Guidance",
      colFile: "File",
      colBatch: "Batch ID",
      colTime: "Timestamp",
      colRoute: "Source → Destination",
      colAction: "Action",
      dupSectionTitle: "Two-Stage SHA-256 Exact Duplicates",
      dupFunnelHint: "Size grouping → 64 KB head+tail partial hash → Full SHA-256 verification",
      previewTrashDups: "Dry-Run Trash Duplicates",
      emptyDupHint: "No exact duplicates found yet. Run a scan to check.",
      cleanupTitle: "Traffic-Light Cleanup Advisor",
      cleanupSubtitle: "Plain-language suggestions with zero scareware. Red items are locked and never auto-selected.",
      selectGreen: "Select Green Only",
      previewTrash: "Dry-Run OS Trash",
      trashPreviewTitle: "OS Trash Dry-Run Preview",
      trashPreviewNotice: "Items will be moved to your OS Trash / Recycle Bin (never rm -rf). Verify exact paths and SHA-256 hashes before confirming.",
      cancel: "Cancel",
      confirmTrash: "Confirm Move to OS Trash",
      emptyCleanupHint: "Run a Disk Checkup scan first to generate Green, Amber, and Red suggestions.",
      moverTitle: "Safe C-to-D & External Volume Mover",
      moverSubtitle: "Copy → Per-file SHA-256 Verify → Atomic Rename → Optional Junction/Symlink → SQLite Undo Ledger.",
      presetsTitle: "Smart Folder Presets",
      presetsHint: "Click a detected folder to fill Source",
      moverFormTitle: "Step 1 · Dry-Run Migration Plan (Read-Only)",
      sourceLabel: "Source Folder or File",
      destLabel: "Destination Volume / Parent Folder",
      linkModeLabel: "Link Strategy After Verified Move",
      noteLabel: "Ledger Note (Optional)",
      btnPlanMove: "Run Dry-Run Plan",
      btnExecuteMove: "Step 2 · Execute Verified Move",
      planSummaryTitle: "Dry-Run Verification Preview",
      ledgerTitle: "1-Click Undo Ledger",
      ledgerSubtitle: "Every verified migration is recorded in a local SQLite ledger. Restore original paths byte-for-byte with SHA-256 verification.",
      refreshLedger: "Refresh Ledger",
      undoConfirmTitle: "Confirm Verified 1-Click Undo",
      confirmUndo: "Restore Original Path (SHA-256 Verified)",
      emptyLedgerHint: "No migrations recorded yet. Completed Safe Mover batches appear here for 1-click Undo.",
      statusOk: "Normal",
      statusLocked: "Locked",
      tierGreen: "Green · Safe",
      tierAmber: "Amber · Review",
      tierRed: "Red · Locked",
      roleKeep: "Keep",
      roleDup: "Duplicate",
      undoBtn: "1-Click Undo",
      planReady: "Ready to Move",
      planBlocked: "Blocked",
      checkUpdatesBtn: "Check Updates",
      checkingUpdatesBtn: "Checking…",
      updTitleNew: "Update Available",
      updTitleLatest: "You're Up to Date",
      updTitleError: "Update Check Failed",
      updPublished: "Published",
      updNotesLabel: "What's New",
      updNoNotes: "No release notes provided. Open the release page for full details.",
      updCmdLabel: "Upgrade Commands",
      updCopy: "Copy",
      updCopied: "Copied ✓",
      updOpenRelease: "Open Download Page",
      updRetry: "Retry",
      updClose: "Close",
      updPrivacyNote: "Manual read-only check · Zero background requests · Zero telemetry",
    },
    zh: {
      tagline: "100% 本地运行 · 零遥测 · SHA-256 校验安全",
      modeSimple: "极简模式",
      modeExpert: "专业模式",
      navCheckup: "磁盘体检",
      navCleanup: "红绿灯清理建议",
      navMover: "安全迁移 (C→D)",
      navLedger: "一键回滚账本",
      navLicense: "版本与许可",
      editionSimple: "基础版 · 免费",
      editionPro: "专业版 · 已授权",
      editionTeam: "团队版 · 已授权",
      licenseTitle: "版本分级与离线授权",
      licenseSubtitle: "基础版 · 专业版 · 团队版 — 100% 本地离线 Ed25519 验签（支持 DS2 单品与 DK2 全家桶），零遥测。",
      refreshLicense: "刷新授权状态",
      btnTeamAudit: "导出团队审计报告",
      tierSimpleName: "Starter 基础版",
      tierSimpleSub: "免费开源 · MIT",
      tierSimpleDesc: "包含磁盘体检、两阶段 SHA-256 精确去重、红绿灯清理建议、只读迁移预演与单条目安全移入回收站。",
      tierProName: "Pro 专业版",
      tierProSub: "一次买断 DS2 · 或 DK2 全家桶",
      tierProDesc: "包含基础版全部能力，解锁 SHA-256 校验安全搬家执行、一键回滚账本、批量重复清理与 macOS 原生菜单栏应用。",
      tierTeamName: "Team 团队版",
      tierTeamSub: "团队授权 DS2 · 或 DK2 全家桶",
      tierTeamDesc: "包含专业版全部能力，解锁团队清理策略模板、合规审计报告导出与多主机迁移预设。",
      tierCurrent: "当前版本",
      licenseCardTitle: "离线 Ed25519 密钥激活",
      licenseCardHint: "支持 DingSlim 单品密钥（DS2.*）与 DingKit 全家桶密钥（DK2.*）。内置公钥 k1 本地离线验签，永不联网回传。",
      licenseKeyLabel: "离线授权密钥（DS2.* 或 DK2.*）",
      activateLicense: "离线激活密钥",
      teamAuditTitle: "团队审计报告快照",
      feat_disk_scan: "磁盘体检与卷余量诊断",
      feat_duplicate_finder: "两阶段 SHA-256 精确去重",
      feat_traffic_light_advice: "红绿灯分级清理建议",
      feat_migration_plan: "只读 Dry-Run 迁移预演",
      feat_safe_trash_single: "单条目安全移入系统回收站",
      feat_safe_mover_execute: "SHA-256 校验安全搬家执行",
      feat_undo_ledger: "SQLite 一键原路回滚账本",
      feat_batch_dedup_trash: "批量重复副本安全回收",
      feat_macos_app: "macOS 原生菜单栏应用",
      feat_scheduled_disk_watch: "定时磁盘余量巡检",
      feat_team_cleanup_policy: "团队清理策略模板",
      feat_team_audit_report: "团队合规审计报告导出",
      feat_multi_host_migration_preset: "多主机批量迁移预设",
      featIncluded: "已解锁",
      featLocked: "需升级",
      enforceDev: "本地开发模式（全功能开放）",
      enforceStrict: "正式授权校验模式",
      licKvEdition: "当前版本",
      licKvSource: "密钥类型 / 前缀",
      licKvSub: "授权对象",
      licKvExp: "有效期至",
      licKvSeats: "席位数",
      licKvMode: "校验策略",
      safetyTitle: "安全铁律",
      lawDryRun: "写入前必先 Dry-Run 只读预览",
      lawTrash: "仅移入系统回收站，绝不 rm -rf",
      lawVerify: "迁移逐文件 SHA-256 校验后才动源",
      lawUndo: "SQLite 账本支持一键原路回滚",
      checkupTitle: "磁盘体检",
      checkupSubtitle: "一眼看清空间占用、各盘余量与两阶段 SHA-256 精确重复文件。",
      refreshVolumes: "刷新卷余量",
      scanCardTitle: "扫描指定目录",
      scanPathLabel: "目标目录路径",
      maxDepthLabel: "最大深度",
      largeMbLabel: "大文件阈值 (MB)",
      runScan: "开始体检扫描",
      scanning: "扫描中…",
      kpiTotalSize: "已扫描体积",
      kpiFiles: "文件 / 目录数",
      kpiGreen: "可安全回收（绿灯）",
      kpiDuplicates: "精确重复文件",
      largestFolders: "最大文件夹",
      largestFiles: "最大单文件",
      emptyScanHint: "在上方输入目录并点击扫描，查看空间占比。",
      colPath: "路径",
      colFiles: "文件数",
      colSize: "大小",
      colStatus: "状态",
      colTier: "等级",
      colReason: "说明与建议",
      colFile: "文件",
      colBatch: "批次号",
      colTime: "时间",
      colRoute: "源路径 → 目标路径",
      colAction: "操作",
      dupSectionTitle: "两阶段 SHA-256 精确去重",
      dupFunnelHint: "按大小分组 → 首尾 64 KB 局部哈希 → 全量 SHA-256 校验",
      previewTrashDups: "预演将重复副本移入回收站",
      emptyDupHint: "暂无精确重复文件，点击上方扫描进行检测。",
      cleanupTitle: "红绿灯清理建议",
      cleanupSubtitle: "人话分级、零恐吓营销；红灯保护项永久锁定，绝不自动勾选。",
      selectGreen: "仅选绿灯项",
      previewTrash: "Dry-Run 回收站预演",
      trashPreviewTitle: "移入系统回收站预演确认",
      trashPreviewNotice: "所选条目将移入系统废纸篓/回收站（绝不物理删除），请核对路径与 SHA-256 后确认。",
      cancel: "取消",
      confirmTrash: "确认移入系统回收站",
      emptyCleanupHint: "请先在「磁盘体检」运行扫描，生成绿/黄/红灯建议。",
      moverTitle: "安全 C→D / 外置盘搬家",
      moverSubtitle: "复制 → 逐文件 SHA-256 校验 → 原子改名 → 可选 Junction/软链 → 写入回滚账本。",
      presetsTitle: "常用大目录快捷预设",
      presetsHint: "点击已检测到的目录自动填入源路径",
      moverFormTitle: "第 1 步 · 只读 Dry-Run 迁移预演",
      sourceLabel: "源目录或文件",
      destLabel: "目标盘 / 目标父目录",
      linkModeLabel: "迁移完成后的链接策略",
      noteLabel: "账本备注（可选）",
      btnPlanMove: "生成只读迁移预演",
      btnExecuteMove: "第 2 步 · 执行 SHA-256 校验迁移",
      planSummaryTitle: "Dry-Run 校验预演报告",
      ledgerTitle: "一键回滚账本",
      ledgerSubtitle: "每次成功迁移均记录在本地 SQLite 账本中，支持逐字节 SHA-256 校验还原。",
      refreshLedger: "刷新账本",
      undoConfirmTitle: "确认一键校验回滚",
      confirmUndo: "原路还原（SHA-256 逐文件校验）",
      emptyLedgerHint: "尚无迁移记录。完成安全搬家后，批次会出现在这里支持一键撤销。",
      statusOk: "正常",
      statusLocked: "已锁定",
      tierGreen: "绿灯 · 可清理",
      tierAmber: "黄灯 · 请核对",
      tierRed: "红灯 · 已锁定",
      roleKeep: "保留",
      roleDup: "重复副本",
      undoBtn: "一键撤销",
      planReady: "可执行迁移",
      planBlocked: "已拦截",
      navPolicy: "AI 规则与 MCP",
      policyTitle: "AI 治理规范、存储分层与 MCP 护栏",
      policySubtitle: "从 ~/.dingslim/policy.json 编译极简规则一键同步到 Claude Code / Codex / Cursor / Windsurf / Gemini CLI / Antigravity，并配 4 工具只读 dingslim mcp。",
      refreshPolicy: "刷新策略",
      policyDiffBtn: "预览 Diff",
      policySyncBtn: "同步已启用客户端",
      policyModulesTitle: "5 合 1 治理模块与水位线",
      modDisk: "1. 硬盘水位线与云盘存储分层",
      modHygiene: "2. 书写与目录规范（禁 .bak 蔓生）",
      modMutation: "3. 删改与 SHA-256 判重铁律",
      modSecurity: "4. 安全与隐私红线",
      modScope: "5. 防跑偏与反屎山护栏（极薄 ~85 tok · 支线冰柜）",
      policyLangLabel: "规则编译语言",
      savePolicyBtn: "保存 policy.json",
      mcpCardTitle: "只读 MCP 护栏（dingslim mcp）",
      mcpCardHint: "仅暴露 4 个只读工具（总 Schema ~712 tokens），永不经 MCP 删改文件。",
      copyMcpBtn: "复制配置",
      syncTargetsTitle: "多 AI 客户端同步状态（标记块零破坏合并）",
      cloudAuditTitle: "云盘误放与 AI 膨胀体检（只读 Dry-Run · 零水合）",
      runCloudAuditBtn: "巡检云同步盘",
      runAiAuditBtn: "巡检 AI 膨胀",
      runPurgeableAuditBtn: "幽灵空间",
      runLinksAuditBtn: "外置断链",
      runDeltaAuditBtn: "增量归因",
      v2AuditEmpty: "点击上方按钮执行只读体检，发现云盘内 .git/SQLite WAL、Ollama/HF 模型、孤儿 .venv 与 .bak 副本。",
      policyHistoryTitle: "规则同步历史（一键回滚）",
      policyBatchesEmpty: "尚无规则同步记录。每次写盘前都会把原文件快照记入本地 SQLite。",
      rollbackBtn: "一键回滚",
      ossCardTitle: "全部能力永久开放（MIT 全开源）",
      ossCardHint: "AI 膨胀与云盘误放体检、4 合 1 多端规则同步、只读 dingslim mcp、SHA-256 安全搬家与 SQLite 一键回滚全部本地免费开放，无任何功能墙。",
      projectRootsLabel: "项目级规则同步目录（每行一个项目路径，可选）",
      feat_ai_bloat_audit: "AI 膨胀与稀疏镜像物理体积体检",
      feat_cloud_misplacement_audit: "云盘误放与防下载水合体检",
      feat_policy_compiler: "4 合 1 统一治理规范编译器（EN/中文）",
      feat_policy_sync: "多 AI 客户端标记块零破坏同步",
      feat_mcp_guardrail: "只读 Stdio MCP 护栏（4 工具）",
      checkUpdatesBtn: "检查更新",
      checkingUpdatesBtn: "检查中…",
      updTitleNew: "发现新版本",
      updTitleLatest: "已是最新版本",
      updTitleError: "检查更新失败",
      updPublished: "发布日期",
      updNotesLabel: "更新说明",
      updNoNotes: "暂无更新说明，点击「前往下载」查看完整发布记录。",
      updCmdLabel: "命令行升级方式",
      updCopy: "复制",
      updCopied: "已复制 ✓",
      updOpenRelease: "前往下载",
      updRetry: "重试",
      updClose: "关闭",
      updPrivacyNote: "仅手动触发只读查询 · 零后台联网 · 零遥测",
    },
  };

  const state = {
    lang: localStorage.getItem("dingslim.lang") === "zh" ? "zh" : "en",
    mode: localStorage.getItem("dingslim.mode") === "expert" ? "expert" : "simple",
    csrfToken: "",
    activeTab: "checkup",
    scanData: null,
    dupData: null,
    cleanupData: null,
    cleanupFilter: "all",
    selectedCleanupPaths: new Set(),
    pendingTrashPaths: [],
    currentPlan: null,
    pendingUndoBatch: null,
    volumesData: null,
    ledgerBatches: [],
    capabilitiesData: null,
    policyData: null,
  };

  const DEFAULT_TIERS = {
    community: [
      "disk_scan",
      "duplicate_finder",
      "traffic_light_advice",
      "migration_plan",
      "safe_trash_single",
    ],
    pro: [
      "safe_mover_execute",
      "undo_ledger",
      "batch_dedup_trash",
      "macos_app",
      "scheduled_disk_watch",
    ],
    team: [
      "team_cleanup_policy",
      "team_audit_report",
      "multi_host_migration_preset",
    ],
  };

  function t(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let val = n;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(1)} ${units[idx]}`;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showBanner(type, message) {
    const box = document.getElementById("globalBanner");
    box.className = `banner ${type}`;
    box.textContent = message;
  }

  function hideBanner() {
    const box = document.getElementById("globalBanner");
    box.className = "banner hidden";
    box.textContent = "";
  }

  async function apiRequest(url, options) {
    const opts = options || {};
    const headers = Object.assign(
      {
        "X-DingSlim-Token": state.csrfToken,
      },
      opts.headers || {}
    );
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, {
      method: opts.method || "GET",
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function applyI18n() {
    document.documentElement.lang = state.lang === "zh" ? "zh-CN" : "en";
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (key) node.textContent = t(key);
    });
    document.getElementById("langEnBtn").classList.toggle("active", state.lang === "en");
    document.getElementById("langZhBtn").classList.toggle("active", state.lang === "zh");
    if (state.cleanupData) renderCleanup();
    if (state.dupData) renderDuplicates();
    if (state.ledgerBatches.length) renderLedger();
    renderLicenseAndTiers();
  }

  function applyMode() {
    document.body.classList.toggle("mode-expert", state.mode === "expert");
    document.body.classList.toggle("mode-simple", state.mode !== "expert");
    document.getElementById("modeSimpleBtn").classList.toggle("active", state.mode === "simple");
    document.getElementById("modeExpertBtn").classList.toggle("active", state.mode === "expert");
  }

  function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabId}`);
    });
    if (tabId === "ledger") {
      loadLedger();
    } else if (tabId === "license") {
      loadCapabilities();
    }
  }

  async function loadCapabilities() {
    try {
      const data = await apiRequest("/api/capabilities");
      state.capabilitiesData = data;
      renderLicenseAndTiers();
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  function renderLicenseAndTiers() {
    const cap = state.capabilitiesData || {
      edition: "community",
      enforced: false,
      features: DEFAULT_TIERS.community,
      tiers: DEFAULT_TIERS,
      license: { reason: "no-license" },
    };
    const ed = cap.edition || "community";
    const enabledSet = new Set(cap.features || []);
    const tiers = cap.tiers || DEFAULT_TIERS;

    // Topbar edition pill
    const pill = document.getElementById("editionPill");
    if (pill) {
      pill.className = ed === "team" ? "edition-pill ed-team" : ed === "pro" ? "edition-pill ed-pro" : "edition-pill";
      pill.textContent = ed === "team" ? t("editionTeam") : ed === "pro" ? t("editionPro") : t("editionSimple");
    }

    // Enforcement badge
    const enforceBadge = document.getElementById("licenseEnforceBadge");
    if (enforceBadge) {
      enforceBadge.className = cap.enforced ? "badge info" : "badge green";
      enforceBadge.textContent = cap.enforced ? t("enforceStrict") : "MIT · Unrestricted";
    }

    // Open-source unlocked capabilities list
    const ulAll = document.getElementById("tierFeaturesCommunity");
    if (ulAll) {
      clearNode(ulAll);
      const allKeys = Array.from(new Set([...(cap.features || []), ...DEFAULT_TIERS.community]));
      allKeys.forEach((featKey) => {
        const unlocked = !cap.enforced || enabledSet.has(featKey);
        const li = el("li", `tier-feat-item ${unlocked ? "tier-feat-unlocked" : "tier-feat-locked"}`);
        li.append(
          el("span", "", t(`feat_${featKey}`)),
          el("span", `tier-feat-mark ${unlocked ? "unlocked" : "locked"}`, unlocked ? t("featIncluded") : t("featLocked"))
        );
        ulAll.appendChild(li);
      });
    }

    // Open-source metadata KV grid
    const kv = document.getElementById("licenseKvGrid");
    if (kv) {
      clearNode(kv);
      const entries = [
        ["License", "MIT Open Source"],
        ["Runtime", "Pure Python 3.9+ stdlib (0 deps)"],
        ["MCP Server", "uvx dingslim mcp (4 read-only tools)"],
        ["GitHub", "github.com/hoverwr-bit/DingSlim"],
        ["PyPI", "pypi.org/project/dingslim"],
        ["Telemetry", "0% (Strictly 127.0.0.1 local)"],
      ];
      entries.forEach(([label, val]) => {
        const box = el("div", "kv-box");
        box.append(el("div", "kv-label", label), el("div", "kv-val mono", val));
        kv.appendChild(box);
      });
    }
  }

  async function activateLicense(evt) {
    evt.preventDefault();
    hideBanner();
    const input = document.getElementById("licenseKeyInput");
    const key = input.value.trim();
    if (!key) return;
    const btn = document.getElementById("activateLicenseBtn");
    btn.disabled = true;
    try {
      const data = await apiRequest("/api/license", {
        method: "POST",
        body: { license: key },
      });
      input.value = "";
      state.capabilitiesData = data.capabilities || null;
      await loadCapabilities();
      showBanner("ok", `Offline Ed25519 license verified & activated: ${String(data.edition || "").toUpperCase()}.`);
    } catch (err) {
      showBanner("err", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function loadTeamAuditReport() {
    hideBanner();
    const btn = document.getElementById("exportTeamAuditBtn");
    btn.disabled = true;
    try {
      const data = await apiRequest("/api/team/audit-report");
      document.getElementById("teamAuditStamp").textContent = data.generated_at || "OK";
      document.getElementById("teamAuditPre").textContent = JSON.stringify(data, null, 2);
      document.getElementById("teamAuditCard").classList.remove("hidden");
      showBanner("ok", `Team audit report generated (${data.ledger_summary ? data.ledger_summary.total_batches : 0} ledger batches).`);
    } catch (err) {
      showBanner("err", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function loadHealth() {
    const resp = await fetch("/api/health");
    const data = await resp.json();
    if (data.version) {
      document.getElementById("versionPill").textContent = `v${data.version}`;
    }
    const scanInput = document.getElementById("scanPathInput");
    if (data.home && !scanInput.value) {
      scanInput.value = data.home;
    }
  }

  async function loadVolumes() {
    try {
      const data = await apiRequest("/api/volumes");
      state.volumesData = data;
      renderVolumes(data);
      renderPresets(data.presets || []);
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  function renderVolumes(data) {
    const grid = document.getElementById("volumesGrid");
    const banner = document.getElementById("volumeAdviceBanner");
    clearNode(grid);

    const rec = data.recommendation;
    if (rec && rec.message) {
      banner.className = rec.needed ? "callout callout-amber" : "callout callout-green";
      banner.textContent = rec.message;
    } else {
      banner.className = "callout hidden";
    }

    (data.volumes || []).forEach((vol) => {
      const card = el("div", "vol-card");
      const head = el("div", "vol-head");
      const title = el("div", "vol-mount", `${vol.label} (${vol.mount})`);
      title.title = vol.mount;

      const healthCls =
        vol.health === "critical" ? "red" : vol.health === "warning" ? "amber" : "green";
      const badge = el("span", `badge ${healthCls}`, `${vol.used_pct}%`);
      head.append(title, badge);

      const prog = document.createElement("progress");
      prog.className = `vol-progress health-${vol.health || "healthy"}`;
      prog.max = 100;
      prog.value = Math.min(100, Math.max(0, Number(vol.used_pct || 0)));

      const meta = el("div", "vol-meta");
      meta.append(
        el("span", "", `${formatBytes(vol.free_bytes)} free`),
        el("span", "", `${formatBytes(vol.total_bytes)} total`)
      );
      card.append(head, prog, meta);
      grid.appendChild(card);
    });
  }

  function renderPresets(presets) {
    const wrap = document.getElementById("presetsWrap");
    clearNode(wrap);
    if (!presets.length) {
      wrap.appendChild(el("span", "muted-sm", "—"));
      return;
    }
    presets.forEach((p) => {
      const btn = el("button", "preset-chip", p.label);
      btn.type = "button";
      btn.disabled = !p.exists;
      btn.title = p.exists ? p.path : `${p.path} (not found)`;
      btn.addEventListener("click", () => {
        document.getElementById("moveSourceInput").value = p.path;
        if (p.recommended_link) {
          document.getElementById("linkModeSelect").value = p.recommended_link;
        }
        invalidatePlan();
      });
      wrap.appendChild(btn);
    });
  }

  async function runScan(evt) {
    evt.preventDefault();
    hideBanner();
    const pathVal = document.getElementById("scanPathInput").value.trim();
    if (!pathVal) return;

    const btn = document.getElementById("runScanBtn");
    btn.disabled = true;
    btn.textContent = t("scanning");
    try {
      const payload = {
        path: pathVal,
        max_depth: Number(document.getElementById("scanDepthInput").value || 6),
        large_file_mb: Number(document.getElementById("largeMbInput").value || 100),
      };
      const data = await apiRequest("/api/scan", { method: "POST", body: payload });
      state.scanData = data.scan;
      state.dupData = data.duplicates;
      state.cleanupData = data.cleanup;
      state.selectedCleanupPaths = new Set();
      renderScanResults();
      renderDuplicates();
      renderCleanup();
      showBanner("ok", `Scan complete in ${data.scan.elapsed_ms} ms (${data.scan.scanned_files} files).`);
    } catch (err) {
      showBanner("err", err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = t("runScan");
    }
  }

  function renderScanResults() {
    const scan = state.scanData;
    const dup = state.dupData;
    const cleanup = state.cleanupData;
    if (!scan) return;

    document.getElementById("scanElapsedBadge").textContent = `${scan.elapsed_ms} ms`;
    document.getElementById("kpiTotalSize").textContent = formatBytes(scan.total_bytes);
    document.getElementById("kpiFiles").textContent = `${scan.scanned_files} / ${scan.scanned_dirs}`;
    document.getElementById("kpiGreen").textContent = cleanup
      ? `${formatBytes(cleanup.summary.green_bytes)} (${cleanup.summary.green_count})`
      : "—";
    document.getElementById("kpiDuplicates").textContent = dup
      ? `${formatBytes(dup.stage_stats.reclaimable_bytes)} (${dup.stage_stats.reclaimable_files})`
      : "—";

    const fBody = document.getElementById("largestFoldersBody");
    clearNode(fBody);
    const folders = scan.largest_folders || [];
    document.getElementById("largestFoldersEmpty").classList.toggle("hidden", folders.length > 0);
    document.getElementById("largestFoldersWrap").classList.toggle("hidden", folders.length === 0);
    folders.slice(0, 15).forEach((item) => {
      const tr = document.createElement("tr");
      const tdPath = el("td", "path-cell mono", item.rel_path);
      tdPath.title = item.path;
      const tdCount = el("td", "num", item.file_count);
      const tdSize = el("td", "num", formatBytes(item.size_bytes));
      const tdStat = document.createElement("td");
      tdStat.appendChild(
        el("span", item.protected ? "badge red" : "badge neutral", item.protected ? t("statusLocked") : t("statusOk"))
      );
      tr.append(tdPath, tdCount, tdSize, tdStat);
      fBody.appendChild(tr);
    });

    const flBody = document.getElementById("largestFilesBody");
    clearNode(flBody);
    const files = scan.largest_files || [];
    document.getElementById("largestFilesEmpty").classList.toggle("hidden", files.length > 0);
    document.getElementById("largestFilesWrap").classList.toggle("hidden", files.length === 0);
    files.slice(0, 15).forEach((item) => {
      const tr = document.createElement("tr");
      const tdPath = el("td", "path-cell mono", item.rel_path);
      tdPath.title = item.path;
      const tdSize = el("td", "num", formatBytes(item.size_bytes));
      const tdStat = document.createElement("td");
      tdStat.appendChild(
        el("span", item.protected ? "badge red" : "badge neutral", item.protected ? t("statusLocked") : t("statusOk"))
      );
      tr.append(tdPath, tdSize, tdStat);
      flBody.appendChild(tr);
    });
  }

  function renderDuplicates() {
    const dup = state.dupData;
    const container = document.getElementById("dupGroupsList");
    const empty = document.getElementById("dupEmpty");
    const btn = document.getElementById("trashDupPreviewBtn");
    clearNode(container);

    if (!dup) {
      empty.classList.remove("hidden");
      container.classList.add("hidden");
      btn.disabled = true;
      return;
    }

    const st = dup.stage_stats;
    document.getElementById("dupFunnelSummary").textContent =
      `${st.total_files_scanned} scanned → ${st.size_candidates} size matches → ${st.partial_hash_candidates} 64KB matches → ${st.confirmed_groups} exact SHA-256 groups (${formatBytes(st.reclaimable_bytes)} reclaimable)`;

    const groups = dup.groups || [];
    empty.classList.toggle("hidden", groups.length > 0);
    container.classList.toggle("hidden", groups.length === 0);
    btn.disabled = st.reclaimable_files === 0;
    btn.title = st.reclaimable_files === 0 ? "No reclaimable duplicates found" : "Preview moving duplicate copies to OS Trash";

    groups.forEach((grp) => {
      const box = el("div", "dup-group");
      const head = el("div", "dup-group-head");
      const left = el("div", "", `${formatBytes(grp.size_bytes)} × ${grp.count} copies (${formatBytes(grp.reclaimable_bytes)} reclaimable)`);
      const hashBadge = el("span", "badge info mono expert-only", `sha256:${grp.sha256.slice(0, 16)}…`);
      head.append(left, hashBadge);

      const ul = el("ul", "dup-file-list");
      grp.files.forEach((f) => {
        const li = el("li", "dup-file-row");
        const pSpan = el("span", "mono path-cell", f.rel_path);
        pSpan.title = f.path;
        const badge = el(
          "span",
          f.role === "keep" ? "badge green" : "badge amber",
          f.role === "keep" ? t("roleKeep") : t("roleDup")
        );
        li.append(pSpan, badge);
        ul.appendChild(li);
      });
      box.append(head, ul);
      container.appendChild(box);
    });
  }

  function renderCleanup() {
    const cleanup = state.cleanupData;
    const empty = document.getElementById("cleanupEmpty");
    const wrap = document.getElementById("cleanupWrap");
    const tbody = document.getElementById("cleanupBody");
    clearNode(tbody);

    if (!cleanup) {
      empty.classList.remove("hidden");
      wrap.classList.add("hidden");
      document.getElementById("selectGreenBtn").disabled = true;
      document.getElementById("trashDryRunBtn").disabled = true;
      return;
    }

    const s = cleanup.summary;
    const allItems = cleanup.items || [];
    document.getElementById("filterAllBtn").textContent = `All (${allItems.length})`;
    document.getElementById("filterGreenBtn").textContent = `${t("tierGreen")} (${s.green_count})`;
    document.getElementById("filterAmberBtn").textContent = `${t("tierAmber")} (${s.amber_count})`;
    document.getElementById("filterRedBtn").textContent = `${t("tierRed")} (${s.red_count})`;
    document.getElementById("selectGreenBtn").disabled = s.green_count === 0;

    const filtered = allItems.filter((item) => state.cleanupFilter === "all" || item.tier === state.cleanupFilter);
    empty.classList.toggle("hidden", filtered.length > 0);
    wrap.classList.toggle("hidden", filtered.length === 0);

    filtered.forEach((item) => {
      const tr = document.createElement("tr");
      if (item.locked) tr.className = "row-locked";

      const tdCheck = document.createElement("td");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.disabled = Boolean(item.locked);
      cb.checked = !item.locked && state.selectedCleanupPaths.has(item.path);
      cb.title = item.locked ? item.reason : item.path;
      cb.addEventListener("change", () => {
        if (cb.checked) state.selectedCleanupPaths.add(item.path);
        else state.selectedCleanupPaths.delete(item.path);
        updateTrashButtonState();
      });
      tdCheck.appendChild(cb);

      const tdTier = document.createElement("td");
      const tierLabel = item.tier === "green" ? t("tierGreen") : item.tier === "amber" ? t("tierAmber") : t("tierRed");
      tdTier.appendChild(el("span", `badge ${item.tier}`, tierLabel));

      const tdPath = el("td", "path-cell mono", item.rel_path);
      tdPath.title = item.path;

      const tdSize = el("td", "num", formatBytes(item.size_bytes));
      const tdReason = document.createElement("td");
      tdReason.appendChild(el("div", "", item.reason));
      tdReason.appendChild(el("div", "muted-sm", item.action_hint));

      const tdSha = el("td", "mono expert-only", item.sha256 ? item.sha256.slice(0, 14) + "…" : "—");
      if (item.sha256) tdSha.title = item.sha256;

      tr.append(tdCheck, tdTier, tdPath, tdSize, tdReason, tdSha);
      tbody.appendChild(tr);
    });

    updateTrashButtonState();
  }

  function updateTrashButtonState() {
    const btn = document.getElementById("trashDryRunBtn");
    const count = state.selectedCleanupPaths.size;
    btn.disabled = count === 0;
    btn.title = count === 0 ? "Select at least one non-locked item" : `Preview trashing ${count} selected item(s)`;
  }

  async function openTrashPreview(paths) {
    if (!paths.length) return;
    hideBanner();
    try {
      const data = await apiRequest("/api/trash", {
        method: "POST",
        body: { paths, dry_run: true },
      });
      state.pendingTrashPaths = (data.results || []).map((r) => r.source);
      const tbody = document.getElementById("trashPreviewBody");
      clearNode(tbody);
      (data.results || []).forEach((r) => {
        const tr = document.createElement("tr");
        const tdPath = el("td", "mono path-cell", r.source);
        tdPath.title = r.source;
        const tdSize = el("td", "num", formatBytes(r.size_bytes));
        const tdSha = el("td", "mono expert-only", r.sha256 ? r.sha256.slice(0, 16) + "…" : "—");
        tr.append(tdPath, tdSize, tdSha);
        tbody.appendChild(tr);
      });
      document.getElementById("trashPreviewMeta").textContent =
        `${data.results.length} item(s) · ${formatBytes(data.total_bytes)}`;
      document.getElementById("trashPreviewCard").classList.remove("hidden");
      switchTab("cleanup");
      if (data.blocked && data.blocked.length) {
        showBanner("err", `Blocked ${data.blocked.length} protected item(s): ${data.blocked[0].error}`);
      }
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function confirmTrashExecution() {
    if (!state.pendingTrashPaths.length) return;
    const btn = document.getElementById("confirmTrashBtn");
    btn.disabled = true;
    try {
      const data = await apiRequest("/api/trash", {
        method: "POST",
        body: { paths: state.pendingTrashPaths, dry_run: false },
      });
      document.getElementById("trashPreviewCard").classList.add("hidden");
      state.pendingTrashPaths = [];
      state.selectedCleanupPaths = new Set();
      showBanner("ok", `Moved ${data.results.length} item(s) (${formatBytes(data.total_bytes)}) to OS Trash.`);
      // Re-scan automatically if a scan path is set
      if (state.scanData && state.scanData.root) {
        document.getElementById("scanPathInput").value = state.scanData.root;
        document.getElementById("scanForm").requestSubmit();
      }
    } catch (err) {
      showBanner("err", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function invalidatePlan() {
    state.currentPlan = null;
    document.getElementById("executeMoveBtn").disabled = true;
    document.getElementById("movePlanCard").classList.add("hidden");
  }

  async function runMovePlan(evt) {
    evt.preventDefault();
    hideBanner();
    const source = document.getElementById("moveSourceInput").value.trim();
    const dest = document.getElementById("moveDestInput").value.trim();
    const link_mode = state.mode === "expert" ? document.getElementById("linkModeSelect").value : "auto";
    if (!source || !dest) return;

    const btn = document.getElementById("planMoveBtn");
    btn.disabled = true;
    try {
      const data = await apiRequest("/api/migrate/plan", {
        method: "POST",
        body: { source, dest, link_mode },
      });
      state.currentPlan = data.plan;
      renderMovePlan(data.plan);
    } catch (err) {
      invalidatePlan();
      showBanner("err", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function renderMovePlan(plan) {
    const card = document.getElementById("movePlanCard");
    card.classList.remove("hidden");

    const badge = document.getElementById("planReadyBadge");
    badge.className = plan.ready ? "badge green" : "badge red";
    badge.textContent = plan.ready ? t("planReady") : t("planBlocked");

    const errBox = document.getElementById("planErrorsBox");
    if (plan.errors && plan.errors.length) {
      errBox.classList.remove("hidden");
      errBox.textContent = plan.errors.join(" | ");
    } else {
      errBox.classList.add("hidden");
    }

    const warnBox = document.getElementById("planWarningsBox");
    if (plan.warnings && plan.warnings.length) {
      warnBox.classList.remove("hidden");
      warnBox.textContent = plan.warnings.join(" | ");
    } else {
      warnBox.classList.add("hidden");
    }

    const kv = document.getElementById("planKvGrid");
    clearNode(kv);
    const kvEntries = [
      ["Source", plan.source_path],
      ["Destination", plan.dest_path],
      ["Files / Size", `${plan.file_count} file(s) · ${formatBytes(plan.total_bytes)}`],
      ["Dest Free Space", `${formatBytes(plan.dest_free_bytes)} (${plan.has_enough_space ? "OK" : "Insufficient"})`],
      ["Link Mode", plan.effective_link_mode],
      ["Manifest SHA-256", plan.manifest_sha256.slice(0, 20) + "…"],
    ];
    kvEntries.forEach(([label, val]) => {
      const box = el("div", "kv-box");
      box.append(el("div", "kv-label", label), el("div", "kv-val mono", val));
      kv.appendChild(box);
    });

    const tbody = document.getElementById("planFilesBody");
    clearNode(tbody);
    (plan.files || []).slice(0, 50).forEach((f) => {
      const tr = document.createElement("tr");
      tr.append(
        el("td", "mono path-cell", f.rel_path),
        el("td", "num", formatBytes(f.size_bytes)),
        el("td", "mono expert-only", f.source_sha256.slice(0, 18) + "…")
      );
      tbody.appendChild(tr);
    });

    const execBtn = document.getElementById("executeMoveBtn");
    execBtn.disabled = !plan.ready;
    execBtn.title = plan.ready ? "Execute SHA-256 verified migration" : "Resolve Dry-Run errors first";
  }

  async function executeMove() {
    if (!state.currentPlan || !state.currentPlan.ready) return;
    hideBanner();
    const btn = document.getElementById("executeMoveBtn");
    btn.disabled = true;
    try {
      const source = document.getElementById("moveSourceInput").value.trim();
      const dest = document.getElementById("moveDestInput").value.trim();
      const link_mode = state.mode === "expert" ? document.getElementById("linkModeSelect").value : "auto";
      const note = document.getElementById("moveNoteInput").value.trim();
      const data = await apiRequest("/api/migrate/execute", {
        method: "POST",
        body: { source, dest, link_mode, note },
      });
      const mig = data.migration;
      invalidatePlan();
      showBanner(
        "ok",
        `Verified migration completed (${mig.batch_id}): ${mig.verified_files} file(s), ${formatBytes(mig.total_bytes)}. Saved to Undo Ledger.`
      );
      await loadVolumes();
      await loadLedger();
      switchTab("ledger");
    } catch (err) {
      showBanner("err", err.message);
      btn.disabled = false;
    }
  }

  async function loadLedger() {
    try {
      const data = await apiRequest("/api/ledger");
      state.ledgerBatches = data.batches || [];
      renderLedger();
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  function renderLedger() {
    const empty = document.getElementById("ledgerEmpty");
    const wrap = document.getElementById("ledgerWrap");
    const tbody = document.getElementById("ledgerBody");
    clearNode(tbody);

    const batches = state.ledgerBatches;
    empty.classList.toggle("hidden", batches.length > 0);
    wrap.classList.toggle("hidden", batches.length === 0);

    batches.forEach((b) => {
      const tr = document.createElement("tr");
      const tdId = el("td", "mono", b.batch_id);
      const tdTime = el("td", "mono", b.created_at);
      const tdRoute = el("td", "path-cell mono", `${b.source_path} → ${b.dest_path}`);
      tdRoute.title = `${b.source_path} → ${b.dest_path}`;
      const tdFiles = el("td", "num", b.file_count);
      const tdSize = el("td", "num", formatBytes(b.total_bytes));

      const statusClass =
        b.status === "completed" ? "green" : b.status === "undone" ? "info" : b.status === "failed" ? "red" : "amber";
      const tdStatus = document.createElement("td");
      tdStatus.appendChild(el("span", `badge ${statusClass}`, b.status));

      const tdAct = document.createElement("td");
      const undoBtn = el("button", "btn sm", t("undoBtn"));
      undoBtn.type = "button";
      undoBtn.disabled = b.status !== "completed";
      undoBtn.title = b.status === "completed" ? "Restore original path with SHA-256 verification" : `Cannot undo (${b.status})`;
      undoBtn.addEventListener("click", () => {
        state.pendingUndoBatch = b;
        document.getElementById("undoConfirmBatchId").textContent = b.batch_id;
        document.getElementById("undoConfirmText").textContent =
          `Restore ${b.file_count} file(s) (${formatBytes(b.total_bytes)}) from '${b.dest_path}' back to '${b.source_path}'. Every file is SHA-256 verified against the ledger before replacing the link.`;
        document.getElementById("undoConfirmCard").classList.remove("hidden");
      });
      tdAct.appendChild(undoBtn);

      tr.append(tdId, tdTime, tdRoute, tdFiles, tdSize, tdStatus, tdAct);
      tbody.appendChild(tr);
    });
  }

  async function confirmUndoExecution() {
    if (!state.pendingUndoBatch) return;
    hideBanner();
    const btn = document.getElementById("confirmUndoBtn");
    btn.disabled = true;
    try {
      const data = await apiRequest("/api/migrate/undo", {
        method: "POST",
        body: { batch_id: state.pendingUndoBatch.batch_id },
      });
      document.getElementById("undoConfirmCard").classList.add("hidden");
      state.pendingUndoBatch = null;
      showBanner(
        "ok",
        `1-Click Undo verified & completed: restored '${data.undo.restored_path}' (${data.undo.files_verified} files).`
      );
      await loadLedger();
      await loadVolumes();
    } catch (err) {
      showBanner("err", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
    });

    document.getElementById("modeSimpleBtn").addEventListener("click", () => {
      state.mode = "simple";
      localStorage.setItem("dingslim.mode", "simple");
      applyMode();
    });
    document.getElementById("modeExpertBtn").addEventListener("click", () => {
      state.mode = "expert";
      localStorage.setItem("dingslim.mode", "expert");
      applyMode();
    });

    document.getElementById("langEnBtn").addEventListener("click", () => {
      state.lang = "en";
      localStorage.setItem("dingslim.lang", "en");
      applyI18n();
    });
    document.getElementById("langZhBtn").addEventListener("click", () => {
      state.lang = "zh";
      localStorage.setItem("dingslim.lang", "zh");
      applyI18n();
    });

    const checkUpdatesBtn = document.getElementById("checkUpdatesBtn");
    if (checkUpdatesBtn) {
      checkUpdatesBtn.addEventListener("click", runManualUpdateCheck);
    }
    const updateModalCloseBtn = document.getElementById("updateModalCloseBtn");
    if (updateModalCloseBtn) {
      updateModalCloseBtn.addEventListener("click", () => {
        const dlg = document.getElementById("updateModal");
        if (dlg && dlg.open) dlg.close();
      });
    }

    document.getElementById("refreshVolumesBtn").addEventListener("click", loadVolumes);
    document.getElementById("scanForm").addEventListener("submit", runScan);

    document.querySelectorAll(".filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.cleanupFilter = pill.getAttribute("data-tier") || "all";
        document.querySelectorAll(".filter-pill").forEach((p) => p.classList.toggle("active", p === pill));
        renderCleanup();
      });
    });

    document.getElementById("selectGreenBtn").addEventListener("click", () => {
      if (!state.cleanupData) return;
      state.selectedCleanupPaths = new Set(
        (state.cleanupData.items || [])
          .filter((i) => i.tier === "green" && !i.locked)
          .map((i) => i.path)
      );
      renderCleanup();
    });

    document.getElementById("trashDryRunBtn").addEventListener("click", () => {
      openTrashPreview(Array.from(state.selectedCleanupPaths));
    });

    document.getElementById("trashDupPreviewBtn").addEventListener("click", () => {
      if (!state.dupData) return;
      const dupPaths = [];
      (state.dupData.groups || []).forEach((g) => {
        g.files.forEach((f) => {
          if (f.role === "duplicate" && f.can_trash) dupPaths.push(f.path);
        });
      });
      openTrashPreview(dupPaths);
    });

    document.getElementById("cancelTrashBtn").addEventListener("click", () => {
      document.getElementById("trashPreviewCard").classList.add("hidden");
      state.pendingTrashPaths = [];
    });
    document.getElementById("confirmTrashBtn").addEventListener("click", confirmTrashExecution);

    document.getElementById("movePlanForm").addEventListener("submit", runMovePlan);
    document.getElementById("executeMoveBtn").addEventListener("click", executeMove);
    document.getElementById("moveSourceInput").addEventListener("input", invalidatePlan);
    document.getElementById("moveDestInput").addEventListener("input", invalidatePlan);
    document.getElementById("linkModeSelect").addEventListener("change", invalidatePlan);

    document.getElementById("refreshLedgerBtn").addEventListener("click", loadLedger);
    document.getElementById("editionPill").addEventListener("click", () => switchTab("license"));
    document.getElementById("refreshLicenseBtn").addEventListener("click", loadCapabilities);
    const licForm = document.getElementById("licenseForm");
    if (licForm) licForm.addEventListener("submit", activateLicense);
    document.getElementById("exportTeamAuditBtn").addEventListener("click", loadTeamAuditReport);
    document.getElementById("cancelUndoBtn").addEventListener("click", () => {
      document.getElementById("undoConfirmCard").classList.add("hidden");
      state.pendingUndoBatch = null;
    });
    document.getElementById("confirmUndoBtn").addEventListener("click", confirmUndoExecution);

    // v2 Policy, Multi-Client Sync, Cloud/AI Audit & MCP Snippet
    const refreshPolBtn = document.getElementById("refreshPolicyBtn");
    if (refreshPolBtn) refreshPolBtn.addEventListener("click", loadPolicyPanel);
    const polForm = document.getElementById("policyForm");
    if (polForm) polForm.addEventListener("submit", savePolicyFromForm);
    const polDiffBtn = document.getElementById("policyDiffBtn");
    if (polDiffBtn) polDiffBtn.addEventListener("click", previewPolicyDiff);
    const polSyncBtn = document.getElementById("policySyncBtn");
    if (polSyncBtn) polSyncBtn.addEventListener("click", applyPolicySync);
    const copyMcpBtn = document.getElementById("copyMcpSnippetBtn");
    if (copyMcpBtn) copyMcpBtn.addEventListener("click", copyMcpSnippet);
    const cloudAuditBtn = document.getElementById("runCloudAuditBtn");
    if (cloudAuditBtn) cloudAuditBtn.addEventListener("click", runCloudAudit);
    const aiAuditBtn = document.getElementById("runAiAuditBtn");
    if (aiAuditBtn) aiAuditBtn.addEventListener("click", runAiAudit);
    const purAuditBtn = document.getElementById("runPurgeableAuditBtn");
    if (purAuditBtn) purAuditBtn.addEventListener("click", runPurgeableAudit);
    const linksAuditBtn = document.getElementById("runLinksAuditBtn");
    if (linksAuditBtn) linksAuditBtn.addEventListener("click", runLinksAudit);
    const deltaAuditBtn = document.getElementById("runDeltaAuditBtn");
    if (deltaAuditBtn) deltaAuditBtn.addEventListener("click", runDeltaAudit);
  }

  async function loadPolicyPanel() {
    try {
      const data = await apiRequest("/api/policy");
      state.policyData = data.policy;
      renderPolicyPanel(data);
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  function renderPolicyPanel(data) {
    const pol = data.policy || {};
    const mods = pol.modules || {};
    const wm = pol.watermarks || {};
    const compiled = data.compiled || {};
    const syncStatus = data.sync_status || {};

    document.getElementById("modDiskPolicy").checked = mods.disk_policy ? mods.disk_policy.enabled !== false : true;
    document.getElementById("modWorkspaceHygiene").checked = mods.workspace_hygiene ? mods.workspace_hygiene.enabled !== false : true;
    document.getElementById("modMutationSafety").checked = mods.mutation_safety ? mods.mutation_safety.enabled !== false : true;
    document.getElementById("modSecurityBoundary").checked = mods.security_boundary ? mods.security_boundary.enabled !== false : true;
    const scopeEl = document.getElementById("modScopeAntiSlop");
    if (scopeEl) scopeEl.checked = Boolean(mods.scope_anti_slop && mods.scope_anti_slop.enabled === true);
    document.getElementById("policyLangSelect").value = (pol.profile && pol.profile.language) || "en";
    document.getElementById("wmWarnInput").value = wm.warn_pct || 80;
    document.getElementById("wmLimitInput").value = wm.limit_pct || 90;
    document.getElementById("wmStopInput").value = wm.stop_pct || 95;

    document.getElementById("policyMetricsBadge").textContent =
      `${compiled.lines || 0} lines · ${compiled.chars || 0} chars · ~${compiled.est_tokens || 0} tok`;
    document.getElementById("policyShaBadge").textContent = `sha:${compiled.sha8 || "—"}`;
    document.getElementById("mcpSnippetPre").textContent = JSON.stringify(data.mcp_snippet || {}, null, 2);

    const rootsInput = document.getElementById("policyProjectRootsInput");
    if (rootsInput) {
      rootsInput.value = ((pol.sync && pol.sync.project_roots) || []).join("\n");
    }

    const tbody = document.getElementById("policyTargetsBody");
    clearNode(tbody);
    const statusByKey = new Map();
    (syncStatus.targets || []).forEach((s) => {
      statusByKey.set(`${s.client}|${s.scope}|${s.configured_path}`, s);
    });
    const allTargets = data.all_targets || (pol.sync && pol.sync.targets) || [];
    if (!allTargets.length) {
      const tr = document.createElement("tr");
      const td = el("td", "muted-sm", "No sync targets configured.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      allTargets.forEach((tgt, idx) => {
        const tr = document.createElement("tr");
        const key = `${tgt.client}|${tgt.scope}|${tgt.path}`;
        const live = statusByKey.get(key);
        const tdCb = document.createElement("td");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = Boolean(tgt.enabled);
        cb.setAttribute("data-target-idx", String(idx));
        tdCb.appendChild(cb);

        const stLabel = live ? live.status : tgt.enabled ? "NO_PROJECT_ROOT" : "DISABLED";
        const stClass =
          stLabel === "IN_SYNC"
            ? "green"
            : stLabel === "OVER_BUDGET" || stLabel === "CORRUPTED_MARKER"
            ? "red"
            : stLabel === "DISABLED"
            ? "neutral"
            : "amber";
        const tdSt = document.createElement("td");
        tdSt.appendChild(el("span", `badge ${stClass}`, stLabel));
        if (live && live.bloat_warning) {
          const bloatBadge = el("span", "badge amber", `BLOAT ~${live.merged_est_tokens}t`);
          bloatBadge.title = live.bloat_message || "Rule file exceeds 1500-token thin-constitution target";
          tdSt.append(" ", bloatBadge);
        }
        const budgetText = live
          ? `${live.merged_chars}/${live.max_chars} (~${live.merged_est_tokens || 0}t)`
          : `0/${tgt.max_chars || 8000}`;
        tr.append(
          tdCb,
          el("td", "mono", tgt.client),
          el("td", "", tgt.scope),
          el("td", "mono path-cell", live ? live.resolved_path : tgt.path),
          el("td", "num mono", budgetText),
          tdSt
        );
        tbody.appendChild(tr);
      });
    }

    const batches = data.sync_batches || [];
    const emptyEl = document.getElementById("policyBatchesEmpty");
    const wrapEl = document.getElementById("policyBatchesWrap");
    const bBody = document.getElementById("policyBatchesBody");
    clearNode(bBody);
    if (!batches.length) {
      emptyEl.classList.remove("hidden");
      wrapEl.classList.add("hidden");
    } else {
      emptyEl.classList.add("hidden");
      wrapEl.classList.remove("hidden");
      batches.forEach((b) => {
        const tr = document.createElement("tr");
        const tdAct = document.createElement("td");
        const btn = el("button", "btn sm", t("rollbackBtn"));
        btn.type = "button";
        btn.disabled = b.status !== "applied";
        btn.addEventListener("click", () => rollbackPolicyBatch(b.batch_id));
        tdAct.appendChild(btn);
        const tdSt = document.createElement("td");
        tdSt.appendChild(el("span", `badge ${b.status === "applied" ? "green" : "neutral"}`, b.status));
        tr.append(
          el("td", "mono", b.batch_id),
          el("td", "mono", b.created_at),
          el("td", "", b.language),
          el("td", "num", String(b.file_count)),
          tdSt,
          tdAct
        );
        bBody.appendChild(tr);
      });
    }
  }

  async function savePolicyFromForm(ev) {
    ev.preventDefault();
    if (!state.policyData) return;
    hideBanner();
    const updated = JSON.parse(JSON.stringify(state.policyData));
    updated.profile.language = document.getElementById("policyLangSelect").value;
    updated.watermarks.warn_pct = Number(document.getElementById("wmWarnInput").value);
    updated.watermarks.limit_pct = Number(document.getElementById("wmLimitInput").value);
    updated.watermarks.stop_pct = Number(document.getElementById("wmStopInput").value);
    updated.modules.disk_policy.enabled = document.getElementById("modDiskPolicy").checked;
    updated.modules.workspace_hygiene.enabled = document.getElementById("modWorkspaceHygiene").checked;
    updated.modules.mutation_safety.enabled = document.getElementById("modMutationSafety").checked;
    updated.modules.security_boundary.enabled = document.getElementById("modSecurityBoundary").checked;
    const scopeEl = document.getElementById("modScopeAntiSlop");
    if (scopeEl) {
      if (!updated.modules.scope_anti_slop) {
        updated.modules.scope_anti_slop = { enabled: false, max_file_lines: 500, parking_lot_file: "PARKING_LOT.md" };
      }
      updated.modules.scope_anti_slop.enabled = scopeEl.checked;
    }

    const rootsInput = document.getElementById("policyProjectRootsInput");
    if (rootsInput && updated.sync) {
      updated.sync.project_roots = rootsInput.value
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
    }
    if (updated.sync && Array.isArray(updated.sync.targets)) {
      document.querySelectorAll('#policyTargetsBody input[type="checkbox"][data-target-idx]').forEach((cb) => {
        const idx = Number(cb.getAttribute("data-target-idx"));
        if (Number.isInteger(idx) && updated.sync.targets[idx]) {
          updated.sync.targets[idx].enabled = cb.checked;
        }
      });
    }

    try {
      await apiRequest("/api/policy", { method: "POST", body: { policy: updated } });
      showBanner("ok", "Saved ~/.dingslim/policy.json.");
      await loadPolicyPanel();
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function previewPolicyDiff() {
    hideBanner();
    try {
      const lang = document.getElementById("policyLangSelect").value;
      const data = await apiRequest("/api/policy/diff", { method: "POST", body: { language: lang } });
      const diffs = (data.targets || [])
        .filter((x) => x.diff)
        .map((x) => `# ${x.client} (${x.resolved_path})\n${x.diff}`)
        .join("\n");
      const pre = document.getElementById("policyDiffPre");
      pre.textContent = diffs || "All enabled client rule files are already in sync.";
      pre.classList.remove("hidden");
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function applyPolicySync() {
    hideBanner();
    try {
      const lang = document.getElementById("policyLangSelect").value;
      const data = await apiRequest("/api/policy/sync", { method: "POST", body: { dry_run: false, language: lang } });
      const s = data.sync || {};
      showBanner(
        s.blocked_count ? "warn" : "ok",
        `Policy sync complete: written=${s.written_count || 0}, skipped=${s.skipped_count || 0}, blocked=${s.blocked_count || 0}${s.batch_id ? ` (batch ${s.batch_id})` : ""}.`
      );
      await loadPolicyPanel();
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function rollbackPolicyBatch(batchId) {
    hideBanner();
    try {
      const data = await apiRequest("/api/policy/rollback", { method: "POST", body: { batch_id: batchId } });
      showBanner("ok", `Rolled back policy sync batch ${batchId} (${data.rollback.restored_count} file(s) restored).`);
      await loadPolicyPanel();
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function copyMcpSnippet() {
    const text = document.getElementById("mcpSnippetPre").textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      showBanner("ok", "Copied dingslim mcp JSON config to clipboard.");
    } catch (_err) {
      showBanner("info", "Select and copy the JSON snippet from the MCP panel.");
    }
  }

  function renderV2AuditFindings(findings, summaryMsg) {
    const emptyEl = document.getElementById("v2AuditEmpty");
    const wrapEl = document.getElementById("v2AuditWrap");
    const tbody = document.getElementById("v2AuditBody");
    clearNode(tbody);
    if (!findings || !findings.length) {
      emptyEl.textContent = summaryMsg || "No issues detected.";
      emptyEl.classList.remove("hidden");
      wrapEl.classList.add("hidden");
      return;
    }
    emptyEl.classList.add("hidden");
    wrapEl.classList.remove("hidden");
    findings.forEach((f) => {
      const tr = document.createElement("tr");
      const tdTier = document.createElement("td");
      tdTier.appendChild(el("span", `badge ${f.tier}`, String(f.tier || "").toUpperCase()));
      tr.append(
        tdTier,
        el("td", "mono", f.category || ""),
        el("td", "mono path-cell", f.path || ""),
        el("td", "num mono", `${f.size_mb || 0} MB`),
        el("td", "", f.reason || "")
      );
      tbody.appendChild(tr);
    });
  }

  async function runCloudAudit() {
    hideBanner();
    try {
      const data = await apiRequest("/api/audit/cloud", { method: "POST", body: {} });
      const a = data.audit || {};
      const msg = `Cloud audit complete: ${(a.summary && a.summary.cloud_misplacement_count) || 0} finding(s), ${a.skipped_cloud_placeholders || 0} dataless placeholder(s) skipped.`;
      renderV2AuditFindings(a.findings || [], msg);
      showBanner("info", msg);
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function runAiAudit() {
    hideBanner();
    try {
      const data = await apiRequest("/api/audit/ai", { method: "POST", body: {} });
      const a = data.audit || {};
      const msg = `AI bloat audit complete: ${(a.summary && a.summary.finding_count) || 0} item(s), ${(a.summary && a.summary.ai_bloat_mb) || 0} MB actual on-disk.`;
      renderV2AuditFindings(a.findings || [], msg);
      showBanner("info", msg);
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function runPurgeableAudit() {
    hideBanner();
    try {
      const data = await apiRequest("/api/audit/purgeable", { method: "POST", body: {} });
      const a = data.audit || {};
      const mapped = (a.items || []).map((it) => ({
        tier: it.tier || "amber",
        category: it.category || "purgeable",
        path: it.path || "",
        size_mb: it.size_mb || 0,
        reason: `${it.reason || ""} · Cmd: ${it.safe_command || ""}`,
      }));
      const msg = `Purgeable / ghost space audit: ${mapped.length} item(s), ${(a.summary && a.summary.total_mb) || 0} MB.`;
      renderV2AuditFindings(mapped, msg);
      showBanner("info", msg);
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function runLinksAudit() {
    hideBanner();
    try {
      const data = await apiRequest("/api/audit/links", { method: "POST", body: {} });
      const a = data.audit || {};
      const mapped = (a.links || []).map((lnk) => ({
        tier: lnk.tier || "amber",
        category: lnk.status || "link",
        path: `${lnk.path} -> ${lnk.target}`,
        size_mb: 0,
        reason: lnk.hint || "",
      }));
      const s = a.summary || {};
      const msg = `External link doctor: ${s.total_links || 0} checked (${s.healthy_count || 0} healthy, ${s.broken_count || 0} broken).`;
      renderV2AuditFindings(mapped, msg);
      showBanner(s.broken_count ? "warn" : "ok", msg);
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  async function runDeltaAudit() {
    hideBanner();
    try {
      const scanInput = document.getElementById("scanPathInput");
      const target = (scanInput && scanInput.value.trim()) || "";
      const data = await apiRequest("/api/audit/delta", { method: "POST", body: { path: target, record_current: true } });
      const d = data.delta || {};
      const mapped = (d.grown || []).map((g) => ({
        tier: g.delta_mb >= 100 ? "amber" : "green",
        category: `delta_${g.status}`,
        path: g.path,
        size_mb: g.delta_mb,
        reason: `Grew +${g.delta_mb} MB (now ${g.current_mb} MB).`,
      }));
      renderV2AuditFindings(mapped, d.message || "Disk delta updated.");
      showBanner("info", d.message || "Disk delta updated.");
    } catch (err) {
      showBanner("err", err.message);
    }
  }

  let updateCheckBusy = false;

  async function copyUpdateCommand(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.className = "sr-only-copy";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    const orig = btn.textContent;
    btn.textContent = t("updCopied");
    btn.disabled = true;
    setTimeout(() => {
      btn.textContent = orig;
      btn.disabled = false;
    }, 1800);
  }

  function renderUpdateModal(res, errMsg) {
    const dlg = document.getElementById("updateModal");
    const titleEl = document.getElementById("updateModalTitle");
    const bodyEl = document.getElementById("updateModalBody");
    const actionsEl = document.getElementById("updateModalActions");
    if (!dlg || !titleEl || !bodyEl || !actionsEl) return;

    bodyEl.replaceChildren();
    actionsEl.replaceChildren();

    const privacy = document.createElement("p");
    privacy.className = "update-privacy-note";
    privacy.textContent = t("updPrivacyNote");

    if (errMsg) {
      titleEl.textContent = t("updTitleError");
      const errBox = document.createElement("div");
      errBox.className = "update-error-box";
      const strong = document.createElement("strong");
      strong.textContent = t("updTitleError");
      const detail = document.createElement("p");
      detail.textContent = errMsg;
      errBox.append(strong, detail);
      bodyEl.append(errBox, privacy);

      const retryBtn = document.createElement("button");
      retryBtn.type = "button";
      retryBtn.className = "btn primary";
      retryBtn.textContent = t("updRetry");
      retryBtn.addEventListener("click", () => {
        dlg.close();
        setTimeout(runManualUpdateCheck, 0);
      });
      const closeBtn = document.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = "btn";
      closeBtn.textContent = t("updClose");
      closeBtn.addEventListener("click", () => dlg.close());
      actionsEl.append(retryBtn, closeBtn);
      dlg.showModal();
      return;
    }

    const isNew = Boolean(res.update_available);
    titleEl.textContent = isNew ? `${t("updTitleNew")} v${res.latest}` : t("updTitleLatest");

    const verRow = document.createElement("div");
    verRow.className = "update-version-row";
    const badge = document.createElement("span");
    badge.className = isNew ? "badge blue" : "badge green";
    badge.textContent = isNew ? `v${res.current} → v${res.latest}` : `v${res.current}`;
    verRow.appendChild(badge);
    if (res.published_at) {
      const pub = document.createElement("span");
      pub.className = "update-pub-date";
      pub.textContent = `${t("updPublished")}: ${String(res.published_at).slice(0, 10)}`;
      verRow.appendChild(pub);
    }
    bodyEl.appendChild(verRow);

    const notesLabel = document.createElement("div");
    notesLabel.className = "update-section-label";
    notesLabel.textContent = t("updNotesLabel");
    const notesPre = document.createElement("pre");
    notesPre.className = "update-notes-box";
    notesPre.textContent = (res.notes || "").trim() || t("updNoNotes");
    bodyEl.append(notesLabel, notesPre);

    const cmds = [res.pip_cmd, res.uvx_cmd].filter(Boolean);
    if (cmds.length) {
      const cmdLabel = document.createElement("div");
      cmdLabel.className = "update-section-label";
      cmdLabel.textContent = t("updCmdLabel");
      bodyEl.appendChild(cmdLabel);
      cmds.forEach((cmd) => {
        const row = document.createElement("div");
        row.className = "update-cmd-row";
        const code = document.createElement("code");
        code.textContent = cmd;
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn";
        copyBtn.textContent = t("updCopy");
        copyBtn.addEventListener("click", () => copyUpdateCommand(cmd, copyBtn));
        row.append(code, copyBtn);
        bodyEl.appendChild(row);
      });
    }
    bodyEl.appendChild(privacy);

    if (res.release_url) {
      const dlBtn = document.createElement("button");
      dlBtn.type = "button";
      dlBtn.className = isNew ? "btn primary" : "btn";
      dlBtn.textContent = t("updOpenRelease");
      dlBtn.addEventListener("click", () => {
        window.open(res.release_url, "_blank", "noopener,noreferrer");
        dlg.close();
      });
      actionsEl.appendChild(dlBtn);
    }
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn";
    closeBtn.textContent = t("updClose");
    closeBtn.addEventListener("click", () => dlg.close());
    actionsEl.appendChild(closeBtn);
    dlg.showModal();
  }

  async function runManualUpdateCheck() {
    if (updateCheckBusy) return;
    const btn = document.getElementById("checkUpdatesBtn");
    updateCheckBusy = true;
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("checkingUpdatesBtn");
    }
    try {
      const res = await apiRequest("/api/updates/check", { method: "POST", body: {} });
      renderUpdateModal(res, null);
    } catch (err) {
      renderUpdateModal(null, err.message || "Network error");
    } finally {
      updateCheckBusy = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = t("checkUpdatesBtn");
      }
    }
  }

  async function init() {
    const meta = document.querySelector('meta[name="dingslim-token"]');
    state.csrfToken = meta ? meta.getAttribute("content") || "" : "";
    applyMode();
    applyI18n();
    bindEvents();
    await loadHealth();
    await loadCapabilities();
    await loadVolumes();
    await loadLedger();
    await loadPolicyPanel();
    const params = new URLSearchParams(window.location.search);
    if (params.get("action") === "quick-scan") {
      const scanInput = document.getElementById("scanPathInput");
      if (scanInput && scanInput.value) {
        document.getElementById("scanForm").requestSubmit();
      }
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
