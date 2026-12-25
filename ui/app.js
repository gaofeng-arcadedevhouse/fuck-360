(function () {
  const $ = (id) => document.getElementById(id);
  let state = null;
  let scanReport = null;
  let updateInfo = null;
  let lastInspect = null;
  let logFilter = "blocked";
  let modalAction = null;
  let toastTimer = null;

  function ipc(cmd, payload) {
    if (window.ipc && typeof window.ipc.postMessage === "function") {
      window.ipc.postMessage(JSON.stringify({ cmd, payload: payload || null }));
    }
  }

  function showToast(msg, isError) {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast" + (isError ? " err" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3800);
  }

  function switchPage(page) {
    document.querySelectorAll(".nav-item[data-page]").forEach((b) => {
      b.classList.toggle("active", b.dataset.page === page);
    });
    document.querySelectorAll(".page").forEach((p) => {
      p.classList.toggle("active", p.id === "page-" + page);
    });
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function renderSnapshot(s) {
    state = s;
    const running = (s.service_state || "").toLowerCase() === "running";

    $("tb-ver").textContent = "v" + s.version;
    $("settings-cur-ver").textContent = "v" + s.version;
    $("settings-paths").textContent = s.rules_file;
    $("chk-autostart").checked = !!s.autostart_enabled;
    $("chk-auto-update").checked = s.auto_update_enabled !== false;
    $("chk-min-tray").checked = !!s.minimize_to_tray;
    $("admin-banner").classList.toggle("hidden", !!s.is_admin);

    // 侧边栏状态点与真实拦截次数角标（不把服务上线等系统日志计入拦截次数）
    $("nav-guard-dot").classList.toggle("off", !running);
    const blockedCount = (s.events || []).filter((e) => e.layer !== "SYSTEM").length;
    const logPill = $("nav-log-count");
    logPill.textContent = blockedCount;
    logPill.classList.toggle("hidden", blockedCount === 0);
    $("tool-logs-label").textContent = blockedCount > 0 ? `拦截记录 (${blockedCount})` : "拦截记录";

    // 概览主状态
    $("status-capsule").classList.toggle("off", !running);
    $("status-capsule-text").textContent = running ? "运行中" : "已暂停";
    $("info-strip").classList.toggle("paused", !running);
    $("strip-status-label").textContent = running ? "四层防护已开启" : "后台防护已暂停";
    $("strip-detail").textContent =
      `入口规则 ${s.ifeo_active}/${s.ifeo_managed} · 封禁证书 ${s.certs_active} 张 · 目录保护 ${s.locked_dirs} 处`;

    $("btn-toggle-service").textContent = running ? "暂停服务" : "开启防护";
    $("btn-toggle-service").className = running ? "btn-white btn-sm" : "btn-primary btn-sm";

    $("stage-visual").classList.toggle("paused", !running);
    $("stage-caption").textContent = running
      ? "后台服务静默守护中 · 关闭窗口自动收至任务栏托盘"
      : "当前未拦截安装请求 · 点击下方按钮立即恢复永久防护";
    $("btn-stage-primary").textContent = running ? "重新校验防线" : "立即开启永久防护";

    const mSvc = $("m-service");
    mSvc.textContent = running ? "运行中" : "已停止";
    mSvc.className = "m-val" + (running ? " ok" : "");
    $("m-ifeo").textContent = `${s.ifeo_active} / ${s.ifeo_managed}`;
    $("m-certs").textContent = `${s.certs_active} 张`;
    $("m-dirs").textContent = `${s.locked_dirs} 处`;

    renderLogs();
  }

  function renderLogs() {
    const box = $("logs-container");
    if (!state) return;

    if (logFilter === "stats") {
      const byLayer = Object.entries(state.stats_by_layer || {})
        .map(([k, v]) => `<div class="log-meta">• ${esc(k)}：${v} 次</div>`)
        .join("") || `<div class="log-meta">暂无层级统计</div>`;
      const parents = Object.entries(state.stats_top_parents || {})
        .map(([k, v]) => `<div class="log-meta">• ${esc(k)} — ${v} 次</div>`)
        .join("") || `<div class="log-meta">暂无拦截父进程记录</div>`;
      box.innerHTML = `
        <div class="log-row">
          <div class="log-action">累计记录事件：${state.stats_total || 0} 条</div>
          <div class="log-meta" style="margin-top:8px;font-weight:600;color:#1D2129">按拦截层分布</div>${byLayer}
          <div class="log-meta" style="margin-top:10px;font-weight:600;color:#1D2129">来源父进程排行</div>${parents}
        </div>`;
      return;
    }

    const list = (state.events || [])
      .slice()
      .reverse()
      .filter((e) => (logFilter === "system" ? e.layer === "SYSTEM" : e.layer !== "SYSTEM"));

    if (!list.length) {
      const tip =
        logFilter === "system"
          ? "暂无系统运行日志。"
          : "暂未捕获到 360 拦截记录，系统目前很清净。";
      box.innerHTML = `<div class="empty-box">${tip}</div>`;
      return;
    }

    const actionLabels = {
      SERVICE_STARTED: "后台守护服务已上线",
      AUTO_UPDATE_TRIGGERED: "已触发后台自动更新",
      UPDATE_HANDOFF_LAUNCHED: "已拉起新版接力升级",
      UPDATE_COMPLETED: "应用自更新已完成",
      UPDATE_FAILED: "应用更新失败",
      BLOCKED: "已阻断启动",
    };
    const reasonLabels = {
      guard_service_online: "常驻保护正常运行中（非拦截事件）",
      service_auto_update: "后台定时巡检检测到新版本并已自动升级",
      handoff_spawned: "新版程序已接管重启与防线刷新流程",
      "finish_update mode=gui": "已完成新版切换并重新打开控制面板",
      "finish_update mode=tray": "已完成新版静默切换并驻留系统托盘",
      "finish_update mode=service": "后台守护服务已完成新版静默升级",
    };

    box.innerHTML = list
      .map((e) => {
        const cls =
          e.layer === "ETW" ? "tag-etw" : e.layer === "IFEO" ? "tag-ifeo" : e.layer === "SYSTEM" ? "tag-sys" : "tag-ok";
        const tagText = { ETW: "实时拦截", IFEO: "入口拦截", CERT: "证书封禁", PURGE: "深度清理", SYSTEM: "服务运行" }[e.layer] || e.layer;
        const actionText = actionLabels[e.action] || e.action;
        const reasonText = reasonLabels[e.reason] || e.reason;
        const meta = [e.layer === "SYSTEM" ? `说明：${reasonText}` : `依据：${reasonText}`];
        if (e.signer) meta.push(`签名：${e.signer}`);
        if (e.parent) meta.push(`父进程：${e.parent.name || "未知"} (PID ${e.parent.pid})`);
        return `
          <div class="log-row">
            <div class="log-top">
              <span class="tag ${cls}">${tagText}</span>
              <span class="log-time">${esc(e.time)}</span>
              <span class="log-action">${esc(actionText)}</span>
            </div>
            ${e.layer === "SYSTEM" ? "" : `<div class="log-path">${esc(e.target_path)}</div>`}
            <div class="log-meta">${esc(meta.join("  ·  "))}</div>
          </div>`;
      })
      .join("");
  }

  function renderScan(rep) {
    scanReport = rep;
    const pill = $("nav-scan-count");
    pill.textContent = rep.total;
    pill.classList.toggle("hidden", rep.total === 0);

    const box = $("scan-container");
    if (rep.total === 0) {
      box.innerHTML = `<div class="log-row"><span class="tag tag-ok">干净</span> 系统未检测到已安装的 360 进程、服务或残留目录。</div>`;
      return;
    }
    let html = "";
    if (rep.self_protection && rep.self_protection.length) {
      html += `<div class="admin-banner" style="margin-bottom:8px">检测到存活内核自保驱动：${esc(rep.self_protection.join(", "))}。执行彻底清除将自动保护 BitLocker 并重启走安全模式一次性拔除。</div>`;
    }
    html += `<div class="log-row"><div class="log-action">共发现 ${rep.total} 项相关痕迹</div>`;
    const rows = [
      ...rep.processes.map((x) => `进程  ${x}`),
      ...rep.services.map((x) => `服务  ${x}`),
      ...rep.drivers.map((x) => `驱动  ${x}`),
      ...rep.directories.map((x) => `目录  ${x}`),
      ...rep.tasks.map((x) => `任务  ${x}`),
      ...rep.registry.map((x) => `注册表  ${x}`),
    ];
    html += rows.map((r) => `<div class="log-meta">${esc(r)}</div>`).join("") + `</div>`;
    box.innerHTML = html;
  }

  function renderInspect(res) {
    lastInspect = res;
    $("inspect-path").value = res.path || "";
    $("btn-block-cert").classList.toggle("hidden", !res.has_cert);
    const cls = res.is_target ? "tag-etw" : "tag-ok";
    const label = res.is_target ? "命中 360 规则（将被拦截）" : "未命中规则（安全放行）";
    $("inspect-result-box").innerHTML = `
      <div class="log-row">
        <div class="log-top"><span class="tag ${cls}">${label}</span></div>
        <div class="log-path">${esc(res.path)}</div>
        ${res.signer ? `<div class="log-meta">签名主体：${esc(res.signer)}</div>` : ""}
        ${res.reasons.length ? `<div class="log-meta">依据：${esc(res.reasons.join(" / "))}</div>` : ""}
      </div>`;
  }

  function renderUpdateInfo(info, silent) {
    updateInfo = info;
    const hasNew = !!info.has_update;
    $("update-dot").classList.toggle("hidden", !hasNew);
    $("update-banner").classList.toggle("hidden", !hasNew);
    $("btn-settings-upgrade").classList.toggle("hidden", !hasNew);

    if (hasNew) {
      $("update-banner-text").textContent = `发现新版本 ${info.latest_tag}（当前 v${info.current_version}），支持 SHA-256 校验一键热升级`;
      $("tool-update-label").textContent = `更新 ${info.latest_tag}`;
      $("settings-update-desc").textContent = `发现新版本 ${info.latest_tag}，点击右侧按钮自动下载校验并重启升级`;
      if (!silent) showToast(`发现新版本 ${info.latest_tag}`);
    } else {
      $("tool-update-label").textContent = "已是最新";
      $("settings-update-desc").textContent = `当前已是最新正式版（最新 ${info.latest_tag}）`;
      if (!silent) showToast(`当前已是最新版本（v${info.current_version}）`);
    }
  }

  function openModal(title, body, withRebootOpt, onConfirm) {
    $("modal-title").textContent = title;
    $("modal-body").textContent = body;
    $("modal-reboot-wrap").classList.toggle("hidden", !withRebootOpt);
    modalAction = onConfirm;
    $("modal-mask").classList.remove("hidden");
  }

  // 供 Rust 推送事件回调
  window.__APP_BRIDGE__ = {
    onSnapshot: renderSnapshot,
    onToast: (ok, msg) => showToast(msg, !ok),
    onScan: (rep) => { renderScan(rep); switchPage("cleaner"); },
    onInspect: (res) => { renderInspect(res); switchPage("inspect"); },
    onUpdate: (info, silent) => renderUpdateInfo(info, silent),
    onPage: switchPage,
  };

  // 顶栏拖动与窗口控制
  $("titlebar").addEventListener("mousedown", (e) => {
    if (e.button === 0 && !e.target.closest("button") && !e.target.closest(".dropdown")) {
      ipc("drag_window");
    }
  });
  $("btn-win-min").onclick = () => ipc("minimize");
  $("btn-win-close").onclick = () => ipc("close_window");
  $("btn-tb-logs").onclick = () => ipc("open_logs_dir");
  $("btn-tb-update").onclick = () => {
    if (updateInfo && updateInfo.has_update) {
      ipc("apply_update", { tag: updateInfo.latest_tag });
    } else {
      showToast("正在连接 GitHub 检查最新版本...");
      ipc("check_update", { silent: false });
    }
  };

  // 下拉菜单
  $("btn-tb-menu").onclick = (e) => {
    e.stopPropagation();
    $("top-dropdown").classList.toggle("hidden");
  };
  document.addEventListener("click", () => $("top-dropdown").classList.add("hidden"));
  $("top-dropdown").addEventListener("click", (e) => {
    const act = e.target.dataset.menu;
    if (act === "start") ipc("install");
    else if (act === "pause") ipc("pause_service");
    else if (act === "update") { showToast("正在检查最新版本..."); ipc("check_update", { silent: false }); }
    else if (act === "hide") ipc("hide_window");
    else if (act === "stop-exit") ipc("stop_and_exit");
  });

  // 侧边栏与工具栏导航
  document.querySelectorAll(".nav-item[data-page]").forEach((b) => {
    b.onclick = () => switchPage(b.dataset.page);
  });
  document.querySelectorAll(".tool-cell[data-goto]").forEach((b) => {
    b.onclick = () => {
      switchPage(b.dataset.goto);
      if (b.dataset.goto === "cleaner" && !scanReport) ipc("scan");
    };
  });

  // 概览操作
  $("btn-elevate").onclick = () => ipc("elevate");
  $("btn-refresh-overview").onclick = () => ipc("refresh");
  $("btn-toggle-service").onclick = () => {
    const running = state && (state.service_state || "").toLowerCase() === "running";
    ipc(running ? "pause_service" : "install");
  };
  $("btn-stage-primary").onclick = () => ipc("install");
  $("btn-stop-exit").onclick = () => ipc("stop_and_exit");
  $("btn-sidebar-power").onclick = () => ipc("stop_and_exit");
  $("btn-tool-update").onclick = () => {
    if (updateInfo && updateInfo.has_update) {
      ipc("apply_update", { tag: updateInfo.latest_tag });
    } else {
      showToast("正在检查最新版本...");
      ipc("check_update", { silent: false });
    }
  };
  $("btn-banner-upgrade").onclick = () => updateInfo && ipc("apply_update", { tag: updateInfo.latest_tag });

  // 日志页
  $("log-filter-group").addEventListener("click", (e) => {
    const f = e.target.dataset.filter;
    if (!f) return;
    logFilter = f;
    document.querySelectorAll("#log-filter-group .seg").forEach((s) => s.classList.toggle("active", s.dataset.filter === f));
    renderLogs();
  });
  $("btn-logs-refresh").onclick = () => ipc("refresh");
  $("btn-logs-open").onclick = () => ipc("open_logs_dir");

  // 清理页
  $("btn-run-scan").onclick = () => { showToast("正在全盘扫描 360 残留..."); ipc("scan"); };
  $("btn-open-purge-modal").onclick = () =>
    openModal(
      "确认执行彻底清除",
      "将清除扫描到的 360 进程、服务、驱动与残留目录，并在完成后自动开启永久防线。",
      true,
      () => ipc("purge", { auto_reboot: $("modal-auto-reboot").checked })
    );

  // 文件检测页
  $("btn-run-inspect").onclick = () => {
    const p = $("inspect-path").value.trim().replace(/^"|"$/g, "");
    if (p) ipc("inspect", { path: p });
  };
  $("btn-block-cert").onclick = () => lastInspect && ipc("block_cert", { path: lastInspect.path });

  // 设置页
  $("btn-settings-check-update").onclick = () => { showToast("正在连接 GitHub 检查最新版本..."); ipc("check_update", { silent: false }); };
  $("btn-settings-upgrade").onclick = () => updateInfo && ipc("apply_update", { tag: updateInfo.latest_tag });
  $("chk-autostart").onchange = (e) => ipc("toggle_autostart", { enable: e.target.checked });
  $("chk-auto-update").onchange = (e) => ipc("toggle_auto_update", { enable: e.target.checked });
  $("chk-min-tray").onchange = (e) => ipc("toggle_min_tray", { enable: e.target.checked });
  $("btn-open-data").onclick = () => ipc("open_data_dir");
  $("btn-open-logs").onclick = () => ipc("open_logs_dir");
  $("btn-open-uninstall-modal").onclick = () =>
    openModal(
      "确认卸载并还原系统",
      "将停止并移除后台守护服务、开机自启项，以及本工具添加的全部证书黑名单、入口拦截与目录锁。",
      false,
      () => ipc("uninstall")
    );

  // 弹窗确认
  $("btn-modal-cancel").onclick = () => $("modal-mask").classList.add("hidden");
  $("btn-modal-confirm").onclick = () => {
    $("modal-mask").classList.add("hidden");
    if (modalAction) modalAction();
  };

  ipc("ready");
})();
