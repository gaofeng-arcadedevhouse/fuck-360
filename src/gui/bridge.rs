use crate::detector::inspect_binary;
use crate::detector::rules::RulesConfig;
use crate::logger::{compute_stats, read_recent_events};
use crate::paths::AppPaths;
use crate::purger::{run_purge, run_scan, PurgeOutcome};
use crate::service::{
    deploy_and_install_service, pause_guard_service, query_service_state, uninstall_service,
};
use crate::shield::autostart::{disable_autostart, enable_autostart, is_autostart_enabled};
use crate::shield::cert_block::block_cert_from_pe;
use crate::shield::{
    install_static_shields, is_elevated, query_shield_status, uninstall_static_shields,
};
use crate::state::ShieldState;
use crate::updater::{check_for_updates, download_and_apply_update, RelaunchMode, UpdateInfo};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../assets/logo.png");
pub const WINDOW_TITLE: &str = "fuck-360";

const INDEX_HTML: &str = include_str!("../../ui/index.html");
const STYLE_CSS: &str = include_str!("../../ui/style.css");
const APP_JS: &str = include_str!("../../ui/app.js");

/// 拼装零外链单页 HTML（内联 CSS、JS 与 Base64 Logo），离线秒开
pub fn build_embedded_html() -> String {
    let logo_uri = format!("data:image/png;base64,{}", encode_base64(LOGO_PNG_BYTES));
    INDEX_HTML
        .replace("/*__INLINE_CSS__*/", STYLE_CSS)
        .replace("/*__INLINE_LOGO__*/", &logo_uri)
        .replace("/*__INLINE_JS__*/", APP_JS)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[derive(Debug, Deserialize)]
pub struct IpcRequest {
    pub cmd: String,
    #[serde(default)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct UiParentDto {
    pub pid: u32,
    pub name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UiEventDto {
    pub time: String,
    pub layer: String,
    pub action: String,
    pub target_path: String,
    pub signer: Option<String>,
    pub reason: String,
    pub parent: Option<UiParentDto>,
}

#[derive(Debug, Serialize)]
pub struct UiSnapshotDto {
    pub version: String,
    pub is_admin: bool,
    pub service_state: String,
    pub autostart_enabled: bool,
    pub auto_update_enabled: bool,
    pub minimize_to_tray: bool,
    pub ifeo_active: usize,
    pub ifeo_managed: usize,
    pub certs_active: usize,
    pub locked_dirs: usize,
    pub rules_file: String,
    pub events: Vec<UiEventDto>,
    pub stats_total: usize,
    pub stats_by_layer: BTreeMap<String, usize>,
    pub stats_top_parents: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct UiScanDto {
    pub total: usize,
    pub self_protection: Vec<String>,
    pub processes: Vec<String>,
    pub services: Vec<String>,
    pub drivers: Vec<String>,
    pub directories: Vec<String>,
    pub tasks: Vec<String>,
    pub registry: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct UiInspectDto {
    pub path: String,
    pub is_target: bool,
    pub reasons: Vec<String>,
    pub signer: Option<String>,
    pub has_cert: bool,
}

#[derive(Debug, Serialize)]
pub struct UiUpdateDto {
    pub current_version: String,
    pub latest_tag: String,
    pub has_update: bool,
}

impl From<UpdateInfo> for UiUpdateDto {
    fn from(info: UpdateInfo) -> Self {
        Self {
            current_version: info.current_version,
            latest_tag: info.latest_tag,
            has_update: info.has_update,
        }
    }
}

pub fn collect_snapshot_dto(paths: &AppPaths, minimize_to_tray: bool) -> UiSnapshotDto {
    let state = ShieldState::load(&paths.state_file).unwrap_or_default();
    let sh = query_shield_status(&state);
    let raw_events = read_recent_events(paths, 150).unwrap_or_default();
    let stats = compute_stats(&raw_events);

    let events = raw_events
        .into_iter()
        .map(|ev| UiEventDto {
            time: ev.timestamp.format("%Y-%m-%d %H:%M:%S").to_string(),
            layer: format!("{:?}", ev.layer).to_ascii_uppercase(),
            action: ev.action,
            target_path: ev.target_path,
            signer: ev.signer,
            reason: ev.reason,
            parent: ev.parent.map(|p| UiParentDto {
                pid: p.pid,
                name: p.name,
            }),
        })
        .collect();

    UiSnapshotDto {
        version: env!("CARGO_PKG_VERSION").to_string(),
        is_admin: is_elevated(),
        service_state: query_service_state(),
        autostart_enabled: is_autostart_enabled(),
        auto_update_enabled: state.auto_update_enabled,
        minimize_to_tray,
        ifeo_active: sh.ifeo_active,
        ifeo_managed: sh.ifeo_managed,
        certs_active: sh.blocked_certs_active,
        locked_dirs: sh.locked_dirs_managed,
        rules_file: paths.rules_file.display().to_string(),
        events,
        stats_total: stats.total,
        stats_by_layer: stats.by_layer,
        stats_top_parents: stats.top_parents,
    }
}

pub fn do_install(paths: &AppPaths) -> anyhow::Result<String> {
    if !is_elevated() {
        anyhow::bail!("需要管理员权限，请先点击顶部「获取管理员权限」按钮。");
    }
    paths.ensure_data_dirs()?;
    RulesConfig::materialize_if_missing(&paths.rules_file)?;
    let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)?;
    let mut state = ShieldState::load(&paths.state_file)?;
    deploy_and_install_service(paths)?;
    let rep = install_static_shields(paths, &rules, &mut state)?;
    state.save(&paths.state_file)?;
    Ok(format!(
        "永久防护已就绪：守护服务运行中，入口拦截 {} 项，目录锁定 {} 处，已启用开机托盘自启。",
        rep.ifeo_applied, rep.dirs_locked
    ))
}

pub fn do_pause_service() -> anyhow::Result<String> {
    if !is_elevated() {
        anyhow::bail!("暂停后台守护服务需要管理员权限。");
    }
    pause_guard_service()?;
    Ok("后台守护服务已暂停（可随时点击「开启防护」恢复）。".to_string())
}

pub fn do_uninstall(paths: &AppPaths) -> anyhow::Result<String> {
    if !is_elevated() {
        anyhow::bail!("完整卸载并还原系统需要管理员权限。");
    }
    let mut state = ShieldState::load(&paths.state_file)?;
    let _ = uninstall_service();
    let (certs, ifeos, dirs) = uninstall_static_shields(&mut state)?;
    state.save(&paths.state_file)?;
    Ok(format!(
        "已完整卸载并还原：证书 {} 项、入口规则 {} 项、目录锁 {} 处，已清除开机自启。",
        certs, ifeos, dirs
    ))
}

pub fn do_scan(paths: &AppPaths) -> UiScanDto {
    let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)
        .unwrap_or_else(|_| RulesConfig::load_default().expect("builtin rules"));
    let state = ShieldState::load(&paths.state_file).unwrap_or_default();
    let rep = run_scan(&rules, &state);
    UiScanDto {
        total: rep.total_items(),
        self_protection: rep.active_self_protection_drivers,
        processes: rep
            .processes
            .into_iter()
            .map(|p| format!("PID {}  {}", p.pid, p.name))
            .collect(),
        services: rep.services,
        drivers: rep
            .driver_files
            .into_iter()
            .map(|d| d.display().to_string())
            .collect(),
        directories: rep
            .directories
            .into_iter()
            .map(|d| d.display().to_string())
            .collect(),
        tasks: rep.scheduled_tasks,
        registry: rep
            .registry_entries
            .into_iter()
            .map(|r| format!(r"{}\{}", r.hive, r.subkey))
            .collect(),
    }
}

pub fn do_purge(paths: &AppPaths, auto_reboot: bool) -> anyhow::Result<String> {
    if !is_elevated() {
        anyhow::bail!("执行深度清除需要管理员权限。");
    }
    let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)?;
    let mut state = ShieldState::load(&paths.state_file)?;
    match run_purge(paths, &rules, &mut state, true, false, auto_reboot)? {
        PurgeOutcome::AlreadyClean => Ok("系统非常干净，无需清理。".to_string()),
        PurgeOutcome::CompletedImmediately(s) => Ok(format!(
            "即时清除完成：服务 {}、进程 {}、驱动 {}、目录 {}、注册表 {}（受阻 {} 项）。",
            s.services_removed,
            s.processes_killed,
            s.drivers_removed,
            s.dirs_removed,
            s.registry_removed,
            s.failures.len()
        )),
        PurgeOutcome::ScheduledSafeBoot {
            active_self_protection,
            auto_reboot,
        } => Ok(if auto_reboot {
            format!(
                "已安排安全模式自动接力清除（自保驱动 {:?}），系统即将重启并在清理完成后自动返回正常桌面。",
                active_self_protection
            )
        } else {
            format!(
                "已配置安全模式接力清除（自保驱动 {:?}），请保存文件后手动重启电脑。",
                active_self_protection
            )
        }),
    }
}

pub fn do_inspect(paths: &AppPaths, target: &Path) -> UiInspectDto {
    let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)
        .unwrap_or_else(|_| RulesConfig::load_default().expect("builtin rules"));
    let res = inspect_binary(target, &rules);
    UiInspectDto {
        path: target.display().to_string(),
        is_target: res.is_target,
        reasons: res.reasons,
        signer: res.signature.as_ref().map(|s| s.searchable_identity()),
        has_cert: res.signature.is_some(),
    }
}

pub fn do_block_cert(paths: &AppPaths, target: &Path) -> anyhow::Result<String> {
    if !is_elevated() {
        anyhow::bail!("写入系统证书黑名单需要管理员权限。");
    }
    let mut state = ShieldState::load(&paths.state_file)?;
    match block_cert_from_pe(target, &mut state)? {
        Some(fp) => {
            state.save(&paths.state_file)?;
            Ok(format!("已封禁该证书（SHA-1: {fp}）。"))
        }
        None => anyhow::bail!("该文件未包含内嵌 Authenticode 签名证书。"),
    }
}

pub fn do_toggle_autostart(paths: &AppPaths, enable: bool) -> anyhow::Result<String> {
    if enable {
        let exe = if paths.install_exe.exists() {
            paths.install_exe.clone()
        } else {
            std::env::current_exe()?
        };
        enable_autostart(&exe)?;
        Ok("已开启开机自启：登录后自动静默驻留任务栏托盘。".to_string())
    } else {
        disable_autostart()?;
        Ok("已关闭托盘开机自启（后台拦截服务仍随系统自动运行）。".to_string())
    }
}

pub fn do_toggle_auto_update(paths: &AppPaths, enable: bool) -> anyhow::Result<String> {
    paths.ensure_data_dirs()?;
    let mut state = ShieldState::load(&paths.state_file).unwrap_or_default();
    state.auto_update_enabled = enable;
    state.save(&paths.state_file)?;
    if enable {
        Ok("已开启自动更新：发现新版本时将自动校验并静默升级。".to_string())
    } else {
        Ok("已关闭自动更新：后续仅提示新版本，不会自动下载安装。".to_string())
    }
}

pub fn do_check_update() -> anyhow::Result<UiUpdateDto> {
    check_for_updates().map(UiUpdateDto::from)
}

pub fn do_apply_update(paths: &AppPaths, tag: &str, mode: RelaunchMode) -> anyhow::Result<()> {
    download_and_apply_update(paths, tag, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encoder_matches_standard_vectors() {
        assert_eq!(encode_base64(b"fuck-360"), "ZnVjay0zNjA=");
        assert_eq!(encode_base64(b"a"), "YQ==");
        assert_eq!(encode_base64(b"ab"), "YWI=");
    }

    #[test]
    fn embedded_html_inlines_assets() {
        let html = build_embedded_html();
        assert!(!html.contains("/*__INLINE_CSS__*/"));
        assert!(!html.contains("/*__INLINE_JS__*/"));
        assert!(html.contains("data:image/png;base64,"));
    }
}
