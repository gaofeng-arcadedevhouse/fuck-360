use crate::detector::pe_meta::compute_file_sha256;
use crate::detector::rules::RulesConfig;
use crate::logger::{record_event, InterceptEvent, InterceptLayer};
use crate::paths::AppPaths;
use crate::service::{deploy_and_install_service, pause_guard_service};
use crate::shield::{install_static_shields, is_elevated};
use crate::state::ShieldState;
use anyhow::{anyhow, bail, Context, Result};
use chrono::Local;
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const GITHUB_REPO: &str = "gaofeng-arcadedevhouse/fuck-360";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// 更新完成后的重启形态（确保后台静默更新绝不突然弹窗打扰用户）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaunchMode {
    /// 前台可见窗口触发：重启服务并重新打开可见控制面板
    ShowGui,
    /// 隐藏在托盘中静默自动更新：重启服务并静默回到托盘
    TrayHidden,
    /// 后台 Windows Service 触发：仅重启守护服务，不拉起界面
    ServiceOnly,
}

impl RelaunchMode {
    fn as_arg(self) -> &'static str {
        match self {
            RelaunchMode::ShowGui => "gui",
            RelaunchMode::TrayHidden => "tray",
            RelaunchMode::ServiceOnly => "service",
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_tag: String,
    pub has_update: bool,
}

#[derive(Deserialize)]
struct GithubReleaseResp {
    tag_name: String,
}

/// 跨进程更新锁文件，防止 UI 与后台守护服务同时执行更新发生文件冲突
struct UpdateLockGuard {
    path: PathBuf,
}

impl UpdateLockGuard {
    fn acquire(paths: &AppPaths) -> Result<Self> {
        let _ = paths.ensure_data_dirs();
        let lock_path = paths.data_dir.join("update.lock");

        if let Ok(meta) = fs::metadata(&lock_path) {
            if let Ok(modified) = meta.modified() {
                if SystemTime::now()
                    .duration_since(modified)
                    .unwrap_or_default()
                    > Duration::from_secs(300)
                {
                    let _ = fs::remove_file(&lock_path);
                }
            }
        }

        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|_| anyhow!("另一进程正在执行更新，已跳过本次重复操作"))?;

        Ok(Self { path: lock_path })
    }
}

impl Drop for UpdateLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// 启动时静默清理上一次自更新重命名遗留的 .old* 与 .new* 文件
pub fn cleanup_old_binaries(paths: &AppPaths) {
    if let Ok(cur) = std::env::current_exe() {
        cleanup_stale_files_for(&cur);
    }
    cleanup_stale_files_for(&paths.install_exe);
}

fn cleanup_stale_files_for(exe: &Path) {
    let Some(parent) = exe.parent() else {
        return;
    };
    let Some(base_name) = exe.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix_old = format!("{base_name}.old").to_ascii_lowercase();
    let prefix_new = format!("{base_name}.new").to_ascii_lowercase();

    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(&prefix_old) || lower.starts_with(&prefix_new) {
            let _ = fs::remove_file(&path);
        }
    }
}

fn normalize_path_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if cfg!(windows) {
        stripped.replace('/', r"\").to_ascii_lowercase()
    } else {
        stripped.to_string()
    }
}

/// 判断两个路径是否指向同一文件（兼容 Windows 盘符大小写差异与 \\?\ 扩展前缀）
pub fn paths_refer_same_file(a: &Path, b: &Path) -> bool {
    normalize_path_key(a) == normalize_path_key(b)
}

fn suffixed_path(exe: &Path, suffix: &str) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn unique_backup_path(target_exe: &Path) -> PathBuf {
    let pid = std::process::id();
    let first = suffixed_path(target_exe, &format!(".old.{pid}"));
    if !first.exists() {
        return first;
    }
    for seq in 1..=99u32 {
        let candidate = suffixed_path(target_exe, &format!(".old.{pid}.{seq}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    suffixed_path(target_exe, &format!(".old.{pid}.bak"))
}

/// 解析类似 "v0.7.2" 或 "0.7.2" 的语义化版本号
pub fn parse_semver(ver: &str) -> Option<(u32, u32, u32)> {
    let clean = ver.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn build_agent() -> Result<ureq::Agent> {
    let tls = std::sync::Arc::new(
        native_tls::TlsConnector::new().context("初始化系统原生 TLS 后端失败")?,
    );
    Ok(ureq::AgentBuilder::new()
        .tls_connector(tls)
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .user_agent(&format!("fuck-360/{CURRENT_VERSION}"))
        .build())
}

/// 查询 GitHub 最新 Release（优先 REST API，遇匿名限流时自动回退重定向 URL 解析）
pub fn check_for_updates() -> Result<UpdateInfo> {
    let agent = build_agent()?;
    let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");

    let latest_tag = match agent.get(&api_url).call() {
        Ok(resp) => {
            let body: GithubReleaseResp =
                resp.into_json().context("解析 GitHub Release JSON 失败")?;
            body.tag_name
        }
        Err(_) => fetch_tag_via_redirect(&agent)?,
    };

    let latest_version = latest_tag.trim().trim_start_matches(['v', 'V']);
    let has_update = is_newer_version(CURRENT_VERSION, latest_version);

    Ok(UpdateInfo {
        current_version: CURRENT_VERSION.to_string(),
        latest_tag,
        has_update,
    })
}

fn fetch_tag_via_redirect(agent: &ureq::Agent) -> Result<String> {
    let url = format!("https://github.com/{GITHUB_REPO}/releases/latest");
    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| anyhow!("连接 GitHub 检查更新失败: {e}"))?;
    let final_url = resp.get_url();
    let tag = final_url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty() && *s != "latest" && *s != "releases")
        .ok_or_else(|| anyhow!("当前仓库暂无已发布的 Release"))?;
    Ok(tag.to_string())
}

/// 下载指定 Release tag 的新版二进制，强校验 SHA-256，执行同卷原子替换并直接拉起新版接力进程
pub fn download_and_apply_update(
    paths: &AppPaths,
    target_tag: &str,
    mode: RelaunchMode,
) -> Result<()> {
    if !is_elevated() {
        bail!("在线更新需要管理员权限，请先点击「获取管理员权限」按钮。");
    }

    let _lock = UpdateLockGuard::acquire(paths)?;
    let agent = build_agent()?;
    let base = format!("https://github.com/{GITHUB_REPO}/releases/download/{target_tag}");
    let exe_url = format!("{base}/fuck-360.exe");
    let sha_url = format!("{base}/fuck-360.exe.sha256");

    let tmp_dir = std::env::temp_dir().join(format!("fuck-360-upd-{}", std::process::id()));
    fs::create_dir_all(&tmp_dir)?;
    let tmp_exe = tmp_dir.join("fuck-360.exe.download");

    let result = (|| -> Result<()> {
        let sha_text = agent
            .get(&sha_url)
            .call()
            .map_err(|e| anyhow!("下载校验文件失败: {e}"))?
            .into_string()
            .context("读取 SHA-256 文本失败")?;
        let expected_sha = sha_text
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow!("SHA-256 校验文件格式无效"))?
            .to_ascii_lowercase();

        let resp = agent
            .get(&exe_url)
            .call()
            .map_err(|e| anyhow!("下载新版程序失败: {e}"))?;
        let mut reader = resp.into_reader();
        let mut out_file = fs::File::create(&tmp_exe)?;
        io::copy(&mut reader, &mut out_file)?;
        drop(out_file);

        let actual_sha = compute_file_sha256(&tmp_exe)?.to_ascii_lowercase();
        if actual_sha != expected_sha {
            bail!("新版文件 SHA-256 校验不匹配（预期 {expected_sha}，实际 {actual_sha}）");
        }

        if mode != RelaunchMode::ServiceOnly {
            let _ = pause_guard_service();
        }

        let current_exe = std::env::current_exe()?;
        let has_installed = paths.install_exe.exists();
        let target_exe = if has_installed {
            paths.install_exe.clone()
        } else {
            current_exe.clone()
        };

        replace_running_binary_atomic(&tmp_exe, &target_exe)?;
        if !paths_refer_same_file(&current_exe, &target_exe) && current_exe.exists() {
            let _ = replace_running_binary_atomic(&tmp_exe, &current_exe);
        }

        // 直接用原生 CreateProcess 拉起新版二进制执行 --finish-update，彻底摆脱 cmd /C 引号转义坑
        spawn_new_binary_handoff(&target_exe, std::process::id(), has_installed, mode)?;
        log_update_event(
            paths,
            "UPDATE_HANDOFF_LAUNCHED",
            target_tag,
            "handoff_spawned",
        );
        Ok(())
    })();

    if let Err(ref e) = result {
        log_update_event(paths, "UPDATE_FAILED", target_tag, &e.to_string());
    }
    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

/// 同卷原子替换正在运行的二进制：
/// 1. 先复制到目标同目录 .new.<pid>（确认写入完整且同卷）
/// 2. 旧文件重命名为唯一 .old.<pid>（Windows 允许重命名运行中的 exe，且不撞上次遗留备份）
/// 3. .new.<pid> 原子重命名为目标文件（若失败立刻从备份回滚，确保绝不丢失程序文件）
pub fn replace_running_binary_atomic(downloaded_file: &Path, target_exe: &Path) -> Result<()> {
    if let Some(parent) = target_exe.parent() {
        fs::create_dir_all(parent)?;
    }

    let staged = suffixed_path(target_exe, &format!(".new.{}", std::process::id()));
    let backup = unique_backup_path(target_exe);
    if staged.exists() {
        let _ = fs::remove_file(&staged);
    }

    fs::copy(downloaded_file, &staged)
        .with_context(|| format!("写入暂存更新文件失败: {}", staged.display()))?;

    let had_target = target_exe.exists();
    if had_target {
        if let Err(e) = fs::rename(target_exe, &backup) {
            let _ = fs::remove_file(&staged);
            return Err(anyhow!("重命名旧版本文件失败: {e}"));
        }
    }

    if let Err(e) = fs::rename(&staged, target_exe) {
        if had_target {
            let _ = fs::rename(&backup, target_exe);
        }
        let _ = fs::remove_file(&staged);
        return Err(anyhow!("切换新版文件失败（已安全回滚）: {e}"));
    }

    Ok(())
}

/// 直接由操作系统启动新版二进制接管收尾，完全不经过 cmd.exe 或脚本解析
fn spawn_new_binary_handoff(
    target_exe: &Path,
    old_pid: u32,
    reinstall_service: bool,
    mode: RelaunchMode,
) -> Result<()> {
    let mut cmd = std::process::Command::new(target_exe);
    cmd.args([
        "--finish-update",
        &old_pid.to_string(),
        if reinstall_service { "1" } else { "0" },
        mode.as_arg(),
    ]);
    cmd.spawn()
        .with_context(|| format!("拉起新版程序接力失败: {}", target_exe.display()))?;
    Ok(())
}

fn refresh_service_and_shields(paths: &AppPaths) {
    let _ = deploy_and_install_service(paths);
    let _ = RulesConfig::materialize_if_missing(&paths.rules_file);
    if let Ok(rules) = RulesConfig::load_from_path_or_default(&paths.rules_file) {
        if let Ok(mut state) = ShieldState::load(&paths.state_file) {
            let _ = install_static_shields(paths, &rules, &mut state);
            let _ = state.save(&paths.state_file);
        }
    }
    cleanup_old_binaries(paths);
}

/// 新版程序收尾入口：`fuck-360.exe --finish-update <old_pid> <reinstall:0|1> <mode:gui|tray|service>`
pub fn handle_finish_update(args: &[String]) -> Result<()> {
    let old_pid: u32 = args.first().and_then(|s| s.parse().ok()).unwrap_or(0);
    let reinstall = args.get(1).map(|s| s == "1").unwrap_or(true);
    let mode = args.get(2).map(String::as_str).unwrap_or("gui");

    // 1. 如果是后台服务触发的自更新，先通知旧服务停止，再等待旧进程彻底退出
    if mode == "service" {
        let _ = pause_guard_service();
    }
    if old_pid > 4 {
        wait_for_pid_exit(old_pid, 15_000);
    }
    // 略作缓冲，确保 Windows 单实例 Mutex 与旧托盘图标彻底注销
    std::thread::sleep(Duration::from_millis(250));

    let paths = AppPaths::default_paths();
    let _ = paths.ensure_data_dirs();
    cleanup_old_binaries(&paths);

    // 2. 前台/托盘模式异步刷新服务与防线，立即秒开新版窗口避免黑屏等待感；服务模式则同步收尾
    if mode == "gui" || mode == "tray" {
        if reinstall && is_elevated() {
            let bg_paths = paths.clone();
            std::thread::spawn(move || refresh_service_and_shields(&bg_paths));
        }
        log_update_event(
            &paths,
            "UPDATE_COMPLETED",
            &format!("v{CURRENT_VERSION}"),
            &format!("finish_update mode={mode}"),
        );
        if let Err(e) = crate::gui::run_gui(mode == "tray") {
            log_update_event(
                &paths,
                "UPDATE_FAILED",
                &format!("v{CURRENT_VERSION}"),
                &format!("relaunch_gui_failed: {e}"),
            );
            return Err(e);
        }
        return Ok(());
    }

    if reinstall && is_elevated() {
        refresh_service_and_shields(&paths);
    }
    log_update_event(
        &paths,
        "UPDATE_COMPLETED",
        &format!("v{CURRENT_VERSION}"),
        &format!("finish_update mode={mode}"),
    );
    Ok(())
}

#[cfg(windows)]
fn wait_for_pid_exit(pid: u32, timeout_ms: u32) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    if let Ok(handle) = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
        unsafe {
            let _ = WaitForSingleObject(handle, timeout_ms);
            let _ = CloseHandle(handle);
        }
    }
}

#[cfg(not(windows))]
fn wait_for_pid_exit(_pid: u32, _timeout_ms: u32) {}

fn log_update_event(paths: &AppPaths, action: &str, target: &str, reason: &str) {
    let _ = record_event(
        paths,
        &InterceptEvent {
            timestamp: Local::now(),
            layer: InterceptLayer::System,
            action: action.to_string(),
            target_path: target.to_string(),
            target_pid: Some(std::process::id()),
            sha256: None,
            signer: None,
            cert_sha1: None,
            pe_product: None,
            reason: reason.to_string(),
            parent: None,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn semver_parsing_and_comparison_work() {
        assert_eq!(parse_semver("v0.4.0"), Some((0, 4, 0)));
        assert_eq!(parse_semver("0.10.2-beta"), Some((0, 10, 2)));
        assert!(is_newer_version("0.4.0", "0.5.0"));
        assert!(is_newer_version("0.9.0", "v0.10.0"));
        assert!(!is_newer_version("0.5.0", "0.5.0"));
        assert!(!is_newer_version("0.5.0", "0.4.9"));
    }

    #[test]
    fn update_lock_prevents_concurrent_updates() {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_roots(dir.path().join("bin"), dir.path().join("data"));
        let g1 = UpdateLockGuard::acquire(&paths).unwrap();
        assert!(UpdateLockGuard::acquire(&paths).is_err());
        drop(g1);
        assert!(UpdateLockGuard::acquire(&paths).is_ok());
    }

    #[test]
    fn atomic_replace_swaps_binary_and_cleans_stale_backups() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("fuck-360.exe");
        let downloaded = dir.path().join("new.bin");
        let existing_old = dir.path().join("fuck-360.exe.old");
        fs::write(&existing_old, b"previous-locked-old").unwrap();
        fs::write(&target, b"old-version").unwrap();
        fs::write(&downloaded, b"new-version-v0.7.2").unwrap();

        replace_running_binary_atomic(&downloaded, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-version-v0.7.2");
        assert!(existing_old.exists());

        cleanup_stale_files_for(&target);
        assert!(target.exists());
        assert!(!existing_old.exists());
        let leftover: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".old"))
            .collect();
        assert!(leftover.is_empty());
    }

    #[test]
    fn same_file_comparison_strips_verbatim_prefix() {
        let a = Path::new(r"\\?\C:\Program Files\fuck-360\fuck-360.exe");
        let b = Path::new(r"C:\Program Files\fuck-360\fuck-360.exe");
        assert!(paths_refer_same_file(a, b));
    }
}
