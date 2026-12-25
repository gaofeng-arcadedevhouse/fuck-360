use crate::detector::pe_meta::compute_file_sha256;
use crate::paths::AppPaths;
use crate::service::pause_guard_service;
use crate::shield::is_elevated;
use anyhow::{anyhow, bail, Context, Result};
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

        // 超过 5 分钟视为异常崩溃遗留死锁，自动回收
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

/// 启动时静默清理上一次自更新重命名遗留的 .exe.old 文件
pub fn cleanup_old_binaries(paths: &AppPaths) {
    if let Ok(cur) = std::env::current_exe() {
        let old = old_backup_path(&cur);
        if old.exists() {
            let _ = fs::remove_file(old);
        }
    }
    let installed_old = old_backup_path(&paths.install_exe);
    if installed_old.exists() {
        let _ = fs::remove_file(installed_old);
    }
}

fn old_backup_path(exe: &Path) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(".old");
    PathBuf::from(s)
}

/// 解析类似 "v0.7.0" 或 "0.7.0" 的语义化版本号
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

/// 下载指定 Release tag 的新版二进制，强校验 SHA-256，执行 Windows 热替换并按指定模式重启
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
    let tmp_exe = tmp_dir.join("fuck-360.exe.new");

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

        // 仅非服务自身调用时先停止服务（若由服务自身触发，则交由接力脚本重启服务）
        if mode != RelaunchMode::ServiceOnly {
            let _ = pause_guard_service();
        }

        let current_exe = std::env::current_exe()?;
        let target_exe = if paths.install_exe.exists() {
            paths.install_exe.clone()
        } else {
            current_exe.clone()
        };

        replace_running_binary(&tmp_exe, &target_exe)?;
        if current_exe != target_exe && current_exe.exists() {
            let _ = replace_running_binary(&tmp_exe, &current_exe);
        }

        spawn_relaunch_helper(&target_exe, paths.install_exe.exists(), mode)?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

/// Windows 允许对正在运行的 .exe 重命名为 .old，随后写入新文件
fn replace_running_binary(new_file: &Path, target_exe: &Path) -> Result<()> {
    if let Some(parent) = target_exe.parent() {
        fs::create_dir_all(parent)?;
    }
    let backup = old_backup_path(target_exe);
    if backup.exists() {
        let _ = fs::remove_file(&backup);
    }
    if target_exe.exists() {
        fs::rename(target_exe, &backup)
            .with_context(|| format!("重命名旧版本失败: {}", target_exe.display()))?;
    }
    if let Err(e) = fs::copy(new_file, target_exe) {
        let _ = fs::rename(&backup, target_exe);
        return Err(anyhow!("写入新版本二进制失败: {e}"));
    }
    Ok(())
}

#[cfg(windows)]
fn spawn_relaunch_helper(
    target_exe: &Path,
    reinstall_service: bool,
    mode: RelaunchMode,
) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = target_exe.display();
    let script = match mode {
        RelaunchMode::ShowGui => {
            if reinstall_service {
                format!(
                    "ping 127.0.0.1 -n 2 > nul & \"{exe}\" install & start \"\" \"{exe}\" --gui-no-elevate"
                )
            } else {
                format!("ping 127.0.0.1 -n 2 > nul & start \"\" \"{exe}\" --gui-no-elevate")
            }
        }
        RelaunchMode::TrayHidden => {
            if reinstall_service {
                format!(
                    "ping 127.0.0.1 -n 2 > nul & \"{exe}\" install & start \"\" \"{exe}\" --tray"
                )
            } else {
                format!("ping 127.0.0.1 -n 2 > nul & start \"\" \"{exe}\" --tray")
            }
        }
        RelaunchMode::ServiceOnly => {
            format!("ping 127.0.0.1 -n 2 > nul & net stop Fuck360Guard & \"{exe}\" install")
        }
    };

    Command::new("cmd")
        .args(["/C", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("启动更新重启接力进程失败")?;
    Ok(())
}

#[cfg(not(windows))]
fn spawn_relaunch_helper(
    _target_exe: &Path,
    _reinstall_service: bool,
    _mode: RelaunchMode,
) -> Result<()> {
    Ok(())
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
}
