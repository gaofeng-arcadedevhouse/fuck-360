pub mod acl_lock;
pub mod autostart;
pub mod cert_block;
pub mod ifeo;

use crate::detector::rules::RulesConfig;
use crate::paths::AppPaths;
use crate::state::ShieldState;
use anyhow::Result;

#[derive(Debug, Default)]
pub struct ShieldInstallReport {
    pub ifeo_applied: usize,
    pub dirs_locked: usize,
    pub dirs_skipped_non_empty: usize,
}

#[derive(Debug, Default)]
pub struct ShieldStatusReport {
    pub blocked_certs_active: usize,
    pub blocked_certs_managed: usize,
    pub ifeo_active: usize,
    pub ifeo_managed: usize,
    pub locked_dirs_managed: usize,
}

/// 部署全部静态防线（IFEO + 目录 ACL 锁；证书黑名单随运行时捕获与手动导入持续扩充）
pub fn install_static_shields(
    paths: &AppPaths,
    rules: &RulesConfig,
    state: &mut ShieldState,
) -> Result<ShieldInstallReport> {
    let ifeo_applied = ifeo::install_ifeo(&rules.ifeo_executables, &paths.install_exe, state)?;
    let (dirs_locked, dirs_skipped_non_empty) =
        acl_lock::lock_directories(&rules.lock_directories, state)?;
    let _ = autostart::enable_autostart(&paths.install_exe);

    Ok(ShieldInstallReport {
        ifeo_applied,
        dirs_locked,
        dirs_skipped_non_empty,
    })
}

/// 完整撤销本工具部署的全部静态防线
pub fn uninstall_static_shields(state: &mut ShieldState) -> Result<(usize, usize, usize)> {
    let certs = cert_block::unblock_all_managed_certs(state)?;
    let ifeos = ifeo::remove_ifeo(state)?;
    let dirs = acl_lock::unlock_all_directories(state)?;
    let _ = autostart::disable_autostart();
    Ok((certs, ifeos, dirs))
}

/// 防篡改自愈：检查并补齐被意外删除或篡改的 IFEO 项
pub fn heal_static_shields(
    paths: &AppPaths,
    rules: &RulesConfig,
    state: &mut ShieldState,
) -> Result<usize> {
    let before = ifeo::count_active_ifeo(state);
    if before < rules.ifeo_executables.len() {
        let applied = ifeo::install_ifeo(&rules.ifeo_executables, &paths.install_exe, state)?;
        return Ok(applied);
    }
    Ok(0)
}

pub fn query_shield_status(state: &ShieldState) -> ShieldStatusReport {
    ShieldStatusReport {
        blocked_certs_active: cert_block::count_active_blocked_certs(state),
        blocked_certs_managed: state.blocked_cert_sha1.len(),
        ifeo_active: ifeo::count_active_ifeo(state),
        ifeo_managed: state.ifeo_targets.len(),
        locked_dirs_managed: state.locked_paths.len(),
    }
}

/// 检测当前进程是否拥有 Windows 管理员权限
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    true
}
