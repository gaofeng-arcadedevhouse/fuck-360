#[cfg(windows)]
use crate::detector::rules::RulesConfig;
#[cfg(windows)]
use crate::logger::{record_event, InterceptEvent, InterceptLayer};
use crate::paths::AppPaths;
#[cfg(windows)]
use crate::purger::cleaner::execute_purge;
#[cfg(windows)]
use crate::purger::scanner::scan_system;
#[cfg(windows)]
use crate::service::deploy_and_install_service;
#[cfg(windows)]
use crate::shield::install_static_shields;
use crate::state::ShieldState;
use anyhow::{bail, Result};
#[cfg(windows)]
use chrono::Local;

pub const SAFEBOOT_PURGE_SERVICE: &str = "Fuck360SafeBootPurge";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitLockerStatus {
    OffOrNotPresent,
    ProtectionOn,
    Unknown,
}

/// 解析 manage-bde 输出判断 BitLocker 保护是否处于激活状态
pub fn parse_bitlocker_status(stdout: &str) -> BitLockerStatus {
    let lower = stdout.to_ascii_lowercase();
    if lower.contains("protection on")
        || stdout.contains("保护已开启")
        || stdout.contains("保护打开")
    {
        BitLockerStatus::ProtectionOn
    } else if lower.contains("protection off")
        || stdout.contains("保护已关闭")
        || lower.contains("bitlocker drive encryption")
    {
        BitLockerStatus::OffOrNotPresent
    } else {
        BitLockerStatus::Unknown
    }
}

/// 编排安全模式一次性自动接力清理（用于绕过 360 内核级自保驱动）
#[cfg(windows)]
pub fn schedule_safeboot_purge(
    paths: &AppPaths,
    state: &mut ShieldState,
    shield_after_purge: bool,
    auto_reboot: bool,
) -> Result<()> {
    use std::fs;
    use std::process::Command;

    // 1. 部署最新二进制到受控路径
    fs::create_dir_all(&paths.install_dir)?;
    let current = std::env::current_exe()?;
    if current != paths.install_exe {
        fs::copy(&current, &paths.install_exe)?;
    }

    // 2. BitLocker 防锁机保护：若系统盘已开启保护，暂停下一次重启保护
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let bl_status = query_bitlocker_status(&sys_drive);
    if bl_status == BitLockerStatus::ProtectionOn {
        let suspended = Command::new("manage-bde")
            .args(["-protectors", "-disable", &sys_drive, "-RebootCount", "1"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !suspended {
            bail!(
                "检测到系统盘 ({sys_drive}) 开启了 BitLocker 且无法自动暂停保护。为防止触发恢复密钥锁机，已中止切入安全模式！请手动暂停 BitLocker 后重试。"
            );
        }
        state.bitlocker_suspended = true;
    }

    // 3. 注册一次性安全模式服务 + 写入 SafeBoot\Minimal 白名单（无需登录即可 SYSTEM 权限运行）
    register_safeboot_service(paths)?;
    add_safeboot_minimal_whitelist(SAFEBOOT_PURGE_SERVICE)?;

    state.pending_safeboot_purge = true;
    state.shield_after_purge = shield_after_purge;
    state.save(&paths.state_file)?;

    // 4. 配置下次启动进入最小安全模式
    let bcd_ok = Command::new("bcdedit")
        .args(["/set", "{current}", "safeboot", "minimal"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !bcd_ok {
        let _ = remove_safeboot_artifacts();
        state.pending_safeboot_purge = false;
        let _ = state.save(&paths.state_file);
        bail!("配置 bcdedit safeboot minimal 失败，已自动回滚状态");
    }

    if auto_reboot {
        let _ = Command::new("shutdown")
            .args([
                "/r",
                "/t",
                "5",
                "/c",
                "fuck-360: 即将进入安全模式彻底清除 360，完成后自动重启回正常系统",
            ])
            .status();
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn schedule_safeboot_purge(
    _paths: &AppPaths,
    _state: &mut ShieldState,
    _shield_after_purge: bool,
    _auto_reboot: bool,
) -> Result<()> {
    bail!("安全模式接力清除仅支持在 Windows 上执行")
}

/// 安全模式启动时由 SCM 自动拉起执行：
/// 第一行代码立即撤销 safeboot 启动项（防卡死兜底），随后彻底清理并重启回正常系统。
#[cfg(windows)]
pub fn run_safeboot_purge_service() -> Result<()> {
    use std::ffi::OsString;
    use windows_service::define_windows_service;
    use windows_service::service_dispatcher;

    define_windows_service!(ffi_purge_main, safeboot_service_main);

    fn safeboot_service_main(_args: Vec<OsString>) {
        let _ = execute_safeboot_stage2();
    }

    service_dispatcher::start(SAFEBOOT_PURGE_SERVICE, ffi_purge_main)
        .map_err(|e| anyhow::anyhow!("启动安全模式清理服务调度器失败: {e}"))
}

#[cfg(windows)]
fn execute_safeboot_stage2() -> Result<()> {
    use std::process::Command;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let status_handle = service_control_handler::register(SAFEBOOT_PURGE_SERVICE, |ev| match ev {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    // ===== 关键防卡死铁律：第一步立刻移除 safeboot 标记与一次性服务，确保绝不卡死在安全模式 =====
    let _ = Command::new("bcdedit")
        .args(["/deletevalue", "{current}", "safeboot"])
        .status();
    let _ = remove_safeboot_artifacts();

    let paths = AppPaths::default_paths();
    let _ = paths.ensure_data_dirs();
    let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)
        .unwrap_or_else(|_| RulesConfig::load_default().expect("builtin rules valid"));
    let mut state = ShieldState::load(&paths.state_file).unwrap_or_default();

    // 此时 360 所有内核自保驱动均未加载，畅通执行全量扫描与清理
    let report = scan_system(&rules, &state);
    let summary = execute_purge(&paths, &report, true);

    // 清理完毕当场写入四层免疫防线（正常重启后守护服务将自动拉起）
    if state.shield_after_purge {
        let _ = install_static_shields(&paths, &rules, &mut state);
        let _ = deploy_and_install_service(&paths);
    }

    state.pending_safeboot_purge = false;
    state.bitlocker_suspended = false;
    let _ = state.save(&paths.state_file);

    let _ = record_event(
        &paths,
        &InterceptEvent {
            timestamp: Local::now(),
            layer: InterceptLayer::Purge,
            action: "SAFEBOOT_PURGE_DONE".to_string(),
            target_path: "SYSTEM".to_string(),
            target_pid: None,
            sha256: None,
            signer: None,
            cert_sha1: None,
            pe_product: None,
            reason: format!(
                "services={} drivers={} dirs={} reg={} failures={}",
                summary.services_removed,
                summary.drivers_removed,
                summary.dirs_removed,
                summary.registry_removed,
                summary.failures.len()
            ),
            parent: None,
        },
    );

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    // 自动重启回干净的正常 Windows
    let _ = Command::new("shutdown")
        .args(["/r", "/t", "3", "/f"])
        .status();
    Ok(())
}

#[cfg(not(windows))]
pub fn run_safeboot_purge_service() -> Result<()> {
    bail!("SafeBoot 清理服务仅支持在 Windows 环境下运行")
}

#[cfg(windows)]
fn query_bitlocker_status(drive: &str) -> BitLockerStatus {
    use std::process::Command;

    let Ok(out) = Command::new("manage-bde").args(["-status", drive]).output() else {
        return BitLockerStatus::Unknown;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_bitlocker_status(&text)
}

#[cfg(windows)]
fn register_safeboot_service(paths: &AppPaths) -> Result<()> {
    use std::ffi::OsString;
    use windows_service::service::{
        ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    let info = ServiceInfo {
        name: OsString::from(SAFEBOOT_PURGE_SERVICE),
        display_name: OsString::from("fuck-360 One-Shot SafeBoot Purger"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Ignore,
        executable_path: paths.install_exe.clone(),
        launch_arguments: vec![OsString::from("--safeboot-purge")],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    if let Ok(existing) = manager.open_service(SAFEBOOT_PURGE_SERVICE, ServiceAccess::ALL_ACCESS) {
        let _ = existing.change_config(&info);
    } else {
        manager.create_service(&info, ServiceAccess::ALL_ACCESS)?;
    }
    Ok(())
}

#[cfg(windows)]
fn add_safeboot_minimal_whitelist(service_name: &str) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let subkey = format!(r"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\{service_name}");
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = "Service".encode_utf16().chain(std::iter::once(0)).collect();

    let mut hkey = HKEY::default();
    unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    }
    .ok()
    .map_err(|e| anyhow::anyhow!("写入 SafeBoot Minimal 白名单失败: {e}"))?;

    let bytes = unsafe {
        std::slice::from_raw_parts(
            val_w.as_ptr() as *const u8,
            val_w.len() * std::mem::size_of::<u16>(),
        )
    };
    let set_res = unsafe { RegSetValueExW(hkey, PCWSTR::null(), 0, REG_SZ, Some(bytes)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    set_res
        .ok()
        .map_err(|e| anyhow::anyhow!("设置 SafeBoot 服务默认值失败: {e}"))?;
    Ok(())
}

#[cfg(windows)]
fn remove_safeboot_artifacts() -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_LOCAL_MACHINE};
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let subkey =
        format!(r"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\{SAFEBOOT_PURGE_SERVICE}");
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let _ = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(subkey_w.as_ptr())) };

    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    {
        if let Ok(svc) = manager.open_service(SAFEBOOT_PURGE_SERVICE, ServiceAccess::DELETE) {
            let _ = svc.delete();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitlocker_parser_detects_active_protection() {
        let en = "BitLocker Drive Encryption\n  Protection Status:    Protection On\n";
        assert_eq!(parse_bitlocker_status(en), BitLockerStatus::ProtectionOn);

        let zh = "BitLocker 驱动器加密\n  保护状态: 保护已开启\n";
        assert_eq!(parse_bitlocker_status(zh), BitLockerStatus::ProtectionOn);

        let off = "BitLocker Drive Encryption\n  Protection Status:    Protection Off\n";
        assert_eq!(
            parse_bitlocker_status(off),
            BitLockerStatus::OffOrNotPresent
        );
    }
}
