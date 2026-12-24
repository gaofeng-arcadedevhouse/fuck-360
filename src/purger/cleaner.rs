use crate::logger::{record_event, InterceptEvent, InterceptLayer};
use crate::paths::AppPaths;
use crate::purger::scanner::{RegEntryTarget, ScanReport};
use crate::service::process_util::terminate_process_tree;
use crate::service::stop_service;
use chrono::Local;
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
pub struct PurgeSummary {
    pub processes_killed: usize,
    pub services_removed: usize,
    pub drivers_removed: usize,
    pub tasks_removed: usize,
    pub dirs_removed: usize,
    pub registry_removed: usize,
    pub deferred_to_reboot: usize,
    pub failures: Vec<String>,
}

/// 按照“停服务 -> 杀进程 -> 删计划任务 -> 删驱动 -> 删目录 -> 删注册表”的顺序彻底清除
pub fn execute_purge(paths: &AppPaths, report: &ScanReport, in_safeboot: bool) -> PurgeSummary {
    let mut summary = PurgeSummary::default();

    // 1. 停止并删除服务（安全模式下额外直接清理 Services 注册表键确保彻底断根）
    for svc in &report.services {
        let _ = stop_service(svc);
        let removed_scm = delete_windows_service(svc);
        let removed_reg = if in_safeboot {
            delete_service_registry_key(svc)
        } else {
            false
        };
        if removed_scm || removed_reg {
            summary.services_removed += 1;
            log_purge(paths, "SERVICE_REMOVED", svc, in_safeboot);
        } else {
            summary.failures.push(format!("服务删除受阻: {svc}"));
        }
    }

    // 2. 终止全部命中的 360 进程树
    for proc_item in &report.processes {
        let killed = terminate_process_tree(proc_item.pid);
        if killed > 0 {
            summary.processes_killed += killed;
            log_purge(paths, "PROCESS_KILLED", &proc_item.name, in_safeboot);
        } else {
            summary.failures.push(format!(
                "进程终止受阻: {} (PID {})",
                proc_item.name, proc_item.pid
            ));
        }
    }

    // 3. 删除计划任务
    for task in &report.scheduled_tasks {
        if delete_scheduled_task(task) {
            summary.tasks_removed += 1;
            log_purge(paths, "TASK_REMOVED", task, in_safeboot);
        } else {
            summary.failures.push(format!("计划任务删除失败: {task}"));
        }
    }

    // 4. 删除内核驱动文件（删不掉则登记重启延迟删除）
    for drv in &report.driver_files {
        clear_readonly(drv);
        match fs::remove_file(drv) {
            Ok(()) => {
                summary.drivers_removed += 1;
                log_purge(paths, "DRIVER_REMOVED", &drv.to_string_lossy(), in_safeboot);
            }
            Err(_) if schedule_delete_on_reboot(drv) => {
                summary.deferred_to_reboot += 1;
            }
            Err(e) => {
                summary
                    .failures
                    .push(format!("驱动删除失败 {}: {e}", drv.display()));
            }
        }
    }

    // 5. 递归删除安装与数据目录
    for dir in &report.directories {
        clear_readonly_recursive(dir);
        match fs::remove_dir_all(dir) {
            Ok(()) => {
                summary.dirs_removed += 1;
                log_purge(paths, "DIR_REMOVED", &dir.to_string_lossy(), in_safeboot);
            }
            Err(_) if schedule_delete_on_reboot(dir) => {
                summary.deferred_to_reboot += 1;
            }
            Err(e) => {
                summary
                    .failures
                    .push(format!("目录删除失败 {}: {e}", dir.display()));
            }
        }
    }

    // 6. 删除启动项与卸载表注册表残留
    for reg in &report.registry_entries {
        if delete_registry_target(reg) {
            summary.registry_removed += 1;
            log_purge(
                paths,
                "REG_REMOVED",
                &format!(r"{}\{}", reg.hive, reg.subkey),
                in_safeboot,
            );
        } else {
            summary
                .failures
                .push(format!(r"注册表删除失败: {}\{}", reg.hive, reg.subkey));
        }
    }

    summary
}

fn log_purge(paths: &AppPaths, action: &str, target: &str, in_safeboot: bool) {
    let ev = InterceptEvent {
        timestamp: Local::now(),
        layer: InterceptLayer::Purge,
        action: action.to_string(),
        target_path: target.to_string(),
        target_pid: None,
        sha256: None,
        signer: None,
        cert_sha1: None,
        pe_product: None,
        reason: if in_safeboot {
            "safeboot_purge".to_string()
        } else {
            "standard_purge".to_string()
        },
        parent: None,
    };
    let _ = record_event(paths, &ev);
}

#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn clear_readonly_recursive(dir: &Path) {
    clear_readonly(dir);
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            clear_readonly_recursive(&p);
        } else {
            clear_readonly(&p);
        }
    }
}

#[cfg(windows)]
fn delete_windows_service(name: &str) -> bool {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return false;
    };
    let Ok(service) = manager.open_service(name, ServiceAccess::DELETE) else {
        return false;
    };
    service.delete().is_ok()
}

#[cfg(not(windows))]
fn delete_windows_service(_name: &str) -> bool {
    false
}

#[cfg(windows)]
fn delete_service_registry_key(service_name: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_LOCAL_MACHINE};

    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr())) }.is_ok()
}

#[cfg(not(windows))]
fn delete_service_registry_key(_service_name: &str) -> bool {
    false
}

#[cfg(windows)]
fn delete_scheduled_task(task_name: &str) -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new("schtasks")
        .args(["/Delete", "/TN", task_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn delete_scheduled_task(_task_name: &str) -> bool {
    false
}

#[cfg(windows)]
fn schedule_delete_on_reboot(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        MoveFileExW(
            PCWSTR(wide.as_ptr()),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    }
    .is_ok()
}

#[cfg(not(windows))]
fn schedule_delete_on_reboot(_path: &Path) -> bool {
    false
}

#[cfg(windows)]
fn delete_registry_target(target: &RegEntryTarget) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_WRITE,
    };

    let hive = if target.hive.eq_ignore_ascii_case("HKCU") {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };
    let subkey_wide: Vec<u16> = target
        .subkey
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    if let Some(ref val_name) = target.value_name {
        let mut hkey = HKEY::default();
        if unsafe { RegOpenKeyExW(hive, PCWSTR(subkey_wide.as_ptr()), 0, KEY_WRITE, &mut hkey) }
            .is_err()
        {
            return false;
        }
        let val_wide: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
        let ok = unsafe { RegDeleteValueW(hkey, PCWSTR(val_wide.as_ptr())) }.is_ok();
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        ok
    } else {
        unsafe { RegDeleteTreeW(hive, PCWSTR(subkey_wide.as_ptr())) }.is_ok()
    }
}

#[cfg(not(windows))]
fn delete_registry_target(_target: &RegEntryTarget) -> bool {
    false
}
