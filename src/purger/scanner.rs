use crate::detector::inspect_binary;
use crate::detector::rules::RulesConfig;
use crate::paths::expand_env_path;
use crate::service::process_util::{list_running_processes, ProcessEntry};
use crate::state::ShieldState;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegEntryTarget {
    pub hive: String, // "HKLM" | "HKCU"
    pub subkey: String,
    pub value_name: Option<String>, // None 表示整棵子键，Some 表示键值
    pub label: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub processes: Vec<ProcessEntry>,
    pub services: Vec<String>,
    pub active_self_protection_drivers: Vec<String>,
    pub driver_files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
    pub scheduled_tasks: Vec<String>,
    pub registry_entries: Vec<RegEntryTarget>,
}

impl ScanReport {
    pub fn is_clean(&self) -> bool {
        self.processes.is_empty()
            && self.services.is_empty()
            && self.driver_files.is_empty()
            && self.directories.is_empty()
            && self.scheduled_tasks.is_empty()
            && self.registry_entries.is_empty()
    }

    pub fn needs_safeboot(&self) -> bool {
        !self.active_self_protection_drivers.is_empty()
    }

    pub fn total_items(&self) -> usize {
        self.processes.len()
            + self.services.len()
            + self.driver_files.len()
            + self.directories.len()
            + self.scheduled_tasks.len()
            + self.registry_entries.len()
    }
}

/// 扫描当前系统中存在的所有 360 进程、服务、内核驱动、目录、计划任务与注册表项
pub fn scan_system(rules: &RulesConfig, state: &ShieldState) -> ScanReport {
    let mut report = ScanReport::default();

    // 1. 扫描运行中进程
    for proc_entry in list_running_processes() {
        let matched = if let Some(ref p) = proc_entry.path {
            inspect_binary(p, rules).is_target
        } else {
            rules.matches_known_executable(&proc_entry.name)
        };
        if matched {
            report.processes.push(proc_entry);
        }
    }

    // 2. 扫描服务与存活的内核自保驱动
    let (services, active_sp) = scan_services(rules);
    report.services = services;
    report.active_self_protection_drivers = active_sp;

    // 3. 扫描 System32\drivers 下已知 360 驱动文件
    if let Some(drivers_dir) = expand_env_path(r"%SystemRoot%\System32\drivers") {
        for drv in &rules.driver_files {
            let full = drivers_dir.join(drv);
            if full.exists() {
                report.driver_files.push(full);
            }
        }
    }

    // 4. 扫描非空安装与数据目录（跳过本工具自建的空占位锁定目录）
    for tmpl in &rules.lock_directories {
        let Some(dir) = expand_env_path(tmpl) else {
            continue;
        };
        if !dir.exists() {
            continue;
        }
        let dir_str = dir.to_string_lossy().to_string();
        if state.locked_paths.contains(&dir_str) && is_empty_dir(&dir) {
            continue;
        }
        report.directories.push(dir);
    }

    // 5. 扫描计划任务与注册表启动项/卸载项
    report.scheduled_tasks = scan_scheduled_tasks(rules);
    report.registry_entries = scan_registry_entries(rules);

    report
}

fn is_empty_dir(path: &PathBuf) -> bool {
    fs::read_dir(path)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false)
}

#[cfg(windows)]
fn scan_services(rules: &RulesConfig) -> (Vec<String>, Vec<String>) {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return (Vec::new(), Vec::new());
    };

    let mut found = Vec::new();
    let mut active_sp = Vec::new();

    for svc_name in &rules.service_names {
        if !rules.matches_service_name(svc_name) {
            continue;
        }
        if let Ok(svc) = manager.open_service(svc_name, ServiceAccess::QUERY_STATUS) {
            found.push(svc_name.clone());
            if rules.is_self_protection_driver(svc_name) {
                if let Ok(st) = svc.query_status() {
                    if st.current_state == ServiceState::Running
                        || st.current_state == ServiceState::StartPending
                    {
                        active_sp.push(svc_name.clone());
                    }
                }
            }
        }
    }
    (found, active_sp)
}

#[cfg(not(windows))]
fn scan_services(_rules: &RulesConfig) -> (Vec<String>, Vec<String>) {
    (Vec::new(), Vec::new())
}

#[cfg(windows)]
fn scan_scheduled_tasks(rules: &RulesConfig) -> Vec<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(out) = Command::new("schtasks")
        .args(["/Query", "/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut matched = Vec::new();
    for line in text.lines() {
        let Some(first) = line.split(',').next() else {
            continue;
        };
        let task_name = first.trim().trim_matches('"');
        if task_name.is_empty() || task_name.eq_ignore_ascii_case("TaskName") {
            continue;
        }
        if rules.matches_task_name(task_name).is_some() && !matched.iter().any(|x| x == task_name) {
            matched.push(task_name.to_string());
        }
    }
    matched
}

#[cfg(not(windows))]
fn scan_scheduled_tasks(_rules: &RulesConfig) -> Vec<String> {
    Vec::new()
}

#[cfg(windows)]
fn scan_registry_entries(rules: &RulesConfig) -> Vec<RegEntryTarget> {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let mut hits = Vec::new();

    // 扫描 Run / RunOnce 启动键值
    let run_keys = [
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
    ];
    for (hive_name, hive, subkey) in run_keys {
        for (val_name, val_data) in enum_reg_string_values(hive, subkey) {
            let combined = format!("{val_name} {val_data}");
            if rules.matches_registry_text(&combined).is_some() {
                hits.push(RegEntryTarget {
                    hive: hive_name.to_string(),
                    subkey: subkey.to_string(),
                    value_name: Some(val_name),
                    label: val_data,
                });
            }
        }
    }

    // 扫描 Uninstall 卸载项子键
    let uninstall_keys = [
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];
    for (hive_name, hive, base) in uninstall_keys {
        for sub in enum_reg_subkeys(hive, base) {
            let full_subkey = format!(r"{base}\{sub}");
            let mut joined = sub.clone();
            for (k, v) in enum_reg_string_values(hive, &full_subkey) {
                if k.eq_ignore_ascii_case("DisplayName")
                    || k.eq_ignore_ascii_case("Publisher")
                    || k.eq_ignore_ascii_case("InstallLocation")
                {
                    joined.push(' ');
                    joined.push_str(&v);
                }
            }
            if rules.matches_registry_text(&joined).is_some() {
                hits.push(RegEntryTarget {
                    hive: hive_name.to_string(),
                    subkey: full_subkey,
                    value_name: None,
                    label: joined,
                });
            }
        }
    }

    hits
}

#[cfg(not(windows))]
fn scan_registry_entries(_rules: &RulesConfig) -> Vec<RegEntryTarget> {
    Vec::new()
}

#[cfg(windows)]
fn enum_reg_subkeys(hive: windows::Win32::System::Registry::HKEY, subkey: &str) -> Vec<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, KEY_READ,
    };

    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(hive, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut hkey) }.is_err() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut index = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let res = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if res.is_err() {
            break;
        }
        out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
        index += 1;
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    out
}

#[cfg(windows)]
fn enum_reg_string_values(
    hive: windows::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Vec<(String, String)> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(hive, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut hkey) }.is_err() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut index = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut data_type = 0u32;
        let mut data_buf = [0u8; 2048];
        let mut data_len = data_buf.len() as u32;

        let res = unsafe {
            RegEnumValueW(
                hkey,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut data_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if res.is_err() {
            break;
        }
        if data_type == REG_SZ.0 || data_type == REG_EXPAND_SZ.0 {
            let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16s: Vec<u16> = data_buf[..data_len as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&w| w != 0)
                .collect();
            out.push((key_name, String::from_utf16_lossy(&u16s)));
        }
        index += 1;
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    out
}
