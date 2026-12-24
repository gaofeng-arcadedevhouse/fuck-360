use crate::detector::pe_meta::compute_file_sha256;
use crate::detector::wintrust::extract_authenticode_signature;
use crate::logger::{record_event, InterceptEvent, InterceptLayer};
use crate::paths::AppPaths;
use crate::service::process_util::get_parent_process_info;
use crate::shield::cert_block::block_cert_der;
use crate::state::ShieldState;
use anyhow::Result;
use chrono::Local;
use std::path::Path;

pub const IFEO_BASE_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

pub fn build_debugger_command(install_exe: &Path) -> String {
    format!("\"{}\" --intercept", install_exe.display())
}

/// 当 Windows 通过 IFEO 触发 `--intercept <目标路径> [原参数...]` 时执行：
/// 采集父进程溯源、尝试动态拉黑其证书、写入日志后毫秒级退出。
pub fn handle_intercept_invocation(paths: &AppPaths, raw_args: &[String]) -> Result<()> {
    let target = raw_args
        .first()
        .cloned()
        .unwrap_or_else(|| "<unknown>".to_string());
    let target_path = Path::new(&target);

    let parent = get_parent_process_info(std::process::id());
    let sha256 = if target_path.exists() {
        compute_file_sha256(target_path).ok()
    } else {
        None
    };

    let sig = if target_path.exists() {
        extract_authenticode_signature(target_path).ok().flatten()
    } else {
        None
    };

    // 顺手将其签名证书同步写入 Disallowed，防止换名重试
    if let Some(ref s) = sig {
        if !s.cert_der.is_empty() && !s.sha1_thumbprint.is_empty() {
            if let Ok(mut st) = ShieldState::load(&paths.state_file) {
                if block_cert_der(&s.cert_der, &s.sha1_thumbprint, &mut st).is_ok() {
                    let _ = st.save(&paths.state_file);
                }
            }
        }
    }

    let event = InterceptEvent {
        timestamp: Local::now(),
        layer: InterceptLayer::Ifeo,
        action: "BLOCKED".to_string(),
        target_path: target,
        target_pid: None,
        sha256,
        signer: sig.as_ref().map(|s| s.searchable_identity()),
        cert_sha1: sig.as_ref().map(|s| s.sha1_thumbprint.clone()),
        pe_product: None,
        reason: format!("ifeo_hijack args={:?}", raw_args.get(1..).unwrap_or(&[])),
        parent,
    };

    let _ = record_event(paths, &event);
    Ok(())
}

#[cfg(windows)]
pub fn install_ifeo(
    executables: &[String],
    install_exe: &Path,
    state: &mut ShieldState,
) -> Result<usize> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let debugger = build_debugger_command(install_exe);
    let debugger_wide: Vec<u16> = debugger.encode_utf16().chain(std::iter::once(0)).collect();
    let val_name: Vec<u16> = "Debugger"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut applied = 0usize;
    for exe in executables {
        let subkey = format!(r"{IFEO_BASE_KEY}\{exe}");
        let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();

        // 若已被非本工具占用则跳过，避免破坏其他调试器
        if let Some(existing) = read_ifeo_debugger(exe) {
            if !existing.to_ascii_lowercase().contains("fuck-360") {
                continue;
            }
        }

        let mut hkey = HKEY::default();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_wide.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
        };
        if status.is_err() {
            continue;
        }

        let bytes = unsafe {
            std::slice::from_raw_parts(
                debugger_wide.as_ptr() as *const u8,
                debugger_wide.len() * std::mem::size_of::<u16>(),
            )
        };
        let set_status =
            unsafe { RegSetValueExW(hkey, PCWSTR(val_name.as_ptr()), 0, REG_SZ, Some(bytes)) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }

        if set_status.is_ok() {
            state.ifeo_targets.insert(exe.clone());
            applied += 1;
        }
    }

    Ok(applied)
}

#[cfg(not(windows))]
pub fn install_ifeo(
    executables: &[String],
    _install_exe: &Path,
    state: &mut ShieldState,
) -> Result<usize> {
    for exe in executables {
        state.ifeo_targets.insert(exe.clone());
    }
    Ok(executables.len())
}

#[cfg(windows)]
pub fn remove_ifeo(state: &mut ShieldState) -> Result<usize> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteKeyW, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_WRITE,
    };

    let targets: Vec<String> = state.ifeo_targets.iter().cloned().collect();
    let val_name: Vec<u16> = "Debugger"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut removed = 0usize;

    for exe in targets {
        if let Some(existing) = read_ifeo_debugger(&exe) {
            if !existing.to_ascii_lowercase().contains("fuck-360") {
                state.ifeo_targets.remove(&exe);
                continue;
            }
        }
        let subkey = format!(r"{IFEO_BASE_KEY}\{exe}");
        let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();

        let mut hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_wide.as_ptr()),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        }
        .is_ok()
        {
            let _ = unsafe { RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr())) };
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            // 仅当子键为空时 RegDeleteKeyW 才会删除成功，不会误删含其他键值的配置
            let _ = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, PCWSTR(subkey_wide.as_ptr())) };
            removed += 1;
        }
        state.ifeo_targets.remove(&exe);
    }
    Ok(removed)
}

#[cfg(not(windows))]
pub fn remove_ifeo(state: &mut ShieldState) -> Result<usize> {
    let n = state.ifeo_targets.len();
    state.ifeo_targets.clear();
    Ok(n)
}

#[cfg(windows)]
pub fn count_active_ifeo(state: &ShieldState) -> usize {
    state
        .ifeo_targets
        .iter()
        .filter(|exe| {
            read_ifeo_debugger(exe)
                .map(|v| v.to_ascii_lowercase().contains("fuck-360"))
                .unwrap_or(false)
        })
        .count()
}

#[cfg(not(windows))]
pub fn count_active_ifeo(state: &ShieldState) -> usize {
    state.ifeo_targets.len()
}

#[cfg(windows)]
fn read_ifeo_debugger(exe: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_VALUE_TYPE,
    };

    let subkey = format!(r"{IFEO_BASE_KEY}\{exe}");
    let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_name: Vec<u16> = "Debugger"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_wide.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
    }
    .is_err()
    {
        return None;
    }

    let mut data_type = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let query1 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut size),
        )
    };
    if query1.is_err() || size == 0 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf = vec![0u8; size as usize];
    let query2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if query2.is_err() {
        return None;
    }

    let u16s: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&w| w != 0)
        .collect();
    Some(String::from_utf16_lossy(&u16s))
}
