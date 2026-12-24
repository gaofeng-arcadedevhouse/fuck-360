use anyhow::Result;
use std::path::Path;

pub const AUTOSTART_VALUE_NAME: &str = "Fuck360Tray";
pub const RUN_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

pub fn build_tray_autostart_command(install_exe: &Path) -> String {
    format!("\"{}\" --tray", install_exe.display())
}

/// 写入开机自启项（登录桌面后静默进入系统托盘），优先 HKLM，权限不足时回退 HKCU
#[cfg(windows)]
pub fn enable_autostart(install_exe: &Path) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let cmd = build_tray_autostart_command(install_exe);
    let subkey_w: Vec<u16> = RUN_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let name_w: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_w: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
    let val_bytes = unsafe {
        std::slice::from_raw_parts(
            val_w.as_ptr() as *const u8,
            val_w.len() * std::mem::size_of::<u16>(),
        )
    };

    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let mut hkey = HKEY::default();
        if unsafe {
            RegCreateKeyExW(
                hive,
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
        .is_ok()
        {
            let res = unsafe {
                RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_SZ, Some(val_bytes))
            };
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if res.is_ok() {
                return Ok(());
            }
        }
    }

    anyhow::bail!("写入开机自启注册表项失败")
}

#[cfg(not(windows))]
pub fn enable_autostart(_install_exe: &Path) -> Result<()> {
    Ok(())
}

/// 从 HKLM 与 HKCU 同时清理本工具写入的开机自启项
#[cfg(windows)]
pub fn disable_autostart() -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_WRITE,
    };

    let subkey_w: Vec<u16> = RUN_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let name_w: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let mut hkey = HKEY::default();
        if unsafe { RegOpenKeyExW(hive, PCWSTR(subkey_w.as_ptr()), 0, KEY_WRITE, &mut hkey) }
            .is_ok()
        {
            let _ = unsafe { RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr())) };
            unsafe {
                let _ = RegCloseKey(hkey);
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn disable_autostart() -> Result<()> {
    Ok(())
}

#[cfg(windows)]
pub fn is_autostart_enabled() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ,
    };

    let subkey_w: Vec<u16> = RUN_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let name_w: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let mut hkey = HKEY::default();
        if unsafe { RegOpenKeyExW(hive, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey) }.is_ok()
        {
            let exists =
                unsafe { RegQueryValueExW(hkey, PCWSTR(name_w.as_ptr()), None, None, None, None) }
                    .is_ok();
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if exists {
                return true;
            }
        }
    }
    false
}

#[cfg(not(windows))]
pub fn is_autostart_enabled() -> bool {
    false
}
