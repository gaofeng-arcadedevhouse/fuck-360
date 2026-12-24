use std::path::Path;

/// UI 单实例互斥句柄（随进程存活而持有，防止任务栏出现多个重复托盘图标）
#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

/// 申请单实例锁；如果已有托盘/UI 实例在运行，则将其窗口唤起至前台并返回 None
#[cfg(windows)]
pub fn acquire_single_instance_or_focus(window_title: &str) -> Option<SingleInstanceGuard> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let mutex_name: Vec<u16> = "Local\\Fuck360ControlPanelSingleInstance"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let Ok(handle) = (unsafe { CreateMutexW(None, false, PCWSTR(mutex_name.as_ptr())) }) else {
        return Some(SingleInstanceGuard {
            handle: windows::Win32::Foundation::HANDLE::default(),
        });
    };

    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let title_w: Vec<u16> = window_title
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            if let Ok(hwnd) = FindWindowW(PCWSTR::null(), PCWSTR(title_w.as_ptr())) {
                if !hwnd.0.is_null() {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                }
            }
            let _ = CloseHandle(handle);
        }
        return None;
    }

    Some(SingleInstanceGuard { handle })
}

#[cfg(not(windows))]
pub fn acquire_single_instance_or_focus(_window_title: &str) -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}

/// 当 Windows Release 二进制以 GUI 子系统编译时，CLI 模式下主动挂接父终端
#[cfg(windows)]
pub fn attach_parent_console_if_available() {
    use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
pub fn attach_parent_console_if_available() {}

/// 通过 Windows 原生 ShellExecuteW("runas") 弹出 UAC 框，以管理员身份重启自身
#[cfg(windows)]
pub fn relaunch_as_admin(args: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            if args.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(params.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    (res.0 as isize) > 32
}

#[cfg(not(windows))]
pub fn relaunch_as_admin(_args: &str) -> bool {
    false
}

/// 在文件资源管理器中打开指定目录
#[cfg(windows)]
pub fn open_folder_in_explorer(dir: &Path) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::fs::create_dir_all(dir);
    let _ = Command::new("explorer")
        .arg(dir)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(target_os = "macos")]
pub fn open_folder_in_explorer(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::process::Command::new("open").arg(dir).spawn();
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn open_folder_in_explorer(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
}
