use std::path::Path;

/// UI 单实例互斥句柄（防止重复启动多个托盘图标）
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

/// 查找指定进程（None 表示当前进程）下标题精确匹配的主窗口 HWND（即使窗口处于 SW_HIDE 状态也能找到）
#[cfg(windows)]
fn find_window_by_title_and_pid(
    window_title: &str,
    target_pid: Option<u32>,
) -> Option<windows::Win32::Foundation::HWND> {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextW, GetWindowThreadProcessId,
    };

    struct SearchCtx {
        expected_title: String,
        expected_pid: Option<u32>,
        found: Option<HWND>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut SearchCtx);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if let Some(exp_pid) = ctx.expected_pid {
            if pid != exp_pid {
                return BOOL(1);
            }
        }
        let mut buf = [0u16; 128];
        let len = GetWindowTextW(hwnd, &mut buf);
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            if title == ctx.expected_title {
                ctx.found = Some(hwnd);
                return BOOL(0);
            }
        }
        BOOL(1)
    }

    let pid = match target_pid {
        Some(0) => Some(unsafe { GetCurrentProcessId() }),
        other => other,
    };
    let mut search = SearchCtx {
        expected_title: window_title.to_string(),
        expected_pid: pid,
        found: None,
    };
    unsafe {
        let _ = EnumWindows(
            Some(enum_proc),
            LPARAM(&mut search as *mut SearchCtx as isize),
        );
    }
    search.found
}

/// 原生 Win32 直接将本进程隐藏的主窗口恢复显示并置顶聚焦（不依赖 egui 隐藏态刷新循环）
#[cfg(windows)]
pub fn show_and_focus_current_window(window_title: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    if let Some(hwnd) = find_window_by_title_and_pid(window_title, Some(0)) {
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(not(windows))]
pub fn show_and_focus_current_window(_window_title: &str) {}

/// 原生 Win32 直接将本进程主窗口隐藏至后台托盘
#[cfg(windows)]
pub fn hide_current_window(window_title: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    if let Some(hwnd) = find_window_by_title_and_pid(window_title, Some(0)) {
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
    }
}

#[cfg(not(windows))]
pub fn hide_current_window(_window_title: &str) {}

/// 向本进程主窗口投递原生 WM_CLOSE 消息，使其走完正常退出与托盘图标清理流程
#[cfg(windows)]
pub fn post_close_to_current_window(window_title: &str) {
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, ShowWindow, SW_SHOW, WM_CLOSE};

    if let Some(hwnd) = find_window_by_title_and_pid(window_title, Some(0)) {
        unsafe {
            // 确保 winit 收到退出事件并正常释放 TrayIcon（消除任务栏残留图标）
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }
}

#[cfg(not(windows))]
pub fn post_close_to_current_window(_window_title: &str) {}

/// 申请单实例锁；如果已有托盘/UI 实例在运行，则用原生 Win32 将其隐藏窗口唤起至前台
#[cfg(windows)]
pub fn acquire_single_instance_or_focus(window_title: &str) -> Option<SingleInstanceGuard> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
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
        if let Some(hwnd) = find_window_by_title_and_pid(window_title, None) {
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
                if IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let _ = BringWindowToTop(hwnd);
                let _ = SetForegroundWindow(hwnd);
            }
        }
        unsafe {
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
