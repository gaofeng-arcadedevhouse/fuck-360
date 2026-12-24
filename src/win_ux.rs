use std::path::Path;

/// 当 Windows Release 二进制以 GUI 子系统编译时，CLI 模式下主动挂接父终端，
/// 保证在 PowerShell/CMD 中运行命令行子命令依然可以正常打印输出。
#[cfg(windows)]
pub fn attach_parent_console_if_available() {
    use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
pub fn attach_parent_console_if_available() {}

/// 通过 Windows 原生 ShellExecuteW("runas") 弹出 UAC 框，以管理员身份重新启动自身。
/// 返回 true 表示成功拉起提权进程（当前旧进程应立即退出）。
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
    // ShellExecuteW 返回值 > 32 表示调用成功
    (res.0 as isize) > 32
}

#[cfg(not(windows))]
pub fn relaunch_as_admin(_args: &str) -> bool {
    false
}

/// 在文件资源管理器中打开指定目录（用于 UI 一键打开日志/数据目录）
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
