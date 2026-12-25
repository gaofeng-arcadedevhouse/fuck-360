#![cfg_attr(not(windows), allow(dead_code))]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod cli;
mod detector;
mod gui;
mod logger;
mod paths;
mod purger;
mod service;
mod shield;
mod state;
mod updater;
mod win_ux;

use anyhow::Result;

fn main() -> Result<()> {
    updater::cleanup_old_binaries(&paths::AppPaths::default_paths());
    let args: Vec<String> = std::env::args().collect();

    // 1. 无参数启动（直接双击 fuck-360.exe）：自动请求 UAC 提权后打开原生控制面板与系统托盘
    if args.len() <= 1 {
        if !shield::is_elevated() && win_ux::relaunch_as_admin("--gui-no-elevate") {
            return Ok(());
        }
        return gui::run_gui(false);
    }

    // 2. 内部系统运行模式、开机静默托盘模式与显式 UI 入口
    match args[1].as_str() {
        "--service" => return service::windows_svc::run_as_windows_service(),
        "--safeboot-purge" => return purger::safeboot::run_safeboot_purge_service(),
        "--intercept" => {
            let app_paths = paths::AppPaths::default_paths();
            return shield::ifeo::handle_intercept_invocation(&app_paths, &args[2..]);
        }
        "--finish-update" => return updater::handle_finish_update(&args[2..]),
        "--tray" => return gui::run_gui(true),
        "--gui-no-elevate" | "--gui" | "ui" => return gui::run_gui(false),
        _ => {}
    }

    // 3. CLI 命令行模式：挂接父 PowerShell/CMD 控制台以便正常输出文本
    win_ux::attach_parent_console_if_available();
    cli::run_cli()
}
