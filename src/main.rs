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
mod win_ux;

use anyhow::Result;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // 1. 无参数启动（直接双击 fuck-360.exe）：自动请求 UAC 提权后打开原生图形控制面板
    if args.len() <= 1 {
        if !shield::is_elevated() && win_ux::relaunch_as_admin("--gui-no-elevate") {
            return Ok(());
        }
        return gui::run_gui();
    }

    // 2. 内部系统运行模式与显式图形界面路由
    match args[1].as_str() {
        "--service" => return service::windows_svc::run_as_windows_service(),
        "--safeboot-purge" => return purger::safeboot::run_safeboot_purge_service(),
        "--intercept" => {
            let app_paths = paths::AppPaths::default_paths();
            return shield::ifeo::handle_intercept_invocation(&app_paths, &args[2..]);
        }
        "--gui-no-elevate" | "--gui" | "ui" => return gui::run_gui(),
        _ => {}
    }

    // 3. CLI 命令行模式：挂接父 PowerShell/CMD 控制台以便正常输出文本
    win_ux::attach_parent_console_if_available();
    cli::run_cli()
}
