#![cfg_attr(not(windows), allow(dead_code))]

mod cli;
mod detector;
mod logger;
mod paths;
mod purger;
mod service;
mod shield;
mod state;

use anyhow::Result;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // 内部运行模式路由（避免与用户 CLI 子命令冲突，保持极速启动）
    if let Some(first) = args.get(1).map(String::as_str) {
        match first {
            "--service" => {
                return service::windows_svc::run_as_windows_service();
            }
            "--safeboot-purge" => {
                return purger::safeboot::run_safeboot_purge_service();
            }
            "--intercept" => {
                let app_paths = paths::AppPaths::default_paths();
                return shield::ifeo::handle_intercept_invocation(&app_paths, &args[2..]);
            }
            _ => {}
        }
    }

    cli::run_cli()
}
