#[cfg(windows)]
use crate::detector::rules::RulesConfig;
#[cfg(windows)]
use crate::logger::{record_event, InterceptEvent, InterceptLayer};
#[cfg(windows)]
use crate::paths::AppPaths;
#[cfg(windows)]
use crate::service::etw_monitor::{run_etw_monitor, stop_etw_session};
#[cfg(windows)]
use crate::shield::heal_static_shields;
#[cfg(windows)]
use crate::state::ShieldState;
use anyhow::Result;
#[cfg(windows)]
use chrono::Local;

pub const SERVICE_NAME: &str = "Fuck360Guard";
pub const SERVICE_DISPLAY_NAME: &str = "fuck-360 Guard Service";
pub const SERVICE_DESCRIPTION: &str =
    "永久拦截 360 全系软件安装（事件驱动低开销守护 + 防篡改自愈）";

#[cfg(windows)]
pub fn run_as_windows_service() -> Result<()> {
    use std::ffi::OsString;
    use windows_service::define_windows_service;
    use windows_service::service_dispatcher;

    define_windows_service!(ffi_service_main, guard_service_main);

    fn guard_service_main(_arguments: Vec<OsString>) {
        let _ = run_service_lifecycle();
    }

    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| anyhow::anyhow!("启动 Windows 服务调度器失败: {e}"))
}

#[cfg(windows)]
fn run_service_lifecycle() -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_for_handler = Arc::clone(&stop_flag);

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop_for_handler.store(true, Ordering::SeqCst);
                stop_etw_session();
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    let paths = AppPaths::default_paths();
    let _ = paths.ensure_data_dirs();
    let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)
        .unwrap_or_else(|_| RulesConfig::load_default().expect("builtin rules valid"));

    let _ = record_event(
        &paths,
        &InterceptEvent {
            timestamp: Local::now(),
            layer: InterceptLayer::System,
            action: "SERVICE_STARTED".to_string(),
            target_path: paths.install_exe.to_string_lossy().to_string(),
            target_pid: Some(std::process::id()),
            sha256: None,
            signer: None,
            cert_sha1: None,
            pe_product: None,
            reason: "guard_service_online".to_string(),
            parent: None,
        },
    );

    // 后台线程运行实时 ETW 进程监控
    let etw_paths = paths.clone();
    let etw_rules = rules.clone();
    let etw_stop = Arc::clone(&stop_flag);
    let etw_thread = std::thread::spawn(move || {
        let _ = run_etw_monitor(etw_paths, etw_rules, etw_stop);
    });

    // 主循环：每 5 分钟执行静态防线自愈，每 6 小时检查一次自动更新（仅在 auto_update_enabled 开启时执行）
    let mut ticks_since_update: u32 = 70; // 启动约 10 分钟后做首次后台检查，随后每 6 小时（72 * 5min）一次
    loop {
        match shutdown_rx.recv_timeout(Duration::from_secs(300)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut state) = ShieldState::load(&paths.state_file) {
                    if let Ok(healed) = heal_static_shields(&paths, &rules, &mut state) {
                        if healed > 0 {
                            let _ = state.save(&paths.state_file);
                        }
                    }

                    ticks_since_update = ticks_since_update.saturating_add(1);
                    if state.auto_update_enabled && ticks_since_update >= 72 {
                        ticks_since_update = 0;
                        let upd_paths = paths.clone();
                        std::thread::spawn(move || {
                            if let Ok(info) = crate::updater::check_for_updates() {
                                if info.has_update
                                    && crate::updater::download_and_apply_update(
                                        &upd_paths,
                                        &info.latest_tag,
                                        crate::updater::RelaunchMode::ServiceOnly,
                                    )
                                    .is_ok()
                                {
                                    let _ = record_event(
                                        &upd_paths,
                                        &InterceptEvent {
                                            timestamp: Local::now(),
                                            layer: InterceptLayer::System,
                                            action: "AUTO_UPDATE_TRIGGERED".to_string(),
                                            target_path: info.latest_tag,
                                            target_pid: Some(std::process::id()),
                                            sha256: None,
                                            signer: None,
                                            cert_sha1: None,
                                            pe_product: None,
                                            reason: "service_auto_update".to_string(),
                                            parent: None,
                                        },
                                    );
                                }
                            }
                        });
                    }
                }
            }
        }
    }

    stop_flag.store(true, Ordering::SeqCst);
    stop_etw_session();
    let _ = etw_thread.join();

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;
    Ok(())
}

#[cfg(not(windows))]
pub fn run_as_windows_service() -> Result<()> {
    anyhow::bail!("Windows Service 模式仅支持在 Windows 环境下运行")
}
