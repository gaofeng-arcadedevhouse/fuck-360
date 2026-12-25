pub mod etw_monitor;
pub mod process_util;
pub mod windows_svc;

use crate::paths::AppPaths;
use crate::service::windows_svc::SERVICE_NAME;
#[cfg(windows)]
use crate::service::windows_svc::{SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME};
use anyhow::Result;
use std::fs;

/// 将当前二进制部署至安装目录，并注册/启动自动重启的 Windows 守护服务
pub fn deploy_and_install_service(paths: &AppPaths) -> Result<()> {
    fs::create_dir_all(&paths.install_dir)?;
    let current = std::env::current_exe()?;
    if !crate::updater::paths_refer_same_file(&current, &paths.install_exe) {
        // 若旧服务正在运行，先停止再替换二进制
        let _ = stop_service(SERVICE_NAME);
        fs::copy(&current, &paths.install_exe)?;
    }
    install_and_start_service(paths)
}

#[cfg(windows)]
fn install_and_start_service(paths: &AppPaths) -> Result<()> {
    use std::ffi::OsString;
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
        ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType,
        ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: paths.install_exe.clone(),
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::ALL_ACCESS) {
        Ok(existing) => {
            let _ = existing.change_config(&service_info);
            existing
        }
        Err(_) => manager.create_service(&service_info, ServiceAccess::ALL_ACCESS)?,
    };

    let _ = service.set_description(SERVICE_DESCRIPTION);

    // 崩溃自动拉起策略（5 秒后重启）
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(15),
            },
        ]),
    };
    let _ = service.update_failure_actions(failure_actions);

    let status = service.query_status()?;
    if status.current_state != windows_service::service::ServiceState::Running {
        service.start(&[] as &[&std::ffi::OsStr])?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn install_and_start_service(_paths: &AppPaths) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
pub fn stop_service(name: &str) -> Result<()> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(250));
            if let Ok(st) = service.query_status() {
                if st.current_state == ServiceState::Stopped {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn stop_service(_name: &str) -> Result<()> {
    Ok(())
}

/// 暂停本工具后台守护服务（保留防线配置，可随时恢复）
pub fn pause_guard_service() -> Result<()> {
    stop_service(SERVICE_NAME)
}

#[cfg(windows)]
pub fn uninstall_service() -> Result<()> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let _ = stop_service(SERVICE_NAME);
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    if let Ok(service) = manager.open_service(SERVICE_NAME, ServiceAccess::DELETE) {
        service.delete()?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall_service() -> Result<()> {
    Ok(())
}

#[cfg(windows)]
pub fn query_service_state() -> String {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return "UNKNOWN".to_string();
    };
    let Ok(service) = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
        return "NOT_INSTALLED".to_string();
    };
    match service.query_status() {
        Ok(st) => format!("{:?}", st.current_state),
        Err(_) => "UNKNOWN".to_string(),
    }
}

#[cfg(not(windows))]
pub fn query_service_state() -> String {
    "NON_WINDOWS".to_string()
}
