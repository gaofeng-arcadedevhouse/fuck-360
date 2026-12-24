use crate::detector::rules::RulesConfig;
use crate::detector::{inspect_binary, DetectionResult};
use crate::logger::{compute_stats, read_recent_events, InterceptEvent, LogStats};
use crate::paths::AppPaths;
use crate::purger::scanner::ScanReport;
use crate::purger::{run_purge, run_scan, PurgeOutcome};
use crate::service::{
    deploy_and_install_service, pause_guard_service, query_service_state, uninstall_service,
};
use crate::shield::autostart::{disable_autostart, enable_autostart, is_autostart_enabled};
use crate::shield::cert_block::block_cert_from_pe;
use crate::shield::{
    install_static_shields, is_elevated, query_shield_status, uninstall_static_shields,
    ShieldStatusReport,
};
use crate::state::ShieldState;
use crate::updater::{check_for_updates, download_and_apply_update, UpdateInfo};
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::thread;

#[derive(Debug)]
pub struct DashboardSnapshot {
    pub is_admin: bool,
    pub service_state: String,
    pub autostart_enabled: bool,
    pub shield: ShieldStatusReport,
    pub events: Vec<InterceptEvent>,
    pub stats: LogStats,
}

#[derive(Debug)]
pub enum BgMessage {
    Snapshot(DashboardSnapshot),
    ActionDone {
        ok: bool,
        message: String,
    },
    ScanFinished(ScanReport),
    InspectFinished {
        path: PathBuf,
        result: DetectionResult,
    },
    UpdateChecked {
        result: Result<UpdateInfo, String>,
        silent: bool,
    },
    ReadyToExit,
}

pub fn collect_snapshot(paths: &AppPaths) -> DashboardSnapshot {
    let state = ShieldState::load(&paths.state_file).unwrap_or_default();
    let shield = query_shield_status(&state);
    let service_state = query_service_state();
    let events = read_recent_events(paths, 150).unwrap_or_default();
    let stats = compute_stats(&events);

    DashboardSnapshot {
        is_admin: is_elevated(),
        service_state,
        autostart_enabled: is_autostart_enabled(),
        shield,
        events,
        stats,
    }
}

pub fn spawn_refresh(paths: AppPaths, tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let snap = collect_snapshot(&paths);
        let _ = tx.send(BgMessage::Snapshot(snap));
        ctx.request_repaint();
    });
}

pub fn spawn_install(paths: AppPaths, tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let res = (|| -> anyhow::Result<String> {
            if !is_elevated() {
                anyhow::bail!("需要管理员权限，请点击顶部「获取管理员权限」按钮。");
            }
            paths.ensure_data_dirs()?;
            RulesConfig::materialize_if_missing(&paths.rules_file)?;
            let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)?;
            let mut state = ShieldState::load(&paths.state_file)?;
            deploy_and_install_service(&paths)?;
            let rep = install_static_shields(&paths, &rules, &mut state)?;
            state.save(&paths.state_file)?;
            Ok(format!(
                "永久防护已开启：守护服务运行中，入口拦截 {} 项生效，已保护 {} 处默认目录，已启用开机托盘自启。",
                rep.ifeo_applied, rep.dirs_locked
            ))
        })();

        send_action_and_refresh(&paths, res, &tx, &ctx);
    });
}

pub fn spawn_toggle_autostart(
    paths: AppPaths,
    enable: bool,
    tx: Sender<BgMessage>,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        let res = (|| -> anyhow::Result<String> {
            if enable {
                let target_exe = if paths.install_exe.exists() {
                    paths.install_exe.clone()
                } else {
                    std::env::current_exe()?
                };
                enable_autostart(&target_exe)?;
                Ok("已开启开机自启：重启登录桌面后将自动静默驻留任务栏托盘。".to_string())
            } else {
                disable_autostart()?;
                Ok("已关闭托盘开机自启（后台拦截服务本身仍随系统自动运行）。".to_string())
            }
        })();
        send_action_and_refresh(&paths, res, &tx, &ctx);
    });
}

pub fn spawn_uninstall(paths: AppPaths, tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let res = (|| -> anyhow::Result<String> {
            if !is_elevated() {
                anyhow::bail!("需要管理员权限才能卸载守护服务并还原系统项。");
            }
            let mut state = ShieldState::load(&paths.state_file)?;
            let _ = uninstall_service();
            let (certs, ifeos, dirs) = uninstall_static_shields(&mut state)?;
            state.save(&paths.state_file)?;
            Ok(format!(
                "已完整卸载并还原：移出证书 {} 项、还原入口拦截 {} 项、解除目录保护 {} 项并清除开机自启。",
                certs, ifeos, dirs
            ))
        })();

        send_action_and_refresh(&paths, res, &tx, &ctx);
    });
}

pub fn spawn_scan(paths: AppPaths, tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)
            .unwrap_or_else(|_| RulesConfig::load_default().expect("builtin rules"));
        let state = ShieldState::load(&paths.state_file).unwrap_or_default();
        let report = run_scan(&rules, &state);
        let msg = if report.is_clean() {
            "全盘扫描完成：系统很干净，未发现 360 进程、服务或残留目录。".to_string()
        } else if report.needs_safeboot() {
            format!(
                "发现 {} 处 360 组件，且检测到运行中的内核自保驱动 {:?}，清理将自动走安全模式接力。",
                report.total_items(),
                report.active_self_protection_drivers
            )
        } else {
            format!(
                "扫描完成：发现 {} 处 360 相关残留，可直接执行彻底清除。",
                report.total_items()
            )
        };
        let _ = tx.send(BgMessage::ScanFinished(report));
        let _ = tx.send(BgMessage::ActionDone {
            ok: true,
            message: msg,
        });
        ctx.request_repaint();
    });
}

pub fn spawn_purge(
    paths: AppPaths,
    force_safeboot: bool,
    auto_reboot: bool,
    tx: Sender<BgMessage>,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        let res = (|| -> anyhow::Result<String> {
            if !is_elevated() {
                anyhow::bail!("执行彻底清除需要管理员权限，请先点击顶部提权按钮。");
            }
            let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)?;
            let mut state = ShieldState::load(&paths.state_file)?;
            match run_purge(&paths, &rules, &mut state, true, force_safeboot, auto_reboot)? {
                PurgeOutcome::AlreadyClean => Ok("系统很干净，无需清理。".to_string()),
                PurgeOutcome::CompletedImmediately(s) => Ok(format!(
                    "即时清除完成：服务 {}、进程 {}、驱动 {}、计划任务 {}、目录 {}、注册表 {}（受阻 {} 项）。",
                    s.services_removed,
                    s.processes_killed,
                    s.drivers_removed,
                    s.tasks_removed,
                    s.dirs_removed,
                    s.registry_removed,
                    s.failures.len()
                )),
                PurgeOutcome::ScheduledSafeBoot {
                    active_self_protection,
                    auto_reboot,
                } => Ok(if auto_reboot {
                    format!(
                        "已配置安全模式接力清除（自保驱动 {:?}），系统即将重启并在清理完成后自动回到正常桌面。",
                        active_self_protection
                    )
                } else {
                    format!(
                        "已配置安全模式接力清除（自保驱动 {:?}），请保存文件后手动重启电脑。",
                        active_self_protection
                    )
                }),
            }
        })();

        send_action_and_refresh(&paths, res, &tx, &ctx);
    });
}

pub fn spawn_inspect(paths: AppPaths, target: PathBuf, tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)
            .unwrap_or_else(|_| RulesConfig::load_default().expect("builtin rules"));
        let result = inspect_binary(&target, &rules);
        let msg = if result.is_target {
            format!(
                "命中 360 规则：{} ({})",
                target.display(),
                result.reasons.join(", ")
            )
        } else {
            format!("检测通过（安全放行）：{}", target.display())
        };
        let _ = tx.send(BgMessage::InspectFinished {
            path: target,
            result,
        });
        let _ = tx.send(BgMessage::ActionDone {
            ok: true,
            message: msg,
        });
        ctx.request_repaint();
    });
}

pub fn spawn_block_cert(
    paths: AppPaths,
    target: PathBuf,
    tx: Sender<BgMessage>,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        let res = (|| -> anyhow::Result<String> {
            if !is_elevated() {
                anyhow::bail!("写入系统证书黑名单需要管理员权限。");
            }
            let mut state = ShieldState::load(&paths.state_file)?;
            match block_cert_from_pe(&target, &mut state)? {
                Some(fp) => {
                    state.save(&paths.state_file)?;
                    Ok(format!("已将该文件签名证书加入系统黑名单，SHA-1: {fp}"))
                }
                None => anyhow::bail!("该文件未包含内嵌 Authenticode 签名证书。"),
            }
        })();
        send_action_and_refresh(&paths, res, &tx, &ctx);
    });
}

pub fn spawn_pause_service(paths: AppPaths, tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let res = (|| -> anyhow::Result<String> {
            if !is_elevated() {
                anyhow::bail!("暂停后台服务需要管理员权限。");
            }
            pause_guard_service()?;
            Ok("后台守护服务已暂停（可随时点击「开启防护」恢复运行）。".to_string())
        })();
        send_action_and_refresh(&paths, res, &tx, &ctx);
    });
}

pub fn spawn_stop_service_and_exit(tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let _ = pause_guard_service();
        let _ = tx.send(BgMessage::ReadyToExit);
        ctx.request_repaint();
    });
}

pub fn spawn_check_update(silent: bool, tx: Sender<BgMessage>, ctx: egui::Context) {
    thread::spawn(move || {
        let res = check_for_updates().map_err(|e| e.to_string());
        let _ = tx.send(BgMessage::UpdateChecked {
            result: res,
            silent,
        });
        ctx.request_repaint();
    });
}

pub fn spawn_apply_update(
    paths: AppPaths,
    target_tag: String,
    tx: Sender<BgMessage>,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        match download_and_apply_update(&paths, &target_tag) {
            Ok(()) => {
                let _ = tx.send(BgMessage::ActionDone {
                    ok: true,
                    message: format!("新版本 {target_tag} 下载校验成功，正在重启切换到新版本..."),
                });
                let _ = tx.send(BgMessage::ReadyToExit);
            }
            Err(e) => {
                let _ = tx.send(BgMessage::ActionDone {
                    ok: false,
                    message: format!("自动更新失败：{e}"),
                });
            }
        }
        ctx.request_repaint();
    });
}

fn send_action_and_refresh(
    paths: &AppPaths,
    res: anyhow::Result<String>,
    tx: &Sender<BgMessage>,
    ctx: &egui::Context,
) {
    let msg = match res {
        Ok(m) => BgMessage::ActionDone {
            ok: true,
            message: m,
        },
        Err(e) => BgMessage::ActionDone {
            ok: false,
            message: e.to_string(),
        },
    };
    let _ = tx.send(msg);
    let _ = tx.send(BgMessage::Snapshot(collect_snapshot(paths)));
    ctx.request_repaint();
}
