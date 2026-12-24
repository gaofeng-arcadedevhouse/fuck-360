pub mod cleaner;
pub mod safeboot;
pub mod scanner;

use crate::detector::rules::RulesConfig;
use crate::paths::AppPaths;
use crate::purger::cleaner::{execute_purge, PurgeSummary};
use crate::purger::safeboot::schedule_safeboot_purge;
use crate::purger::scanner::{scan_system, ScanReport};
use crate::service::deploy_and_install_service;
use crate::shield::install_static_shields;
use crate::state::ShieldState;
use anyhow::Result;

#[derive(Debug)]
pub enum PurgeOutcome {
    AlreadyClean,
    CompletedImmediately(PurgeSummary),
    ScheduledSafeBoot {
        active_self_protection: Vec<String>,
        auto_reboot: bool,
    },
}

pub fn run_scan(rules: &RulesConfig, state: &ShieldState) -> ScanReport {
    scan_system(rules, state)
}

/// 智能一键清除：无内核自保时直接当场清理；检测到内核自保驱动（或强制指定）时走安全模式自动接力
pub fn run_purge(
    paths: &AppPaths,
    rules: &RulesConfig,
    state: &mut ShieldState,
    shield_after_purge: bool,
    force_safeboot: bool,
    auto_reboot: bool,
) -> Result<PurgeOutcome> {
    let report = scan_system(rules, state);
    if report.is_clean() && !force_safeboot {
        return Ok(PurgeOutcome::AlreadyClean);
    }

    if force_safeboot || report.needs_safeboot() {
        schedule_safeboot_purge(paths, state, shield_after_purge, auto_reboot)?;
        return Ok(PurgeOutcome::ScheduledSafeBoot {
            active_self_protection: report.active_self_protection_drivers,
            auto_reboot,
        });
    }

    let summary = execute_purge(paths, &report, false);
    if shield_after_purge {
        let _ = install_static_shields(paths, rules, state);
        let _ = deploy_and_install_service(paths);
        let _ = state.save(&paths.state_file);
    }
    Ok(PurgeOutcome::CompletedImmediately(summary))
}
