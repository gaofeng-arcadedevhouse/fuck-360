use crate::detector::inspect_binary;
use crate::detector::rules::RulesConfig;
use crate::logger::{compute_stats, read_recent_events};
use crate::paths::AppPaths;
use crate::purger::{run_purge, run_scan, PurgeOutcome};
use crate::service::{
    deploy_and_install_service, pause_guard_service, query_service_state, uninstall_service,
};
use crate::shield::cert_block::block_cert_from_pe;
use crate::shield::{
    install_static_shields, is_elevated, query_shield_status, uninstall_static_shields,
};
use crate::state::ShieldState;
use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "fuck-360",
    version,
    about = "永久拦截 360 全系软件安装（极低开销常驻 + 父进程溯源日志 + 一键彻底清除）"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// 打开原生图形控制面板（直接双击 fuck-360.exe 也会默认打开）
    Ui,
    /// 一键安装永久防线（释放规则 + IFEO + 目录锁 + 注册并启动 ETW 守护服务）
    Install,
    /// 暂停后台守护服务（保留防线配置，可随时通过 install 或 UI 恢复）
    Stop,
    /// 一键完整卸载并还原所有本工具写入的证书黑名单、IFEO、目录锁与守护服务
    Uninstall,
    /// 查看守护服务与各层防线运行状态
    Status,
    /// 扫描当前系统已安装或残留的 360 软件与自保驱动（仅预览，不删除）
    Scan,
    /// 一键彻底清除已安装的 360 软件（若检测到内核自保驱动，自动切入安全模式接力清除）
    Purge {
        /// 跳过交互确认直接执行
        #[arg(short, long)]
        yes: bool,
        /// 清理完成后不自动开启永久拦截防线
        #[arg(long)]
        no_shield: bool,
        /// 强制走安全模式接力清理（不触发即时删除）
        #[arg(long)]
        force_safeboot: bool,
        /// 配置安全模式后不自动执行重启（由用户手动重启）
        #[arg(long)]
        no_reboot: bool,
    },
    /// 查看拦截与清理日志（支持父进程统计与 JSON 输出）
    Logs {
        /// 展示最近多少条日志
        #[arg(short, long, default_value_t = 30)]
        limit: usize,
        /// 显示按拦截层与父进程聚合的统计视图
        #[arg(long)]
        stats: bool,
        /// 以原始 JSONL 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 检测某个本地文件是否会被识别引擎判定为 360 软件
    Inspect {
        /// 待检测的 PE 文件路径
        path: PathBuf,
    },
    /// 从指定 360 安装包提取代码签名证书并写入本机 Disallowed 证书黑名单
    BlockCert {
        /// 带 360 签名的 PE 文件路径
        path: PathBuf,
    },
    /// 查看规则库概要，或初始化自定义 rules.toml 到数据目录
    Rules {
        /// 将内置默认规则释放到数据目录，便于自定义修改
        #[arg(long)]
        init: bool,
    },
    /// 检查 GitHub 最新 Release 并自动校验 SHA-256 在线升级
    Update {
        /// 仅检查是否有新版本，不执行下载替换
        #[arg(long)]
        check_only: bool,
        /// 开启或关闭后台自动更新（可选值: on / off）
        #[arg(long)]
        auto: Option<String>,
    },
}

pub fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    let paths = AppPaths::default_paths();
    let rules = RulesConfig::load_from_path_or_default(&paths.rules_file)?;

    match cli.command {
        Commands::Ui => crate::gui::run_gui(false),
        Commands::Install => cmd_install(&paths, &rules),
        Commands::Stop => cmd_stop(),
        Commands::Uninstall => cmd_uninstall(&paths),
        Commands::Status => cmd_status(&paths),
        Commands::Scan => cmd_scan(&paths, &rules),
        Commands::Purge {
            yes,
            no_shield,
            force_safeboot,
            no_reboot,
        } => cmd_purge(&paths, &rules, yes, !no_shield, force_safeboot, !no_reboot),
        Commands::Logs { limit, stats, json } => cmd_logs(&paths, limit, stats, json),
        Commands::Inspect { path } => cmd_inspect(&path, &rules),
        Commands::BlockCert { path } => cmd_block_cert(&paths, &path),
        Commands::Rules { init } => cmd_rules(&paths, &rules, init),
        Commands::Update { check_only, auto } => cmd_update(&paths, check_only, auto),
    }
}

fn require_admin(op: &str) -> Result<()> {
    if !is_elevated() {
        bail!("执行 `{op}` 需要 Windows 管理员权限，请右键以“管理员身份运行”终端后重试。");
    }
    Ok(())
}

fn cmd_install(paths: &AppPaths, rules: &RulesConfig) -> Result<()> {
    require_admin("install")?;
    paths.ensure_data_dirs()?;
    RulesConfig::materialize_if_missing(&paths.rules_file)?;

    let mut state = ShieldState::load(&paths.state_file)?;
    deploy_and_install_service(paths)?;
    let report = install_static_shields(paths, rules, &mut state)?;
    state.save(&paths.state_file)?;

    println!("[OK] fuck-360 永久防线已就绪！");
    println!("  - 守护服务: Fuck360Guard ({})", query_service_state());
    println!("  - IFEO 映像劫持生效: {} 项", report.ifeo_applied);
    println!(
        "  - 目录 ACL 占位锁定: {} 项（跳过 {} 个非空目录）",
        report.dirs_locked, report.dirs_skipped_non_empty
    );
    if report.dirs_skipped_non_empty > 0 {
        println!("  [提示] 检测到部分 360 默认目录非空，可运行 `fuck-360 scan` 或 `fuck-360 purge` 彻底清理。");
    }
    println!("  - 规则文件: {}", paths.rules_file.display());
    println!("  - 日志目录: {}", paths.logs_dir.display());
    Ok(())
}

fn cmd_stop() -> Result<()> {
    require_admin("stop")?;
    pause_guard_service()?;
    println!("[OK] 后台守护服务 (Fuck360Guard) 已暂停。可运行 `fuck-360 install` 重新启动。");
    Ok(())
}

fn cmd_uninstall(paths: &AppPaths) -> Result<()> {
    require_admin("uninstall")?;
    let mut state = ShieldState::load(&paths.state_file)?;
    let _ = uninstall_service();
    let (certs, ifeos, dirs) = uninstall_static_shields(&mut state)?;
    state.save(&paths.state_file)?;

    println!("[OK] fuck-360 已卸载并完成系统还原：");
    println!("  - 已移出本工具拉黑的证书: {} 项", certs);
    println!("  - 已还原 IFEO 映像劫持: {} 项", ifeos);
    println!("  - 已解除目录 ACL 占位锁: {} 项", dirs);
    println!("  - 历史日志保留在: {}", paths.logs_dir.display());
    Ok(())
}

fn cmd_status(paths: &AppPaths) -> Result<()> {
    let state = ShieldState::load(&paths.state_file)?;
    let st = query_shield_status(&state);
    let svc = query_service_state();

    println!("=== fuck-360 防护状态 ===");
    println!("守护服务 (Fuck360Guard): {svc}");
    println!(
        "Disallowed 证书黑名单  : {}/{} 生效",
        st.blocked_certs_active, st.blocked_certs_managed
    );
    println!(
        "IFEO 映像劫持规则      : {}/{} 生效",
        st.ifeo_active, st.ifeo_managed
    );
    println!("目录 ACL 占位锁        : {} 项", st.locked_dirs_managed);
    println!(
        "自动更新               : {}",
        if state.auto_update_enabled {
            "已开启（默认）"
        } else {
            "已关闭"
        }
    );
    println!("规则文件路径           : {}", paths.rules_file.display());
    println!("拦截日志路径           : {}", paths.text_log.display());
    Ok(())
}

fn cmd_scan(paths: &AppPaths, rules: &RulesConfig) -> Result<()> {
    let state = ShieldState::load(&paths.state_file)?;
    let report = run_scan(rules, &state);

    println!("=== fuck-360 全盘扫描结果 ===");
    if report.is_clean() {
        println!("当前未检测到已安装的 360 软件或明显残留。");
        return Ok(());
    }

    println!("共发现 {} 处 360 相关组件：", report.total_items());
    println!("  - 运行中进程 : {}", report.processes.len());
    for p in &report.processes {
        println!(
            "      * [PID {}] {} ({})",
            p.pid,
            p.name,
            p.path
                .as_ref()
                .map(|x| x.display().to_string())
                .unwrap_or_else(|| "-".into())
        );
    }
    println!("  - 系统服务   : {}", report.services.len());
    for s in &report.services {
        println!("      * {s}");
    }
    println!("  - 内核驱动   : {}", report.driver_files.len());
    for d in &report.driver_files {
        println!("      * {}", d.display());
    }
    println!("  - 安装/数据目录: {}", report.directories.len());
    for d in &report.directories {
        println!("      * {}", d.display());
    }
    println!("  - 计划任务   : {}", report.scheduled_tasks.len());
    println!("  - 注册表项   : {}", report.registry_entries.len());

    if report.needs_safeboot() {
        println!();
        println!(
            "[!] 检测到运行中的内核自保驱动: {:?}",
            report.active_self_protection_drivers
        );
        println!("    执行 `fuck-360 purge` 时将自动启用安全模式服务接力，以彻底绕过内核自保。");
    }
    Ok(())
}

fn cmd_purge(
    paths: &AppPaths,
    rules: &RulesConfig,
    yes: bool,
    shield_after: bool,
    force_safeboot: bool,
    auto_reboot: bool,
) -> Result<()> {
    require_admin("purge")?;
    let mut state = ShieldState::load(&paths.state_file)?;

    if !yes {
        let preview = run_scan(rules, &state);
        if preview.is_clean() && !force_safeboot {
            println!("系统已很干净，未发现需要清除的 360 组件。");
            return Ok(());
        }
        println!(
            "准备清除 {} 处 360 相关组件（自保驱动存活: {}）。",
            preview.total_items(),
            if preview.needs_safeboot() || force_safeboot {
                "是，将重启进入安全模式完成清理"
            } else {
                "否，将在当前会话直接清理"
            }
        );
        print!("确认继续吗？输入 y 继续: ");
        io::stdout().flush()?;
        let mut ans = String::new();
        io::stdin().read_line(&mut ans)?;
        if !ans.trim().eq_ignore_ascii_case("y") {
            println!("已取消清理。");
            return Ok(());
        }
    }

    match run_purge(
        paths,
        rules,
        &mut state,
        shield_after,
        force_safeboot,
        auto_reboot,
    )? {
        PurgeOutcome::AlreadyClean => {
            println!("系统已很干净，未发现需要清除的 360 组件。");
        }
        PurgeOutcome::CompletedImmediately(sum) => {
            println!("[OK] 已完成即时清理：");
            println!(
                "  服务={} 进程={} 驱动={} 计划任务={} 目录={} 注册表={} 重启延删={}",
                sum.services_removed,
                sum.processes_killed,
                sum.drivers_removed,
                sum.tasks_removed,
                sum.dirs_removed,
                sum.registry_removed,
                sum.deferred_to_reboot
            );
            if !sum.failures.is_empty() {
                println!(
                    "  [注意] 有 {} 项受阻，建议追加 `--force-safeboot` 彻底清除：",
                    sum.failures.len()
                );
                for f in &sum.failures {
                    println!("    - {f}");
                }
            }
        }
        PurgeOutcome::ScheduledSafeBoot {
            active_self_protection,
            auto_reboot,
        } => {
            println!("[OK] 已配置安全模式自动接力清除（目标自保驱动: {active_self_protection:?}）");
            println!("  - 进入安全模式后的第一步将自动撤销 safeboot 标记，防止卡死。");
            if auto_reboot {
                println!("  - 系统将在 5 秒后重启进入安全模式，清理完毕后自动重启回正常桌面。");
            } else {
                println!("  - 已跳过自动重启（--no-reboot），请在保存工作后手动重启电脑。");
            }
        }
    }
    Ok(())
}

fn cmd_logs(paths: &AppPaths, limit: usize, stats: bool, json: bool) -> Result<()> {
    let events = read_recent_events(paths, if stats { usize::MAX } else { limit })?;
    if events.is_empty() {
        println!(
            "暂无拦截或清理日志（路径: {}）。",
            paths.jsonl_log.display()
        );
        return Ok(());
    }

    if stats {
        let st = compute_stats(&events);
        println!("=== fuck-360 拦截统计（共 {} 条事件）===", st.total);
        println!("按层级分布：");
        for (layer, cnt) in &st.by_layer {
            println!("  - {layer}: {cnt}");
        }
        if !st.top_parents.is_empty() {
            println!("溯源父进程来源（揪出背后的下载器/捆绑器）：");
            for (parent, cnt) in &st.top_parents {
                println!("  - {parent}: {cnt} 次");
            }
        }
        return Ok(());
    }

    for ev in events {
        if json {
            println!("{}", serde_json::to_string(&ev)?);
        } else {
            println!("{}", ev.format_human());
        }
    }
    Ok(())
}

fn cmd_inspect(path: &Path, rules: &RulesConfig) -> Result<()> {
    if !path.exists() {
        bail!("文件不存在: {}", path.display());
    }
    let res = inspect_binary(path, rules);
    println!("文件: {}", path.display());
    println!(
        "判定: {}",
        if res.is_target {
            "【命中 360 规则 - 将被拦截】"
        } else {
            "未命中（放行）"
        }
    );
    println!("依据: {:?}", res.reasons);
    if let Some(sig) = res.signature {
        println!("签名主体: {}", sig.searchable_identity());
        println!("证书SHA1: {}", sig.sha1_thumbprint);
    }
    if let Some(meta) = res.pe_meta {
        println!(
            "PE元数据: Company={:?}, Product={:?}, Desc={:?}",
            meta.company_name, meta.product_name, meta.file_description
        );
    }
    Ok(())
}

fn cmd_block_cert(paths: &AppPaths, path: &Path) -> Result<()> {
    require_admin("block-cert")?;
    if !path.exists() {
        bail!("文件不存在: {}", path.display());
    }
    let mut state = ShieldState::load(&paths.state_file)?;
    match block_cert_from_pe(path, &mut state)? {
        Some(fp) => {
            state.save(&paths.state_file)?;
            println!("[OK] 已将该文件的叶子签名证书写入本机 Disallowed 黑名单，SHA-1: {fp}");
        }
        None => {
            println!("[提示] 未在该文件中检测到内嵌 Authenticode 数字签名。");
        }
    }
    Ok(())
}

fn cmd_rules(paths: &AppPaths, rules: &RulesConfig, init: bool) -> Result<()> {
    if init {
        RulesConfig::materialize_if_missing(&paths.rules_file)?;
        println!("[OK] 默认规则已释放至: {}", paths.rules_file.display());
    }
    println!("=== 当前生效规则概要 (v{}) ===", rules.version);
    println!(
        "  - L1 签名主体关键字 : {} 条",
        rules.signature_subjects.len()
    );
    println!(
        "  - L2 PE 公司/产品词 : {} / {} 条",
        rules.pe_company_keywords.len(),
        rules.pe_product_keywords.len()
    );
    println!(
        "  - IFEO 劫持目标     : {} 项",
        rules.ifeo_executables.len()
    );
    println!(
        "  - ACL 锁定目录      : {} 项",
        rules.lock_directories.len()
    );
    println!(
        "  - 服务/自保驱动规则 : {} / {} 项",
        rules.service_names.len(),
        rules.self_protection_drivers.len()
    );
    println!(
        "  - 白名单保护词      : {} 条",
        rules.whitelist_keywords.len()
    );
    Ok(())
}

fn cmd_update(paths: &AppPaths, check_only: bool, auto: Option<String>) -> Result<()> {
    if let Some(mode) = auto {
        let enable = match mode.to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => true,
            "off" | "false" | "0" => false,
            _ => bail!("无效的 --auto 参数 `{mode}`，请使用 `on` 或 `off`。"),
        };
        paths.ensure_data_dirs()?;
        let mut state = ShieldState::load(&paths.state_file)?;
        state.auto_update_enabled = enable;
        state.save(&paths.state_file)?;
        println!(
            "[OK] 后台自动更新已{}。",
            if enable { "开启" } else { "关闭" }
        );
        return Ok(());
    }

    println!("正在查询 GitHub 最新版本...");
    let info = crate::updater::check_for_updates()?;
    if !info.has_update {
        println!("[OK] 当前已是最新版本 (v{})。", info.current_version);
        return Ok(());
    }
    println!(
        "发现新版本: {}（当前 v{}）",
        info.latest_tag, info.current_version
    );
    if check_only {
        return Ok(());
    }
    require_admin("update")?;
    println!("正在下载并校验 {} 更新包...", info.latest_tag);
    crate::updater::download_and_apply_update(
        paths,
        &info.latest_tag,
        crate::updater::RelaunchMode::ShowGui,
    )?;
    println!("[OK] 更新已完成，正在重启新版守护服务与控制面板。");
    Ok(())
}
