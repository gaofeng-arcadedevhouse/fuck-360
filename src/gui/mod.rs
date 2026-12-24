pub mod actions;
pub mod tabs;
pub mod theme;

use crate::detector::DetectionResult;
use crate::gui::actions::{
    collect_snapshot, spawn_block_cert, spawn_inspect, spawn_install, spawn_purge, spawn_refresh,
    spawn_scan, spawn_uninstall, BgMessage, DashboardSnapshot,
};
use crate::gui::tabs::{metric_card, render_logs_tab, render_scan_tab, render_stats_tab};
use crate::gui::theme::{
    configure_style_and_fonts, load_logo_texture, load_window_icon, ACCENT_AMBER, ACCENT_GREEN,
    ACCENT_RED, ACCENT_RUST, BG_CARD, BORDER_SUBTLE, TEXT_MUTED,
};
use crate::paths::AppPaths;
use crate::purger::scanner::ScanReport;
use crate::win_ux::{open_folder_in_explorer, relaunch_as_admin};
use anyhow::Result;
use eframe::egui::{
    self, Color32, Frame, RichText, Rounding, ScrollArea, Stroke, TextureHandle, Vec2,
};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Logs,
    Stats,
    Scan,
}

/// 启动 fuck-360 原生图形控制面板
pub fn run_gui() -> Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([860.0, 620.0])
        .with_min_inner_size([720.0, 520.0])
        .with_title(format!("fuck-360 控制面板 v{}", env!("CARGO_PKG_VERSION")));

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "fuck-360",
        options,
        Box::new(|cc| {
            configure_style_and_fonts(&cc.egui_ctx);
            let logo = load_logo_texture(&cc.egui_ctx);
            Ok(Box::new(GuardApp::new(logo)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("启动图形界面失败: {e}"))
}

struct GuardApp {
    paths: AppPaths,
    logo: Option<TextureHandle>,
    snapshot: DashboardSnapshot,
    scan_report: Option<ScanReport>,
    inspect_input: String,
    inspect_result: Option<(PathBuf, DetectionResult)>,
    active_tab: ActiveTab,
    busy: bool,
    status_banner: (bool, String),
    confirm_purge_open: bool,
    confirm_uninstall_open: bool,
    purge_auto_reboot: bool,
    tx: Sender<BgMessage>,
    rx: Receiver<BgMessage>,
    last_auto_refresh: Instant,
}

impl GuardApp {
    fn new(logo: Option<TextureHandle>) -> Self {
        let paths = AppPaths::default_paths();
        let snapshot = collect_snapshot(&paths);
        let (tx, rx) = mpsc::channel();
        let init_msg = if snapshot.service_state.eq_ignore_ascii_case("Running") {
            "守护服务正在后台运行。关闭本窗口不会中断永久拦截。".to_string()
        } else {
            "尚未开启后台守护服务，点击「一键开启永久防护」即可常驻生效。".to_string()
        };

        Self {
            paths,
            logo,
            snapshot,
            scan_report: None,
            inspect_input: String::new(),
            inspect_result: None,
            active_tab: ActiveTab::Logs,
            busy: false,
            status_banner: (true, init_msg),
            confirm_purge_open: false,
            confirm_uninstall_open: false,
            purge_auto_reboot: true,
            tx,
            rx,
            last_auto_refresh: Instant::now(),
        }
    }

    fn drain_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgMessage::Snapshot(snap) => {
                    self.snapshot = snap;
                    self.busy = false;
                }
                BgMessage::ActionDone { ok, message } => {
                    self.status_banner = (ok, message);
                    self.busy = false;
                }
                BgMessage::ScanFinished(rep) => {
                    self.scan_report = Some(rep);
                    self.active_tab = ActiveTab::Scan;
                }
                BgMessage::InspectFinished { path, result } => {
                    self.inspect_input = path.to_string_lossy().to_string();
                    self.inspect_result = Some((path, result));
                }
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(first) = dropped.first() {
            if let Some(path) = &first.path {
                self.busy = true;
                self.status_banner = (true, format!("正在检测拖入文件: {} ...", path.display()));
                spawn_inspect(
                    self.paths.clone(),
                    path.clone(),
                    self.tx.clone(),
                    ctx.clone(),
                );
            }
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        let is_running = self.snapshot.service_state.eq_ignore_ascii_case("Running");
        ui.horizontal(|ui| {
            if let Some(tex) = &self.logo {
                ui.image((tex.id(), Vec2::splat(42.0)));
            }
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("fuck-360")
                            .size(21.0)
                            .strong()
                            .color(Color32::WHITE),
                    );
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                });
                ui.label(
                    RichText::new("永久拦截 360 全系安装 · ETW 低开销守护 · 一键安全模式连根拔起")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (badge_text, badge_color) = if is_running {
                    ("● 后台防护运行中", ACCENT_GREEN)
                } else if self.snapshot.service_state == "NOT_INSTALLED" {
                    ("○ 未安装防护", ACCENT_AMBER)
                } else {
                    ("● 服务未运行", ACCENT_RED)
                };

                Frame::none()
                    .fill(Color32::from_rgba_unmultiplied(
                        badge_color.r(),
                        badge_color.g(),
                        badge_color.b(),
                        28,
                    ))
                    .stroke(Stroke::new(1.0_f32, badge_color))
                    .rounding(Rounding::same(14.0))
                    .inner_margin(egui::Margin::symmetric(12.0, 5.0))
                    .show(ui, |ui| {
                        ui.label(RichText::new(badge_text).strong().color(badge_color));
                    });

                if !self.snapshot.is_admin {
                    let btn = egui::Button::new(
                        RichText::new("⚡ 获取管理员权限")
                            .strong()
                            .color(Color32::BLACK),
                    )
                    .fill(ACCENT_AMBER)
                    .rounding(Rounding::same(6.0));
                    if ui.add(btn).clicked() && relaunch_as_admin("--gui-no-elevate") {
                        std::process::exit(0);
                    }
                }
            });
        });
    }

    fn render_metrics_cards(&self, ui: &mut egui::Ui) {
        let is_running = self.snapshot.service_state.eq_ignore_ascii_case("Running");
        let sh = &self.snapshot.shield;

        ui.columns(4, |cols| {
            metric_card(
                &mut cols[0],
                "守护服务 (ETW)",
                &self.snapshot.service_state,
                if is_running {
                    ACCENT_GREEN
                } else {
                    ACCENT_AMBER
                },
                "关闭窗口仍在后台常驻",
            );
            metric_card(
                &mut cols[1],
                "IFEO 映像劫持",
                &format!("{} / {}", sh.ifeo_active, sh.ifeo_managed),
                if sh.ifeo_active > 0 {
                    ACCENT_GREEN
                } else {
                    TEXT_MUTED
                },
                "命中常用名 0 消耗秒拒",
            );
            metric_card(
                &mut cols[2],
                "Disallowed 证书黑名单",
                &format!("{} / {}", sh.blocked_certs_active, sh.blocked_certs_managed),
                if sh.blocked_certs_active > 0 {
                    ACCENT_RUST
                } else {
                    TEXT_MUTED
                },
                "运行时动态捕获自动拉黑",
            );
            metric_card(
                &mut cols[3],
                "目录 ACL 占位锁",
                &format!("{} 项", sh.locked_dirs_managed),
                if sh.locked_dirs_managed > 0 {
                    ACCENT_GREEN
                } else {
                    TEXT_MUTED
                },
                "阻断默认目录静默释放",
            );
        });
    }

    fn render_action_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_enabled_ui(!self.busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                let install_btn = egui::Button::new(
                    RichText::new("🛡 一键开启永久防护")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(ACCENT_RUST)
                .min_size(Vec2::new(150.0, 34.0))
                .rounding(Rounding::same(6.0));
                if ui.add(install_btn).clicked() {
                    self.busy = true;
                    self.status_banner =
                        (true, "正在部署四层永久防线与 Windows 守护服务...".into());
                    spawn_install(self.paths.clone(), self.tx.clone(), ctx.clone());
                }

                let scan_btn = egui::Button::new("🔍 全盘扫描残留")
                    .min_size(Vec2::new(122.0, 34.0))
                    .rounding(Rounding::same(6.0));
                if ui.add(scan_btn).clicked() {
                    self.busy = true;
                    self.status_banner = (
                        true,
                        "正在全盘扫描 360 进程、服务、驱动与残留目录...".into(),
                    );
                    spawn_scan(self.paths.clone(), self.tx.clone(), ctx.clone());
                }

                let purge_btn = egui::Button::new(
                    RichText::new("🧹 一键彻底清除")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(ACCENT_RED)
                .min_size(Vec2::new(124.0, 34.0))
                .rounding(Rounding::same(6.0));
                if ui.add(purge_btn).clicked() {
                    self.confirm_purge_open = true;
                }

                let uninstall_btn = egui::Button::new("♻ 卸载并还原")
                    .min_size(Vec2::new(105.0, 34.0))
                    .rounding(Rounding::same(6.0));
                if ui.add(uninstall_btn).clicked() {
                    self.confirm_uninstall_open = true;
                }

                if ui
                    .add(egui::Button::new("📂 打开日志目录").min_size(Vec2::new(112.0, 34.0)))
                    .clicked()
                {
                    open_folder_in_explorer(&self.paths.logs_dir);
                }

                if ui
                    .add(egui::Button::new("🔄 刷新").min_size(Vec2::new(72.0, 34.0)))
                    .clicked()
                {
                    self.busy = true;
                    spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
            });
        });
    }

    fn render_inspect_strip(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        Frame::none()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(Rounding::same(6.0))
            .inner_margin(egui::Margin::symmetric(10.0, 8.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("文件验明正身（支持直接拖入 .exe）：").color(TEXT_MUTED),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.inspect_input)
                            .hint_text(r"粘贴或拖入任意 .exe 路径，例如 C:\Downloads\setup.exe")
                            .desired_width(340.0),
                    );
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("检测"))
                        .clicked()
                        && !self.inspect_input.trim().is_empty()
                    {
                        let p = PathBuf::from(self.inspect_input.trim().trim_matches('"'));
                        self.busy = true;
                        spawn_inspect(self.paths.clone(), p, self.tx.clone(), ctx.clone());
                    }
                    if let Some((ref path, ref res)) = self.inspect_result {
                        if res.signature.is_some()
                            && ui
                                .add_enabled(!self.busy, egui::Button::new("拉黑该证书"))
                                .clicked()
                        {
                            self.busy = true;
                            spawn_block_cert(
                                self.paths.clone(),
                                path.clone(),
                                self.tx.clone(),
                                ctx.clone(),
                            );
                        }
                    }
                });

                if let Some((ref path, ref res)) = self.inspect_result {
                    ui.add_space(4.0);
                    let (tag, color) = if res.is_target {
                        ("【命中 360 规则 - 将被拦截】", ACCENT_RED)
                    } else {
                        ("【安全放行】", ACCENT_GREEN)
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(tag).strong().color(color));
                        ui.label(format!("文件: {}", path.display()));
                        if !res.reasons.is_empty() {
                            ui.label(
                                RichText::new(format!("依据: {}", res.reasons.join(", ")))
                                    .color(TEXT_MUTED),
                            );
                        }
                        if let Some(sig) = &res.signature {
                            ui.label(
                                RichText::new(format!("签名: {}", sig.searchable_identity()))
                                    .color(ACCENT_AMBER),
                            );
                        }
                    });
                }
            });
    }

    fn render_tabs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut self.active_tab,
                ActiveTab::Logs,
                format!("📜 拦截与系统日志 ({})", self.snapshot.events.len()),
            );
            ui.selectable_value(&mut self.active_tab, ActiveTab::Stats, "📊 父进程溯源统计");
            let scan_label = match &self.scan_report {
                Some(r) => format!("🔍 全盘扫描结果 ({})", r.total_items()),
                None => "🔍 全盘扫描结果".to_string(),
            };
            ui.selectable_value(&mut self.active_tab, ActiveTab::Scan, scan_label);
        });
        ui.separator();

        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| match self.active_tab {
                ActiveTab::Logs => render_logs_tab(ui, &self.snapshot),
                ActiveTab::Stats => render_stats_tab(ui, &self.snapshot),
                ActiveTab::Scan => render_scan_tab(ui, self.scan_report.as_ref()),
            });
    }

    fn render_dialogs(&mut self, ctx: &egui::Context) {
        if self.confirm_purge_open {
            egui::Window::new("确认执行一键彻底清除")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("将清除系统内扫描到的全部 360 进程、服务、驱动、目录与注册表项，并在清理完成后开启永久防线。");
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("若检测到安全卫士/杀毒内核自保驱动，将自动暂停 BitLocker 单次保护并切入安全模式一次性清理，绝不卡死。")
                            .color(ACCENT_AMBER),
                    );
                    ui.checkbox(&mut self.purge_auto_reboot, "需要安全模式时自动重启（推荐）");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new("确认清除").fill(ACCENT_RED))
                            .clicked()
                        {
                            self.confirm_purge_open = false;
                            self.busy = true;
                            self.status_banner = (true, "正在执行彻底清除流程...".into());
                            spawn_purge(
                                self.paths.clone(),
                                false,
                                self.purge_auto_reboot,
                                self.tx.clone(),
                                ctx.clone(),
                            );
                        }
                        if ui.button("取消").clicked() {
                            self.confirm_purge_open = false;
                        }
                    });
                });
        }

        if self.confirm_uninstall_open {
            egui::Window::new("确认卸载并还原")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("将停止并卸载 Fuck360Guard 守护服务，移除由本工具添加的证书黑名单、IFEO 劫持与目录锁。");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new("确认卸载").fill(ACCENT_RUST))
                            .clicked()
                        {
                            self.confirm_uninstall_open = false;
                            self.busy = true;
                            self.status_banner = (true, "正在卸载守护服务并还原系统项...".into());
                            spawn_uninstall(self.paths.clone(), self.tx.clone(), ctx.clone());
                        }
                        if ui.button("取消").clicked() {
                            self.confirm_uninstall_open = false;
                        }
                    });
                });
        }
    }
}

impl eframe::App for GuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_messages();
        self.handle_dropped_files(ctx);

        // 每 8 秒自动轻量刷新一次服务与日志状态
        if !self.busy && self.last_auto_refresh.elapsed() >= Duration::from_secs(8) {
            self.last_auto_refresh = Instant::now();
            spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
        }

        egui::TopBottomPanel::bottom("status_footer")
            .frame(
                Frame::none()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(egui::Margin::symmetric(12.0, 6.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (ok, ref text) = self.status_banner;
                    if self.busy {
                        ui.spinner();
                    }
                    ui.label(RichText::new(text).size(12.0).color(if ok {
                        ACCENT_GREEN
                    } else {
                        ACCENT_RED
                    }));
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            self.render_header(ui);
            ui.add_space(10.0);
            self.render_metrics_cards(ui);
            ui.add_space(10.0);
            self.render_action_bar(ui, ctx);
            ui.add_space(8.0);
            self.render_inspect_strip(ui, ctx);
            ui.add_space(10.0);
            self.render_tabs(ui);
        });

        self.render_dialogs(ctx);
    }
}
