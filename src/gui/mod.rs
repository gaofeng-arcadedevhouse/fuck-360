pub mod actions;
pub mod tabs;
pub mod theme;
pub mod tray;

use crate::detector::DetectionResult;
use crate::gui::actions::{
    collect_snapshot, spawn_block_cert, spawn_inspect, spawn_install, spawn_purge, spawn_refresh,
    spawn_scan, spawn_toggle_autostart, spawn_uninstall, BgMessage, DashboardSnapshot,
};
use crate::gui::tabs::{render_logs_view, render_metric_card, render_scan_result_card, LogFilter};
use crate::gui::theme::{
    card_frame, configure_style_and_fonts, load_logo_texture, load_window_icon, paint_status_dot,
    BORDER, BRAND_BLUE, BRAND_BLUE_BORDER, BRAND_BLUE_SOFT, CANVAS, DANGER_BG, DANGER_BORDER,
    DANGER_RED, INK_MUTED, INK_PRIMARY, INK_SECONDARY, OK_BG, OK_BORDER, OK_GREEN, SIDEBAR,
    SURFACE, WARN_AMBER, WARN_BG, WARN_BORDER, WINDOW_TITLE,
};
use crate::gui::tray::{TrayCommand, TrayController};
use crate::paths::AppPaths;
use crate::purger::scanner::ScanReport;
use crate::win_ux::{acquire_single_instance_or_focus, open_folder_in_explorer, relaunch_as_admin};
use anyhow::Result;
use eframe::egui::{
    self, Color32, Frame, Margin, RichText, Rounding, ScrollArea, Stroke, TextureHandle, Vec2,
};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavPage {
    Overview,
    Logs,
    Cleaner,
    Settings,
}

/// 启动原生浅色控制面板与系统托盘（start_hidden = true 用于开机自启静默驻留任务栏）
pub fn run_gui(start_hidden: bool) -> Result<()> {
    let _single_instance = match acquire_single_instance_or_focus(WINDOW_TITLE) {
        Some(guard) => guard,
        None => return Ok(()),
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([920.0, 620.0])
        .with_min_inner_size([780.0, 540.0])
        .with_title(WINDOW_TITLE)
        .with_visible(!start_hidden);

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    // 通过 theme_preference 在 configure_style_and_fonts 中锁定清透浅色主题
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(move |cc| {
            configure_style_and_fonts(&cc.egui_ctx);
            let logo = load_logo_texture(&cc.egui_ctx);
            let (tray_tx, tray_rx) = mpsc::channel();
            let tray = TrayController::start(cc.egui_ctx.clone(), tray_tx);
            Ok(Box::new(GuardApp::new(logo, tray, tray_rx)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("启动图形控制面板失败: {e}"))
}

struct GuardApp {
    paths: AppPaths,
    logo: Option<TextureHandle>,
    _tray: Option<TrayController>,
    tray_rx: Receiver<TrayCommand>,
    snapshot: DashboardSnapshot,
    scan_report: Option<ScanReport>,
    inspect_input: String,
    inspect_result: Option<(PathBuf, DetectionResult)>,
    page: NavPage,
    log_filter: LogFilter,
    minimize_to_tray_on_close: bool,
    allow_exit: bool,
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
    fn new(
        logo: Option<TextureHandle>,
        tray: Option<TrayController>,
        tray_rx: Receiver<TrayCommand>,
    ) -> Self {
        let paths = AppPaths::default_paths();
        let snapshot = collect_snapshot(&paths);
        let (tx, rx) = mpsc::channel();
        let init_msg = if snapshot.service_state.eq_ignore_ascii_case("Running") {
            "后台守护服务运行正常。关闭窗口后程序将收起至右下角任务栏托盘。".to_string()
        } else {
            "尚未启用后台守护，点击「开启永久防护」即可开机常驻拦截。".to_string()
        };

        Self {
            paths,
            logo,
            _tray: tray,
            tray_rx,
            snapshot,
            scan_report: None,
            inspect_input: String::new(),
            inspect_result: None,
            page: NavPage::Overview,
            log_filter: LogFilter::All,
            minimize_to_tray_on_close: true,
            allow_exit: false,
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

    fn drain_events(&mut self, ctx: &egui::Context) {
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
                    self.page = NavPage::Cleaner;
                }
                BgMessage::InspectFinished { path, result } => {
                    self.inspect_input = path.to_string_lossy().to_string();
                    self.inspect_result = Some((path, result));
                }
            }
        }

        while let Ok(cmd) = self.tray_rx.try_recv() {
            match cmd {
                TrayCommand::ShowWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
                TrayCommand::TriggerScan => {
                    self.page = NavPage::Cleaner;
                    self.busy = true;
                    self.status_banner = (true, "正在执行全盘扫描...".into());
                    spawn_scan(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
                TrayCommand::QuitTray => {
                    self.allow_exit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    fn handle_close_to_tray(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested())
            && self.minimize_to_tray_on_close
            && !self.allow_exit
            && cfg!(windows)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(first) = dropped.first() {
            if let Some(path) = &first.path {
                self.page = NavPage::Overview;
                self.busy = true;
                self.status_banner = (true, format!("正在检测拖入文件：{} ...", path.display()));
                spawn_inspect(
                    self.paths.clone(),
                    path.clone(),
                    self.tx.clone(),
                    ctx.clone(),
                );
            }
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        let is_running = self.snapshot.service_state.eq_ignore_ascii_case("Running");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if let Some(tex) = &self.logo {
                ui.image((tex.id(), Vec2::splat(36.0)));
            }
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("fuck-360")
                        .size(16.5)
                        .strong()
                        .color(INK_PRIMARY),
                );
                ui.label(
                    RichText::new(format!("v{}  系统守护", env!("CARGO_PKG_VERSION")))
                        .size(11.0)
                        .color(INK_SECONDARY),
                );
            });
        });

        ui.add_space(18.0);
        self.nav_item(ui, NavPage::Overview, "防护概览", None);
        self.nav_item(
            ui,
            NavPage::Logs,
            "拦截记录",
            Some(self.snapshot.events.len()),
        );
        self.nav_item(
            ui,
            NavPage::Cleaner,
            "深度清理",
            self.scan_report.as_ref().map(|r| r.total_items()),
        );
        self.nav_item(ui, NavPage::Settings, "托盘与设置", None);

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(4.0);
            Frame::none()
                .fill(SURFACE)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::symmetric(10.0, 9.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        paint_status_dot(ui, if is_running { OK_GREEN } else { WARN_AMBER }, 4.0);
                        ui.label(
                            RichText::new(if is_running {
                                "后台守护运行中"
                            } else {
                                "防护未开启"
                            })
                            .size(12.0)
                            .strong()
                            .color(if is_running {
                                OK_GREEN
                            } else {
                                WARN_AMBER
                            }),
                        );
                    });
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("关闭窗口将收至任务栏托盘")
                            .size(10.5)
                            .color(INK_MUTED),
                    );
                });
        });
    }

    fn nav_item(&mut self, ui: &mut egui::Ui, target: NavPage, label: &str, badge: Option<usize>) {
        let selected = self.page == target;
        let fill = if selected {
            BRAND_BLUE_SOFT
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if selected {
            Stroke::new(1.0_f32, BRAND_BLUE_BORDER)
        } else {
            Stroke::NONE
        };

        let resp = Frame::none()
            .fill(fill)
            .stroke(stroke)
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::symmetric(12.0, 9.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let text_color = if selected { BRAND_BLUE } else { INK_PRIMARY };
                    ui.label(RichText::new(label).size(13.5).strong().color(text_color));
                    if let Some(count) = badge {
                        if count > 0 {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(count.to_string()).size(11.5).color(
                                            if selected { BRAND_BLUE } else { INK_SECONDARY },
                                        ),
                                    );
                                },
                            );
                        }
                    }
                });
            })
            .response
            .interact(egui::Sense::click());

        if resp.clicked() {
            self.page = target;
        }
        ui.add_space(4.0);
    }

    fn render_admin_notice(&self, ui: &mut egui::Ui) {
        if self.snapshot.is_admin {
            return;
        }
        Frame::none()
            .fill(WARN_BG)
            .stroke(Stroke::new(1.0_f32, WARN_BORDER))
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    paint_status_dot(ui, WARN_AMBER, 4.0);
                    ui.label(
                        RichText::new(
                            "当前为只读普通权限，安装防护、拉黑证书与清理需要管理员权限。",
                        )
                        .size(12.5)
                        .color(INK_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let btn = egui::Button::new(
                            RichText::new("获取管理员权限")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(WARN_AMBER)
                        .rounding(Rounding::same(6.0));
                        if ui.add(btn).clicked() && relaunch_as_admin("--gui-no-elevate") {
                            std::process::exit(0);
                        }
                    });
                });
            });
        ui.add_space(12.0);
    }

    fn render_overview_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let is_running = self.snapshot.service_state.eq_ignore_ascii_case("Running");
        let (hero_bg, hero_bd, hero_accent, hero_title, hero_desc) = if is_running {
            (
                OK_BG,
                OK_BORDER,
                OK_GREEN,
                "系统正处于永久保护中",
                "后台守护服务独立运行，即使关闭本窗口，仍会以极低开销静默拦截所有 360 安装包。",
            )
        } else {
            (
                BRAND_BLUE_SOFT,
                BRAND_BLUE_BORDER,
                BRAND_BLUE,
                "尚未开启永久后台防护",
                "点击右侧按钮一键启用四层防线、后台守护服务与开机托盘自启，彻底告别捆绑安装。",
            )
        };

        Frame::none()
            .fill(hero_bg)
            .stroke(Stroke::new(1.0_f32, hero_bd))
            .rounding(Rounding::same(12.0))
            .inner_margin(Margin::same(18.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            paint_status_dot(ui, hero_accent, 5.0);
                            ui.label(
                                RichText::new(hero_title)
                                    .size(18.0)
                                    .strong()
                                    .color(INK_PRIMARY),
                            );
                        });
                        ui.add_space(4.0);
                        ui.label(RichText::new(hero_desc).size(12.5).color(INK_SECONDARY));
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_enabled_ui(!self.busy, |ui| {
                            let primary_text = if is_running {
                                "重新校验防线"
                            } else {
                                "开启永久防护"
                            };
                            let btn = egui::Button::new(
                                RichText::new(primary_text).strong().color(Color32::WHITE),
                            )
                            .fill(BRAND_BLUE)
                            .min_size(Vec2::new(124.0, 36.0))
                            .rounding(Rounding::same(8.0));
                            if ui.add(btn).clicked() {
                                self.busy = true;
                                self.status_banner =
                                    (true, "正在部署四层防线、守护服务与开机自启...".into());
                                spawn_install(self.paths.clone(), self.tx.clone(), ctx.clone());
                            }

                            if ui
                                .add(egui::Button::new("刷新").min_size(Vec2::new(64.0, 36.0)))
                                .clicked()
                            {
                                self.busy = true;
                                spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
                            }
                        });
                    });
                });
            });

        ui.add_space(14.0);
        let sh = &self.snapshot.shield;
        ui.columns(4, |cols| {
            render_metric_card(
                &mut cols[0],
                "后台守护服务",
                if is_running { "运行中" } else { "未运行" },
                if is_running { OK_GREEN } else { WARN_AMBER },
                "事件驱动 · 极低内存",
            );
            render_metric_card(
                &mut cols[1],
                "入口拦截列表",
                &format!("{} / {}", sh.ifeo_active, sh.ifeo_managed),
                if sh.ifeo_active > 0 {
                    OK_GREEN
                } else {
                    INK_MUTED
                },
                "高频安装包 0 消耗拦截",
            );
            render_metric_card(
                &mut cols[2],
                "签名证书黑名单",
                &format!("{} 张", sh.blocked_certs_active),
                if sh.blocked_certs_active > 0 {
                    BRAND_BLUE
                } else {
                    INK_MUTED
                },
                "命中新包自动封禁证书",
            );
            render_metric_card(
                &mut cols[3],
                "安装目录保护",
                &format!("{} 处", sh.locked_dirs_managed),
                if sh.locked_dirs_managed > 0 {
                    OK_GREEN
                } else {
                    INK_MUTED
                },
                "阻断默认目录静默释放",
            );
        });

        ui.add_space(14.0);
        self.render_inspect_card(ui, ctx);
    }

    fn render_inspect_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("文件安全检测（直接拖入任意 .exe 到窗口即可验明正身）")
                    .size(13.5)
                    .strong()
                    .color(INK_PRIMARY),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let edit_w = (ui.available_width() - 180.0).max(240.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.inspect_input)
                        .hint_text(r"粘贴或拖入 .exe 路径，例如 C:\Downloads\setup.exe")
                        .desired_width(edit_w),
                );
                let check_btn =
                    egui::Button::new(RichText::new("开始检测").strong().color(Color32::WHITE))
                        .fill(BRAND_BLUE)
                        .min_size(Vec2::new(82.0, 28.0));
                if ui.add_enabled(!self.busy, check_btn).clicked()
                    && !self.inspect_input.trim().is_empty()
                {
                    let p = PathBuf::from(self.inspect_input.trim().trim_matches('"'));
                    self.busy = true;
                    spawn_inspect(self.paths.clone(), p, self.tx.clone(), ctx.clone());
                }
                if let Some((ref path, ref res)) = self.inspect_result {
                    if res.signature.is_some()
                        && ui
                            .add_enabled(
                                !self.busy,
                                egui::Button::new("封禁证书").min_size(Vec2::new(80.0, 28.0)),
                            )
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
                ui.add_space(10.0);
                let (bg, bd, fg, label) = if res.is_target {
                    (
                        DANGER_BG,
                        DANGER_BORDER,
                        DANGER_RED,
                        "命中 360 规则（将被拦截）",
                    )
                } else {
                    (OK_BG, OK_BORDER, OK_GREEN, "安全放行（未命中规则）")
                };
                Frame::none()
                    .fill(bg)
                    .stroke(Stroke::new(1.0_f32, bd))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(label).strong().color(fg));
                            ui.label(RichText::new(path.display().to_string()).color(INK_PRIMARY));
                        });
                        if let Some(sig) = &res.signature {
                            ui.label(
                                RichText::new(format!(
                                    "数字签名主体：{}",
                                    sig.searchable_identity()
                                ))
                                .size(12.0)
                                .color(INK_SECONDARY),
                            );
                        }
                        if !res.reasons.is_empty() {
                            ui.label(
                                RichText::new(format!("判定依据：{}", res.reasons.join(" / ")))
                                    .size(12.0)
                                    .color(INK_SECONDARY),
                            );
                        }
                    });
            }
        });
    }

    fn render_logs_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("拦截与系统记录")
                    .size(18.0)
                    .strong()
                    .color(INK_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("打开日志目录").clicked() {
                    open_folder_in_explorer(&self.paths.logs_dir);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("刷新"))
                    .clicked()
                {
                    self.busy = true;
                    spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
            });
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.log_filter, LogFilter::All, "全部记录");
            ui.selectable_value(
                &mut self.log_filter,
                LogFilter::BlockedOnly,
                "仅看拦截与清理",
            );
            ui.selectable_value(
                &mut self.log_filter,
                LogFilter::ParentStats,
                "父进程来源统计",
            );
        });
        ui.add_space(8.0);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                render_logs_view(ui, &self.snapshot, self.log_filter);
            });
    }

    fn render_cleaner_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("已安装 360 深度清理")
                        .size(18.0)
                        .strong()
                        .color(INK_PRIMARY),
                );
                ui.label(
                    RichText::new("先扫描预览确认命中列表，再决定是否执行一键连根拔起。")
                        .size(12.5)
                        .color(INK_SECONDARY),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(!self.busy, |ui| {
                    let purge_btn = egui::Button::new(
                        RichText::new("一键彻底清除").strong().color(Color32::WHITE),
                    )
                    .fill(DANGER_RED)
                    .min_size(Vec2::new(116.0, 34.0))
                    .rounding(Rounding::same(7.0));
                    if ui.add(purge_btn).clicked() {
                        self.confirm_purge_open = true;
                    }

                    let scan_btn =
                        egui::Button::new(RichText::new("开始全盘扫描").strong().color(BRAND_BLUE))
                            .fill(BRAND_BLUE_SOFT)
                            .stroke(Stroke::new(1.0_f32, BRAND_BLUE_BORDER))
                            .min_size(Vec2::new(116.0, 34.0))
                            .rounding(Rounding::same(7.0));
                    if ui.add(scan_btn).clicked() {
                        self.busy = true;
                        self.status_banner =
                            (true, "正在扫描系统中的 360 进程、服务与残留...".into());
                        spawn_scan(self.paths.clone(), self.tx.clone(), ctx.clone());
                    }
                });
            });
        });

        ui.add_space(12.0);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                render_scan_result_card(ui, self.scan_report.as_ref());
            });
    }

    fn render_settings_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(
            RichText::new("托盘与系统设置")
                .size(18.0)
                .strong()
                .color(INK_PRIMARY),
        );
        ui.add_space(10.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("启动与任务栏托盘")
                    .size(14.0)
                    .strong()
                    .color(INK_PRIMARY),
            );
            ui.add_space(8.0);

            let mut autostart = self.snapshot.autostart_enabled;
            if ui
                .add_enabled(
                    !self.busy,
                    egui::Checkbox::new(
                        &mut autostart,
                        "开机自动启动并静默驻留任务栏托盘（随时点击图标查看状态）",
                    ),
                )
                .changed()
            {
                self.busy = true;
                spawn_toggle_autostart(self.paths.clone(), autostart, self.tx.clone(), ctx.clone());
            }

            ui.add_space(4.0);
            ui.checkbox(
                &mut self.minimize_to_tray_on_close,
                "点击右上角关闭按钮时最小化到任务栏托盘，不退出托盘程序",
            );
        });

        ui.add_space(12.0);
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("规则与数据目录")
                    .size(14.0)
                    .strong()
                    .color(INK_PRIMARY),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("规则文件：{}", self.paths.rules_file.display()))
                    .size(12.0)
                    .color(INK_SECONDARY),
            );
            ui.label(
                RichText::new(format!("日志目录：{}", self.paths.logs_dir.display()))
                    .size(12.0)
                    .color(INK_SECONDARY),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("打开数据与规则目录").clicked() {
                    open_folder_in_explorer(&self.paths.data_dir);
                }
                if ui.button("打开日志目录").clicked() {
                    open_folder_in_explorer(&self.paths.logs_dir);
                }
            });
        });

        ui.add_space(12.0);
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("完整卸载与还原")
                            .size(14.0)
                            .strong()
                            .color(DANGER_RED),
                    );
                    ui.label(
                        RichText::new("停止并移除后台守护服务、开机自启项及本工具写入的全部规则。")
                            .size(12.0)
                            .color(INK_SECONDARY),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let btn = egui::Button::new(RichText::new("卸载并还原").color(DANGER_RED))
                        .fill(DANGER_BG)
                        .stroke(Stroke::new(1.0_f32, DANGER_BORDER))
                        .min_size(Vec2::new(104.0, 32.0));
                    if ui.add_enabled(!self.busy, btn).clicked() {
                        self.confirm_uninstall_open = true;
                    }
                });
            });
        });
    }

    fn render_dialogs(&mut self, ctx: &egui::Context) {
        if self.confirm_purge_open {
            egui::Window::new("确认执行一键彻底清除")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(420.0);
                    ui.label("将清除系统内扫描到的全部 360 进程、服务、驱动、目录与注册表项，并在清理后开启永久防线。");
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("若检测到内核自保驱动，将自动暂停 BitLocker 单次保护并切入安全模式一次性清理，绝不卡死。")
                            .size(12.0)
                            .color(WARN_AMBER),
                    );
                    ui.add_space(6.0);
                    ui.checkbox(&mut self.purge_auto_reboot, "需要安全模式时自动重启（推荐）");
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let confirm = egui::Button::new(
                            RichText::new("确认清除").strong().color(Color32::WHITE),
                        )
                        .fill(DANGER_RED);
                        if ui.add(confirm).clicked() {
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
                    ui.set_max_width(400.0);
                    ui.label("将停止并卸载后台守护服务，移除本工具添加的证书黑名单、入口拦截、目录锁及开机自启。");
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let confirm = egui::Button::new(
                            RichText::new("确认卸载").strong().color(Color32::WHITE),
                        )
                        .fill(DANGER_RED);
                        if ui.add(confirm).clicked() {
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
        self.drain_events(ctx);
        self.handle_close_to_tray(ctx);
        self.handle_dropped_files(ctx);

        if !self.busy && self.last_auto_refresh.elapsed() >= Duration::from_secs(8) {
            self.last_auto_refresh = Instant::now();
            spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
        }

        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                Frame::none()
                    .fill(SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(16.0, 7.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (ok, ref text) = self.status_banner;
                    if self.busy {
                        ui.spinner();
                    } else {
                        paint_status_dot(ui, if ok { OK_GREEN } else { DANGER_RED }, 3.5);
                    }
                    ui.label(RichText::new(text).size(12.0).color(if ok {
                        INK_SECONDARY
                    } else {
                        DANGER_RED
                    }));
                });
            });

        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(196.0)
            .frame(
                Frame::none()
                    .fill(SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::same(14.0)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui);
            });

        egui::CentralPanel::default()
            .frame(Frame::none().fill(CANVAS).inner_margin(Margin::same(20.0)))
            .show(ctx, |ui| {
                self.render_admin_notice(ui);
                match self.page {
                    NavPage::Overview => self.render_overview_page(ui, ctx),
                    NavPage::Logs => self.render_logs_page(ui, ctx),
                    NavPage::Cleaner => self.render_cleaner_page(ui, ctx),
                    NavPage::Settings => self.render_settings_page(ui, ctx),
                }
            });

        self.render_dialogs(ctx);
    }
}
