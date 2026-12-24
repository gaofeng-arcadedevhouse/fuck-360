pub mod actions;
pub mod tabs;
pub mod theme;
pub mod tray;

use crate::detector::DetectionResult;
use crate::gui::actions::{
    collect_snapshot, spawn_apply_update, spawn_block_cert, spawn_check_update, spawn_inspect,
    spawn_install, spawn_pause_service, spawn_purge, spawn_refresh, spawn_scan,
    spawn_stop_service_and_exit, spawn_toggle_autostart, spawn_uninstall, BgMessage,
    DashboardSnapshot,
};
use crate::gui::tabs::{
    render_logs_view, render_metric_card, render_notice_pill, render_scan_result_card, LogFilter,
};
use crate::gui::theme::{
    card_frame, configure_style_and_fonts, load_logo_texture, load_window_icon, paint_status_dot,
    BORDER, BRAND_BLUE, BTN_DARK, CANVAS, DANGER_BG, DANGER_BORDER, DANGER_RED, INK_MUTED,
    INK_PRIMARY, INK_SECONDARY, INPUT_BG, NAV_ACTIVE_BG, OK_BG, OK_BORDER, OK_GREEN, SIDEBAR,
    SURFACE, WARN_AMBER, WARN_BG, WARN_BORDER, WINDOW_TITLE,
};
use crate::gui::tray::{TrayCommand, TrayController, ALLOW_PROCESS_EXIT};
use crate::paths::AppPaths;
use crate::purger::scanner::ScanReport;
use crate::updater::UpdateInfo;
use crate::win_ux::{
    acquire_single_instance_or_focus, hide_current_window, open_folder_in_explorer,
    post_close_to_current_window, relaunch_as_admin, show_and_focus_current_window,
};
use anyhow::Result;
use eframe::egui::{
    self, Align, Color32, Frame, Layout, Margin, RichText, Rounding, ScrollArea, Stroke,
    TextureHandle, Vec2,
};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavPage {
    Overview,
    Logs,
    Cleaner,
    Settings,
}

pub fn run_gui(start_hidden: bool) -> Result<()> {
    let _single_instance = match acquire_single_instance_or_focus(WINDOW_TITLE) {
        Some(guard) => guard,
        None => return Ok(()),
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([900.0, 580.0])
        .with_min_inner_size([780.0, 520.0])
        .with_title(WINDOW_TITLE)
        .with_visible(!start_hidden);

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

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
            Ok(Box::new(GuardApp::new(
                logo,
                tray,
                tray_rx,
                cc.egui_ctx.clone(),
            )))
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
    busy: bool,
    checking_update: bool,
    applying_update: bool,
    update_info: Option<UpdateInfo>,
    notice: Option<(bool, String)>,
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
        ctx: egui::Context,
    ) -> Self {
        ALLOW_PROCESS_EXIT.store(false, Ordering::SeqCst);
        let paths = AppPaths::default_paths();
        let snapshot = collect_snapshot(&paths);
        let (tx, rx) = mpsc::channel();

        // 启动后后台静默检查一次是否有新版本（无打扰，仅在有新版本时点亮侧边栏升级按钮）
        spawn_check_update(true, tx.clone(), ctx);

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
            busy: false,
            checking_update: true,
            applying_update: false,
            update_info: None,
            notice: None,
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
                    self.notice = Some((ok, message));
                    self.busy = false;
                    self.applying_update = false;
                }
                BgMessage::ScanFinished(rep) => {
                    self.scan_report = Some(rep);
                    self.page = NavPage::Cleaner;
                }
                BgMessage::InspectFinished { path, result } => {
                    self.inspect_input = path.to_string_lossy().to_string();
                    self.inspect_result = Some((path, result));
                }
                BgMessage::UpdateChecked { result, silent } => {
                    self.checking_update = false;
                    match result {
                        Ok(info) => {
                            if info.has_update {
                                self.notice = Some((
                                    true,
                                    format!(
                                        "发现新版本 {}（当前 v{}），点击左下角「立即更新」即可一键升级。",
                                        info.latest_tag, info.current_version
                                    ),
                                ));
                            } else if !silent {
                                self.notice = Some((
                                    true,
                                    format!("当前已是最新版本（v{}）。", info.current_version),
                                ));
                            }
                            self.update_info = Some(info);
                        }
                        Err(err) => {
                            if !silent {
                                self.notice = Some((false, format!("检查更新失败：{err}")));
                            }
                        }
                    }
                }
                BgMessage::ReadyToExit => {
                    ALLOW_PROCESS_EXIT.store(true, Ordering::SeqCst);
                    post_close_to_current_window(WINDOW_TITLE);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        while let Ok(cmd) = self.tray_rx.try_recv() {
            match cmd {
                TrayCommand::ShowWindow => {
                    show_and_focus_current_window(WINDOW_TITLE);
                    spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
                TrayCommand::StartGuard => {
                    self.busy = true;
                    spawn_install(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
                TrayCommand::PauseGuard => {
                    self.notice = Some((true, "已通过任务栏托盘暂停后台防护服务。".into()));
                    spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
                TrayCommand::TriggerScan => {
                    self.page = NavPage::Cleaner;
                    self.busy = true;
                    spawn_scan(self.paths.clone(), self.tx.clone(), ctx.clone());
                }
                TrayCommand::CheckUpdate => {
                    self.checking_update = true;
                    self.notice = Some((true, "正在连接 GitHub 检查最新版本...".into()));
                    spawn_check_update(false, self.tx.clone(), ctx.clone());
                }
                TrayCommand::QuitTrayOnly | TrayCommand::StopGuardAndExit => {
                    ALLOW_PROCESS_EXIT.store(true, Ordering::SeqCst);
                }
            }
        }
    }

    fn handle_window_close(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested()) {
            return;
        }
        if ALLOW_PROCESS_EXIT.load(Ordering::SeqCst)
            || !self.minimize_to_tray_on_close
            || !cfg!(windows)
        {
            return;
        }
        // 拦截右上角 × 关闭事件，改用原生 Win32 SW_HIDE 隐藏到任务栏托盘
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        hide_current_window(WINDOW_TITLE);
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(first) = dropped.first() {
            if let Some(path) = &first.path {
                self.page = NavPage::Overview;
                self.busy = true;
                spawn_inspect(
                    self.paths.clone(),
                    path.clone(),
                    self.tx.clone(),
                    ctx.clone(),
                );
            }
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if let Some(tex) = &self.logo {
                ui.image((tex.id(), Vec2::splat(32.0)));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(
                    RichText::new("fuck-360")
                        .size(15.5)
                        .strong()
                        .color(INK_PRIMARY),
                );
                ui.label(
                    RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .size(11.0)
                        .color(INK_MUTED),
                );
            });
        });

        ui.add_space(22.0);
        self.nav_button(ui, NavPage::Overview, "概览", None);
        self.nav_button(
            ui,
            NavPage::Logs,
            "拦截记录",
            Some(self.snapshot.events.len()),
        );
        self.nav_button(
            ui,
            NavPage::Cleaner,
            "深度清理",
            self.scan_report.as_ref().map(|r| r.total_items()),
        );
        self.nav_button(ui, NavPage::Settings, "设置", None);

        // 严格正向推至底部，依次放置「检查更新 / 立即更新」与「停止服务并退出」
        let remain = (ui.available_height() - 80.0).max(12.0);
        ui.add_space(remain);

        self.render_sidebar_update_button(ui, ctx);
        ui.add_space(6.0);

        let quit_btn =
            egui::Button::new(RichText::new("停止服务并退出").size(12.5).color(DANGER_RED))
                .fill(SURFACE)
                .stroke(Stroke::new(1.0_f32, DANGER_BORDER))
                .rounding(Rounding::same(7.0))
                .min_size(Vec2::new(ui.available_width(), 34.0));

        if ui.add_enabled(!self.busy, quit_btn).clicked() {
            self.busy = true;
            self.notice = Some((true, "正在停止后台守护服务并退出...".into()));
            spawn_stop_service_and_exit(self.tx.clone(), ctx.clone());
        }
    }

    fn render_sidebar_update_button(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let has_new = self
            .update_info
            .as_ref()
            .filter(|i| i.has_update)
            .map(|i| i.latest_tag.clone());

        let enabled = !self.busy && !self.checking_update && !self.applying_update;
        if let Some(tag) = has_new {
            let label = if self.applying_update {
                "正在下载更新...".to_string()
            } else {
                format!("立即更新 {tag}")
            };
            let btn = egui::Button::new(
                RichText::new(label)
                    .size(12.5)
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(BRAND_BLUE)
            .rounding(Rounding::same(7.0))
            .min_size(Vec2::new(ui.available_width(), 34.0));

            if ui.add_enabled(enabled, btn).clicked() {
                self.applying_update = true;
                self.busy = true;
                self.notice = Some((true, format!("正在下载并校验 {tag} 更新包...")));
                spawn_apply_update(self.paths.clone(), tag, self.tx.clone(), ctx.clone());
            }
        } else {
            let label = if self.checking_update {
                "检查更新中..."
            } else {
                "检查更新"
            };
            let btn = egui::Button::new(RichText::new(label).size(12.5).color(INK_PRIMARY))
                .fill(SURFACE)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(7.0))
                .min_size(Vec2::new(ui.available_width(), 34.0));

            if ui.add_enabled(enabled, btn).clicked() {
                self.checking_update = true;
                self.notice = Some((true, "正在连接 GitHub 检查最新版本...".into()));
                spawn_check_update(false, self.tx.clone(), ctx.clone());
            }
        }
    }

    fn nav_button(
        &mut self,
        ui: &mut egui::Ui,
        target: NavPage,
        label: &str,
        count: Option<usize>,
    ) {
        let active = self.page == target;
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 36.0), egui::Sense::click());
        let hovered = resp.hovered();

        if active {
            ui.painter()
                .rect_filled(rect, Rounding::same(7.0), NAV_ACTIVE_BG);
            let bar = egui::Rect::from_min_size(
                egui::pos2(rect.left() + 2.0, rect.center().y - 8.0),
                Vec2::new(3.0, 16.0),
            );
            ui.painter()
                .rect_filled(bar, Rounding::same(1.5), BRAND_BLUE);
        } else if hovered {
            ui.painter()
                .rect_filled(rect, Rounding::same(7.0), Color32::from_rgb(248, 250, 252));
        }

        let text_color = if active { INK_PRIMARY } else { INK_SECONDARY };
        let font_id = egui::FontId::proportional(13.5);
        ui.painter().text(
            egui::pos2(rect.left() + 14.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            font_id,
            text_color,
        );

        if let Some(n) = count {
            if n > 0 {
                ui.painter().text(
                    egui::pos2(rect.right() - 12.0, rect.center().y),
                    egui::Align2::RIGHT_CENTER,
                    n.to_string(),
                    egui::FontId::proportional(11.5),
                    if active { BRAND_BLUE } else { INK_MUTED },
                );
            }
        }

        if resp.clicked() {
            self.page = target;
        }
        ui.add_space(2.0);
    }

    fn render_top_notices(&mut self, ui: &mut egui::Ui) {
        if !self.snapshot.is_admin {
            Frame::none()
                .fill(WARN_BG)
                .stroke(Stroke::new(1.0_f32, WARN_BORDER))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::symmetric(14.0, 9.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let total_w = ui.available_width();
                    let btn_w = 114.0;
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(
                            Vec2::new((total_w - btn_w - 12.0).max(160.0), 28.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(
                                        "当前以普通权限运行，管理服务与防护规则需管理员权限。",
                                    )
                                    .size(12.5)
                                    .color(WARN_AMBER),
                                );
                            },
                        );
                        let btn = egui::Button::new(
                            RichText::new("获取管理员权限")
                                .size(12.0)
                                .color(Color32::WHITE),
                        )
                        .fill(WARN_AMBER)
                        .min_size(Vec2::new(btn_w, 28.0));
                        if ui.add(btn).clicked() && relaunch_as_admin("--gui-no-elevate") {
                            ALLOW_PROCESS_EXIT.store(true, Ordering::SeqCst);
                            std::process::exit(0);
                        }
                    });
                });
            ui.add_space(10.0);
        }

        if let Some((ok, ref msg)) = self.notice {
            render_notice_pill(ui, ok, msg);
            ui.add_space(10.0);
        }
    }

    fn render_overview_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let is_running = self.snapshot.service_state.eq_ignore_ascii_case("Running");

        // 1. 极简纯白主控状态卡（严格左右分区限宽，彻底杜绝文字与按钮重叠穿模）
        card_frame().show(ui, |ui| {
            let total_w = ui.available_width();
            let right_w = if is_running { 196.0 } else { 112.0 };
            let left_w = (total_w - right_w - 18.0).max(200.0);

            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 46.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.horizontal(|ui| {
                            paint_status_dot(
                                ui,
                                if is_running { OK_GREEN } else { WARN_AMBER },
                                4.5,
                            );
                            ui.label(
                                RichText::new(if is_running {
                                    "后台防护运行中"
                                } else {
                                    "后台防护未运行"
                                })
                                .size(17.0)
                                .strong()
                                .color(INK_PRIMARY),
                            );
                        });
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(if is_running {
                                "实时监控并拦截 360 全系软件安装  ·  关闭窗口后自动收至任务栏托盘"
                            } else {
                                "服务当前已停止，点击右侧按钮立即启用四层防线与后台常驻守护"
                            })
                            .size(12.5)
                            .color(INK_SECONDARY),
                        );
                    },
                );

                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, 46.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        ui.add_enabled_ui(!self.busy, |ui| {
                            if is_running {
                                let verify_btn = egui::Button::new(
                                    RichText::new("重新校验").size(12.5).color(Color32::WHITE),
                                )
                                .fill(BTN_DARK)
                                .rounding(Rounding::same(7.0))
                                .min_size(Vec2::new(92.0, 34.0));
                                if ui.add(verify_btn).clicked() {
                                    self.busy = true;
                                    spawn_install(self.paths.clone(), self.tx.clone(), ctx.clone());
                                }

                                let pause_btn = egui::Button::new(
                                    RichText::new("暂停服务").size(12.5).color(INK_PRIMARY),
                                )
                                .fill(SURFACE)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(Rounding::same(7.0))
                                .min_size(Vec2::new(92.0, 34.0));
                                if ui.add(pause_btn).clicked() {
                                    self.busy = true;
                                    spawn_pause_service(
                                        self.paths.clone(),
                                        self.tx.clone(),
                                        ctx.clone(),
                                    );
                                }
                            } else {
                                let start_btn = egui::Button::new(
                                    RichText::new("开启防护")
                                        .size(13.0)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(BRAND_BLUE)
                                .rounding(Rounding::same(7.0))
                                .min_size(Vec2::new(104.0, 34.0));
                                if ui.add(start_btn).clicked() {
                                    self.busy = true;
                                    spawn_install(self.paths.clone(), self.tx.clone(), ctx.clone());
                                }
                            }
                        });
                    },
                );
            });
        });

        ui.add_space(12.0);

        // 2. 四列严格等高极简指标白卡
        let sh = &self.snapshot.shield;
        ui.columns(4, |cols| {
            render_metric_card(
                &mut cols[0],
                "守护服务",
                if is_running { "运行中" } else { "已停止" },
                if is_running { OK_GREEN } else { INK_MUTED },
            );
            render_metric_card(
                &mut cols[1],
                "入口规则",
                &format!("{} / {}", sh.ifeo_active, sh.ifeo_managed),
                INK_PRIMARY,
            );
            render_metric_card(
                &mut cols[2],
                "封禁证书",
                &format!("{} 张", sh.blocked_certs_active),
                INK_PRIMARY,
            );
            render_metric_card(
                &mut cols[3],
                "目录保护",
                &format!("{} 处", sh.locked_dirs_managed),
                INK_PRIMARY,
            );
        });

        ui.add_space(12.0);

        // 3. 文件检测白卡（输入框与右侧按钮严格 34px 同高对齐）
        self.render_inspect_card(ui, ctx);
    }

    fn render_inspect_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("文件检测")
                        .size(14.0)
                        .strong()
                        .color(INK_PRIMARY),
                );
                ui.label(
                    RichText::new("支持将任意 .exe 直接拖入窗口")
                        .size(12.0)
                        .color(INK_MUTED),
                );
            });
            ui.add_space(10.0);

            let has_cert = self
                .inspect_result
                .as_ref()
                .map(|(_, r)| r.signature.is_some())
                .unwrap_or(false);
            let buttons_w = if has_cert { 176.0 } else { 84.0 };
            let input_w = (ui.available_width() - buttons_w - 10.0).max(180.0);

            ui.horizontal(|ui| {
                // 34px 固定高度圆角输入容器，与右侧 34px 按钮严格处于同一水平线
                Frame::none()
                    .fill(INPUT_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .rounding(Rounding::same(7.0))
                    .inner_margin(Margin::symmetric(10.0, 7.0))
                    .show(ui, |ui| {
                        ui.set_width((input_w - 22.0).max(120.0));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.inspect_input)
                                .frame(false)
                                .hint_text(r"粘贴文件路径，例如 C:\Downloads\setup.exe")
                                .desired_width(f32::INFINITY),
                        );
                    });

                let detect_btn =
                    egui::Button::new(RichText::new("检测").size(12.5).color(Color32::WHITE))
                        .fill(BTN_DARK)
                        .rounding(Rounding::same(7.0))
                        .min_size(Vec2::new(78.0, 34.0));

                if ui.add_enabled(!self.busy, detect_btn).clicked()
                    && !self.inspect_input.trim().is_empty()
                {
                    let p = PathBuf::from(self.inspect_input.trim().trim_matches('"'));
                    self.busy = true;
                    spawn_inspect(self.paths.clone(), p, self.tx.clone(), ctx.clone());
                }

                if let Some((ref path, ref res)) = self.inspect_result {
                    if res.signature.is_some() {
                        let block_btn = egui::Button::new(RichText::new("封禁证书").size(12.5))
                            .rounding(Rounding::same(7.0))
                            .min_size(Vec2::new(84.0, 34.0));
                        if ui.add_enabled(!self.busy, block_btn).clicked() {
                            self.busy = true;
                            spawn_block_cert(
                                self.paths.clone(),
                                path.clone(),
                                self.tx.clone(),
                                ctx.clone(),
                            );
                        }
                    }
                }
            });

            if let Some((ref path, ref res)) = self.inspect_result {
                ui.add_space(10.0);
                let (bg, bd, fg, tag) = if res.is_target {
                    (
                        DANGER_BG,
                        DANGER_BORDER,
                        DANGER_RED,
                        "命中 360 规则（将被拦截）",
                    )
                } else {
                    (OK_BG, OK_BORDER, OK_GREEN, "未命中规则（安全放行）")
                };
                Frame::none()
                    .fill(bg)
                    .stroke(Stroke::new(1.0_f32, bd))
                    .rounding(Rounding::same(7.0))
                    .inner_margin(Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!("{tag}  ·  {}", path.display()))
                                .size(12.0)
                                .strong()
                                .color(fg),
                        );
                        if let Some(sig) = &res.signature {
                            ui.label(
                                RichText::new(format!("签名主体：{}", sig.searchable_identity()))
                                    .size(11.5)
                                    .color(INK_SECONDARY),
                            );
                        }
                    });
            }
        });
    }

    fn render_logs_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let total_w = ui.available_width();
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(
                Vec2::new((total_w - 170.0).max(200.0), 32.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.selectable_value(&mut self.log_filter, LogFilter::All, "全部记录");
                    ui.selectable_value(&mut self.log_filter, LogFilter::BlockedOnly, "仅看拦截");
                    ui.selectable_value(&mut self.log_filter, LogFilter::ParentStats, "来源排行");
                },
            );
            ui.allocate_ui_with_layout(
                Vec2::new(160.0, 32.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if ui.button("打开目录").clicked() {
                        open_folder_in_explorer(&self.paths.logs_dir);
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("刷新"))
                        .clicked()
                    {
                        self.busy = true;
                        spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
                    }
                },
            );
        });
        ui.add_space(10.0);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                render_logs_view(ui, &self.snapshot, self.log_filter);
            });
    }

    fn render_cleaner_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card_frame().show(ui, |ui| {
            let total_w = ui.available_width();
            let right_w = 212.0;
            let left_w = (total_w - right_w - 16.0).max(180.0);
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 42.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.label(RichText::new("深度清理已安装组件").size(15.0).strong());
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(
                                "先全盘扫描预览清单，遇到内核自保驱动时自动走安全模式拔除。",
                            )
                            .size(12.0)
                            .color(INK_SECONDARY),
                        );
                    },
                );
                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, 42.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        ui.add_enabled_ui(!self.busy, |ui| {
                            let purge_btn = egui::Button::new(
                                RichText::new("彻底清除").size(12.5).color(Color32::WHITE),
                            )
                            .fill(DANGER_RED)
                            .rounding(Rounding::same(7.0))
                            .min_size(Vec2::new(98.0, 34.0));
                            if ui.add(purge_btn).clicked() {
                                self.confirm_purge_open = true;
                            }

                            let scan_btn = egui::Button::new(
                                RichText::new("全盘扫描").size(12.5).color(Color32::WHITE),
                            )
                            .fill(BTN_DARK)
                            .rounding(Rounding::same(7.0))
                            .min_size(Vec2::new(98.0, 34.0));
                            if ui.add(scan_btn).clicked() {
                                self.busy = true;
                                spawn_scan(self.paths.clone(), self.tx.clone(), ctx.clone());
                            }
                        });
                    },
                );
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
        card_frame().show(ui, |ui| {
            let total_w = ui.available_width();
            let has_new = self
                .update_info
                .as_ref()
                .filter(|i| i.has_update)
                .map(|i| i.latest_tag.clone());
            let right_w = if has_new.is_some() { 206.0 } else { 104.0 };
            let left_w = (total_w - right_w - 16.0).max(180.0);

            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 40.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.label(
                            RichText::new(format!(
                                "版本与在线更新（当前 v{}）",
                                env!("CARGO_PKG_VERSION")
                            ))
                            .size(14.5)
                            .strong(),
                        );
                        ui.add_space(2.0);
                        let desc = match &self.update_info {
                            Some(info) if info.has_update => {
                                format!(
                                    "发现新版本 {}，支持自动校验 SHA-256 并热替换重启。",
                                    info.latest_tag
                                )
                            }
                            Some(info) => {
                                format!("当前已是最新正式版（最新 {}）。", info.latest_tag)
                            }
                            None => {
                                "支持一键从 GitHub Releases 检查并自动升级到最新版本。".to_string()
                            }
                        };
                        ui.label(RichText::new(desc).size(12.0).color(INK_SECONDARY));
                    },
                );

                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, 40.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        let enabled = !self.busy && !self.checking_update && !self.applying_update;
                        if let Some(tag) = has_new {
                            let up_btn = egui::Button::new(
                                RichText::new("立即升级").size(12.5).color(Color32::WHITE),
                            )
                            .fill(BRAND_BLUE)
                            .min_size(Vec2::new(92.0, 32.0));
                            if ui.add_enabled(enabled, up_btn).clicked() {
                                self.applying_update = true;
                                self.busy = true;
                                self.notice = Some((true, format!("正在下载并校验 {tag} ...")));
                                spawn_apply_update(
                                    self.paths.clone(),
                                    tag,
                                    self.tx.clone(),
                                    ctx.clone(),
                                );
                            }
                        }

                        let chk_btn = egui::Button::new(if self.checking_update {
                            "检查中..."
                        } else {
                            "检查更新"
                        })
                        .min_size(Vec2::new(92.0, 32.0));
                        if ui.add_enabled(enabled, chk_btn).clicked() {
                            self.checking_update = true;
                            self.notice = Some((true, "正在连接 GitHub 检查最新版本...".into()));
                            spawn_check_update(false, self.tx.clone(), ctx.clone());
                        }
                    },
                );
            });
        });

        ui.add_space(12.0);
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("常规与托盘").size(14.5).strong());
            ui.add_space(10.0);

            let mut autostart = self.snapshot.autostart_enabled;
            if ui
                .add_enabled(
                    !self.busy,
                    egui::Checkbox::new(&mut autostart, "开机自动启动并驻留任务栏托盘"),
                )
                .changed()
            {
                self.busy = true;
                spawn_toggle_autostart(self.paths.clone(), autostart, self.tx.clone(), ctx.clone());
            }

            ui.add_space(6.0);
            ui.checkbox(
                &mut self.minimize_to_tray_on_close,
                "点击窗口关闭按钮时隐藏至任务栏托盘",
            );
        });

        ui.add_space(12.0);
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("配置与卸载").size(14.5).strong());
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("规则配置：{}", self.paths.rules_file.display()))
                    .size(12.0)
                    .color(INK_SECONDARY),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(egui::Button::new("打开配置目录").min_size(Vec2::new(104.0, 32.0)))
                    .clicked()
                {
                    open_folder_in_explorer(&self.paths.data_dir);
                }
                if ui
                    .add(egui::Button::new("打开日志目录").min_size(Vec2::new(104.0, 32.0)))
                    .clicked()
                {
                    open_folder_in_explorer(&self.paths.logs_dir);
                }
                let un_btn = egui::Button::new(RichText::new("卸载并还原系统").color(DANGER_RED))
                    .fill(DANGER_BG)
                    .stroke(Stroke::new(1.0_f32, DANGER_BORDER))
                    .min_size(Vec2::new(120.0, 32.0));
                if ui.add_enabled(!self.busy, un_btn).clicked() {
                    self.confirm_uninstall_open = true;
                }
            });
        });
    }

    fn render_dialogs(&mut self, ctx: &egui::Context) {
        if self.confirm_purge_open {
            egui::Window::new("确认执行彻底清除")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(400.0);
                    ui.label("将清除系统内扫描到的全部 360 进程、服务、驱动与残留目录，并在完成后启用永久防线。");
                    ui.add_space(6.0);
                    ui.checkbox(&mut self.purge_auto_reboot, "若需安全模式接力则自动重启（推荐）");
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let ok_btn = egui::Button::new(
                            RichText::new("确认清除").color(Color32::WHITE),
                        )
                        .fill(DANGER_RED);
                        if ui.add(ok_btn).clicked() {
                            self.confirm_purge_open = false;
                            self.busy = true;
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
                    ui.set_max_width(380.0);
                    ui.label("将停止并移除守护服务、开机自启以及本工具写入的全部证书黑名单、入口规则与目录锁。");
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let ok_btn = egui::Button::new(
                            RichText::new("确认卸载").color(Color32::WHITE),
                        )
                        .fill(DANGER_RED);
                        if ui.add(ok_btn).clicked() {
                            self.confirm_uninstall_open = false;
                            self.busy = true;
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
        self.handle_window_close(ctx);
        self.handle_dropped_files(ctx);

        if !self.busy && self.last_auto_refresh.elapsed() >= Duration::from_secs(8) {
            self.last_auto_refresh = Instant::now();
            spawn_refresh(self.paths.clone(), self.tx.clone(), ctx.clone());
        }

        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(184.0)
            .frame(
                Frame::none()
                    .fill(SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(14.0, 16.0)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui, ctx);
            });

        egui::CentralPanel::default()
            .frame(Frame::none().fill(CANVAS).inner_margin(Margin::same(22.0)))
            .show(ctx, |ui| {
                self.render_top_notices(ui);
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
