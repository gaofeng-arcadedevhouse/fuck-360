use eframe::egui;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;

/// 全局退出放行标记：置为 true 后主窗口收到关闭事件将真正退出并自动清理任务栏托盘图标
pub static ALLOW_PROCESS_EXIT: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    StartGuard,
    PauseGuard,
    TriggerScan,
    CheckUpdate,
    QuitTrayOnly,
    StopGuardAndExit,
}

#[cfg(windows)]
pub struct TrayController {
    _tray: tray_icon::TrayIcon,
    // 必须持久持有 Menu 与全部 MenuItem，防止函数返回被 Drop 导致右键菜单点击无响应
    _menu: tray_icon::menu::Menu,
    _items: Vec<tray_icon::menu::MenuItem>,
}

#[cfg(not(windows))]
pub struct TrayController;

#[cfg(windows)]
impl TrayController {
    pub fn start(ctx: egui::Context, tx: Sender<TrayCommand>) -> Option<Self> {
        use crate::gui::theme::{LOGO_PNG_BYTES, WINDOW_TITLE};
        use crate::service::pause_guard_service;
        use crate::win_ux::{post_close_to_current_window, show_and_focus_current_window};
        use std::sync::atomic::Ordering;
        use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let img = image::load_from_memory(LOGO_PNG_BYTES)
            .ok()?
            .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
            .to_rgba8();
        let (w, h) = img.dimensions();
        let icon = Icon::from_rgba(img.into_raw(), w, h).ok()?;

        let item_show = MenuItem::new("打开控制面板", true, None);
        let item_start = MenuItem::new("开启 / 恢复后台防护", true, None);
        let item_pause = MenuItem::new("暂停后台防护服务", true, None);
        let item_scan = MenuItem::new("立即全盘扫描", true, None);
        let item_update = MenuItem::new("检查版本更新", true, None);
        let item_quit_tray = MenuItem::new("仅退出托盘（保持后台防护）", true, None);
        let item_stop_exit = MenuItem::new("停止服务并彻底退出", true, None);

        let id_show = item_show.id().clone();
        let id_start = item_start.id().clone();
        let id_pause = item_pause.id().clone();
        let id_scan = item_scan.id().clone();
        let id_update = item_update.id().clone();
        let id_quit_tray = item_quit_tray.id().clone();
        let id_stop_exit = item_stop_exit.id().clone();

        let menu = Menu::new();
        let _ = menu.append(&item_show);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_start);
        let _ = menu.append(&item_pause);
        let _ = menu.append(&item_scan);
        let _ = menu.append(&item_update);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_quit_tray);
        let _ = menu.append(&item_stop_exit);

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu.clone()))
            .with_tooltip("fuck-360 系统防护")
            .with_icon(icon)
            .build()
            .ok()?;

        // 左键单击或双击托盘图标：直接通过原生 Win32 HWND 唤起隐藏窗口，100% 响应
        let ctx_click = ctx.clone();
        let tx_click = tx.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            let should_open = matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            );
            if should_open {
                show_and_focus_current_window(WINDOW_TITLE);
                let _ = tx_click.send(TrayCommand::ShowWindow);
                ctx_click.request_repaint();
            }
        }));

        // 右键菜单点击：即便窗口处于隐藏态也能通过原生 Win32 直接唤醒或后台执行停服务并退出
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if event.id == id_show {
                show_and_focus_current_window(WINDOW_TITLE);
                let _ = tx.send(TrayCommand::ShowWindow);
                ctx.request_repaint();
            } else if event.id == id_start {
                show_and_focus_current_window(WINDOW_TITLE);
                let _ = tx.send(TrayCommand::StartGuard);
                ctx.request_repaint();
            } else if event.id == id_pause {
                // 即使窗口隐藏，也立即在后台暂停服务，同时通知界面同步状态
                let tx2 = tx.clone();
                let ctx2 = ctx.clone();
                std::thread::spawn(move || {
                    let _ = pause_guard_service();
                    let _ = tx2.send(TrayCommand::PauseGuard);
                    ctx2.request_repaint();
                });
            } else if event.id == id_scan {
                show_and_focus_current_window(WINDOW_TITLE);
                let _ = tx.send(TrayCommand::TriggerScan);
                ctx.request_repaint();
            } else if event.id == id_update {
                show_and_focus_current_window(WINDOW_TITLE);
                let _ = tx.send(TrayCommand::CheckUpdate);
                ctx.request_repaint();
            } else if event.id == id_quit_tray {
                ALLOW_PROCESS_EXIT.store(true, Ordering::SeqCst);
                let _ = tx.send(TrayCommand::QuitTrayOnly);
                post_close_to_current_window(WINDOW_TITLE);
            } else if event.id == id_stop_exit {
                ALLOW_PROCESS_EXIT.store(true, Ordering::SeqCst);
                let _ = tx.send(TrayCommand::StopGuardAndExit);
                std::thread::spawn(move || {
                    let _ = pause_guard_service();
                    post_close_to_current_window(WINDOW_TITLE);
                });
            }
        }));

        Some(Self {
            _tray: tray,
            _menu: menu,
            _items: vec![
                item_show,
                item_start,
                item_pause,
                item_scan,
                item_update,
                item_quit_tray,
                item_stop_exit,
            ],
        })
    }
}

#[cfg(not(windows))]
impl TrayController {
    pub fn start(_ctx: egui::Context, _tx: Sender<TrayCommand>) -> Option<Self> {
        Some(Self)
    }
}
