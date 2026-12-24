use eframe::egui;
use std::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    TriggerScan,
    QuitTray,
}

#[cfg(windows)]
pub struct TrayController {
    _tray: tray_icon::TrayIcon,
}

#[cfg(not(windows))]
pub struct TrayController;

#[cfg(windows)]
impl TrayController {
    pub fn start(ctx: egui::Context, tx: Sender<TrayCommand>) -> Option<Self> {
        use crate::gui::theme::LOGO_PNG_BYTES;
        use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let img = image::load_from_memory(LOGO_PNG_BYTES)
            .ok()?
            .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
            .to_rgba8();
        let (w, h) = img.dimensions();
        let icon = Icon::from_rgba(img.into_raw(), w, h).ok()?;

        let item_show = MenuItem::new("打开 fuck-360 面板", true, None);
        let item_scan = MenuItem::new("立即全盘扫描", true, None);
        let item_quit = MenuItem::new("退出托盘（后台服务继续运行）", true, None);

        let id_show = item_show.id().clone();
        let id_scan = item_scan.id().clone();
        let id_quit = item_quit.id().clone();

        let menu = Menu::new();
        let _ = menu.append(&item_show);
        let _ = menu.append(&item_scan);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_quit);

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("fuck-360 - 后台防护守护中")
            .with_icon(icon)
            .build()
            .ok()?;

        // 直接在事件回调中唤醒隐藏的 Viewport，避免窗口隐藏时事件泵休眠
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
                let _ = tx_click.send(TrayCommand::ShowWindow);
                wake_viewport(&ctx_click);
            }
        }));

        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if event.id == id_show {
                let _ = tx.send(TrayCommand::ShowWindow);
                wake_viewport(&ctx);
            } else if event.id == id_scan {
                let _ = tx.send(TrayCommand::TriggerScan);
                wake_viewport(&ctx);
            } else if event.id == id_quit {
                let _ = tx.send(TrayCommand::QuitTray);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                ctx.request_repaint();
            }
        }));

        Some(Self { _tray: tray })
    }
}

#[cfg(windows)]
fn wake_viewport(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.request_repaint();
}

#[cfg(not(windows))]
impl TrayController {
    pub fn start(_ctx: egui::Context, _tx: Sender<TrayCommand>) -> Option<Self> {
        Some(Self)
    }
}
