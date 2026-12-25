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
    // 持久持有 Menu 与全部 MenuItem，彻底避免被 Drop 导致右键菜单失效
    _menu: tray_icon::menu::Menu,
    _items: Vec<tray_icon::menu::MenuItem>,
}

#[cfg(windows)]
impl TrayController {
    pub fn start(proxy: tao::event_loop::EventLoopProxy<super::UserEvent>) -> Option<Self> {
        use crate::gui::bridge::LOGO_PNG_BYTES;
        use crate::gui::UserEvent;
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
            .with_tooltip("fuck-360 实时系统防护")
            .with_icon(icon)
            .build()
            .ok()?;

        // tao EventLoopProxy 底层直接 PostMessage 到事件线程，即便窗口隐藏也 100% 秒级唤醒
        let proxy_click = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            let open = matches!(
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
            if open {
                let _ = proxy_click.send_event(UserEvent::Tray(TrayCommand::ShowWindow));
            }
        }));

        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let cmd = if event.id == id_show {
                Some(TrayCommand::ShowWindow)
            } else if event.id == id_start {
                Some(TrayCommand::StartGuard)
            } else if event.id == id_pause {
                Some(TrayCommand::PauseGuard)
            } else if event.id == id_scan {
                Some(TrayCommand::TriggerScan)
            } else if event.id == id_update {
                Some(TrayCommand::CheckUpdate)
            } else if event.id == id_quit_tray {
                Some(TrayCommand::QuitTrayOnly)
            } else if event.id == id_stop_exit {
                Some(TrayCommand::StopGuardAndExit)
            } else {
                None
            };
            if let Some(c) = cmd {
                let _ = proxy.send_event(UserEvent::Tray(c));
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
