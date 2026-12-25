pub mod bridge;
pub mod tray;

use anyhow::Result;

#[cfg(windows)]
#[derive(Debug)]
pub enum UserEvent {
    Ipc(String),
    FileDropped(std::path::PathBuf),
    Tray(tray::TrayCommand),
    EvalJs(String),
    ExitNow,
}

#[cfg(windows)]
pub fn run_gui(start_hidden: bool) -> Result<()> {
    use crate::gui::bridge::{
        build_embedded_html, collect_snapshot_dto, do_apply_update, do_block_cert, do_check_update,
        do_inspect, do_install, do_pause_service, do_purge, do_scan, do_toggle_auto_update,
        do_toggle_autostart, do_uninstall, IpcRequest, LOGO_PNG_BYTES, WINDOW_TITLE,
    };
    use crate::gui::tray::{TrayCommand, TrayController};
    use crate::paths::AppPaths;
    use crate::service::pause_guard_service;
    use crate::shield::is_elevated;
    use crate::state::ShieldState;
    use crate::updater::RelaunchMode;
    use crate::win_ux::{
        acquire_single_instance_or_focus, open_folder_in_explorer, relaunch_as_admin,
        show_and_focus_current_window,
    };
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;
    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
    use tao::window::{Icon, Window, WindowBuilder};
    use wry::{DragDropEvent, WebContext, WebViewBuilder};

    let mut single_instance = match acquire_single_instance_or_focus(WINDOW_TITLE) {
        Some(g) => Some(g),
        None => return Ok(()),
    };

    let paths = AppPaths::default_paths();
    let _ = paths.ensure_data_dirs();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let win_icon = image::load_from_memory(LOGO_PNG_BYTES)
        .ok()
        .map(|img| {
            img.resize_exact(64, 64, image::imageops::FilterType::Lanczos3)
                .to_rgba8()
        })
        .and_then(|rgba| {
            let (w, h) = rgba.dimensions();
            Icon::from_rgba(rgba.into_raw(), w, h).ok()
        });

    let window = WindowBuilder::new()
        .with_title(WINDOW_TITLE)
        .with_inner_size(LogicalSize::new(920.0, 610.0))
        .with_min_inner_size(LogicalSize::new(780.0, 520.0))
        .with_decorations(false)
        .with_visible(!start_hidden)
        .with_window_icon(win_icon)
        .build(&event_loop)
        .map_err(|e| anyhow::anyhow!("创建应用窗口失败: {e}"))?;

    // WebView2 缓存目录放到可写 LocalAppData，避免在 Program Files 下创建缓存权限不足
    let webview_dir = std::env::var("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("fuck-360").join("webview2"))
        .unwrap_or_else(|_| paths.data_dir.join("webview2"));
    let _ = std::fs::create_dir_all(&webview_dir);
    let mut web_ctx = WebContext::new(Some(webview_dir));

    let ipc_proxy = proxy.clone();
    let drop_proxy = proxy.clone();
    let html = build_embedded_html();

    let webview = WebViewBuilder::with_web_context(&mut web_ctx)
        .with_html(html)
        .with_ipc_handler(move |req| {
            let _ = ipc_proxy.send_event(UserEvent::Ipc(req.body().to_string()));
        })
        .with_drag_drop_handler(move |ev| {
            if let DragDropEvent::Drop { paths, .. } = ev {
                if let Some(first) = paths.into_iter().next() {
                    let _ = drop_proxy.send_event(UserEvent::FileDropped(first));
                }
            }
            true
        })
        .build(&window)
        .map_err(|e| {
            anyhow::anyhow!(
                "初始化 Windows WebView2 失败（请确认已安装 Microsoft Edge WebView2 运行时）: {e}"
            )
        })?;

    let mut tray_holder = TrayController::start(proxy.clone());
    let min_to_tray = Arc::new(AtomicBool::new(true));
    let win_visible = Arc::new(AtomicBool::new(!start_hidden));

    // 启动后 2 秒快刷一次（承接自更新后后台拉起服务的状态变更），随后每 10 秒低频刷新 + 每 6 小时自动巡检
    let tick_proxy = proxy.clone();
    let tick_paths = paths.clone();
    let tick_min = Arc::clone(&min_to_tray);
    let tick_vis = Arc::clone(&win_visible);
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(2));
        let dto = collect_snapshot_dto(&tick_paths, tick_min.load(Ordering::Relaxed));
        if let Ok(json) = serde_json::to_string(&dto) {
            if tick_proxy
                .send_event(UserEvent::EvalJs(format!(
                    "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onSnapshot({json});"
                )))
                .is_err()
            {
                return;
            }
        }
        let mut secs_since_upd = 2u64;
        loop {
            thread::sleep(Duration::from_secs(10));
            secs_since_upd += 10;
            let dto = collect_snapshot_dto(&tick_paths, tick_min.load(Ordering::Relaxed));
            if let Ok(json) = serde_json::to_string(&dto) {
                if tick_proxy
                    .send_event(UserEvent::EvalJs(format!(
                        "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onSnapshot({json});"
                    )))
                    .is_err()
                {
                    break;
                }
            }
            if secs_since_upd >= 6 * 3600 {
                secs_since_upd = 0;
                spawn_update_check(
                    true,
                    true,
                    tick_paths.clone(),
                    Arc::clone(&tick_vis),
                    tick_proxy.clone(),
                );
            }
        }
    });

    fn show_window(win: &Window, vis_flag: &AtomicBool) {
        vis_flag.store(true, Ordering::Relaxed);
        win.set_visible(true);
        win.set_minimized(false);
        win.set_focus();
        show_and_focus_current_window(WINDOW_TITLE);
    }

    fn hide_window(win: &Window, vis_flag: &AtomicBool) {
        vis_flag.store(false, Ordering::Relaxed);
        win.set_visible(false);
    }

    fn push_snapshot(paths: &AppPaths, min_flag: &AtomicBool, proxy: &EventLoopProxy<UserEvent>) {
        let dto = collect_snapshot_dto(paths, min_flag.load(Ordering::Relaxed));
        if let Ok(json) = serde_json::to_string(&dto) {
            let _ = proxy.send_event(UserEvent::EvalJs(format!(
                "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onSnapshot({json});"
            )));
        }
    }

    fn push_toast(ok: bool, msg: &str, proxy: &EventLoopProxy<UserEvent>) {
        if let Ok(m) = serde_json::to_string(msg) {
            let _ = proxy.send_event(UserEvent::EvalJs(format!(
                "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onToast({ok},{m});"
            )));
        }
    }

    fn spawn_action<F>(
        paths: AppPaths,
        min_flag: Arc<AtomicBool>,
        proxy: EventLoopProxy<UserEvent>,
        f: F,
    ) where
        F: FnOnce(&AppPaths) -> anyhow::Result<String> + Send + 'static,
    {
        thread::spawn(move || {
            match f(&paths) {
                Ok(msg) => push_toast(true, &msg, &proxy),
                Err(e) => push_toast(false, &e.to_string(), &proxy),
            }
            push_snapshot(&paths, &min_flag, &proxy);
        });
    }

    fn spawn_update_check(
        silent: bool,
        allow_auto_apply: bool,
        paths: AppPaths,
        vis_flag: Arc<AtomicBool>,
        proxy: EventLoopProxy<UserEvent>,
    ) {
        thread::spawn(move || match do_check_update() {
            Ok(info) => {
                let has_update = info.has_update;
                let latest_tag = info.latest_tag.clone();
                if let Ok(json) = serde_json::to_string(&info) {
                    let _ = proxy.send_event(UserEvent::EvalJs(format!(
                        "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onUpdate({json},{silent});"
                    )));
                }
                if has_update && allow_auto_apply && is_elevated() {
                    let auto_on = ShieldState::load(&paths.state_file)
                        .map(|s| s.auto_update_enabled)
                        .unwrap_or(true);
                    if auto_on {
                        let visible = vis_flag.load(Ordering::Relaxed);
                        if visible {
                            push_toast(
                                true,
                                &format!("检测到新版本 {latest_tag}，已开启自动更新，正在后台下载升级..."),
                                &proxy,
                            );
                        }
                        let mode = if visible {
                            RelaunchMode::ShowGui
                        } else {
                            RelaunchMode::TrayHidden
                        };
                        if do_apply_update(&paths, &latest_tag, mode).is_ok() {
                            if visible {
                                push_toast(true, "更新校验通过，正在重启切换到新版本...", &proxy);
                            }
                            let _ = proxy.send_event(UserEvent::ExitNow);
                        }
                    }
                }
            }
            Err(e) => {
                if !silent {
                    push_toast(false, &format!("检查更新失败：{e}"), &proxy);
                }
            }
        });
    }

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if min_to_tray.load(Ordering::Relaxed) {
                    hide_window(&window, &win_visible);
                } else {
                    tray_holder.take();
                    single_instance.take();
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::EvalJs(js)) => {
                let _ = webview.evaluate_script(&js);
            }
            Event::UserEvent(UserEvent::ExitNow) => {
                tray_holder.take();
                single_instance.take();
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::FileDropped(file)) => {
                show_window(&window, &win_visible);
                let p = paths.clone();
                let px = proxy.clone();
                thread::spawn(move || {
                    let dto = do_inspect(&p, &file);
                    if let Ok(json) = serde_json::to_string(&dto) {
                        let _ = px.send_event(UserEvent::EvalJs(format!(
                            "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onInspect({json});"
                        )));
                    }
                });
            }
            Event::UserEvent(UserEvent::Tray(cmd)) => match cmd {
                TrayCommand::ShowWindow => {
                    show_window(&window, &win_visible);
                    push_snapshot(&paths, &min_to_tray, &proxy);
                }
                TrayCommand::StartGuard => {
                    show_window(&window, &win_visible);
                    spawn_action(paths.clone(), Arc::clone(&min_to_tray), proxy.clone(), do_install);
                }
                TrayCommand::PauseGuard => {
                    spawn_action(
                        paths.clone(),
                        Arc::clone(&min_to_tray),
                        proxy.clone(),
                        |_| do_pause_service(),
                    );
                }
                TrayCommand::TriggerScan => {
                    show_window(&window, &win_visible);
                    let p = paths.clone();
                    let px = proxy.clone();
                    thread::spawn(move || {
                        let dto = do_scan(&p);
                        if let Ok(json) = serde_json::to_string(&dto) {
                            let _ = px.send_event(UserEvent::EvalJs(format!(
                                "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onScan({json});"
                            )));
                        }
                    });
                }
                TrayCommand::CheckUpdate => {
                    show_window(&window, &win_visible);
                    push_toast(true, "正在连接 GitHub 检查最新版本...", &proxy);
                    spawn_update_check(
                        false,
                        false,
                        paths.clone(),
                        Arc::clone(&win_visible),
                        proxy.clone(),
                    );
                }
                TrayCommand::QuitTrayOnly => {
                    tray_holder.take();
                    single_instance.take();
                    *control_flow = ControlFlow::Exit;
                }
                TrayCommand::StopGuardAndExit => {
                    let px = proxy.clone();
                    thread::spawn(move || {
                        let _ = pause_guard_service();
                        let _ = px.send_event(UserEvent::ExitNow);
                    });
                }
            },
            Event::UserEvent(UserEvent::Ipc(raw)) => {
                let Ok(req) = serde_json::from_str::<IpcRequest>(&raw) else {
                    return;
                };
                match req.cmd.as_str() {
                    "ready" => {
                        push_snapshot(&paths, &min_to_tray, &proxy);
                        spawn_update_check(
                            true,
                            true,
                            paths.clone(),
                            Arc::clone(&win_visible),
                            proxy.clone(),
                        );
                    }
                    "refresh" => {
                        let p = paths.clone();
                        let m = Arc::clone(&min_to_tray);
                        let px = proxy.clone();
                        thread::spawn(move || push_snapshot(&p, &m, &px));
                    }
                    "drag_window" => {
                        let _ = window.drag_window();
                    }
                    "minimize" => window.set_minimized(true),
                    "hide_window" => hide_window(&window, &win_visible),
                    "close_window" => {
                        if min_to_tray.load(Ordering::Relaxed) {
                            hide_window(&window, &win_visible);
                        } else {
                            tray_holder.take();
                            single_instance.take();
                            *control_flow = ControlFlow::Exit;
                        }
                    }
                    "elevate" => {
                        if relaunch_as_admin("--gui-no-elevate") {
                            tray_holder.take();
                            single_instance.take();
                            *control_flow = ControlFlow::Exit;
                        }
                    }
                    "install" => {
                        spawn_action(paths.clone(), Arc::clone(&min_to_tray), proxy.clone(), do_install);
                    }
                    "pause_service" => {
                        spawn_action(
                            paths.clone(),
                            Arc::clone(&min_to_tray),
                            proxy.clone(),
                            |_| do_pause_service(),
                        );
                    }
                    "stop_and_exit" => {
                        push_toast(true, "正在停止后台守护服务并退出...", &proxy);
                        let px = proxy.clone();
                        thread::spawn(move || {
                            let _ = pause_guard_service();
                            let _ = px.send_event(UserEvent::ExitNow);
                        });
                    }
                    "uninstall" => {
                        spawn_action(paths.clone(), Arc::clone(&min_to_tray), proxy.clone(), do_uninstall);
                    }
                    "scan" => {
                        let p = paths.clone();
                        let px = proxy.clone();
                        thread::spawn(move || {
                            let dto = do_scan(&p);
                            if let Ok(json) = serde_json::to_string(&dto) {
                                let _ = px.send_event(UserEvent::EvalJs(format!(
                                    "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onScan({json});"
                                )));
                            }
                        });
                    }
                    "purge" => {
                        let auto_reboot = req
                            .payload
                            .get("auto_reboot")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        spawn_action(
                            paths.clone(),
                            Arc::clone(&min_to_tray),
                            proxy.clone(),
                            move |p| do_purge(p, auto_reboot),
                        );
                    }
                    "inspect" => {
                        if let Some(s) = req.payload.get("path").and_then(|v| v.as_str()) {
                            let target = PathBuf::from(s);
                            let p = paths.clone();
                            let px = proxy.clone();
                            thread::spawn(move || {
                                let dto = do_inspect(&p, &target);
                                if let Ok(json) = serde_json::to_string(&dto) {
                                    let _ = px.send_event(UserEvent::EvalJs(format!(
                                        "window.__APP_BRIDGE__&&window.__APP_BRIDGE__.onInspect({json});"
                                    )));
                                }
                            });
                        }
                    }
                    "block_cert" => {
                        if let Some(s) = req.payload.get("path").and_then(|v| v.as_str()) {
                            let target = PathBuf::from(s);
                            spawn_action(
                                paths.clone(),
                                Arc::clone(&min_to_tray),
                                proxy.clone(),
                                move |p| do_block_cert(p, &target),
                            );
                        }
                    }
                    "toggle_autostart" => {
                        let enable = req
                            .payload
                            .get("enable")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        spawn_action(
                            paths.clone(),
                            Arc::clone(&min_to_tray),
                            proxy.clone(),
                            move |p| do_toggle_autostart(p, enable),
                        );
                    }
                    "toggle_auto_update" => {
                        let enable = req
                            .payload
                            .get("enable")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        spawn_action(
                            paths.clone(),
                            Arc::clone(&min_to_tray),
                            proxy.clone(),
                            move |p| do_toggle_auto_update(p, enable),
                        );
                    }
                    "toggle_min_tray" => {
                        let enable = req
                            .payload
                            .get("enable")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        min_to_tray.store(enable, Ordering::Relaxed);
                        push_snapshot(&paths, &min_to_tray, &proxy);
                    }
                    "open_logs_dir" => open_folder_in_explorer(&paths.logs_dir),
                    "open_data_dir" => open_folder_in_explorer(&paths.data_dir),
                    "check_update" => {
                        let silent = req
                            .payload
                            .get("silent")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        spawn_update_check(
                            silent,
                            false,
                            paths.clone(),
                            Arc::clone(&win_visible),
                            proxy.clone(),
                        );
                    }
                    "apply_update" => {
                        if let Some(tag) = req.payload.get("tag").and_then(|v| v.as_str()) {
                            let tag_s = tag.to_string();
                            push_toast(true, &format!("正在下载并校验 {tag_s} 更新包..."), &proxy);
                            let p = paths.clone();
                            let px = proxy.clone();
                            thread::spawn(move || {
                                match do_apply_update(&p, &tag_s, RelaunchMode::ShowGui) {
                                    Ok(()) => {
                                        push_toast(true, "校验通过，正在重启切换到新版本...", &px);
                                        let _ = px.send_event(UserEvent::ExitNow);
                                    }
                                    Err(e) => push_toast(false, &format!("自动更新失败：{e}"), &px),
                                }
                            });
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    });
}

#[cfg(not(windows))]
pub fn run_gui(_start_hidden: bool) -> Result<()> {
    anyhow::bail!("图形控制面板基于 Windows 原生 WebView2，请在 Windows 环境下运行")
}
