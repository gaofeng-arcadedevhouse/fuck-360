use crate::gui::actions::DashboardSnapshot;
use crate::gui::theme::{
    card_frame, paint_status_dot, BORDER, BRAND_BLUE, BRAND_BLUE_BORDER, BRAND_BLUE_SOFT,
    DANGER_BG, DANGER_BORDER, DANGER_RED, INK_MUTED, INK_PRIMARY, INK_SECONDARY, OK_BG, OK_BORDER,
    OK_GREEN, SURFACE, WARN_AMBER, WARN_BG, WARN_BORDER,
};
use crate::logger::InterceptLayer;
use crate::purger::scanner::ScanReport;
use eframe::egui::{self, Color32, Frame, Margin, RichText, Rounding, Stroke};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFilter {
    All,
    BlockedOnly,
    ParentStats,
}

pub fn render_metric_card(
    ui: &mut egui::Ui,
    title: &str,
    value: &str,
    dot_color: Color32,
    subtitle: &str,
) {
    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            paint_status_dot(ui, dot_color, 3.8);
            ui.label(RichText::new(title).size(12.5).color(INK_SECONDARY));
        });
        ui.add_space(6.0);
        ui.label(RichText::new(value).size(22.0).strong().color(INK_PRIMARY));
        ui.add_space(4.0);
        ui.label(RichText::new(subtitle).size(11.5).color(INK_MUTED));
    });
}

pub fn render_logs_view(ui: &mut egui::Ui, snapshot: &DashboardSnapshot, filter: LogFilter) {
    if filter == LogFilter::ParentStats {
        render_parent_stats(ui, snapshot);
        return;
    }

    let items: Vec<_> = snapshot
        .events
        .iter()
        .rev()
        .filter(|ev| match filter {
            LogFilter::All => true,
            LogFilter::BlockedOnly => ev.layer != InterceptLayer::System,
            LogFilter::ParentStats => false,
        })
        .collect();

    if items.is_empty() {
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("当前暂无匹配的日志记录。后台守护运行期间，所有系统上线与 360 拦截记录都会自动展示在这里。")
                    .color(INK_SECONDARY),
            );
        });
        return;
    }

    for ev in items {
        let (badge_label, badge_fg, badge_bg, badge_bd) = match ev.layer {
            InterceptLayer::Etw => ("实时拦截", DANGER_RED, DANGER_BG, DANGER_BORDER),
            InterceptLayer::Ifeo => ("入口拦截", WARN_AMBER, WARN_BG, WARN_BORDER),
            InterceptLayer::Cert => ("证书封禁", BRAND_BLUE, BRAND_BLUE_SOFT, BRAND_BLUE_BORDER),
            InterceptLayer::Purge => ("深度清理", OK_GREEN, OK_BG, OK_BORDER),
            InterceptLayer::Acl => ("目录保护", BRAND_BLUE, BRAND_BLUE_SOFT, BRAND_BLUE_BORDER),
            InterceptLayer::System => ("服务状态", OK_GREEN, OK_BG, OK_BORDER),
        };

        Frame::none()
            .fill(SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    Frame::none()
                        .fill(badge_bg)
                        .stroke(Stroke::new(1.0_f32, badge_bd))
                        .rounding(Rounding::same(5.0))
                        .inner_margin(Margin::symmetric(7.0, 2.0))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(badge_label)
                                    .size(11.0)
                                    .strong()
                                    .color(badge_fg),
                            );
                        });
                    ui.label(
                        RichText::new(ev.timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
                            .size(12.0)
                            .monospace()
                            .color(INK_SECONDARY),
                    );
                    ui.label(
                        RichText::new(&ev.action)
                            .size(12.5)
                            .strong()
                            .color(INK_PRIMARY),
                    );
                });

                ui.add_space(4.0);
                ui.label(
                    RichText::new(&ev.target_path)
                        .size(12.5)
                        .monospace()
                        .color(INK_PRIMARY),
                );

                ui.add_space(3.0);
                let mut details = vec![format!("依据：{}", ev.reason)];
                if let Some(ref signer) = ev.signer {
                    details.push(format!("签名：{signer}"));
                }
                if let Some(ref p) = ev.parent {
                    let pname = p.name.as_deref().unwrap_or("未知进程");
                    let ppath = p.path.as_deref().unwrap_or("");
                    details.push(format!("来源父进程：{pname} (PID {}) {ppath}", p.pid));
                }
                ui.label(
                    RichText::new(details.join("  |  "))
                        .size(11.5)
                        .color(INK_SECONDARY),
                );
            });
        ui.add_space(6.0);
    }
}

fn render_parent_stats(ui: &mut egui::Ui, snapshot: &DashboardSnapshot) {
    let st = &snapshot.stats;
    card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new(format!("累计记录事件：{} 条", st.total))
                .size(14.0)
                .strong()
                .color(INK_PRIMARY),
        );
        ui.add_space(10.0);
        ui.label(
            RichText::new("按拦截层级统计")
                .size(12.5)
                .strong()
                .color(INK_SECONDARY),
        );
        ui.add_space(4.0);
        if st.by_layer.is_empty() {
            ui.label(RichText::new("暂无统计数据").color(INK_MUTED));
        } else {
            for (layer, count) in &st.by_layer {
                ui.horizontal(|ui| {
                    paint_status_dot(ui, BRAND_BLUE, 3.0);
                    ui.label(format!("{layer}：{count} 次"));
                });
            }
        }
        ui.add_space(12.0);
        ui.label(
            RichText::new("来源父进程排行（定位在后台拉起 360 的下载器或宿主程序）")
                .size(12.5)
                .strong()
                .color(INK_SECONDARY),
        );
        ui.add_space(4.0);
        if st.top_parents.is_empty() {
            ui.label(RichText::new("暂未捕获到拦截父进程记录").color(INK_MUTED));
        } else {
            for (parent, count) in &st.top_parents {
                ui.horizontal(|ui| {
                    paint_status_dot(ui, DANGER_RED, 3.0);
                    ui.label(format!("{parent}  —  {count} 次"));
                });
            }
        }
    });
}

pub fn render_scan_result_card(ui: &mut egui::Ui, scan_report: Option<&ScanReport>) {
    card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let Some(rep) = scan_report else {
            ui.label(
                RichText::new("点击上方「开始全盘扫描」，将仅做只读盘点（绝不删文件），列出当前系统中已安装的 360 进程、服务、内核自保驱动、残留目录与注册表项。")
                    .color(INK_SECONDARY),
            );
            return;
        };

        if rep.is_clean() {
            ui.horizontal(|ui| {
                paint_status_dot(ui, OK_GREEN, 4.5);
                ui.label(
                    RichText::new("系统非常干净，未检测到已安装的 360 进程、服务或残留目录。")
                        .size(14.0)
                        .strong()
                        .color(OK_GREEN),
                );
            });
            return;
        }

        if rep.needs_safeboot() {
            Frame::none()
                .fill(WARN_BG)
                .stroke(Stroke::new(1.0_f32, WARN_BORDER))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::same(10.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "检测到运行中的内核自保驱动：{:?}。执行「一键彻底清除」时将自动暂停 BitLocker 单次重启保护，并通过 Windows 原生安全模式一次性服务彻底拔除，完成后自动重启回正常桌面。",
                            rep.active_self_protection_drivers
                        ))
                        .size(12.5)
                        .color(WARN_AMBER),
                    );
                });
            ui.add_space(10.0);
        }

        ui.label(
            RichText::new(format!(
                "共发现 {} 处相关项：进程 {}  ·  服务 {}  ·  驱动文件 {}  ·  目录 {}  ·  计划任务 {}  ·  注册表 {}",
                rep.total_items(),
                rep.processes.len(),
                rep.services.len(),
                rep.driver_files.len(),
                rep.directories.len(),
                rep.scheduled_tasks.len(),
                rep.registry_entries.len()
            ))
            .strong()
            .color(INK_PRIMARY),
        );
        ui.add_space(8.0);

        for p in &rep.processes {
            ui.label(format!("进程  PID {}  {}", p.pid, p.name));
        }
        for s in &rep.services {
            ui.label(format!("服务  {s}"));
        }
        for d in &rep.driver_files {
            ui.label(format!("驱动  {}", d.display()));
        }
        for dir in &rep.directories {
            ui.label(format!("目录  {}", dir.display()));
        }
        for t in &rep.scheduled_tasks {
            ui.label(format!("计划任务  {t}"));
        }
        for r in &rep.registry_entries {
            ui.label(format!(r"注册表  {}\{}", r.hive, r.subkey));
        }
    });
}
