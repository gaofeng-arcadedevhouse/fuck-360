use crate::gui::actions::DashboardSnapshot;
use crate::gui::theme::{
    card_frame, paint_status_dot, BORDER, BRAND_BLUE, BRAND_BLUE_SOFT, DANGER_BG, DANGER_BORDER,
    DANGER_RED, INK_MUTED, INK_PRIMARY, INK_SECONDARY, OK_BG, OK_BORDER, OK_GREEN, SURFACE,
    WARN_AMBER, WARN_BG, WARN_BORDER,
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

/// 极简等高数据指标白卡（固定高度、克制无多余杂色）
pub fn render_metric_card(ui: &mut egui::Ui, label: &str, value: &str, value_color: Color32) {
    Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(16.0, 14.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(52.0);
            ui.label(RichText::new(label).size(12.0).color(INK_SECONDARY));
            ui.add_space(6.0);
            ui.label(RichText::new(value).size(20.0).strong().color(value_color));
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
            ui.label(RichText::new("暂无匹配的记录。").color(INK_SECONDARY));
        });
        return;
    }

    for ev in items {
        let (tag, fg, bg) = match ev.layer {
            InterceptLayer::Etw => ("实时拦截", DANGER_RED, DANGER_BG),
            InterceptLayer::Ifeo => ("入口拦截", WARN_AMBER, WARN_BG),
            InterceptLayer::Cert => ("证书封禁", BRAND_BLUE, BRAND_BLUE_SOFT),
            InterceptLayer::Purge => ("深度清理", OK_GREEN, OK_BG),
            InterceptLayer::Acl => ("目录保护", BRAND_BLUE, BRAND_BLUE_SOFT),
            InterceptLayer::System => ("系统服务", INK_SECONDARY, Color32::from_rgb(241, 245, 249)),
        };

        Frame::none()
            .fill(SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::symmetric(14.0, 11.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    Frame::none()
                        .fill(bg)
                        .rounding(Rounding::same(4.0))
                        .inner_margin(Margin::symmetric(6.0, 2.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new(tag).size(11.0).strong().color(fg));
                        });
                    ui.label(
                        RichText::new(ev.timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
                            .size(12.0)
                            .monospace()
                            .color(INK_MUTED),
                    );
                    ui.label(
                        RichText::new(&ev.action)
                            .size(12.0)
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

                let mut meta = vec![format!("依据：{}", ev.reason)];
                if let Some(ref signer) = ev.signer {
                    meta.push(format!("签名：{signer}"));
                }
                if let Some(ref p) = ev.parent {
                    let pname = p.name.as_deref().unwrap_or("未知");
                    meta.push(format!("父进程：{pname} (PID {})", p.pid));
                }
                ui.add_space(2.0);
                ui.label(
                    RichText::new(meta.join("   ·   "))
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
            RichText::new(format!("累计事件  {} 条", st.total))
                .size(14.0)
                .strong()
                .color(INK_PRIMARY),
        );
        ui.add_space(12.0);
        ui.label(
            RichText::new("按拦截层分布")
                .size(12.0)
                .strong()
                .color(INK_SECONDARY),
        );
        ui.add_space(4.0);
        if st.by_layer.is_empty() {
            ui.label(RichText::new("暂无数据").color(INK_MUTED));
        } else {
            for (layer, count) in &st.by_layer {
                ui.horizontal(|ui| {
                    paint_status_dot(ui, BRAND_BLUE, 2.8);
                    ui.label(format!("{layer}：{count} 次"));
                });
            }
        }

        ui.add_space(14.0);
        ui.label(
            RichText::new("来源父进程排行（定位在后台拉起安装的程序）")
                .size(12.0)
                .strong()
                .color(INK_SECONDARY),
        );
        ui.add_space(4.0);
        if st.top_parents.is_empty() {
            ui.label(RichText::new("暂无拦截父进程数据").color(INK_MUTED));
        } else {
            for (parent, count) in &st.top_parents {
                ui.horizontal(|ui| {
                    paint_status_dot(ui, DANGER_RED, 2.8);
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
                RichText::new("点击右上角「全盘扫描」，将只读盘点当前系统是否存在已安装的 360 进程、服务、自保驱动与残留目录。")
                    .color(INK_SECONDARY),
            );
            return;
        };

        if rep.is_clean() {
            ui.horizontal(|ui| {
                paint_status_dot(ui, OK_GREEN, 4.0);
                ui.label(
                    RichText::new("系统干净，未发现 360 相关进程、服务或目录残留。")
                        .size(13.5)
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
                .inner_margin(Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "检测到存活内核自保驱动：{:?}。执行彻底清除时将自动暂停 BitLocker 单次重启保护，并通过 Windows 安全模式服务一次性拔除。",
                            rep.active_self_protection_drivers
                        ))
                        .size(12.0)
                        .color(WARN_AMBER),
                    );
                });
            ui.add_space(10.0);
        }

        ui.label(
            RichText::new(format!(
                "共发现 {} 项：进程 {} · 服务 {} · 驱动 {} · 目录 {} · 计划任务 {} · 注册表 {}",
                rep.total_items(),
                rep.processes.len(),
                rep.services.len(),
                rep.driver_files.len(),
                rep.directories.len(),
                rep.scheduled_tasks.len(),
                rep.registry_entries.len()
            ))
            .strong(),
        );
        ui.add_space(8.0);
        for p in &rep.processes {
            ui.label(format!("进程   PID {}   {}", p.pid, p.name));
        }
        for s in &rep.services {
            ui.label(format!("服务   {s}"));
        }
        for d in &rep.driver_files {
            ui.label(format!("驱动   {}", d.display()));
        }
        for dir in &rep.directories {
            ui.label(format!("目录   {}", dir.display()));
        }
        for t in &rep.scheduled_tasks {
            ui.label(format!("任务   {t}"));
        }
        for r in &rep.registry_entries {
            ui.label(format!(r"注册表 {}\{}", r.hive, r.subkey));
        }
    });
}

/// 内联轻量反馈提示条（仅在有新操作结果时显示，不占用常驻底栏）
pub fn render_notice_pill(ui: &mut egui::Ui, ok: bool, msg: &str) {
    let (bg, bd, fg) = if ok {
        (OK_BG, OK_BORDER, OK_GREEN)
    } else {
        (DANGER_BG, DANGER_BORDER, DANGER_RED)
    };
    Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, bd))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(msg).size(12.0).color(fg));
        });
}
