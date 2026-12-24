use crate::gui::actions::DashboardSnapshot;
use crate::gui::theme::{
    ACCENT_GREEN, ACCENT_RED, ACCENT_RUST, BG_CARD, BORDER_SUBTLE, TEXT_MUTED,
};
use crate::purger::scanner::ScanReport;
use eframe::egui::{self, Color32, Frame, RichText, Rounding, Stroke};

pub fn render_logs_tab(ui: &mut egui::Ui, snapshot: &DashboardSnapshot) {
    if snapshot.events.is_empty() {
        ui.label(
            RichText::new(
                "暂无日志记录。开启防护后，服务上线及所有 360 拦截事件都会实时显示在这里。",
            )
            .color(TEXT_MUTED),
        );
        return;
    }
    for ev in snapshot.events.iter().rev() {
        Frame::none()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(Rounding::same(5.0))
            .inner_margin(egui::Margin::symmetric(8.0, 6.0))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(ev.timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
                            .monospace()
                            .color(TEXT_MUTED),
                    );
                    ui.label(
                        RichText::new(format!("[{:?}]", ev.layer))
                            .strong()
                            .color(ACCENT_RUST),
                    );
                    ui.label(RichText::new(&ev.action).strong().color(Color32::WHITE));
                    ui.label(&ev.target_path);
                });
                let parent_txt = ev
                    .parent
                    .as_ref()
                    .map(|p| {
                        format!(
                            "父进程: {} (PID {}) {}",
                            p.name.as_deref().unwrap_or("-"),
                            p.pid,
                            p.path.as_deref().unwrap_or("")
                        )
                    })
                    .unwrap_or_else(|| "父进程: -".to_string());
                ui.label(
                    RichText::new(format!(
                        "原因: {} | 签名: {} | {}",
                        ev.reason,
                        ev.signer.as_deref().unwrap_or("-"),
                        parent_txt
                    ))
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
            });
        ui.add_space(4.0);
    }
}

pub fn render_stats_tab(ui: &mut egui::Ui, snapshot: &DashboardSnapshot) {
    let st = &snapshot.stats;
    ui.label(RichText::new(format!("累计记录事件：{} 条", st.total)).strong());
    ui.add_space(6.0);
    ui.label(RichText::new("按拦截层分布：").color(TEXT_MUTED));
    if st.by_layer.is_empty() {
        ui.label("  暂无数据");
    } else {
        for (k, v) in &st.by_layer {
            ui.label(format!("  • {k}: {v} 次"));
        }
    }
    ui.add_space(8.0);
    ui.label(RichText::new("溯源父进程来源（揪出背后的牛氓下载器）：").color(TEXT_MUTED));
    if st.top_parents.is_empty() {
        ui.label("  暂无父进程拦截记录");
    } else {
        for (p, v) in &st.top_parents {
            ui.label(format!("  • {p} — {v} 次"));
        }
    }
}

pub fn render_scan_tab(ui: &mut egui::Ui, scan_report: Option<&ScanReport>) {
    let Some(rep) = scan_report else {
        ui.label(
            RichText::new("尚未执行扫描，点击上方「全盘扫描残留」开始盘点。").color(TEXT_MUTED),
        );
        return;
    };
    if rep.is_clean() {
        ui.label(
            RichText::new("✔ 系统非常干净，未检测到已安装的 360 进程、服务或残留目录。")
                .strong()
                .color(ACCENT_GREEN),
        );
        return;
    }
    if rep.needs_safeboot() {
        ui.label(
            RichText::new(format!(
                "⚠ 检测到运行中的内核自保驱动：{:?}（执行清除时将自动启用 BitLocker 保护与安全模式接力）",
                rep.active_self_protection_drivers
            ))
            .strong()
            .color(ACCENT_RED),
        );
        ui.add_space(6.0);
    }
    ui.label(format!(
        "命中总计 {} 项：进程 {} | 服务 {} | 驱动文件 {} | 目录 {} | 计划任务 {} | 注册表 {}",
        rep.total_items(),
        rep.processes.len(),
        rep.services.len(),
        rep.driver_files.len(),
        rep.directories.len(),
        rep.scheduled_tasks.len(),
        rep.registry_entries.len()
    ));
    ui.add_space(6.0);
    for p in &rep.processes {
        ui.label(format!("  [进程] PID {} - {}", p.pid, p.name));
    }
    for s in &rep.services {
        ui.label(format!("  [服务] {s}"));
    }
    for d in &rep.driver_files {
        ui.label(format!("  [驱动] {}", d.display()));
    }
    for dir in &rep.directories {
        ui.label(format!("  [目录] {}", dir.display()));
    }
    for t in &rep.scheduled_tasks {
        ui.label(format!("  [计划任务] {t}"));
    }
    for r in &rep.registry_entries {
        ui.label(format!(r"  [注册表] {}\{}", r.hive, r.subkey));
    }
}

pub fn metric_card(ui: &mut egui::Ui, title: &str, value: &str, value_color: Color32, hint: &str) {
    Frame::none()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).size(11.5).color(TEXT_MUTED));
            ui.add_space(2.0);
            ui.label(RichText::new(value).size(17.0).strong().color(value_color));
            ui.add_space(2.0);
            ui.label(RichText::new(hint).size(10.5).color(TEXT_MUTED));
        });
}
