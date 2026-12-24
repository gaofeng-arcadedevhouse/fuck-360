use eframe::egui::{
    self, Color32, ColorImage, FontData, FontDefinitions, FontFamily, IconData, Margin, Rounding,
    Stroke, TextureHandle, TextureOptions, Visuals,
};
use std::fs;
use std::path::Path;

pub const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../assets/logo.png");
pub const WINDOW_TITLE: &str = "fuck-360";

// 极简克制的高级现代桌面色板（95% 纯净中性灰白阶 + 5% 精准语义锚点）
pub const CANVAS: Color32 = Color32::from_rgb(246, 248, 251);
pub const SIDEBAR: Color32 = Color32::from_rgb(255, 255, 255);
pub const SURFACE: Color32 = Color32::from_rgb(255, 255, 255);
pub const INPUT_BG: Color32 = Color32::from_rgb(248, 250, 252);
pub const NAV_ACTIVE_BG: Color32 = Color32::from_rgb(241, 245, 249);

pub const BORDER: Color32 = Color32::from_rgb(229, 233, 240);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(203, 213, 225);

pub const INK_PRIMARY: Color32 = Color32::from_rgb(15, 23, 42);
pub const INK_SECONDARY: Color32 = Color32::from_rgb(100, 116, 139);
pub const INK_MUTED: Color32 = Color32::from_rgb(148, 163, 184);

// 深石墨主按钮与宝蓝激活指示
pub const BTN_DARK: Color32 = Color32::from_rgb(15, 23, 42);
pub const BRAND_BLUE: Color32 = Color32::from_rgb(37, 99, 235);
pub const BRAND_BLUE_SOFT: Color32 = Color32::from_rgb(239, 246, 255);

pub const OK_GREEN: Color32 = Color32::from_rgb(16, 185, 129);
pub const OK_BG: Color32 = Color32::from_rgb(240, 253, 244);
pub const OK_BORDER: Color32 = Color32::from_rgb(187, 247, 208);

pub const WARN_AMBER: Color32 = Color32::from_rgb(217, 119, 6);
pub const WARN_BG: Color32 = Color32::from_rgb(255, 251, 235);
pub const WARN_BORDER: Color32 = Color32::from_rgb(253, 230, 138);

pub const DANGER_RED: Color32 = Color32::from_rgb(220, 38, 38);
pub const DANGER_BG: Color32 = Color32::from_rgb(254, 242, 242);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(254, 202, 202);

pub fn load_window_icon() -> Option<IconData> {
    let img = image::load_from_memory(LOGO_PNG_BYTES)
        .ok()?
        .resize_exact(64, 64, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let (width, height) = img.dimensions();
    Some(IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

pub fn load_logo_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let img = image::load_from_memory(LOGO_PNG_BYTES)
        .ok()?
        .resize_exact(128, 128, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, &img);
    Some(ctx.load_texture("app_logo", color_image, TextureOptions::LINEAR))
}

pub fn configure_style_and_fonts(ctx: &egui::Context) {
    let mut visuals = Visuals::light();
    visuals.window_fill = SURFACE;
    visuals.panel_fill = CANVAS;
    visuals.extreme_bg_color = INPUT_BG;
    visuals.faint_bg_color = NAV_ACTIVE_BG;
    visuals.override_text_color = Some(INK_PRIMARY);

    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    visuals.widgets.noninteractive.rounding = Rounding::same(8.0);

    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    visuals.widgets.inactive.rounding = Rounding::same(7.0);

    visuals.widgets.hovered.bg_fill = NAV_ACTIVE_BG;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    visuals.widgets.hovered.rounding = Rounding::same(7.0);

    visuals.widgets.active.bg_fill = BRAND_BLUE_SOFT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, BRAND_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, BRAND_BLUE);
    visuals.widgets.active.rounding = Rounding::same(7.0);

    visuals.selection.bg_fill = BRAND_BLUE_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, BRAND_BLUE);
    visuals.window_rounding = Rounding::same(10.0);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);

    ctx.options_mut(|opt| {
        opt.theme_preference = egui::ThemePreference::Light;
    });
    ctx.set_visuals_of(egui::Theme::Light, visuals.clone());
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 6.0);
    style.spacing.window_margin = Margin::same(18.0);
    ctx.set_style(style);

    let mut fonts = FontDefinitions::default();
    if let Some((font_name, bytes)) = load_system_cjk_font() {
        fonts
            .font_data
            .insert(font_name.clone(), FontData::from_owned(bytes));
        if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
            family.insert(0, font_name.clone());
        }
        if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
            family.push(font_name);
        }
    }
    ctx.set_fonts(fonts);
}

/// 纯矢量抗锯齿状态呼吸点（垂直居中对齐文字行高）
pub fn paint_status_dot(ui: &mut egui::Ui, color: Color32, radius: f32) {
    let side = (radius * 2.6).max(12.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::hover());
    let center = rect.center();
    let halo = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36);
    ui.painter().circle_filled(center, radius * 1.5, halo);
    ui.painter().circle_filled(center, radius, color);
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(18.0))
}

fn load_system_cjk_font() -> Option<(String, Vec<u8>)> {
    let candidates: &[(&str, &str)] = if cfg!(windows) {
        &[
            ("msyh", r"C:\Windows\Fonts\msyh.ttc"),
            ("msyh_ttf", r"C:\Windows\Fonts\msyh.ttf"),
            ("simhei", r"C:\Windows\Fonts\simhei.ttf"),
            ("deng", r"C:\Windows\Fonts\Deng.ttf"),
            ("simsun", r"C:\Windows\Fonts\simsun.ttc"),
        ]
    } else if cfg!(target_os = "macos") {
        &[
            ("pingfang", "/System/Library/Fonts/PingFang.ttc"),
            ("hiragino", "/System/Library/Fonts/Hiragino Sans GB.ttc"),
            ("heiti", "/System/Library/Fonts/STHeiti Medium.ttc"),
        ]
    } else {
        &[
            (
                "noto_cjk",
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            ),
            ("wqy", "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"),
        ]
    };

    for &(name, path_str) in candidates {
        let p = Path::new(path_str);
        if p.exists() {
            if let Ok(bytes) = fs::read(p) {
                return Some((name.to_string(), bytes));
            }
        }
    }
    None
}
