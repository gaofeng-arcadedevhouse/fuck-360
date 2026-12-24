use eframe::egui::{
    self, Color32, ColorImage, FontData, FontDefinitions, FontFamily, IconData, Margin, Rounding,
    Stroke, TextureHandle, TextureOptions, Visuals,
};
use std::fs;
use std::path::Path;

pub const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../assets/logo.png");
pub const WINDOW_TITLE: &str = "fuck-360";

// 清透现代浅色系统守护色板（与 Windows 11 浅色标题栏和蓝白盾牌图标天然统一）
pub const CANVAS: Color32 = Color32::from_rgb(244, 246, 250);
pub const SIDEBAR: Color32 = Color32::from_rgb(236, 240, 246);
pub const SURFACE: Color32 = Color32::from_rgb(255, 255, 255);
pub const BORDER: Color32 = Color32::from_rgb(226, 232, 240);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(203, 213, 225);

pub const INK_PRIMARY: Color32 = Color32::from_rgb(15, 23, 42);
pub const INK_SECONDARY: Color32 = Color32::from_rgb(100, 116, 139);
pub const INK_MUTED: Color32 = Color32::from_rgb(148, 163, 184);

pub const BRAND_BLUE: Color32 = Color32::from_rgb(37, 99, 235);
pub const BRAND_BLUE_SOFT: Color32 = Color32::from_rgb(239, 246, 255);
pub const BRAND_BLUE_BORDER: Color32 = Color32::from_rgb(191, 219, 254);

pub const OK_GREEN: Color32 = Color32::from_rgb(5, 150, 105);
pub const OK_BG: Color32 = Color32::from_rgb(236, 253, 245);
pub const OK_BORDER: Color32 = Color32::from_rgb(167, 243, 208);

pub const WARN_AMBER: Color32 = Color32::from_rgb(217, 119, 6);
pub const WARN_BG: Color32 = Color32::from_rgb(255, 251, 235);
pub const WARN_BORDER: Color32 = Color32::from_rgb(253, 230, 138);

pub const DANGER_RED: Color32 = Color32::from_rgb(220, 38, 38);
pub const DANGER_BG: Color32 = Color32::from_rgb(254, 242, 242);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(254, 202, 202);

/// 解码内置 Logo 作为窗口左上角与任务栏图标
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

/// 将内置 Logo 上传为 egui 渲染纹理用于侧边栏品牌头
pub fn load_logo_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let img = image::load_from_memory(LOGO_PNG_BYTES)
        .ok()?
        .resize_exact(128, 128, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, &img);
    Some(ctx.load_texture("app_logo", color_image, TextureOptions::LINEAR))
}

/// 应用清透现代浅色主题并动态加载系统中文字体（零体积增量）
pub fn configure_style_and_fonts(ctx: &egui::Context) {
    let mut visuals = Visuals::light();
    visuals.window_fill = SURFACE;
    visuals.panel_fill = CANVAS;
    visuals.extreme_bg_color = SURFACE;
    visuals.faint_bg_color = SIDEBAR;
    visuals.override_text_color = Some(INK_PRIMARY);

    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    visuals.widgets.noninteractive.rounding = Rounding::same(8.0);

    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, INK_PRIMARY);
    visuals.widgets.inactive.rounding = Rounding::same(7.0);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(241, 245, 249);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BRAND_BLUE);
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
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.window_margin = Margin::same(16.0);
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

/// 绘制纯矢量抗锯齿状态圆点，避免 Emoji 在 Windows 上退化为方块乱码
pub fn paint_status_dot(ui: &mut egui::Ui, color: Color32, radius: f32) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(radius * 2.4, radius * 2.4), egui::Sense::hover());
    let center = rect.center();
    let halo = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 45);
    ui.painter().circle_filled(center, radius * 1.45, halo);
    ui.painter().circle_filled(center, radius, color);
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(16.0))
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
