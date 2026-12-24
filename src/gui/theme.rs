use eframe::egui::{
    self, Color32, ColorImage, FontData, FontDefinitions, FontFamily, IconData, Rounding, Stroke,
    TextureHandle, TextureOptions, Visuals,
};
use std::fs;
use std::path::Path;

pub const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../assets/logo.png");

pub const BG_DARK: Color32 = Color32::from_rgb(13, 17, 23);
pub const BG_CARD: Color32 = Color32::from_rgb(22, 27, 34);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(48, 54, 61);
pub const ACCENT_RUST: Color32 = Color32::from_rgb(234, 88, 12);
pub const ACCENT_GREEN: Color32 = Color32::from_rgb(34, 197, 94);
pub const ACCENT_RED: Color32 = Color32::from_rgb(239, 68, 68);
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(139, 148, 158);

/// 解码内置 Logo 作为窗口任务栏图标
pub fn load_window_icon() -> Option<IconData> {
    let img = image::load_from_memory(LOGO_PNG_BYTES).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

/// 将内置 Logo 上传为 egui 渲染纹理用于顶部展示
pub fn load_logo_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let img = image::load_from_memory(LOGO_PNG_BYTES).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, &img);
    Some(ctx.load_texture("app_logo", color_image, TextureOptions::LINEAR))
}

/// 配置深色安全极客风格视觉与系统中文字体（零体积增量）
pub fn configure_style_and_fonts(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.window_fill = BG_DARK;
    visuals.panel_fill = BG_DARK;
    visuals.extreme_bg_color = Color32::from_rgb(9, 12, 16);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(33, 38, 45);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(48, 54, 61);
    visuals.widgets.active.bg_fill = ACCENT_RUST;
    visuals.selection.bg_fill = Color32::from_rgb(154, 52, 18);
    visuals.window_rounding = Rounding::same(8.0);
    ctx.set_visuals(visuals);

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
