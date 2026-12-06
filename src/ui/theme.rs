use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};

pub struct TokyoNight;

impl TokyoNight {
    pub const BG: Color32 = Color32::from_rgb(0x1A, 0x1B, 0x26);
    pub const STORM: Color32 = Color32::from_rgb(0x24, 0x28, 0x3B);
    pub const SURFACE_HIGH: Color32 = Color32::from_rgb(0x29, 0x2E, 0x42);
    pub const BORDER: Color32 = Color32::from_rgb(0x3B, 0x42, 0x61);
    pub const FG: Color32 = Color32::from_rgb(0xC0, 0xCA, 0xF5);
    pub const FG_MUTED: Color32 = Color32::from_rgb(0xA9, 0xB1, 0xD6);
    pub const COMMENT: Color32 = Color32::from_rgb(0x56, 0x5F, 0x89);
    pub const BLUE: Color32 = Color32::from_rgb(0x7A, 0xA2, 0xF7);
    pub const CYAN: Color32 = Color32::from_rgb(0x7D, 0xCF, 0xFF);
    pub const PURPLE: Color32 = Color32::from_rgb(0xBB, 0x9A, 0xF7);
    pub const GREEN: Color32 = Color32::from_rgb(0x9E, 0xCE, 0x6A);
    pub const YELLOW: Color32 = Color32::from_rgb(0xE0, 0xAF, 0x68);
    pub const RED: Color32 = Color32::from_rgb(0xF7, 0x76, 0x8E);
    pub const OUTGOING_BUBBLE: Color32 = Color32::from_rgb(0x28, 0x34, 0x57);
}

pub fn apply_tokyo_night(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = TokyoNight::BG;
    visuals.window_fill = TokyoNight::STORM;
    visuals.faint_bg_color = TokyoNight::STORM;
    visuals.extreme_bg_color = TokyoNight::BG;
    visuals.selection.bg_fill = TokyoNight::BLUE.linear_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.0, TokyoNight::BLUE);

    visuals.widgets.noninteractive.bg_fill = TokyoNight::STORM;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, TokyoNight::BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TokyoNight::FG);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(10);

    visuals.widgets.inactive.bg_fill = TokyoNight::SURFACE_HIGH;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, TokyoNight::BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TokyoNight::FG);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(10);

    visuals.widgets.hovered.bg_fill = TokyoNight::SURFACE_HIGH;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, TokyoNight::BLUE);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TokyoNight::FG);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(10);

    visuals.widgets.active.bg_fill = TokyoNight::BLUE;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, TokyoNight::BG);
    visuals.widgets.active.corner_radius = CornerRadius::same(10);

    ctx.set_visuals(visuals);
}
