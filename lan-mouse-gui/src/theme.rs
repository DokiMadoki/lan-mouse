use egui::{Color32, Context, CornerRadius, FontId, Margin, Stroke, Style, Visuals};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ThemePreset {
    #[default]
    GraphiteStudio,
    WarmObsidian,
    NordSlate,
    DustyRose,
}

impl ThemePreset {
    pub const ALL: &'static [ThemePreset] = &[
        ThemePreset::GraphiteStudio,
        ThemePreset::WarmObsidian,
        ThemePreset::NordSlate,
        ThemePreset::DustyRose,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::GraphiteStudio => "Graphite Studio (Neutral & Glacier Blue)",
            Self::WarmObsidian => "Warm Obsidian (Stone & Amber)",
            Self::NordSlate => "Nord Slate (Polar & Frost)",
            Self::DustyRose => "Dusty Rose (Charcoal & Muted Rose)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::GraphiteStudio => "Graphite",
            Self::WarmObsidian => "Obsidian",
            Self::NordSlate => "Nord",
            Self::DustyRose => "Rose",
        }
    }

    pub fn as_config_str(self) -> &'static str {
        match self {
            Self::GraphiteStudio => "graphite_studio",
            Self::WarmObsidian => "warm_obsidian",
            Self::NordSlate => "nord_slate",
            Self::DustyRose => "dusty_rose",
        }
    }

    pub fn from_config_str(s: Option<&str>) -> Self {
        match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("warm_obsidian") => Self::WarmObsidian,
            Some("nord_slate") => Self::NordSlate,
            Some("dusty_rose") => Self::DustyRose,
            _ => Self::GraphiteStudio,
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            // 60% #111215 canvas | 30% #17191D/#1C1F25/#232730 surfaces | 10% #6B9FFF accent
            Self::GraphiteStudio => Palette {
                bg_void: Color32::from_rgb(0x11, 0x12, 0x15),
                bg_surface: Color32::from_rgb(0x17, 0x19, 0x1D),
                bg_card: Color32::from_rgb(0x1C, 0x1F, 0x25),
                bg_card_alt: Color32::from_rgb(0x23, 0x27, 0x30),
                bg_terminal: Color32::from_rgb(0x0D, 0x0E, 0x11),
                bg_hover: Color32::from_rgb(0x2A, 0x2F, 0x3A),
                bg_active: Color32::from_rgb(0x2E, 0x36, 0x46),
                bg_tab_selected: Color32::from_rgb(0x23, 0x2B, 0x3A),
                border_subtle: Color32::from_rgb(0x2C, 0x31, 0x3A),
                accent_primary: Color32::from_rgb(0x6B, 0x9F, 0xFF),
                accent_soft: Color32::from_rgb(0xA3, 0xC4, 0xFF),
                accent_secondary: Color32::from_rgb(0x7F, 0xB3, 0xD5),
                ok: Color32::from_rgb(0x5C, 0xC9, 0x8D),
                warn: Color32::from_rgb(0xE2, 0xB3, 0x5A),
                danger: Color32::from_rgb(0xE0, 0x6C, 0x75),
                info: Color32::from_rgb(0x6B, 0x9F, 0xFF),
                text_primary: Color32::from_rgb(0xEC, 0xEE, 0xF2),
                text_muted: Color32::from_rgb(0x8B, 0x92, 0xA0),
                on_accent: Color32::from_rgb(0x0D, 0x11, 0x1A),
            },
            Self::WarmObsidian => Palette {
                bg_void: Color32::from_rgb(0x14, 0x13, 0x12),
                bg_surface: Color32::from_rgb(0x1B, 0x1A, 0x18),
                bg_card: Color32::from_rgb(0x21, 0x20, 0x1D),
                bg_card_alt: Color32::from_rgb(0x2A, 0x28, 0x25),
                bg_terminal: Color32::from_rgb(0x10, 0x0F, 0x0E),
                bg_hover: Color32::from_rgb(0x33, 0x30, 0x2C),
                bg_active: Color32::from_rgb(0x3D, 0x36, 0x2D),
                bg_tab_selected: Color32::from_rgb(0x2E, 0x29, 0x22),
                border_subtle: Color32::from_rgb(0x36, 0x33, 0x2E),
                accent_primary: Color32::from_rgb(0xD9, 0xA0, 0x5B),
                accent_soft: Color32::from_rgb(0xEB, 0xC6, 0x94),
                accent_secondary: Color32::from_rgb(0xA3, 0xB8, 0x99),
                ok: Color32::from_rgb(0x74, 0xC2, 0x89),
                warn: Color32::from_rgb(0xE0, 0xAD, 0x5B),
                danger: Color32::from_rgb(0xD9, 0x6F, 0x6B),
                info: Color32::from_rgb(0x7D, 0xAD, 0xCC),
                text_primary: Color32::from_rgb(0xEF, 0xED, 0xE8),
                text_muted: Color32::from_rgb(0x9A, 0x94, 0x8B),
                on_accent: Color32::from_rgb(0x1A, 0x14, 0x0B),
            },
            Self::NordSlate => Palette {
                bg_void: Color32::from_rgb(0x1E, 0x22, 0x2A),
                bg_surface: Color32::from_rgb(0x24, 0x29, 0x33),
                bg_card: Color32::from_rgb(0x2A, 0x30, 0x3C),
                bg_card_alt: Color32::from_rgb(0x32, 0x39, 0x47),
                bg_terminal: Color32::from_rgb(0x19, 0x1D, 0x24),
                bg_hover: Color32::from_rgb(0x3B, 0x43, 0x54),
                bg_active: Color32::from_rgb(0x43, 0x4C, 0x5E),
                bg_tab_selected: Color32::from_rgb(0x34, 0x3D, 0x4D),
                border_subtle: Color32::from_rgb(0x3E, 0x46, 0x56),
                accent_primary: Color32::from_rgb(0x88, 0xC0, 0xD0),
                accent_soft: Color32::from_rgb(0xB4, 0xDA, 0xE5),
                accent_secondary: Color32::from_rgb(0x81, 0xA1, 0xC1),
                ok: Color32::from_rgb(0x8F, 0xBC, 0x8B),
                warn: Color32::from_rgb(0xEB, 0xCB, 0x8B),
                danger: Color32::from_rgb(0xBF, 0x61, 0x6A),
                info: Color32::from_rgb(0x88, 0xC0, 0xD0),
                text_primary: Color32::from_rgb(0xEC, 0xEF, 0xF4),
                text_muted: Color32::from_rgb(0x9A, 0xA5, 0xB8),
                on_accent: Color32::from_rgb(0x15, 0x1C, 0x22),
            },
            Self::DustyRose => Palette {
                bg_void: Color32::from_rgb(0x15, 0x14, 0x17),
                bg_surface: Color32::from_rgb(0x1B, 0x1A, 0x1E),
                bg_card: Color32::from_rgb(0x21, 0x20, 0x25),
                bg_card_alt: Color32::from_rgb(0x2A, 0x28, 0x2F),
                bg_terminal: Color32::from_rgb(0x10, 0x10, 0x13),
                bg_hover: Color32::from_rgb(0x33, 0x30, 0x39),
                bg_active: Color32::from_rgb(0x3D, 0x34, 0x3C),
                bg_tab_selected: Color32::from_rgb(0x2F, 0x28, 0x30),
                border_subtle: Color32::from_rgb(0x37, 0x34, 0x3E),
                accent_primary: Color32::from_rgb(0xD9, 0x8A, 0x9C),
                accent_soft: Color32::from_rgb(0xEB, 0xB4, 0xC1),
                accent_secondary: Color32::from_rgb(0xA6, 0x9F, 0xB8),
                ok: Color32::from_rgb(0x6D, 0xC2, 0x95),
                warn: Color32::from_rgb(0xE0, 0xB4, 0x6B),
                danger: Color32::from_rgb(0xDF, 0x6B, 0x76),
                info: Color32::from_rgb(0x7C, 0xA8, 0xD4),
                text_primary: Color32::from_rgb(0xF0, 0xED, 0xF0),
                text_muted: Color32::from_rgb(0x96, 0x91, 0x9B),
                on_accent: Color32::from_rgb(0x1B, 0x11, 0x14),
            },
        }
    }
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg_void: Color32,
    pub bg_surface: Color32,
    pub bg_card: Color32,
    pub bg_card_alt: Color32,
    pub bg_terminal: Color32,
    pub bg_hover: Color32,
    pub bg_active: Color32,
    pub bg_tab_selected: Color32,
    pub border_subtle: Color32,
    pub accent_primary: Color32,
    pub accent_soft: Color32,
    pub accent_secondary: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub danger: Color32,
    pub info: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub on_accent: Color32,
}

pub fn apply_theme(ctx: &Context, preset: ThemePreset) -> Palette {
    let p = preset.palette();
    let mut visuals = Visuals::dark();

    visuals.window_fill = p.bg_surface;
    visuals.panel_fill = p.bg_void;
    visuals.faint_bg_color = p.bg_card;
    visuals.extreme_bg_color = p.bg_terminal;
    visuals.code_bg_color = p.bg_terminal;

    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.menu_corner_radius = CornerRadius::same(10);
    visuals.window_stroke = Stroke::new(1.0_f32, p.border_subtle);

    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.weak_bg_fill = p.bg_surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.bg_card_alt;
    visuals.widgets.inactive.weak_bg_fill = p.bg_card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.2_f32, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = p.bg_hover;
    visuals.widgets.hovered.weak_bg_fill = p.bg_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, p.accent_primary);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = p.bg_active;
    visuals.widgets.active.weak_bg_fill = p.bg_active;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, p.accent_soft);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, p.text_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(
        p.accent_primary.r(),
        p.accent_primary.g(),
        p.accent_primary.b(),
        52,
    );
    visuals.selection.stroke = Stroke::new(1.2_f32, p.accent_primary);
    visuals.hyperlink_color = p.accent_primary;

    let mut style: Style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size.y = 28.0;
    style.spacing.window_margin = Margin::same(14);
    style.text_styles.insert(
        egui::TextStyle::Heading,
        FontId::new(20.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        FontId::new(12.5, egui::FontFamily::Monospace),
    );
    ctx.set_style(style);
    p
}

pub fn card_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

pub fn active_card_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(Stroke::new(
            1.1_f32,
            Color32::from_rgba_unmultiplied(
                p.accent_primary.r(),
                p.accent_primary.g(),
                p.accent_primary.b(),
                100,
            ),
        ))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}
