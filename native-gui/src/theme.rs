//! Design System & Zero-Thrash High-Order Theme Engine (`v1.0.3`).
//! Applies `egui::Visuals` ONLY when the theme or focus blink state actually changes.

use eframe::egui::{self, Color32, Rounding, Stroke};
use serde::Deserialize;

const THEMES_PACK_JSON: &str =
    include_str!("../../ui/assets/themes/hajimi-all-50-themes-pack.hajimitheme.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavLayoutMode {
    StandardSidebar,
    CompactRail,
    TopCapsule,
}

impl NavLayoutMode {
    pub fn from_layout_code(s: &str) -> Self {
        let trimmed = s.trim();
        if trimmed.starts_with("L9") {
            Self::StandardSidebar
        } else if trimmed.starts_with("L2") || trimmed.starts_with("L6") {
            Self::TopCapsule
        } else if trimmed.starts_with("L3")
            || trimmed.starts_with("L5")
            || trimmed.starts_with("L7")
            || trimmed.starts_with("L10")
        {
            Self::CompactRail
        } else {
            Self::StandardSidebar
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::StandardSidebar => "L1 宽栏导航",
            Self::CompactRail => "L3 窄轨图标",
            Self::TopCapsule => "L2 顶栏胶囊",
        }
    }

    pub fn as_key(self) -> &'static str {
        match self {
            Self::StandardSidebar => "standard_sidebar",
            Self::CompactRail => "compact_rail",
            Self::TopCapsule => "top_capsule",
        }
    }

    pub fn from_key(s: &str) -> Option<Self> {
        match s.trim() {
            "standard_sidebar" => Some(Self::StandardSidebar),
            "compact_rail" => Some(Self::CompactRail),
            "top_capsule" => Some(Self::TopCapsule),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThemePackRoot {
    themes: Vec<ThemeEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemeEntry {
    pub code: String,
    pub name: String,
    #[serde(default)]
    pub english_name: String,
    pub category: String,
    #[serde(default = "default_layout_style")]
    pub layout_style: String,
    pub appearance_mode: String,
    #[serde(default = "default_radius")]
    pub card_corner_radius: f32,
    #[serde(default = "default_inner_radius")]
    pub inner_corner_radius: f32,
    pub workspace_hex: String,
    pub sidebar_hex: String,
    pub panel_hex: String,
    pub elevated_panel_hex: String,
    #[serde(default)]
    pub muted_panel_hex: String,
    pub accent_hex: String,
    #[serde(default)]
    pub accent_text_hex: String,
    pub upload_accent_hex: String,
    #[serde(default)]
    pub indigo_accent_hex: String,
    pub text_primary_hex: String,
    pub text_secondary_hex: String,
    #[serde(default = "default_border_alpha")]
    pub border_alpha: f32,
    #[serde(default = "default_highlight_alpha")]
    pub highlight_alpha: f32,
    #[serde(default)]
    #[allow(dead_code)]
    pub feature_summary: String,
}

fn default_layout_style() -> String {
    "L1 经典左栏+Bento".to_string()
}

fn default_radius() -> f32 {
    12.0_f32
}

fn default_inner_radius() -> f32 {
    9.0_f32
}

fn default_border_alpha() -> f32 {
    0.14_f32
}

fn default_highlight_alpha() -> f32 {
    0.09_f32
}

pub fn parse_hex_color(hex: &str, fallback: Color32) -> Color32 {
    let s = hex.trim().trim_start_matches('#');
    if s.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&s[0..2], 16),
            u8::from_str_radix(&s[2..4], 16),
            u8::from_str_radix(&s[4..6], 16),
        ) {
            return Color32::from_rgb(r, g, b);
        }
    }
    fallback
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub is_light: bool,
    pub is_cat_theme: bool,
    pub nav_layout: NavLayoutMode,
    pub workspace: Color32,
    pub sidebar: Color32,
    pub panel: Color32,
    pub elevated: Color32,
    pub muted_panel: Color32,
    pub accent: Color32,
    pub accent_text: Color32,
    pub accent_fg: Color32,
    pub upload: Color32,
    pub indigo: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub specular_top: Color32,
    pub rounding: f32,
    pub inner_rounding: f32,
}

pub struct ThemeManager {
    pub themes: Vec<ThemeEntry>,
    pub active_idx: usize,
    pub layout_override: Option<NavLayoutMode>,
    applied_idx: Option<usize>,
    applied_cursor_blink: Option<bool>,
}

impl ThemeManager {
    pub fn new() -> Self {
        let mut list = vec![
            ThemeEntry {
                code: "S00".to_string(),
                name: "深海星曜 Midnight Sapphire".to_string(),
                english_name: "Midnight Sapphire Studio".to_string(),
                category: "旗舰现代暗色 · 默认推荐".to_string(),
                layout_style: "L1 经典左栏+Bento".to_string(),
                appearance_mode: "dark".to_string(),
                card_corner_radius: 12.5,
                inner_corner_radius: 9.0,
                workspace_hex: "#0B0F19".to_string(),
                sidebar_hex: "#0E1422".to_string(),
                panel_hex: "#131C2E".to_string(),
                elevated_panel_hex: "#1B2740".to_string(),
                muted_panel_hex: "#0F1626".to_string(),
                accent_hex: "#2DD4BF".to_string(),
                accent_text_hex: "#5EEAD4".to_string(),
                upload_accent_hex: "#60A5FA".to_string(),
                indigo_accent_hex: "#818CF8".to_string(),
                text_primary_hex: "#F1F5F9".to_string(),
                text_secondary_hex: "#94A3B8".to_string(),
                border_alpha: 0.14,
                highlight_alpha: 0.09,
                feature_summary: "1px 顶缘镜面高光 + 双栈等宽仪表盘 + 低眩光深海蓝基底".to_string(),
            },
            ThemeEntry {
                code: "S01".to_string(),
                name: "极昼云白 Nordic Daylight".to_string(),
                english_name: "Nordic Daylight Crisp".to_string(),
                category: "旗舰现代亮色 · 纯净通透".to_string(),
                layout_style: "L1 经典左栏+Bento".to_string(),
                appearance_mode: "light".to_string(),
                card_corner_radius: 12.5,
                inner_corner_radius: 9.0,
                workspace_hex: "#F4F7FB".to_string(),
                sidebar_hex: "#FFFFFF".to_string(),
                panel_hex: "#FFFFFF".to_string(),
                elevated_panel_hex: "#EDF2F9".to_string(),
                muted_panel_hex: "#E8EEF7".to_string(),
                accent_hex: "#0D9488".to_string(),
                accent_text_hex: "#0F766E".to_string(),
                upload_accent_hex: "#2563EB".to_string(),
                indigo_accent_hex: "#4F46E5".to_string(),
                text_primary_hex: "#0F172A".to_string(),
                text_secondary_hex: "#64748B".to_string(),
                border_alpha: 0.10,
                highlight_alpha: 0.72,
                feature_summary: "北欧日光雾白层次 + 清晰低饱和卡片描边与高对比度正文".to_string(),
            },
            ThemeEntry {
                code: "S02".to_string(),
                name: "星际紫罗兰 Linear Cosmic".to_string(),
                english_name: "Linear Cosmic Engineering".to_string(),
                category: "旗舰现代暗色 · 极客质感".to_string(),
                layout_style: "L3 窄轨图标+三栏工程台".to_string(),
                appearance_mode: "dark".to_string(),
                card_corner_radius: 12.0,
                inner_corner_radius: 8.5,
                workspace_hex: "#0D0E15".to_string(),
                sidebar_hex: "#12131D".to_string(),
                panel_hex: "#171926".to_string(),
                elevated_panel_hex: "#202336".to_string(),
                muted_panel_hex: "#11131D".to_string(),
                accent_hex: "#818CF8".to_string(),
                accent_text_hex: "#A5B4FC".to_string(),
                upload_accent_hex: "#38BDF8".to_string(),
                indigo_accent_hex: "#C084FC".to_string(),
                text_primary_hex: "#F8FAFC".to_string(),
                text_secondary_hex: "#94A3B8".to_string(),
                border_alpha: 0.15,
                highlight_alpha: 0.10,
                feature_summary: "Linear 风格超窄侧轨 + 极客命令流与星际靛紫高光微边框".to_string(),
            },
        ];

        if let Ok(parsed) = serde_json::from_str::<ThemePackRoot>(THEMES_PACK_JSON) {
            list.extend(parsed.themes);
        }

        let default_idx = list.iter().position(|t| t.code == "#31").unwrap_or(0);

        Self {
            themes: list,
            active_idx: default_idx,
            layout_override: None,
            applied_idx: None,
            applied_cursor_blink: None,
        }
    }

    pub fn select(&mut self, idx: usize) {
        if idx < self.themes.len() && self.active_idx != idx {
            self.active_idx = idx;
            self.applied_idx = None;
        }
    }

    pub fn active_theme_code(&self) -> Option<&str> {
        self.themes.get(self.active_idx).map(|t| t.code.as_str())
    }

    pub fn select_by_code(&mut self, code: &str) {
        if let Some(pos) = self.themes.iter().position(|t| t.code == code.trim()) {
            self.select(pos);
        }
    }

    pub fn cycle_layout_override(&mut self) -> NavLayoutMode {
        let current = self.palette().nav_layout;
        let next = match current {
            NavLayoutMode::StandardSidebar => NavLayoutMode::CompactRail,
            NavLayoutMode::CompactRail => NavLayoutMode::TopCapsule,
            NavLayoutMode::TopCapsule => NavLayoutMode::StandardSidebar,
        };
        self.layout_override = Some(next);
        next
    }

    pub fn reset_layout_to_theme(&mut self) {
        self.layout_override = None;
    }

    pub fn palette(&self) -> Palette {
        if let Some(t) = self.themes.get(self.active_idx) {
            let is_light = t.appearance_mode.eq_ignore_ascii_case("light");
            let is_cat_theme = t.category.contains("萌宠")
                || t.category.contains("橘猫")
                || t.layout_style.starts_with("L8");
            let nav_layout = self
                .layout_override
                .unwrap_or_else(|| NavLayoutMode::from_layout_code(&t.layout_style));

            let workspace = parse_hex_color(&t.workspace_hex, Color32::from_rgb(11, 15, 25));
            let sidebar = parse_hex_color(&t.sidebar_hex, Color32::from_rgb(14, 20, 34));
            let panel = parse_hex_color(&t.panel_hex, Color32::from_rgb(19, 28, 46));
            let elevated = parse_hex_color(&t.elevated_panel_hex, Color32::from_rgb(27, 39, 64));
            let muted_panel = if t.muted_panel_hex.is_empty() {
                sidebar
            } else {
                parse_hex_color(&t.muted_panel_hex, sidebar)
            };
            let accent = parse_hex_color(&t.accent_hex, Color32::from_rgb(45, 212, 191));
            let accent_text = if t.accent_text_hex.is_empty() {
                accent
            } else {
                parse_hex_color(&t.accent_text_hex, accent)
            };
            let upload = parse_hex_color(&t.upload_accent_hex, Color32::from_rgb(96, 165, 250));
            let indigo = if t.indigo_accent_hex.is_empty() {
                Color32::from_rgb(129, 140, 248)
            } else {
                parse_hex_color(&t.indigo_accent_hex, Color32::from_rgb(129, 140, 248))
            };
            let text_primary = parse_hex_color(
                &t.text_primary_hex,
                if is_light {
                    Color32::from_rgb(15, 23, 42)
                } else {
                    Color32::from_rgb(241, 245, 249)
                },
            );
            let text_secondary = parse_hex_color(
                &t.text_secondary_hex,
                if is_light {
                    Color32::from_rgb(100, 116, 139)
                } else {
                    Color32::from_rgb(148, 163, 184)
                },
            );
            let text_muted = text_secondary.gamma_multiply(0.72_f32);

            let b_alpha = (t.border_alpha.clamp(0.06_f32, 0.36_f32) * 255.0_f32) as u8;
            let b_strong_alpha = b_alpha.saturating_add(28);
            let border = if is_light {
                Color32::from_rgba_unmultiplied(15, 23, 42, b_alpha)
            } else {
                Color32::from_rgba_unmultiplied(148, 163, 184, b_alpha)
            };
            let border_strong = if is_light {
                Color32::from_rgba_unmultiplied(15, 23, 42, b_strong_alpha)
            } else {
                Color32::from_rgba_unmultiplied(148, 163, 184, b_strong_alpha)
            };

            let spec_alpha = if is_light {
                (t.highlight_alpha.clamp(0.15_f32, 0.85_f32) * 180.0_f32) as u8
            } else {
                (t.highlight_alpha.clamp(0.04_f32, 0.24_f32) * 255.0_f32) as u8
            };
            let specular_top = Color32::from_rgba_unmultiplied(255, 255, 255, spec_alpha);

            let lum = 0.299 * (accent.r() as f32)
                + 0.587 * (accent.g() as f32)
                + 0.114 * (accent.b() as f32);
            let accent_fg = if lum > 152.0 {
                Color32::from_rgb(8, 18, 26)
            } else {
                Color32::WHITE
            };
            let rounding = t.card_corner_radius.clamp(6.0_f32, 18.0_f32);
            let inner_rounding = t
                .inner_corner_radius
                .clamp(5.0_f32, (rounding - 2.0_f32).max(6.0_f32));

            Palette {
                is_light,
                is_cat_theme,
                nav_layout,
                workspace,
                sidebar,
                panel,
                elevated,
                muted_panel,
                accent,
                accent_text,
                accent_fg,
                upload,
                indigo,
                success: if is_light {
                    Color32::from_rgb(5, 150, 105)
                } else {
                    Color32::from_rgb(52, 211, 153)
                },
                warning: if is_light {
                    Color32::from_rgb(217, 119, 6)
                } else {
                    Color32::from_rgb(251, 191, 36)
                },
                danger: if is_light {
                    Color32::from_rgb(220, 38, 38)
                } else {
                    Color32::from_rgb(248, 113, 113)
                },
                text_primary,
                text_secondary,
                text_muted,
                border,
                border_strong,
                specular_top,
                rounding,
                inner_rounding,
            }
        } else {
            unreachable!()
        }
    }

    pub fn sync_visuals_if_needed(&mut self, ctx: &egui::Context) {
        let want_blink = ctx.input(|i| i.focused) && ctx.wants_keyboard_input();
        if self.applied_idx == Some(self.active_idx)
            && self.applied_cursor_blink == Some(want_blink)
        {
            return;
        }
        if self.applied_idx == Some(self.active_idx) {
            // Fast path: only update cursor blink without rebuilding entire theme palette
            self.applied_cursor_blink = Some(want_blink);
            ctx.style_mut(|s| {
                s.visuals.text_cursor.blink = want_blink;
            });
            return;
        }
        self.applied_idx = Some(self.active_idx);
        self.applied_cursor_blink = Some(want_blink);
        let p = self.palette();

        ctx.set_theme(if p.is_light {
            egui::ThemePreference::Light
        } else {
            egui::ThemePreference::Dark
        });

        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 7.0);
        style.spacing.button_padding = egui::vec2(11.0, 6.0);
        style.spacing.window_margin = egui::Margin::same(16.0);

        let mut visuals = if p.is_light {
            egui::Visuals::light()
        } else {
            egui::Visuals::dark()
        };
        visuals.text_cursor.blink = want_blink;
        visuals.panel_fill = p.workspace;
        visuals.window_fill = p.panel;
        visuals.extreme_bg_color = p.muted_panel;
        visuals.faint_bg_color = p.elevated;
        visuals.override_text_color = Some(p.text_primary);
        visuals.selection.bg_fill = p.accent.gamma_multiply(0.26_f32);
        visuals.selection.stroke = Stroke::new(1.2_f32, p.accent);
        visuals.window_rounding = Rounding::same(p.rounding);
        visuals.menu_rounding = Rounding::same(p.inner_rounding);

        visuals.widgets.noninteractive.bg_fill = p.panel;
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);

        visuals.widgets.inactive.bg_fill = p.elevated;
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
        visuals.widgets.inactive.rounding = Rounding::same(p.inner_rounding);

        visuals.widgets.hovered.bg_fill = p.accent.gamma_multiply(0.16_f32);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, p.text_primary);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, p.accent);
        visuals.widgets.hovered.rounding = Rounding::same(p.inner_rounding);

        visuals.widgets.active.bg_fill = p.accent.gamma_multiply(0.28_f32);
        visuals.widgets.active.fg_stroke = Stroke::new(1.3_f32, p.text_primary);
        visuals.widgets.active.bg_stroke = Stroke::new(1.3_f32, p.accent);
        visuals.widgets.active.rounding = Rounding::same(p.inner_rounding);

        style.visuals = visuals;
        ctx.set_style(style);
    }
}
