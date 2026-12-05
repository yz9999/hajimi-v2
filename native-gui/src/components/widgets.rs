//! Reusable Frontier UI Primitives (`v0.9.4`):
//! Hover-reactive Liquid-Glass `SurfaceCard` (with 1px top inner specular highlight), `pill_switch`,
//! `signal_bars_compact`, `protocol_badge_compact`, monospace `latency_badge_compact`, and `security_badge_compact`.

use crate::state::{protocol_badge_color, NodeSecurityTier};
use crate::theme::Palette;
use eframe::egui::{self, Color32, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};

#[derive(Clone, Copy)]
pub struct SurfaceCard {
    pub fill: Color32,
    pub border: Color32,
    pub specular: Color32,
    pub rounding: f32,
    pub pad_x: f32,
    pub pad_y: f32,
}

impl SurfaceCard {
    pub fn panel(p: &Palette) -> Self {
        Self {
            fill: p.panel,
            border: p.border,
            specular: p.specular_top,
            rounding: p.rounding,
            pad_x: 16.0,
            pad_y: 14.0,
        }
    }

    pub fn elevated(p: &Palette) -> Self {
        Self {
            fill: p.elevated,
            border: p.border,
            specular: p.specular_top,
            rounding: p.rounding,
            pad_x: 15.0,
            pad_y: 13.0,
        }
    }

    pub fn compact(p: &Palette, elevated: bool) -> Self {
        Self {
            fill: if elevated { p.elevated } else { p.panel },
            border: p.border,
            specular: if elevated { Color32::TRANSPARENT } else { p.specular_top },
            rounding: p.inner_rounding,
            pad_x: 13.0,
            pad_y: 10.0,
        }
    }

    pub fn show<R>(self, ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
        let resp = egui::Frame::none()
            .fill(self.fill)
            .rounding(Rounding::same(self.rounding))
            .stroke(Stroke::new(1.0_f32, self.border))
            .inner_margin(Margin::symmetric(self.pad_x, self.pad_y))
            .show(ui, add_contents);

        let r = resp.response.rect;
        // Subtle tactile hover micro-illumination on pointer hover
        if ui.rect_contains_pointer(r) {
            ui.painter().rect_stroke(
                r,
                Rounding::same(self.rounding),
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 22)),
            );
        }

        if self.specular.a() > 0 {
            let inset = self.rounding.max(4.0_f32);
            if r.width() > inset * 2.4_f32 {
                ui.painter().line_segment(
                    [
                        Pos2::new(r.left() + inset, r.top() + 1.0_f32),
                        Pos2::new(r.right() - inset, r.top() + 1.0_f32),
                    ],
                    Stroke::new(1.0_f32, self.specular),
                );
            }
        }
        resp.inner
    }
}

/// Animated macOS/iOS stadium pill switch (`44 x 23 px`).
pub fn pill_switch(ui: &mut egui::Ui, id_salt: &str, value: &mut bool, p: &Palette) -> bool {
    let desired_size = Vec2::new(44.0_f32, 23.0_f32);
    let (rect, resp) = ui.allocate_exact_size(desired_size, Sense::click());
    let mut toggled = false;
    if resp.clicked() {
        *value = !*value;
        toggled = true;
    }
    let how_on = ui.ctx().animate_bool_with_time(ui.make_persistent_id(id_salt), *value, 0.14_f32);
    let off_bg = p.text_secondary.gamma_multiply(if p.is_light { 0.24_f32 } else { 0.26_f32 });
    let bg = Color32::from_rgba_unmultiplied(
        (off_bg.r() as f32 + (p.accent.r() as f32 - off_bg.r() as f32) * how_on) as u8,
        (off_bg.g() as f32 + (p.accent.g() as f32 - off_bg.g() as f32) * how_on) as u8,
        (off_bg.b() as f32 + (p.accent.b() as f32 - off_bg.b() as f32) * how_on) as u8,
        255,
    );
    let radius = rect.height() * 0.5_f32;
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(radius), bg);
    if !*value {
        painter.rect_stroke(rect, Rounding::same(radius), Stroke::new(1.0_f32, p.border_strong));
    }
    let knob_x = rect.left() + radius + how_on * (rect.width() - rect.height());
    painter.circle_filled(Pos2::new(knob_x, rect.center().y), radius - 2.8_f32, Color32::WHITE);
    toggled
}

pub fn primary_button(label: &str, p: &Palette) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.to_string()).size(12.5_f32).strong().color(p.accent_fg))
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(p.inner_rounding))
}

pub fn soft_button(label: &str, col: Color32, is_light: bool) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.to_string()).size(12.2_f32).strong().color(col))
        .fill(col.gamma_multiply(if is_light { 0.11_f32 } else { 0.15_f32 }))
        .stroke(Stroke::new(1.0_f32, col.gamma_multiply(0.45_f32)))
        .rounding(Rounding::same(8.0_f32))
}

pub fn protocol_badge_compact(ui: &mut egui::Ui, badge_txt: &str, p: &Palette) {
    let col = protocol_badge_color(badge_txt, p.is_light);
    egui::Frame::none()
        .fill(col.gamma_multiply(if p.is_light { 0.12_f32 } else { 0.16_f32 }))
        .rounding(Rounding::same(4.0_f32))
        .stroke(Stroke::new(0.8_f32, col.gamma_multiply(0.36_f32)))
        .inner_margin(Margin::symmetric(4.5_f32, 1.0_f32))
        .show(ui, |ui| {
            ui.label(RichText::new(badge_txt).size(9.5_f32).strong().color(col));
        });
}

/// Renders a crisp 4-column signal-strength micro-bar indicator next to latency badges.
pub fn signal_bars_compact(ui: &mut egui::Ui, latency_ms: Option<u32>, is_demo: bool, p: &Palette) {
    let (lit_bars, active_col) = if is_demo {
        (0u8, p.text_muted)
    } else if let Some(ms) = latency_ms {
        if ms <= 85 {
            (4, p.success)
        } else if ms <= 165 {
            (3, p.accent)
        } else if ms <= 290 {
            (2, p.warning)
        } else {
            (1, p.danger)
        }
    } else {
        (0, p.text_muted)
    };

    let (rect, _) = ui.allocate_exact_size(Vec2::new(12.5_f32, 11.0_f32), Sense::hover());
    let painter = ui.painter();
    let dim_col = p.text_muted.gamma_multiply(0.30_f32);
    for idx in 0..4u8 {
        let bh = 3.5_f32 + (idx as f32) * 2.2_f32;
        let bx = rect.left() + (idx as f32) * 3.1_f32;
        let bar_rect = Rect::from_min_size(
            Pos2::new(bx, rect.bottom() - bh),
            Vec2::new(2.1_f32, bh),
        );
        painter.rect_filled(
            bar_rect,
            Rounding::same(0.8_f32),
            if idx < lit_bars { active_col } else { dim_col },
        );
    }
}

pub fn latency_badge_compact(ui: &mut egui::Ui, latency_ms: Option<u32>, is_demo: bool, p: &Palette) {
    let (txt, col, is_mono) = if is_demo {
        ("演示".to_string(), p.text_muted, false)
    } else if let Some(ms) = latency_ms {
        let c = if ms <= 120 {
            p.success
        } else if ms <= 300 {
            p.warning
        } else {
            p.danger
        };
        (format!("{ms}ms"), c, true)
    } else {
        ("待测".to_string(), p.text_muted, false)
    };

    egui::Frame::none()
        .fill(col.gamma_multiply(if p.is_light { 0.10_f32 } else { 0.14_f32 }))
        .rounding(Rounding::same(4.0_f32))
        .inner_margin(Margin::symmetric(4.5_f32, 1.0_f32))
        .show(ui, |ui| {
            let mut rt = RichText::new(txt).size(9.6_f32).strong().color(col);
            if is_mono {
                rt = rt.monospace();
            }
            ui.label(rt);
        });
}

/// Renders a concise security posture badge (`零信任`/`AEAD`/`免验CA`/`弱保护`).
pub fn security_badge_compact(ui: &mut egui::Ui, tier: NodeSecurityTier, p: &Palette) {
    let (txt, col, tip) = match tier {
        NodeSecurityTier::PqcOrZeroTrust => (
            "零信任",
            p.indigo,
            "抗量子 ML-KEM / VLESS-REALITY / Noise_IKpsk2 端到端认证",
        ),
        NodeSecurityTier::VerifiedAead => (
            "AEAD",
            p.success,
            "强认证加密 / 严格校验证书链 (TLS 1.3 / SS-2022)",
        ),
        NodeSecurityTier::SkipCertVerify => (
            "免验CA",
            p.warning,
            "节点开启了 skip-cert-verify=true，存在中间人伪造证书风险",
        ),
        NodeSecurityTier::WeakOrUnverified => (
            "弱保护",
            p.danger,
            "明文 HTTP/SOCKS5、流密码 SSR 或未绑定 host-key 的 SSH",
        ),
    };
    let resp = egui::Frame::none()
        .fill(col.gamma_multiply(if p.is_light { 0.10_f32 } else { 0.14_f32 }))
        .rounding(Rounding::same(4.0_f32))
        .inner_margin(Margin::symmetric(3.8_f32, 0.8_f32))
        .show(ui, |ui| {
            ui.label(RichText::new(txt).size(8.8_f32).strong().color(col));
        });
    resp.response.on_hover_text(tip);
}

pub fn page_header(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: &str,
    p: &Palette,
    right_slot: impl FnOnce(&mut egui::Ui),
) {
    let full_w = ui.available_width();
    let left_max_w = (full_w - 265.0_f32).max(240.0_f32);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(left_max_w, 44.0_f32),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(title)
                            .size(19.5_f32)
                            .strong()
                            .color(p.text_primary),
                    )
                    .truncate(),
                );
                ui.add_space(1.5_f32);
                ui.add(
                    egui::Label::new(
                        RichText::new(subtitle)
                            .size(11.6_f32)
                            .color(p.text_secondary),
                    )
                    .truncate(),
                );
            },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(6.0_f32);
            right_slot(ui);
        });
    });
}
