//! Anti-Aliased Geometric Vector Icon, Brand Emblem & Radial NQI Gauge Renderer (`v0.9.4`).
//! 100% immune to missing emoji glyphs and blurry raster scaling across HiDPI Windows, macOS, and Linux.

use crate::state::NavPage;
use eframe::egui::{Color32, Painter, Pos2, Rect, Rounding, Shape, Stroke, Vec2};

/// Draws a resolution-independent vector brand mark for the navigation rail/header.
pub fn draw_brand_emblem(
    painter: &Painter,
    rect: Rect,
    accent: Color32,
    secondary: Color32,
    is_cat_theme: bool,
) {
    let c = rect.center();
    let sz = rect.width().min(rect.height());
    let bg_rect = Rect::from_center_size(c, Vec2::splat(sz));
    painter.rect_filled(bg_rect, Rounding::same(sz * 0.27_f32), accent.gamma_multiply(0.16_f32));
    painter.rect_stroke(
        bg_rect,
        Rounding::same(sz * 0.27_f32),
        Stroke::new(1.2_f32, accent.gamma_multiply(0.52_f32)),
    );

    let r = sz * 0.34_f32;
    if is_cat_theme {
        let crest = vec![
            Pos2::new(c.x - r * 0.72_f32, c.y - r * 0.12_f32),
            Pos2::new(c.x - r * 0.68_f32, c.y - r * 0.84_f32),
            Pos2::new(c.x - r * 0.22_f32, c.y - r * 0.44_f32),
            Pos2::new(c.x + r * 0.22_f32, c.y - r * 0.44_f32),
            Pos2::new(c.x + r * 0.68_f32, c.y - r * 0.84_f32),
            Pos2::new(c.x + r * 0.72_f32, c.y - r * 0.12_f32),
            Pos2::new(c.x + r * 0.58_f32, c.y + r * 0.56_f32),
            Pos2::new(c.x, c.y + r * 0.88_f32),
            Pos2::new(c.x - r * 0.58_f32, c.y + r * 0.56_f32),
            Pos2::new(c.x - r * 0.72_f32, c.y - r * 0.12_f32),
        ];
        painter.add(Shape::line(crest, Stroke::new(1.85_f32, accent)));
        painter.circle_filled(Pos2::new(c.x - r * 0.28_f32, c.y + r * 0.08_f32), 1.9_f32, accent);
        painter.circle_filled(Pos2::new(c.x + r * 0.28_f32, c.y + r * 0.08_f32), 1.9_f32, accent);
        painter.line_segment(
            [
                Pos2::new(c.x - r * 0.12_f32, c.y + r * 0.34_f32),
                Pos2::new(c.x + r * 0.12_f32, c.y + r * 0.34_f32),
            ],
            Stroke::new(1.4_f32, secondary),
        );
    } else {
        let hex = vec![
            Pos2::new(c.x, c.y - r * 0.94_f32),
            Pos2::new(c.x + r * 0.82_f32, c.y - r * 0.46_f32),
            Pos2::new(c.x + r * 0.82_f32, c.y + r * 0.44_f32),
            Pos2::new(c.x, c.y + r * 0.94_f32),
            Pos2::new(c.x - r * 0.82_f32, c.y + r * 0.44_f32),
            Pos2::new(c.x - r * 0.82_f32, c.y - r * 0.46_f32),
            Pos2::new(c.x, c.y - r * 0.94_f32),
        ];
        painter.add(Shape::line(hex, Stroke::new(1.8_f32, accent)));
        let pulse = vec![
            Pos2::new(c.x - r * 0.48_f32, c.y + r * 0.12_f32),
            Pos2::new(c.x - r * 0.16_f32, c.y - r * 0.34_f32),
            Pos2::new(c.x + r * 0.14_f32, c.y + r * 0.30_f32),
            Pos2::new(c.x + r * 0.48_f32, c.y - r * 0.16_f32),
        ];
        painter.add(Shape::line(pulse, Stroke::new(1.7_f32, secondary)));
    }
}

/// Draws a 270-degree anti-aliased radial Network Quality Index (NQI `0..=100`) arc gauge.
pub fn draw_nqi_arc_gauge(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    nqi_score: u8,
    fg_col: Color32,
    track_col: Color32,
) {
    let start_deg = 135.0_f32;
    let sweep_deg = 270.0_f32;
    let steps = 28usize;

    let mut track_pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let ang = (start_deg + sweep_deg * (i as f32 / steps as f32)).to_radians();
        track_pts.push(Pos2::new(
            center.x + radius * ang.cos(),
            center.y + radius * ang.sin(),
        ));
    }
    painter.add(Shape::line(track_pts, Stroke::new(2.8_f32, track_col)));

    let ratio = (nqi_score.min(100) as f32) / 100.0_f32;
    let active_steps = ((steps as f32) * ratio).round() as usize;
    if active_steps >= 1 {
        let mut fg_pts = Vec::with_capacity(active_steps + 1);
        for i in 0..=active_steps {
            let ang = (start_deg + sweep_deg * ratio * (i as f32 / active_steps as f32)).to_radians();
            fg_pts.push(Pos2::new(
                center.x + radius * ang.cos(),
                center.y + radius * ang.sin(),
            ));
        }
        painter.add(Shape::line(fg_pts, Stroke::new(3.0_f32, fg_col)));
    }
}

pub fn draw_nav_icon(painter: &Painter, rect: Rect, page: NavPage, col: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.42_f32;
    let stroke = Stroke::new(1.65_f32, col);

    match page {
        NavPage::Dashboard => {
            painter.rect_stroke(
                Rect::from_center_size(c, Vec2::splat(r * 1.95_f32)),
                Rounding::same(4.2_f32),
                stroke,
            );
            let pts = vec![
                Pos2::new(c.x - r * 0.62_f32, c.y + r * 0.22_f32),
                Pos2::new(c.x - r * 0.20_f32, c.y + r * 0.22_f32),
                Pos2::new(c.x - r * 0.02_f32, c.y - r * 0.46_f32),
                Pos2::new(c.x + r * 0.24_f32, c.y + r * 0.42_f32),
                Pos2::new(c.x + r * 0.62_f32, c.y - r * 0.14_f32),
            ];
            painter.add(Shape::line(pts, stroke));
        }
        NavPage::Proxies => {
            painter.circle_stroke(c, r, stroke);
            painter.line_segment(
                [Pos2::new(c.x - r, c.y), Pos2::new(c.x + r, c.y)],
                Stroke::new(1.25_f32, col),
            );
            painter.line_segment(
                [Pos2::new(c.x, c.y - r), Pos2::new(c.x, c.y + r)],
                Stroke::new(1.25_f32, col),
            );
            painter.circle_filled(Pos2::new(c.x + r * 0.66_f32, c.y - r * 0.66_f32), 2.3_f32, col);
        }
        NavPage::Profiles => {
            let top = Rect::from_center_size(
                Pos2::new(c.x, c.y - r * 0.26_f32),
                Vec2::new(r * 1.88_f32, r * 0.92_f32),
            );
            painter.rect_stroke(top, Rounding::same(2.6_f32), stroke);
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.82_f32, c.y + r * 0.40_f32),
                    Pos2::new(c.x + r * 0.82_f32, c.y + r * 0.40_f32),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.60_f32, c.y + r * 0.76_f32),
                    Pos2::new(c.x + r * 0.60_f32, c.y + r * 0.76_f32),
                ],
                stroke,
            );
        }
        NavPage::Rules => {
            let left = Pos2::new(c.x - r * 0.65_f32, c.y);
            let top_r = Pos2::new(c.x + r * 0.65_f32, c.y - r * 0.56_f32);
            let bot_r = Pos2::new(c.x + r * 0.65_f32, c.y + r * 0.56_f32);
            painter.circle_filled(left, 2.4_f32, col);
            painter.circle_stroke(top_r, 2.3_f32, stroke);
            painter.circle_stroke(bot_r, 2.3_f32, stroke);
            painter.line_segment([left, c], stroke);
            painter.line_segment([c, Pos2::new(top_r.x - 2.3_f32, top_r.y)], stroke);
            painter.line_segment([c, Pos2::new(bot_r.x - 2.3_f32, bot_r.y)], stroke);
        }
        NavPage::Dns => {
            let top_box = Rect::from_center_size(
                Pos2::new(c.x, c.y - r * 0.38_f32),
                Vec2::new(r * 1.92_f32, r * 0.70_f32),
            );
            let bot_box = Rect::from_center_size(
                Pos2::new(c.x, c.y + r * 0.42_f32),
                Vec2::new(r * 1.92_f32, r * 0.70_f32),
            );
            painter.rect_stroke(top_box, Rounding::same(2.4_f32), stroke);
            painter.rect_stroke(bot_box, Rounding::same(2.4_f32), stroke);
            painter.circle_filled(Pos2::new(c.x - r * 0.54_f32, c.y - r * 0.38_f32), 1.8_f32, col);
            painter.circle_filled(Pos2::new(c.x - r * 0.54_f32, c.y + r * 0.42_f32), 1.8_f32, col);
        }
        NavPage::Connections => {
            let y1 = c.y - r * 0.36_f32;
            let y2 = c.y + r * 0.36_f32;
            painter.line_segment([Pos2::new(c.x - r * 0.78_f32, y1), Pos2::new(c.x + r * 0.78_f32, y1)], stroke);
            painter.line_segment(
                [Pos2::new(c.x + r * 0.36_f32, y1 - r * 0.30_f32), Pos2::new(c.x + r * 0.78_f32, y1)],
                stroke,
            );
            painter.line_segment([Pos2::new(c.x + r * 0.78_f32, y2), Pos2::new(c.x - r * 0.78_f32, y2)], stroke);
            painter.line_segment(
                [Pos2::new(c.x - r * 0.36_f32, y2 + r * 0.30_f32), Pos2::new(c.x - r * 0.78_f32, y2)],
                stroke,
            );
        }
        NavPage::Logs => {
            painter.rect_stroke(
                Rect::from_center_size(c, Vec2::new(r * 1.96_f32, r * 1.66_f32)),
                Rounding::same(3.0_f32),
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.52_f32, c.y - r * 0.28_f32),
                    Pos2::new(c.x - r * 0.12_f32, c.y + r * 0.04_f32),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.52_f32, c.y + r * 0.36_f32),
                    Pos2::new(c.x - r * 0.12_f32, c.y + r * 0.04_f32),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.08_f32, c.y + r * 0.36_f32),
                    Pos2::new(c.x + r * 0.56_f32, c.y + r * 0.36_f32),
                ],
                stroke,
            );
        }
        NavPage::Diagnostics => {
            let shield = vec![
                Pos2::new(c.x, c.y - r * 0.94_f32),
                Pos2::new(c.x + r * 0.80_f32, c.y - r * 0.54_f32),
                Pos2::new(c.x + r * 0.66_f32, c.y + r * 0.34_f32),
                Pos2::new(c.x, c.y + r * 0.94_f32),
                Pos2::new(c.x - r * 0.66_f32, c.y + r * 0.34_f32),
                Pos2::new(c.x - r * 0.80_f32, c.y - r * 0.54_f32),
                Pos2::new(c.x, c.y - r * 0.94_f32),
            ];
            painter.add(Shape::line(shield, stroke));
            painter.add(Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.30_f32, c.y + r * 0.02_f32),
                    Pos2::new(c.x - r * 0.04_f32, c.y + r * 0.28_f32),
                    Pos2::new(c.x + r * 0.36_f32, c.y - r * 0.20_f32),
                ],
                stroke,
            ));
        }
        NavPage::Settings => {
            for (idx, ky) in [(-0.42_f32, -0.32_f32), (0.42_f32, 0.30_f32)] {
                let y = c.y + r * idx;
                painter.line_segment([Pos2::new(c.x - r * 0.82_f32, y), Pos2::new(c.x + r * 0.82_f32, y)], stroke);
                painter.circle_filled(Pos2::new(c.x + r * ky, y), 2.7_f32, col);
            }
        }
    }
}

/// Draws a Liquid-Glass multi-halo status orb for the Dashboard Hero Connection Center.
pub fn draw_hero_status_orb(painter: &Painter, center: Pos2, radius: f32, active: bool, col: Color32) {
    // Ambient radial Liquid-Glass bloom
    painter.circle_filled(center, radius * 1.42_f32, col.gamma_multiply(if active { 0.055_f32 } else { 0.025_f32 }));
    if active {
        painter.circle_filled(center, radius * 1.12_f32, col.gamma_multiply(0.11_f32));
        painter.circle_filled(center, radius * 0.82_f32, col.gamma_multiply(0.19_f32));
    } else {
        painter.circle_filled(center, radius * 0.95_f32, col.gamma_multiply(0.08_f32));
    }
    painter.circle_stroke(center, radius * 0.92_f32, Stroke::new(1.5_f32, col.gamma_multiply(0.58_f32)));

    let r = radius * 0.44_f32;
    let shield = vec![
        Pos2::new(center.x, center.y - r),
        Pos2::new(center.x + r * 0.84_f32, center.y - r * 0.56_f32),
        Pos2::new(center.x + r * 0.70_f32, center.y + r * 0.36_f32),
        Pos2::new(center.x, center.y + r),
        Pos2::new(center.x - r * 0.70_f32, center.y + r * 0.36_f32),
        Pos2::new(center.x - r * 0.84_f32, center.y - r * 0.56_f32),
        Pos2::new(center.x, center.y - r),
    ];
    painter.add(Shape::line(shield, Stroke::new(2.0_f32, col)));
    if active {
        painter.add(Shape::line(
            vec![
                Pos2::new(center.x - r * 0.30_f32, center.y + r * 0.02_f32),
                Pos2::new(center.x - r * 0.04_f32, center.y + r * 0.30_f32),
                Pos2::new(center.x + r * 0.38_f32, center.y - r * 0.22_f32),
            ],
            Stroke::new(2.1_f32, col),
        ));
    } else {
        painter.circle_filled(center, 2.8_f32, col);
    }
}
