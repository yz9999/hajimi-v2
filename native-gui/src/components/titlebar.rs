//! Sleek Frameless Header Bar (`38px`, `v1.0.3`) + Optional `L2` Top Capsule Navigation Dock.

use crate::components::icons::{draw_brand_emblem, draw_nav_icon};
use crate::platform;
use crate::state::{fmt_bytes_rate, NavPage, UiRuntimeCache};
use crate::theme::{NavLayoutMode, Palette};
use eframe::egui::{self, Align, Color32, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};

pub struct TitlebarOutcome {
    pub open_cmd_palette: bool,
    pub cycle_layout: bool,
    pub nav_page: Option<NavPage>,
}

pub fn render_frameless_titlebar(
    ctx: &egui::Context,
    p: &Palette,
    current_page: NavPage,
    cache: &UiRuntimeCache,
    sys_proxy_on: bool,
    tun_on: bool,
) -> TitlebarOutcome {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    let mut out = TitlebarOutcome {
        open_cmd_palette: false,
        cycle_layout: false,
        nav_page: None,
    };

    egui::TopBottomPanel::top("hajimi_frameless_header")
        .exact_height(38.0_f32)
        .frame(
            egui::Frame::none()
                .fill(p.sidebar)
                .stroke(Stroke::new(1.0_f32, p.border))
                .inner_margin(Margin::ZERO),
        )
        .show(ctx, |ui| {
            let full_rect = ui.max_rect();
            let controls_w = 138.0_f32;
            let drag_rect = Rect::from_min_max(
                full_rect.min,
                Pos2::new(
                    (full_rect.right() - controls_w - 490.0_f32).max(full_rect.left() + 200.0_f32),
                    full_rect.bottom(),
                ),
            );
            let drag_resp = ui.interact(
                drag_rect,
                ui.make_persistent_id("hajimi_title_drag_zone"),
                Sense::click_and_drag(),
            );
            if drag_resp.double_clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
            } else if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }

            // Left concise app title & status dot
            let painter = ui.painter();
            let status_col = if tun_on || sys_proxy_on { p.success } else { p.accent };
            painter.circle_filled(
                Pos2::new(full_rect.left() + 18.0_f32, full_rect.center().y),
                4.2_f32,
                status_col,
            );
            let narrow_title = full_rect.width() < 800.0_f32;
            painter.text(
                Pos2::new(full_rect.left() + 30.0_f32, full_rect.center().y),
                egui::Align2::LEFT_CENTER,
                if narrow_title {
                    concat!("Hajimi v", env!("CARGO_PKG_VERSION"))
                } else {
                    concat!("Hajimi Desktop v", env!("CARGO_PKG_VERSION"))
                },
                egui::FontId::proportional(12.2_f32),
                p.text_secondary,
            );

            // Live speed, layout switcher, ⌘K trigger & mode strip
            let title_end_x = full_rect.left() + if narrow_title { 128.0_f32 } else { 192.0_f32 };
            let strip_rect = Rect::from_min_max(
                Pos2::new(
                    (full_rect.right() - controls_w - 520.0_f32).max(title_end_x),
                    full_rect.top(),
                ),
                Pos2::new(full_rect.right() - controls_w - 10.0_f32, full_rect.bottom()),
            );
            let show_rates = strip_rect.width() >= 360.0_f32;
            ui.allocate_new_ui(egui::UiBuilder::new().max_rect(strip_rect), |ui| {
                ui.set_clip_rect(strip_rect);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (m_txt, m_col) = match cache.outbound_mode.as_str() {
                        "global" => ("GLOBAL 全局", p.upload),
                        "direct" => ("DIRECT 直连", p.warning),
                        _ => ("RULE 规则", p.accent),
                    };
                    egui::Frame::none()
                        .fill(m_col.gamma_multiply(if p.is_light { 0.12_f32 } else { 0.16_f32 }))
                        .rounding(Rounding::same(5.5_f32))
                        .inner_margin(Margin::symmetric(7.5_f32, 2.5_f32))
                        .show(ui, |ui| {
                            ui.label(RichText::new(m_txt).size(10.6_f32).strong().color(m_col));
                        });

                    let k_shortcut = platform::shortcut_label("K");
                    let cmd_btn = egui::Button::new(
                        RichText::new(format!("{k_shortcut} 指令"))
                            .size(10.5_f32)
                            .monospace()
                            .strong()
                            .color(p.accent_text),
                    )
                    .fill(p.elevated)
                    .stroke(Stroke::new(1.0_f32, p.border_strong))
                    .rounding(Rounding::same(5.5_f32));
                    if ui
                        .add(cmd_btn)
                        .on_hover_text(format!("打开快捷命令面板 ({k_shortcut})"))
                        .clicked()
                    {
                        out.open_cmd_palette = true;
                    }

                    let lay_btn = egui::Button::new(
                        RichText::new(p.nav_layout.label())
                            .size(10.4_f32)
                            .color(p.text_secondary),
                    )
                    .fill(p.workspace)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .rounding(Rounding::same(5.5_f32));
                    if ui
                        .add(lay_btn)
                        .on_hover_text("切换导航布局")
                        .clicked()
                    {
                        out.cycle_layout = true;
                    }

                    if tun_on {
                        egui::Frame::none()
                            .fill(p.success.gamma_multiply(0.16_f32))
                            .rounding(Rounding::same(5.5_f32))
                            .inner_margin(Margin::symmetric(7.0_f32, 2.5_f32))
                            .show(ui, |ui| {
                                ui.label(RichText::new("TUN").size(10.5_f32).strong().color(p.success));
                            });
                    }

                    if show_rates {
                        ui.add_space(4.0_f32);
                        ui.label(
                            RichText::new(format!("↑ {}", fmt_bytes_rate(cache.snapshot.uplink_bytes_per_sec)))
                                .size(11.4_f32)
                                .monospace()
                                .color(p.upload),
                        );
                        ui.add_space(4.0_f32);
                        ui.label(
                            RichText::new(format!("↓ {}", fmt_bytes_rate(cache.snapshot.downlink_bytes_per_sec)))
                                .size(11.4_f32)
                                .monospace()
                                .color(p.accent),
                        );
                    }
                });
            });

            // Right Window Controls (Minimize, Maximize/Restore, Close)
            let btn_w = 46.0_f32;
            let btn_h = full_rect.height();
            let x_close = full_rect.right() - btn_w;
            let x_max = x_close - btn_w;
            let x_min = x_max - btn_w;

            let min_rect = Rect::from_min_size(Pos2::new(x_min, full_rect.top()), Vec2::new(btn_w, btn_h));
            let max_rect = Rect::from_min_size(Pos2::new(x_max, full_rect.top()), Vec2::new(btn_w, btn_h));
            let cls_rect = Rect::from_min_size(Pos2::new(x_close, full_rect.top()), Vec2::new(btn_w, btn_h));

            let min_r = ui.interact(min_rect, ui.make_persistent_id("win_ctrl_min"), Sense::click());
            let max_r = ui.interact(max_rect, ui.make_persistent_id("win_ctrl_max"), Sense::click());
            let cls_r = ui.interact(cls_rect, ui.make_persistent_id("win_ctrl_cls"), Sense::click());

            let painter = ui.painter();
            if min_r.hovered() {
                painter.rect_filled(min_rect, Rounding::ZERO, p.elevated);
            }
            let mc = min_rect.center();
            painter.line_segment(
                [Pos2::new(mc.x - 5.5_f32, mc.y), Pos2::new(mc.x + 5.5_f32, mc.y)],
                Stroke::new(1.4_f32, p.text_primary),
            );
            if min_r.clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }

            if max_r.hovered() {
                painter.rect_filled(max_rect, Rounding::ZERO, p.elevated);
            }
            let xc = max_rect.center();
            if is_maximized {
                let r_back = Rect::from_center_size(Pos2::new(xc.x + 1.5_f32, xc.y - 1.5_f32), Vec2::splat(7.8_f32));
                let r_front = Rect::from_center_size(Pos2::new(xc.x - 1.5_f32, xc.y + 1.5_f32), Vec2::splat(7.8_f32));
                painter.rect_stroke(r_back, Rounding::same(1.0_f32), Stroke::new(1.2_f32, p.text_primary));
                painter.rect_filled(
                    r_front,
                    Rounding::same(1.0_f32),
                    if max_r.hovered() { p.elevated } else { p.sidebar },
                );
                painter.rect_stroke(r_front, Rounding::same(1.0_f32), Stroke::new(1.2_f32, p.text_primary));
            } else {
                painter.rect_stroke(
                    Rect::from_center_size(xc, Vec2::splat(9.2_f32)),
                    Rounding::same(1.2_f32),
                    Stroke::new(1.3_f32, p.text_primary),
                );
            }
            if max_r.clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
            }

            let cls_fg = if cls_r.hovered() {
                painter.rect_filled(cls_rect, Rounding::ZERO, Color32::from_rgb(232, 17, 35));
                Color32::WHITE
            } else {
                p.text_primary
            };
            let cc = cls_rect.center();
            painter.line_segment(
                [Pos2::new(cc.x - 4.8_f32, cc.y - 4.8_f32), Pos2::new(cc.x + 4.8_f32, cc.y + 4.8_f32)],
                Stroke::new(1.45_f32, cls_fg),
            );
            painter.line_segment(
                [Pos2::new(cc.x + 4.8_f32, cc.y - 4.8_f32), Pos2::new(cc.x - 4.8_f32, cc.y + 4.8_f32)],
                Stroke::new(1.45_f32, cls_fg),
            );
            if cls_r.clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        });

    if p.nav_layout == NavLayoutMode::TopCapsule {
        egui::TopBottomPanel::top("hajimi_top_capsule_nav")
            .exact_height(46.0_f32)
            .frame(
                egui::Frame::none()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(18.0_f32, 6.0_f32)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (emb_rect, _) = ui.allocate_exact_size(Vec2::splat(28.0_f32), Sense::hover());
                    draw_brand_emblem(ui.painter(), emb_rect, p.accent, p.upload, p.is_cat_theme);
                    ui.add_space(4.0_f32);

                    let items: &[(NavPage, &str)] = &[
                        (NavPage::Dashboard, "概览"),
                        (NavPage::Proxies, "节点"),
                        (NavPage::Profiles, "订阅"),
                        (NavPage::Rules, "规则"),
                        (NavPage::Dns, "DNS"),
                        (NavPage::Connections, "连接"),
                        (NavPage::Logs, "日志"),
                        (NavPage::Diagnostics, "TUN"),
                        (NavPage::Settings, "主题"),
                    ];
                    let nav_budget = (ui.available_width() - 16.0_f32).max(320.0_f32);
                    let item_w = ((nav_budget / (items.len() as f32)) - 5.5_f32).clamp(36.0_f32, 66.0_f32);
                    let icon_only = item_w < 54.0_f32;
                    for &(target, label) in items {
                        let active = current_page == target;
                        let (r_rect, resp) = ui.allocate_exact_size(Vec2::new(item_w, 30.0_f32), Sense::click());
                        let resp = if icon_only { resp.on_hover_text(label) } else { resp };
                        if resp.clicked() {
                            out.nav_page = Some(target);
                        }
                        let painter = ui.painter();
                        if active {
                            painter.rect_filled(
                                r_rect,
                                Rounding::same(p.inner_rounding),
                                p.accent.gamma_multiply(if p.is_light { 0.14_f32 } else { 0.18_f32 }),
                            );
                            painter.rect_stroke(
                                r_rect,
                                Rounding::same(p.inner_rounding),
                                Stroke::new(1.0_f32, p.accent.gamma_multiply(0.5_f32)),
                            );
                        } else if resp.hovered() {
                            painter.rect_filled(r_rect, Rounding::same(p.inner_rounding), p.elevated);
                        }
                        let ic_col = if active { p.accent } else { p.text_secondary };
                        if icon_only {
                            let ic_rect = Rect::from_center_size(r_rect.center(), Vec2::splat(15.5_f32));
                            draw_nav_icon(painter, ic_rect, target, ic_col);
                        } else {
                            let ic_rect = Rect::from_center_size(
                                Pos2::new(r_rect.left() + 14.0_f32, r_rect.center().y),
                                Vec2::splat(14.0_f32),
                            );
                            draw_nav_icon(painter, ic_rect, target, ic_col);
                            painter.text(
                                Pos2::new(r_rect.left() + 25.5_f32, r_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                label,
                                egui::FontId::proportional(11.8_f32),
                                if active { p.accent } else { p.text_primary },
                            );
                        }
                    }


                });
            });
    }

    out
}
