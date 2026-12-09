//! Categorized Navigation Sidebar (`v0.9.4`).
//! Supports `L1` Studio Sidebar (`170px`) and `L3` Icon Rail (`58px`),
//! featuring vector brand emblem, live node/connection count badges, and bottom port status card.

use crate::components::icons::{draw_brand_emblem, draw_nav_icon};
use crate::state::{NavPage, UiRuntimeCache};
use crate::theme::{NavLayoutMode, Palette};
use eframe::egui::{self, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};

pub struct SidebarAction {
    pub new_page: Option<NavPage>,
    pub toggle_rail: bool,
}

pub fn render_sidebar(
    ctx: &egui::Context,
    p: &Palette,
    current_page: NavPage,
    cache: &UiRuntimeCache,
    http_port: u16,
    socks_port: u16,
) -> SidebarAction {
    let mut action = SidebarAction {
        new_page: None,
        toggle_rail: false,
    };

    if p.nav_layout == NavLayoutMode::TopCapsule {
        return action;
    }

    let is_compact = p.nav_layout == NavLayoutMode::CompactRail;
    let width = if is_compact { 58.0_f32 } else { 170.0_f32 };
    let pad_x = if is_compact { 8.0_f32 } else { 11.0_f32 };

    egui::SidePanel::left("hajimi_nav_sidebar")
        .resizable(false)
        .exact_width(width)
        .frame(
            egui::Frame::none()
                .fill(p.sidebar)
                .inner_margin(Margin::symmetric(pad_x, 10.0_f32))
                .stroke(Stroke::new(1.0_f32, p.border)),
        )
        .show(ctx, |ui| {
            if is_compact {
                // =============================================================
                // L3 Compact Icon Rail (58px)
                // =============================================================
                ui.vertical_centered(|ui| {
                    let (emb_rect, emb_resp) =
                        ui.allocate_exact_size(Vec2::splat(34.0_f32), Sense::click());
                    draw_brand_emblem(ui.painter(), emb_rect, p.accent, p.upload, p.is_cat_theme);
                    if emb_resp
                        .on_hover_text(concat!(
                            "哈基米 Hajimi v",
                            env!("CARGO_PKG_VERSION"),
                            " · 点击展开导航栏"
                        ))
                        .clicked()
                    {
                        action.toggle_rail = true;
                    }
                });

                ui.add_space(10.0_f32);

                egui::TopBottomPanel::bottom("sidebar_l3_footer_panel")
                    .resizable(false)
                    .show_separator_line(false)
                    .frame(egui::Frame::none().inner_margin(Margin {
                        top: 6.0_f32,
                        ..Default::default()
                    }))
                    .show_inside(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(format!(":{http_port}"))
                                    .size(9.6_f32)
                                    .monospace()
                                    .color(p.text_muted),
                            )
                            .on_hover_text(format!(
                                "HTTP :{http_port} · SOCKS :{socks_port}\n当前出口: {}",
                                cache.active_node_label
                            ));
                        });
                    });

                let all_items: &[(NavPage, &str)] = &[
                    (NavPage::Dashboard, "概览控制台"),
                    (NavPage::Proxies, "节点矩阵"),
                    (NavPage::Profiles, "订阅与配置"),
                    (NavPage::Rules, "分流规则"),
                    (NavPage::Dns, "DNS 引擎"),
                    (NavPage::Connections, "活跃连接"),
                    (NavPage::Logs, "内核日志"),
                    (NavPage::Diagnostics, "TUN 与诊断"),
                    (NavPage::Settings, "主题外观"),
                ];

                egui::ScrollArea::vertical()
                    .id_salt("sidebar_l3_nav_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for &(target, title) in all_items {
                            let active = current_page == target;
                            let (row_rect, resp) =
                                ui.allocate_exact_size(Vec2::new(ui.available_width(), 33.0_f32), Sense::click());
                            let resp = resp.on_hover_text(title);
                            if resp.clicked() {
                                action.new_page = Some(target);
                            }
                            let painter = ui.painter();
                            if active {
                                painter.rect_filled(
                                    row_rect,
                                    Rounding::same(p.inner_rounding),
                                    p.accent.gamma_multiply(if p.is_light { 0.14_f32 } else { 0.18_f32 }),
                                );
                                let bar = Rect::from_min_size(
                                    Pos2::new(row_rect.left() + 1.0_f32, row_rect.top() + 8.0_f32),
                                    Vec2::new(3.0_f32, row_rect.height() - 16.0_f32),
                                );
                                painter.rect_filled(bar, Rounding::same(2.0_f32), p.accent);
                            } else if resp.hovered() {
                                painter.rect_filled(
                                    row_rect,
                                    Rounding::same(p.inner_rounding),
                                    p.elevated.gamma_multiply(0.70_f32),
                                );
                            }
                            let icon_rect = Rect::from_center_size(row_rect.center(), Vec2::splat(17.0_f32));
                            draw_nav_icon(
                                painter,
                                icon_rect,
                                target,
                                if active { p.accent } else { p.text_secondary },
                            );
                            ui.add_space(2.0_f32);
                        }
                    });
                return;
            }

            // =============================================================
            // L1 Categorized Sidebar (170px)
            // =============================================================
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 7.0_f32;
                let (emb_rect, emb_resp) =
                    ui.allocate_exact_size(Vec2::splat(32.0_f32), Sense::click());
                draw_brand_emblem(ui.painter(), emb_rect, p.accent, p.upload, p.is_cat_theme);
                if emb_resp.on_hover_text("点击切换窄轨图标模式 (L3)").clicked() {
                    action.toggle_rail = true;
                }
                ui.vertical(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new("哈基米 Hajimi")
                                .size(13.8_f32)
                                .strong()
                                .color(p.text_primary),
                        )
                        .truncate(),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(concat!("Core v", env!("CARGO_PKG_VERSION")))
                                .size(10.0_f32)
                                .monospace()
                                .color(p.accent_text),
                        )
                        .truncate(),
                    );
                });
            });

            ui.add_space(10.0_f32);

            // Reserve Bottom Active Node & Port Card FIRST so upper ScrollArea never overlaps
            egui::TopBottomPanel::bottom("sidebar_l1_footer_panel")
                .resizable(false)
                .show_separator_line(false)
                .frame(egui::Frame::none().inner_margin(Margin {
                    top: 6.0_f32,
                    ..Default::default()
                }))
                .show_inside(ui, |ui| {
                    let tip = format!(
                        "当前出口: {}\nHTTP 127.0.0.1:{http_port}\nSOCKS5 127.0.0.1:{socks_port}",
                        cache.active_node_label
                    );
                    let card_resp = egui::Frame::none()
                        .fill(p.panel)
                        .rounding(Rounding::same(p.inner_rounding))
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .inner_margin(Margin::symmetric(9.0_f32, 6.5_f32))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0_f32;
                                let dot = ui.allocate_exact_size(Vec2::splat(7.0_f32), Sense::hover()).0;
                                ui.painter().circle_filled(dot.center(), 3.2_f32, p.accent);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&cache.active_node_label)
                                            .size(11.2_f32)
                                            .strong()
                                            .color(p.text_primary),
                                    )
                                    .truncate(),
                                );
                            });
                            ui.add_space(1.5_f32);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("HTTP :{http_port} · :{socks_port}"))
                                        .size(10.0_f32)
                                        .monospace()
                                        .color(p.text_secondary),
                                )
                                .truncate(),
                            );
                        });
                    card_resp.response.on_hover_text(tip);
                });

            let groups: &[(&str, &[(NavPage, &str)])] = &[
                (
                    "核心调度",
                    &[
                        (NavPage::Dashboard, "概览控制台"),
                        (NavPage::Proxies, "节点矩阵"),
                        (NavPage::Profiles, "订阅与配置"),
                    ],
                ),
                (
                    "分流与解析",
                    &[
                        (NavPage::Rules, "分流规则"),
                        (NavPage::Dns, "DNS 引擎"),
                    ],
                ),
                (
                    "观测与系统",
                    &[
                        (NavPage::Connections, "活跃连接"),
                        (NavPage::Logs, "内核日志"),
                        (NavPage::Diagnostics, "TUN 与诊断"),
                        (NavPage::Settings, "主题外观"),
                    ],
                ),
            ];

            let avail_nav_h = ui.available_height();
            let compact_v = avail_nav_h < 410.0_f32;
            let row_h = if compact_v { 28.5_f32 } else { 31.5_f32 };
            let grp_gap = if compact_v { 4.0_f32 } else { 7.0_f32 };

            egui::ScrollArea::vertical()
                .id_salt("sidebar_l1_nav_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (g_idx, (sec_title, items)) in groups.iter().enumerate() {
                        if g_idx > 0 {
                            ui.add_space(grp_gap);
                        }
                        ui.horizontal(|ui| {
                            ui.add_space(4.0_f32);
                            ui.label(
                                RichText::new(*sec_title)
                                    .size(9.8_f32)
                                    .strong()
                                    .color(p.text_muted),
                            );
                        });
                        ui.add_space(1.5_f32);

                        for &(target, title) in *items {
                            let active = current_page == target;
                            let (row_rect, resp) =
                                ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h), Sense::click());
                            if resp.clicked() {
                                action.new_page = Some(target);
                            }
                            let painter = ui.painter();
                            if active {
                                painter.rect_filled(
                                    row_rect,
                                    Rounding::same(p.inner_rounding),
                                    p.accent.gamma_multiply(if p.is_light { 0.13_f32 } else { 0.16_f32 }),
                                );
                                let bar = Rect::from_min_size(
                                    Pos2::new(row_rect.left() + 1.0_f32, row_rect.top() + 7.0_f32),
                                    Vec2::new(3.0_f32, row_rect.height() - 14.0_f32),
                                );
                                painter.rect_filled(bar, Rounding::same(2.0_f32), p.accent);
                            } else if resp.hovered() {
                                painter.rect_filled(
                                    row_rect,
                                    Rounding::same(p.inner_rounding),
                                    p.elevated.gamma_multiply(0.68_f32),
                                );
                            }

                            let icon_col = if active { p.accent } else { p.text_secondary };
                            let txt_col = if active { p.accent_text } else { p.text_primary };
                            let icon_rect = Rect::from_center_size(
                                Pos2::new(row_rect.left() + 15.5_f32, row_rect.center().y),
                                Vec2::splat(15.5_f32),
                            );
                            draw_nav_icon(painter, icon_rect, target, icon_col);
                            painter.text(
                                Pos2::new(row_rect.left() + 31.5_f32, row_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                title,
                                egui::FontId::proportional(12.4_f32),
                                txt_col,
                            );

                            let badge_num: Option<usize> = match target {
                                NavPage::Connections if !cache.active_conns.is_empty() => {
                                    Some(cache.active_conns.len())
                                }
                                NavPage::Proxies if !cache.proxies.is_empty() => Some(cache.proxies.len()),
                                _ => None,
                            };
                            if let Some(cnt) = badge_num {
                                let b_txt = if cnt > 999 {
                                    "99+".to_string()
                                } else {
                                    cnt.to_string()
                                };
                                let pill_w = (b_txt.len() as f32 * 5.8_f32 + 10.5_f32).max(20.0_f32);
                                let pill_rect = Rect::from_center_size(
                                    Pos2::new(
                                        row_rect.right() - pill_w * 0.5_f32 - 6.0_f32,
                                        row_rect.center().y,
                                    ),
                                    Vec2::new(pill_w, 16.5_f32),
                                );
                                painter.rect_filled(
                                    pill_rect,
                                    Rounding::same(8.0_f32),
                                    if active {
                                        p.accent.gamma_multiply(0.24_f32)
                                    } else {
                                        p.panel
                                    },
                                );
                                painter.text(
                                    pill_rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    b_txt,
                                    egui::FontId::monospace(9.8_f32),
                                    if active { p.accent } else { p.text_secondary },
                                );
                            }
                            ui.add_space(1.0_f32);
                        }
                    }
                });
        });

    action
}
