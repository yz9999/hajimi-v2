//! Adaptive Categorized Navigation Sidebar (`v0.9.4`).
//! Supports both `L1` Full Studio Sidebar (`234px`) and `L3` Compact Icon Engineering Rail (`70px`),
//! featuring crisp anti-aliased vector brand emblem (`draw_brand_emblem`), tactile 3-mode switcher,
//! live telemetry badges, and active-node footer card.

use crate::components::icons::{draw_brand_emblem, draw_nav_icon};
use crate::state::{NavPage, UiRuntimeCache};
use crate::theme::{NavLayoutMode, Palette};
use eframe::egui::{self, Align, Color32, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};

pub struct SidebarAction {
    pub new_page: Option<NavPage>,
    pub new_mode: Option<&'static str>,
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
        new_mode: None,
        toggle_rail: false,
    };

    if p.nav_layout == NavLayoutMode::TopCapsule {
        return action;
    }

    let is_compact = p.nav_layout == NavLayoutMode::CompactRail;
    let width = if is_compact { 70.0_f32 } else { 234.0_f32 };
    let pad_x = if is_compact { 10.0_f32 } else { 14.0_f32 };

    egui::SidePanel::left("hajimi_nav_sidebar")
        .resizable(false)
        .exact_width(width)
        .frame(
            egui::Frame::none()
                .fill(p.sidebar)
                .inner_margin(Margin::symmetric(pad_x, 16.0_f32))
                .stroke(Stroke::new(1.0_f32, p.border)),
        )
        .show(ctx, |ui| {
            if is_compact {
                // =============================================================
                // L3 Compact Engineering Icon Rail (70px)
                // =============================================================
                ui.vertical_centered(|ui| {
                    let (emb_rect, emb_resp) =
                        ui.allocate_exact_size(Vec2::splat(40.0_f32), Sense::click());
                    draw_brand_emblem(ui.painter(), emb_rect, p.accent, p.upload, p.is_cat_theme);
                    if emb_resp
                        .on_hover_text("哈基米 Hajimi v0.9.4 · 点击展开宽栏导航")
                        .clicked()
                    {
                        action.toggle_rail = true;
                    }
                });

                ui.add_space(12.0_f32);

                // Compact 1-click mode cycle pill
                let (m_next, m_short, m_col) = match cache.outbound_mode.as_str() {
                    "global" => ("direct", "全局", p.upload),
                    "direct" => ("rule", "直连", p.warning),
                    _ => ("global", "规则", p.accent),
                };
                let m_btn = egui::Button::new(
                    RichText::new(m_short)
                        .size(11.2_f32)
                        .strong()
                        .color(Color32::from_rgb(8, 18, 26)),
                )
                .fill(m_col)
                .rounding(Rounding::same(p.inner_rounding))
                .min_size(Vec2::new(ui.available_width(), 26.0_f32));
                if ui
                    .add(m_btn)
                    .on_hover_text(format!("当前模式：{m_short}（点击轮换 规则 / 全局 / 直连）"))
                    .clicked()
                {
                    action.new_mode = Some(m_next);
                }

                ui.add_space(12.0_f32);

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

                for &(target, title) in all_items {
                    let active = current_page == target;
                    let (row_rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), 38.0_f32), Sense::click());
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
                            Pos2::new(row_rect.left() + 1.0_f32, row_rect.top() + 9.0_f32),
                            Vec2::new(3.2_f32, row_rect.height() - 18.0_f32),
                        );
                        painter.rect_filled(bar, Rounding::same(2.0_f32), p.accent);
                    } else if resp.hovered() {
                        painter.rect_filled(
                            row_rect,
                            Rounding::same(p.inner_rounding),
                            p.elevated.gamma_multiply(0.70_f32),
                        );
                    }
                    let icon_rect = Rect::from_center_size(row_rect.center(), Vec2::splat(18.5_f32));
                    draw_nav_icon(
                        painter,
                        icon_rect,
                        target,
                        if active { p.accent } else { p.text_secondary },
                    );
                    ui.add_space(2.0_f32);
                }

                ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(":{http_port}"))
                            .size(10.0_f32)
                            .monospace()
                            .color(p.text_muted),
                    )
                    .on_hover_text(format!(
                        "HTTP :{http_port} · SOCKS :{socks_port}\n当前出口: {}",
                        cache.active_node_label
                    ));
                });
                return;
            }

            // =============================================================
            // L1 Standard Categorized Sidebar (234px)
            // =============================================================
            ui.horizontal(|ui| {
                let (emb_rect, emb_resp) =
                    ui.allocate_exact_size(Vec2::splat(38.0_f32), Sense::click());
                draw_brand_emblem(ui.painter(), emb_rect, p.accent, p.upload, p.is_cat_theme);
                if emb_resp.on_hover_text("点击切换窄轨图标模式 (L3)").clicked() {
                    action.toggle_rail = true;
                }
                ui.add_space(4.0_f32);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("哈基米 Hajimi")
                            .size(16.2_f32)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new("Pure-Rust Core v0.9.4")
                            .size(10.8_f32)
                            .monospace()
                            .color(p.accent_text),
                    );
                });
            });

            ui.add_space(14.0_f32);

            // 2. 3-Way Segmented Mode Control (`规则` / `全局` / `直连`)
            egui::Frame::none()
                .fill(p.muted_panel)
                .rounding(Rounding::same(p.inner_rounding + 1.0_f32))
                .stroke(Stroke::new(1.0_f32, p.border))
                .inner_margin(Margin::same(3.5_f32))
                .show(ui, |ui| {
                    ui.columns(3, |cols| {
                        for (i, (m_code, m_label, active_col)) in [
                            ("rule", "规则", p.accent),
                            ("global", "全局", p.upload),
                            ("direct", "直连", p.warning),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            let active = cache.outbound_mode == m_code;
                            let fg = if active {
                                Color32::from_rgb(8, 18, 26)
                            } else {
                                p.text_secondary
                            };
                            let btn = egui::Button::new(
                                RichText::new(m_label).size(12.2_f32).strong().color(fg),
                            )
                            .fill(if active { active_col } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE)
                            .rounding(Rounding::same((p.inner_rounding - 2.0_f32).max(5.0_f32)))
                            .min_size(Vec2::new(cols[i].available_width(), 27.0_f32));
                            if cols[i].add(btn).clicked() && !active {
                                action.new_mode = Some(m_code);
                            }
                        }
                    });
                });

            ui.add_space(14.0_f32);

            // 3. Categorized Navigation Groups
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
                    "实时观测与系统",
                    &[
                        (NavPage::Connections, "活跃连接"),
                        (NavPage::Logs, "内核日志"),
                        (NavPage::Diagnostics, "TUN 与诊断"),
                        (NavPage::Settings, "主题外观"),
                    ],
                ),
            ];

            for (g_idx, (sec_title, items)) in groups.iter().enumerate() {
                if g_idx > 0 {
                    ui.add_space(7.0_f32);
                }
                ui.horizontal(|ui| {
                    ui.add_space(6.0_f32);
                    ui.label(
                        RichText::new(*sec_title)
                            .size(10.5_f32)
                            .strong()
                            .color(p.text_muted),
                    );
                });
                ui.add_space(2.0_f32);

                for &(target, title) in *items {
                    let active = current_page == target;
                    let (row_rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), 35.0_f32), Sense::click());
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
                            Pos2::new(row_rect.left() + 1.0_f32, row_rect.top() + 8.0_f32),
                            Vec2::new(3.2_f32, row_rect.height() - 16.0_f32),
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
                        Pos2::new(row_rect.left() + 20.0_f32, row_rect.center().y),
                        Vec2::splat(17.0_f32),
                    );
                    draw_nav_icon(painter, icon_rect, target, icon_col);
                    painter.text(
                        Pos2::new(row_rect.left() + 40.0_f32, row_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        title,
                        egui::FontId::proportional(13.2_f32),
                        txt_col,
                    );

                    // Badge on `活跃连接` & `节点矩阵`
                    let badge_num: Option<usize> = match target {
                        NavPage::Connections if !cache.active_conns.is_empty() => {
                            Some(cache.active_conns.len())
                        }
                        NavPage::Proxies if !cache.proxies.is_empty() => Some(cache.proxies.len()),
                        _ => None,
                    };
                    if let Some(cnt) = badge_num {
                        let b_txt = if cnt > 999 {
                            "999+".to_string()
                        } else {
                            cnt.to_string()
                        };
                        let pill_w = (b_txt.len() as f32 * 6.5_f32 + 12.0_f32).max(22.0_f32);
                        let pill_rect = Rect::from_center_size(
                            Pos2::new(
                                row_rect.right() - pill_w * 0.5_f32 - 8.0_f32,
                                row_rect.center().y,
                            ),
                            Vec2::new(pill_w, 17.0_f32),
                        );
                        painter.rect_filled(
                            pill_rect,
                            Rounding::same(8.5_f32),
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
                            egui::FontId::monospace(10.2_f32),
                            if active { p.accent } else { p.text_secondary },
                        );
                    }
                    ui.add_space(1.5_f32);
                }
            }

            // 4. Bottom Compact Active Node & Port Card
            ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                egui::Frame::none()
                    .fill(p.panel)
                    .rounding(Rounding::same(p.inner_rounding + 1.0_f32))
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(11.0_f32, 9.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!("HTTP :{http_port} · SOCKS :{socks_port}"))
                                .size(10.8_f32)
                                .monospace()
                                .color(p.text_secondary),
                        );
                        ui.horizontal(|ui| {
                            let dot = ui.allocate_exact_size(Vec2::splat(7.5_f32), Sense::hover()).0;
                            ui.painter().circle_filled(dot.center(), 3.6_f32, p.accent);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("出口: {}", cache.active_node_label))
                                        .size(11.8_f32)
                                        .strong()
                                        .color(p.text_primary),
                                )
                                .truncate(),
                            );
                        });
                    });
            });
        });

    action
}
