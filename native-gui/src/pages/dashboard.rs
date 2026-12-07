//! Dashboard View (`v0.9.4`) — Symmetrical Bento Grid & Single-Mesh GPU-Batched Spline Telemetry.

use crate::components::icons::{draw_hero_status_orb, draw_nqi_arc_gauge};
use crate::components::widgets::{page_header, primary_button, soft_button, SurfaceCard};
use crate::state::{fmt_bytes_rate, fmt_total_bytes, NavPage, UiRuntimeCache};
use crate::theme::Palette;
use eframe::egui::{
    self,
    epaint::{Mesh, Vertex},
    Align, Color32, FontId, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Shape, Stroke,
    Vec2,
};
use hajimi_core::TrafficMorphMode;
use std::collections::VecDeque;

pub enum DashboardEvent {
    None,
    SetOutboundMode(&'static str),
    ToggleSysProxy(bool),
    ToggleTun(bool),
    ToggleAutostart(bool),
    SetMorphMode(TrafficMorphMode),
    OpenTunWizard,
    SwitchGlobalNode(String),
    SwitchRulePrimaryNode(String, String),
    Navigate(NavPage),
    BrowseImportFile,
    FlushDns,
    KillAllConns,
}

pub struct DashboardProps<'a> {
    pub p: &'a Palette,
    pub cache: &'a UiRuntimeCache,
    pub down_history: &'a VecDeque<u64>,
    pub up_history: &'a VecDeque<u64>,
    pub sys_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub tun_activating: bool,
    pub autostart_enabled: bool,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct DashboardLayoutProbe {
    pub hero_rect: Rect,
    pub kpi_rects: [Rect; 4],
    pub chart_rect: Rect,
    pub action_rects: [Rect; 4],
}

#[cfg(test)]
impl Default for DashboardLayoutProbe {
    fn default() -> Self {
        Self {
            hero_rect: Rect::NOTHING,
            kpi_rects: [Rect::NOTHING; 4],
            chart_rect: Rect::NOTHING,
            action_rects: [Rect::NOTHING; 4],
        }
    }
}

/// Evaluates 1D Catmull-Rom spline at `t in [0, 1]` clamped to non-negative values.
fn catmull_rom_1d(p0: f32, p1: f32, p2: f32, p3: f32, t: f32) -> f32 {
    let t2 = t * t;
    let t3 = t2 * t;
    let v = 0.5_f32
        * ((2.0_f32 * p1)
            + (-p0 + p2) * t
            + (2.0_f32 * p0 - 5.0_f32 * p1 + 4.0_f32 * p2 - p3) * t2
            + (-p0 + 3.0_f32 * p1 - 3.0_f32 * p2 + p3) * t3);
    v.max(0.0_f32)
}

/// Sleek compact switch (`38x21`) tailored for 3-column symmetry inside the Hero Control Card.
fn hero_pill_switch(ui: &mut egui::Ui, id_salt: &str, value: &mut bool, p: &Palette) -> bool {
    let desired_size = Vec2::new(38.0_f32, 21.0_f32);
    let (rect, resp) = ui.allocate_exact_size(desired_size, Sense::click());
    let mut toggled = false;
    if resp.clicked() {
        *value = !*value;
        toggled = true;
    }
    let how_on = ui
        .ctx()
        .animate_bool_with_time(ui.make_persistent_id(id_salt), *value, 0.12_f32);
    let off_bg = p
        .text_secondary
        .gamma_multiply(if p.is_light { 0.24_f32 } else { 0.26_f32 });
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
    painter.circle_filled(Pos2::new(knob_x, rect.center().y), radius - 2.6_f32, Color32::WHITE);
    toggled
}

/// Paints an exact-bounds `SurfaceCard` shell (background, border, hover rim, top specular highlight).
fn paint_exact_card_shell(
    ui: &egui::Ui,
    rect: Rect,
    fill: Color32,
    border: Color32,
    specular: Color32,
    rounding: f32,
) {
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(rounding), fill);
    painter.rect_stroke(rect, Rounding::same(rounding), Stroke::new(1.0_f32, border));
    if ui.ctx().input(|i| i.focused) && ui.rect_contains_pointer(rect) {
        painter.rect_stroke(
            rect,
            Rounding::same(rounding),
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 22)),
        );
    }
    if specular.a() > 0 {
        let inset = rounding.max(4.0_f32);
        if rect.width() > inset * 2.4_f32 {
            painter.line_segment(
                [
                    Pos2::new(rect.left() + inset, rect.top() + 1.0_f32),
                    Pos2::new(rect.right() - inset, rect.top() + 1.0_f32),
                ],
                Stroke::new(1.0_f32, specular),
            );
        }
    }
}

/// Paints single-line clipped text inside `[x .. max_x]` vertically centered at `center_y`.
fn paint_clipped_line(
    ui: &egui::Ui,
    clip_rect: Rect,
    pos: Pos2,
    text: &str,
    font: FontId,
    col: Color32,
) {
    let painter = ui.painter_at(clip_rect);
    painter.text(pos, egui::Align2::LEFT_CENTER, text, font, col);
}

/// Paints one of the first 3 standard telemetry KPI cards inside an exact `Rect` with balanced vertical rhythm.
fn paint_standard_kpi_card(
    ui: &egui::Ui,
    rect: Rect,
    p: &Palette,
    title: &str,
    big_val: &str,
    sub_val: &str,
    accent_col: Color32,
) {
    paint_exact_card_shell(ui, rect, p.panel, p.border, p.specular_top, p.rounding);

    let pad_x = 15.0_f32;
    let inner = Rect::from_min_max(
        Pos2::new(rect.left() + pad_x, rect.top() + 10.0_f32),
        Pos2::new(rect.right() - pad_x, rect.bottom() - 10.0_f32),
    );
    let cy = rect.center().y;
    let spread = (rect.height() * 0.28_f32).clamp(24.0_f32, 34.0_f32);
    let y_top = cy - spread;
    let y_mid = cy + 2.0_f32;
    let y_bot = cy + spread;

    let bar_rect = Rect::from_center_size(Pos2::new(inner.left() + 1.5_f32, y_top), Vec2::new(3.0_f32, 12.0_f32));
    ui.painter()
        .rect_filled(bar_rect, Rounding::same(1.5_f32), accent_col);

    paint_clipped_line(
        ui,
        inner,
        Pos2::new(inner.left() + 8.5_f32, y_top),
        title,
        FontId::proportional(11.6_f32),
        p.text_secondary,
    );
    paint_clipped_line(
        ui,
        inner,
        Pos2::new(inner.left(), y_mid),
        big_val,
        FontId::monospace(18.5_f32),
        accent_col,
    );
    paint_clipped_line(
        ui,
        inner,
        Pos2::new(inner.left(), y_bot),
        sub_val,
        FontId::monospace(10.8_f32),
        p.text_muted,
    );
}

/// Paints the 4th KPI card (`链路质量 NQI`) using the exact same outer geometry and 3-row baseline
/// alignment as the other 3 KPI cards, plus the circular NQI gauge anchored cleanly on the right.
fn paint_nqi_kpi_card(ui: &egui::Ui, rect: Rect, p: &Palette, cache: &UiRuntimeCache) {
    paint_exact_card_shell(ui, rect, p.panel, p.border, p.specular_top, p.rounding);

    let nqi_col = if cache.active_nqi >= 85 {
        p.success
    } else if cache.active_nqi >= 60 {
        p.warning
    } else {
        p.danger
    };

    let pad_x = 15.0_f32;
    let cy = rect.center().y;
    let spread = (rect.height() * 0.28_f32).clamp(24.0_f32, 34.0_f32);
    let y_top = cy - spread;
    let y_mid = cy + 2.0_f32;
    let y_bot = cy + spread;

    // Right-anchored NQI arc gauge
    let gauge_r = 16.5_f32;
    let gauge_center = Pos2::new(rect.right() - pad_x - gauge_r - 1.0_f32, cy + 4.0_f32);
    draw_nqi_arc_gauge(
        ui.painter(),
        gauge_center,
        gauge_r,
        cache.active_nqi,
        nqi_col,
        p.border_strong,
    );
    ui.painter().text(
        gauge_center,
        egui::Align2::CENTER_CENTER,
        format!("{}", cache.active_nqi),
        FontId::monospace(10.6_f32),
        nqi_col,
    );

    let full_inner = Rect::from_min_max(
        Pos2::new(rect.left() + pad_x, rect.top() + 10.0_f32),
        Pos2::new(rect.right() - pad_x, rect.bottom() - 10.0_f32),
    );
    let left_text_clip = Rect::from_min_max(
        Pos2::new(rect.left() + pad_x, rect.top() + 10.0_f32),
        Pos2::new((gauge_center.x - gauge_r - 7.0_f32).max(rect.left() + pad_x + 48.0_f32), rect.bottom() - 10.0_f32),
    );

    let bar_rect = Rect::from_center_size(
        Pos2::new(full_inner.left() + 1.5_f32, y_top),
        Vec2::new(3.0_f32, 12.0_f32),
    );
    ui.painter()
        .rect_filled(bar_rect, Rounding::same(1.5_f32), nqi_col);

    paint_clipped_line(
        ui,
        full_inner,
        Pos2::new(full_inner.left() + 8.5_f32, y_top),
        "链路质量 NQI",
        FontId::proportional(11.6_f32),
        p.text_secondary,
    );

    let rtt_big = if cache.active_rtt_ms > 0 {
        format!("{} ms", cache.active_rtt_ms)
    } else {
        "待测速".to_string()
    };
    let sub_line = if cache.active_rtt_ms > 0 {
        format!("±{}ms · {}", cache.active_jitter_ms, cache.active_node_label)
    } else {
        cache.active_node_label.clone()
    };

    paint_clipped_line(
        ui,
        left_text_clip,
        Pos2::new(full_inner.left(), y_mid),
        &rtt_big,
        FontId::monospace(18.0_f32),
        p.text_primary,
    );
    paint_clipped_line(
        ui,
        left_text_clip,
        Pos2::new(full_inner.left(), y_bot),
        &sub_line,
        FontId::proportional(10.6_f32),
        p.text_muted,
    );
}

pub fn render_dashboard(ui: &mut egui::Ui, props: DashboardProps<'_>) -> DashboardEvent {
    render_dashboard_inner(
        ui,
        props,
        #[cfg(test)]
        None,
    )
}

fn render_dashboard_inner(
    ui: &mut egui::Ui,
    props: DashboardProps<'_>,
    #[cfg(test)] mut probe: Option<&mut DashboardLayoutProbe>,
) -> DashboardEvent {
    let p = props.p;
    let cache = props.cache;
    let mut ev = DashboardEvent::None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let row_w = (ui.available_width() - 6.0_f32).max(420.0_f32);
            ui.set_width(row_w);
            ui.set_max_width(row_w);

            page_header(ui, "概览控制台", "", p, |ui| {
                let wiz_lbl = if props.tun_activating {
                    "TUN 启动中..."
                } else if props.tun_enabled {
                    "TUN 运行中 · 诊断"
                } else {
                    "TUN 向导"
                };
                if ui.add(soft_button(wiz_lbl, p.accent, p.is_light)).clicked() {
                    ev = DashboardEvent::OpenTunWizard;
                }
            });

            if cache.only_demo_nodes {
                ui.add_space(10.0_f32);
                egui::Frame::none()
                    .fill(p.accent.gamma_multiply(if p.is_light { 0.09_f32 } else { 0.12_f32 }))
                    .rounding(Rounding::same(p.inner_rounding + 1.0_f32))
                    .stroke(Stroke::new(1.0_f32, p.accent.gamma_multiply(0.40_f32)))
                    .inner_margin(Margin::symmetric(14.0_f32, 9.0_f32))
                    .show(ui, |ui| {
                        ui.set_width((row_w - 28.0_f32).max(120.0_f32));
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("尚未导入节点配置，开启系统代理时将自动回退至直连。")
                                    .size(12.2_f32)
                                    .color(p.text_primary),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(primary_button("导入配置", p)).clicked() {
                                    ev = DashboardEvent::Navigate(NavPage::Profiles);
                                }
                            });
                        });
                    });
            }

            ui.add_space(12.0_f32);

            let gap = 12.0_f32;
            let stack_hero = row_w < 640.0_f32;

            let mut render_hero_card = |ui: &mut egui::Ui, target_outer_w: f32| -> Rect {
                let pad_x = 16.0_f32;
                let pad_y = 14.0_f32;
                let inner_w = (target_outer_w - 2.0_f32 * pad_x).max(200.0_f32);
                let frame_resp = egui::Frame::none()
                    .fill(p.panel)
                    .rounding(Rounding::same(p.rounding))
                    .stroke(Stroke::new(
                        1.0_f32,
                        if props.tun_enabled || props.sys_proxy_enabled {
                            p.accent.gamma_multiply(0.48_f32)
                        } else {
                            p.border
                        },
                    ))
                    .inner_margin(Margin::symmetric(pad_x, pad_y))
                    .show(ui, |ui| {
                        ui.set_width(inner_w);
                        ui.set_max_width(inner_w);
                        ui.spacing_mut().item_spacing.y = 0.0_f32;

                        let active_any = props.sys_proxy_enabled || props.tun_enabled;
                        let orb_col = match cache.outbound_mode.as_str() {
                            "global" => p.upload,
                            "direct" => p.warning,
                            _ => p.accent,
                        };

                        // 1. Hero Header Row (Status Orb + Mode Headline + Active Pill)
                        ui.horizontal(|ui| {
                            let (orb_rect, _) =
                                ui.allocate_exact_size(Vec2::splat(52.0_f32), Sense::hover());
                            draw_hero_status_orb(
                                ui.painter(),
                                orb_rect.center(),
                                24.0_f32,
                                active_any,
                                orb_col,
                            );

                            ui.add_space(6.0_f32);
                            let txt_w = (ui.available_width() - 2.0_f32).max(100.0_f32);
                            ui.allocate_ui_with_layout(
                                Vec2::new(txt_w, 50.0_f32),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_max_width(txt_w);
                                    ui.add_space(3.0_f32);
                                    let (headline, mode_desc) = match cache.outbound_mode.as_str() {
                                        "global" => (
                                            if active_any { "全局代理接管中" } else { "全局代理已就绪" },
                                            "局域网直连 · 公网流量走选定节点",
                                        ),
                                        "direct" => (
                                            if active_any { "全局直连透传中" } else { "全局直连模式" },
                                            "所有流量经本地网卡直接连接",
                                        ),
                                        _ => (
                                            if active_any { "规则分流运行中" } else { "规则分流已就绪" },
                                            "国内直连 · 海外流量按策略组分流",
                                        ),
                                    };
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                                        ui.label(
                                            RichText::new(headline)
                                                .size(16.2_f32)
                                                .strong()
                                                .color(p.text_primary),
                                        );
                                        let state_txt = if props.tun_enabled {
                                            "TUN 已开启"
                                        } else if props.sys_proxy_enabled {
                                            "系统代理"
                                        } else {
                                            "仅本地端口"
                                        };
                                        egui::Frame::none()
                                            .fill(orb_col.gamma_multiply(0.15_f32))
                                            .rounding(Rounding::same(5.5_f32))
                                            .inner_margin(Margin::symmetric(7.0_f32, 2.0_f32))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(state_txt)
                                                        .size(10.4_f32)
                                                        .strong()
                                                        .color(orb_col),
                                                );
                                            });
                                    });
                                    ui.add_space(4.0_f32);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(mode_desc)
                                                .size(11.3_f32)
                                                .color(p.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                },
                            );
                        });

                        ui.add_space(10.0_f32);

                        // 2. Outbound Mode 3-Way Segmented Control (100% inner_w)
                        egui::Frame::none()
                            .fill(p.muted_panel)
                            .rounding(Rounding::same(p.inner_rounding + 1.0_f32))
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .inner_margin(Margin::same(3.0_f32))
                            .show(ui, |ui| {
                                let seg_inner_w = (inner_w - 6.0_f32).max(160.0_f32);
                                ui.set_width(seg_inner_w);
                                ui.spacing_mut().item_spacing.x = 4.0_f32;
                                let btn_w = ((seg_inner_w - 8.0_f32) / 3.0_f32).max(48.0_f32);
                                ui.horizontal(|ui| {
                                    for (m_code, m_label, active_col) in [
                                        ("rule", "规则分流", p.accent),
                                        ("global", "全局代理", p.upload),
                                        ("direct", "全局直连", p.warning),
                                    ] {
                                        let active = cache.outbound_mode == m_code;
                                        let fg = if active {
                                            p.accent_fg
                                        } else {
                                            p.text_secondary
                                        };
                                        let btn = egui::Button::new(
                                            RichText::new(m_label).size(11.8_f32).strong().color(fg),
                                        )
                                        .fill(if active { active_col } else { Color32::TRANSPARENT })
                                        .stroke(Stroke::NONE)
                                        .rounding(Rounding::same((p.inner_rounding - 2.0_f32).max(5.0_f32)))
                                        .min_size(Vec2::new(btn_w, 26.0_f32));
                                        if ui.add(btn).clicked() && !active {
                                            ev = DashboardEvent::SetOutboundMode(m_code);
                                        }
                                    }
                                });
                            });

                        ui.add_space(9.0_f32);

                        // 3. Primary Outbound Selector Bar (100% inner_w)
                        egui::Frame::none()
                            .fill(p.elevated)
                            .rounding(Rounding::same(p.inner_rounding))
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .inner_margin(Margin::symmetric(11.0_f32, 7.5_f32))
                            .show(ui, |ui| {
                                let bar_w = (inner_w - 22.0_f32).max(140.0_f32);
                                ui.set_width(bar_w);
                                ui.horizontal(|ui| {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.add(soft_button("节点矩阵", p.accent, p.is_light)).clicked() {
                                            ev = DashboardEvent::Navigate(NavPage::Proxies);
                                        }
                                        let rem_w = (ui.available_width() - 6.0_f32).max(88.0_f32);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(rem_w, 24.0_f32),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_max_width(rem_w);
                                                ui.label(
                                                    RichText::new("主出站:")
                                                        .size(11.6_f32)
                                                        .color(p.text_secondary),
                                                );
                                                let combo_w = (ui.available_width() - 4.0_f32).max(54.0_f32);
                                                if cache.outbound_mode == "global" {
                                                    let mut sel = cache.global_outbound.clone();
                                                    egui::ComboBox::from_id_salt("hero_global_node_picker")
                                                        .width(combo_w)
                                                        .truncate()
                                                        .selected_text(
                                                            RichText::new(&sel)
                                                                .size(12.0_f32)
                                                                .strong()
                                                                .color(p.upload),
                                                        )
                                                        .show_ui(ui, |ui| {
                                                            for n in &cache.proxies {
                                                                let lbl = match n.latency_ms {
                                                                    Some(ms) if ms == hajimi_core::LATENCY_TIMEOUT_MS => {
                                                                        format!("{}  (超时 · {})", n.name, n.proto_badge)
                                                                    }
                                                                    Some(ms) => {
                                                                        format!("{}  ({ms} ms · {})", n.name, n.proto_badge)
                                                                    }
                                                                    None => format!("{}  ({})", n.name, n.proto_badge),
                                                                };
                                                                ui.selectable_value(&mut sel, n.name.clone(), lbl);
                                                            }
                                                        });
                                                    if sel != cache.global_outbound {
                                                        ev = DashboardEvent::SwitchGlobalNode(sel);
                                                    }
                                                } else if cache.outbound_mode == "rule" {
                                                    if let Some(first_grp) = cache.groups.first() {
                                                        let mut sel = first_grp.selected.clone();
                                                        egui::ComboBox::from_id_salt("hero_rule_node_picker")
                                                            .width(combo_w)
                                                            .truncate()
                                                            .selected_text(
                                                                RichText::new(&sel)
                                                                    .size(12.0_f32)
                                                                    .strong()
                                                                    .color(p.accent),
                                                            )
                                                            .show_ui(ui, |ui| {
                                                                for m in &first_grp.members {
                                                                    ui.selectable_value(&mut sel, m.clone(), m);
                                                                }
                                                            });
                                                        if sel != first_grp.selected {
                                                            ev = DashboardEvent::SwitchRulePrimaryNode(
                                                                first_grp.name.clone(),
                                                                sel,
                                                            );
                                                        }
                                                    } else {
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&cache.active_node_label)
                                                                    .size(12.0_f32)
                                                                    .strong()
                                                                    .color(p.accent),
                                                            )
                                                            .truncate(),
                                                        );
                                                    }
                                                } else {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new("DIRECT (直连)")
                                                                .size(12.0_f32)
                                                                .strong()
                                                                .color(p.warning),
                                                        )
                                                        .truncate(),
                                                    );
                                                }
                                            },
                                        );
                                    });
                                });
                            });

                        ui.add_space(10.0_f32);

                        // 4. Symmetrical 3-Column Switches (`系统代理` | `TUN 网卡` | `开机自启`)
                        ui.columns(3, |cols| {
                            cols[0].horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0_f32;
                                let mut v_sys = props.sys_proxy_enabled;
                                if hero_pill_switch(ui, "hero_sw_sys", &mut v_sys, p) {
                                    ev = DashboardEvent::ToggleSysProxy(v_sys);
                                }
                                ui.label(RichText::new("系统代理").size(11.6_f32).strong().color(p.text_primary));
                            });

                            cols[1].horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0_f32;
                                let mut v_tun = props.tun_enabled || props.tun_activating;
                                if hero_pill_switch(ui, "hero_sw_tun", &mut v_tun, p) && !props.tun_activating {
                                    ev = DashboardEvent::ToggleTun(v_tun);
                                }
                                let lbl = if props.tun_activating { "启动中" } else { "TUN 网卡" };
                                ui.label(RichText::new(lbl).size(11.6_f32).strong().color(p.text_primary));
                            });

                            cols[2].horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0_f32;
                                let mut v_boot = props.autostart_enabled;
                                if hero_pill_switch(ui, "hero_sw_boot", &mut v_boot, p) {
                                    ev = DashboardEvent::ToggleAutostart(v_boot);
                                }
                                ui.label(RichText::new("开机自启").size(11.6_f32).strong().color(p.text_primary));
                            });
                        });

                        ui.add_space(9.0_f32);

                        // 5. Flush Full-Width Traffic Morphing Row
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0_f32;
                            ui.label(RichText::new("包长整形:").size(11.2_f32).color(p.text_muted));
                            let rem = ui.available_width();
                            let m_btn_w = ((rem - 12.0_f32) / 3.0_f32).max(52.0_f32);
                            for (mode_val, lbl) in [
                                (TrafficMorphMode::Off, "直通 Off"),
                                (TrafficMorphMode::Balanced, "握手重分帧"),
                                (TrafficMorphMode::Stealth, "全周期隐匿"),
                            ] {
                                let is_cur = cache.morph_mode == mode_val;
                                let btn = egui::Button::new(
                                    RichText::new(lbl)
                                        .size(10.6_f32)
                                        .strong()
                                        .color(if is_cur { p.accent_fg } else { p.text_secondary }),
                                )
                                .fill(if is_cur { p.indigo } else { p.muted_panel })
                                .stroke(Stroke::new(1.0_f32, if is_cur { p.indigo } else { p.border }))
                                .rounding(Rounding::same(5.5_f32))
                                .min_size(Vec2::new(m_btn_w, 23.0_f32));
                                if ui.add(btn).clicked() && !is_cur {
                                    ev = DashboardEvent::SetMorphMode(mode_val);
                                }
                            }
                        });
                    });

                let r = frame_resp.response.rect;
                if p.specular_top.a() > 0 {
                    let inset = p.rounding.max(4.0_f32);
                    if r.width() > inset * 2.4_f32 {
                        ui.painter().line_segment(
                            [
                                Pos2::new(r.left() + inset, r.top() + 1.0_f32),
                                Pos2::new(r.right() - inset, r.top() + 1.0_f32),
                            ],
                            Stroke::new(1.0_f32, p.specular_top),
                        );
                    }
                }
                r
            };

            let paint_kpi_grid = |ui: &egui::Ui, grid_rect: Rect| -> [Rect; 4] {
                let snap = &cache.snapshot;
                let kpi_w = ((grid_rect.width() - gap) * 0.5_f32).max(80.0_f32);
                let kpi_h = ((grid_rect.height() - gap) * 0.5_f32).max(84.0_f32);
                let x0 = grid_rect.left();
                let x1 = grid_rect.right() - kpi_w;
                let y0 = grid_rect.top();
                let y1 = grid_rect.bottom() - kpi_h;

                let r00 = Rect::from_min_size(Pos2::new(x0, y0), Vec2::new(kpi_w, kpi_h));
                let r01 = Rect::from_min_size(Pos2::new(x1, y0), Vec2::new(kpi_w, kpi_h));
                let r10 = Rect::from_min_size(Pos2::new(x0, y1), Vec2::new(kpi_w, kpi_h));
                let r11 = Rect::from_min_size(Pos2::new(x1, y1), Vec2::new(kpi_w, kpi_h));

                paint_standard_kpi_card(
                    ui,
                    r00,
                    p,
                    "实时下行速率",
                    &fmt_bytes_rate(snap.downlink_bytes_per_sec),
                    &format!("累计 {}", fmt_total_bytes(snap.total_downlink_bytes)),
                    p.accent,
                );
                paint_standard_kpi_card(
                    ui,
                    r01,
                    p,
                    "实时上行速率",
                    &fmt_bytes_rate(snap.uplink_bytes_per_sec),
                    &format!("累计 {}", fmt_total_bytes(snap.total_uplink_bytes)),
                    p.upload,
                );
                paint_standard_kpi_card(
                    ui,
                    r10,
                    p,
                    "活跃并发会话",
                    &format!("{} 条", snap.active_tcp_sessions),
                    &format!("已就绪 {} 节点", cache.proxies.len()),
                    p.success,
                );
                paint_nqi_kpi_card(ui, r11, p, cache);

                [r00, r01, r10, r11]
            };

            if stack_hero {
                let _hero_rect = render_hero_card(ui, row_w);
                ui.add_space(gap);
                let (grid_rect, _) = ui.allocate_exact_size(Vec2::new(row_w, 212.0_f32), Sense::hover());
                let _kpi_rects = paint_kpi_grid(ui, grid_rect);
                #[cfg(test)]
                if let Some(pr) = probe.as_deref_mut() {
                    pr.hero_rect = _hero_rect;
                    pr.kpi_rects = _kpi_rects;
                }
            } else {
                // Exact 50% : 50% symmetrical split across `row_w`
                let left_w = ((row_w - gap) * 0.5_f32).max(304.0_f32);
                let right_w = (row_w - gap - left_w).max(240.0_f32);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::ZERO;
                    let mut hero_rect = Rect::NOTHING;
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, 0.0_f32),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(left_w);
                            ui.set_max_width(left_w);
                            hero_rect = render_hero_card(ui, left_w);
                        },
                    );
                    ui.add_space(gap);
                    let (grid_rect, _) =
                        ui.allocate_exact_size(Vec2::new(right_w, hero_rect.height()), Sense::hover());
                    let _kpi_rects = paint_kpi_grid(ui, grid_rect);
                    #[cfg(test)]
                    if let Some(pr) = probe.as_deref_mut() {
                        pr.hero_rect = hero_rect;
                        pr.kpi_rects = _kpi_rects;
                    }
                });
            }

            ui.add_space(gap);

            // =========================================================================
            // Row 2: GPU-Batched Single-Mesh Spline Waveform (exact `row_w` width)
            // =========================================================================
            let chart_inner_w = (row_w - 32.0_f32).max(200.0_f32);
            #[cfg(test)]
            let chart_top_cursor = ui.cursor().min;
            SurfaceCard::panel(p).show(ui, |ui| {
                ui.set_width(chart_inner_w);
                ui.set_max_width(chart_inner_w);
                let max_bps = props
                    .down_history
                    .iter()
                    .chain(props.up_history.iter())
                    .copied()
                    .max()
                    .unwrap_or(8192)
                    .max(8192);

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("实时吞吐趋势")
                            .size(13.6_f32)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.add_space(10.0_f32);
                    let d1 = ui.allocate_exact_size(Vec2::splat(8.0_f32), Sense::hover()).0;
                    ui.painter().circle_filled(d1.center(), 3.8_f32, p.accent);
                    ui.label(RichText::new("下行").size(11.4_f32).color(p.text_secondary));
                    ui.add_space(6.0_f32);
                    let d2 = ui.allocate_exact_size(Vec2::splat(8.0_f32), Sense::hover()).0;
                    ui.painter().circle_filled(d2.center(), 3.8_f32, p.upload);
                    ui.label(RichText::new("上行").size(11.4_f32).color(p.text_secondary));

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("峰值: {}", fmt_bytes_rate(max_bps)))
                                .size(11.2_f32)
                                .monospace()
                                .color(p.text_secondary),
                        );
                    });
                });

                ui.add_space(8.0_f32);
                let chart_h = 162.0_f32;
                let (rect, chart_resp) =
                    ui.allocate_exact_size(Vec2::new(chart_inner_w, chart_h), Sense::hover());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, Rounding::same(p.inner_rounding), p.muted_panel);
                painter.rect_stroke(
                    rect,
                    Rounding::same(p.inner_rounding),
                    Stroke::new(1.0_f32, p.border),
                );

                let plot_rect = Rect::from_min_max(
                    Pos2::new(rect.left() + 12.0_f32, rect.top() + 16.0_f32),
                    Pos2::new(rect.right() - 12.0_f32, rect.bottom() - 22.0_f32),
                );

                for i in 0..=3 {
                    let y = plot_rect.top() + plot_rect.height() * (i as f32 / 3.0_f32);
                    painter.line_segment(
                        [Pos2::new(plot_rect.left(), y), Pos2::new(plot_rect.right(), y)],
                        Stroke::new(1.0_f32, p.border.gamma_multiply(0.65_f32)),
                    );
                }
                for (tx, label) in [
                    (plot_rect.left() + 16.0_f32, "-60s"),
                    (plot_rect.center().x, "-30s"),
                    (plot_rect.right() - 16.0_f32, "现在"),
                ] {
                    painter.text(
                        Pos2::new(tx, rect.bottom() - 10.0_f32),
                        egui::Align2::CENTER_CENTER,
                        label,
                        FontId::monospace(10.0_f32),
                        p.text_muted,
                    );
                }

                let draw_spline_series = |history: &VecDeque<u64>, col: Color32, alpha: f32| {
                    if history.len() < 2 {
                        return;
                    }
                    if history.iter().all(|&v| v == 0) {
                        let y = plot_rect.bottom();
                        painter.line_segment(
                            [Pos2::new(plot_rect.left(), y), Pos2::new(plot_rect.right(), y)],
                            Stroke::new(1.6_f32, col.gamma_multiply(0.55_f32)),
                        );
                        let last_pt = Pos2::new(plot_rect.right(), y);
                        painter.circle_filled(last_pt, 2.6_f32, col);
                        return;
                    }

                    let raw: Vec<f32> = history.iter().map(|&v| v as f32).collect();
                    let sub_steps = 3usize;
                    let total_segs = (raw.len() - 1) * sub_steps;
                    let mut pts = Vec::with_capacity(total_segs + 1);

                    for seg in 0..(raw.len() - 1) {
                        let p0 = raw[seg.saturating_sub(1)];
                        let p1 = raw[seg];
                        let p2 = raw[seg + 1];
                        let p3 = raw[(seg + 2).min(raw.len() - 1)];
                        let limit = if seg + 2 == raw.len() {
                            sub_steps
                        } else {
                            sub_steps - 1
                        };
                        for s in 0..=limit {
                            let step_idx = seg * sub_steps + s;
                            let t = s as f32 / (sub_steps as f32);
                            let val = catmull_rom_1d(p0, p1, p2, p3, t);
                            let x = plot_rect.left()
                                + plot_rect.width() * (step_idx as f32 / (total_segs.max(1) as f32));
                            let ratio = (val / (max_bps as f32)).clamp(0.0_f32, 1.0_f32);
                            let y = plot_rect.bottom() - plot_rect.height() * ratio;
                            pts.push(Pos2::new(x, y));
                        }
                    }

                    let top_col = col.gamma_multiply(alpha);
                    let bot_col = col.gamma_multiply(0.02_f32);
                    let mut mesh = Mesh::default();
                    mesh.vertices.reserve(pts.len() * 2);
                    mesh.indices.reserve((pts.len() - 1) * 6);
                    for (i, &pt) in pts.iter().enumerate() {
                        let base = (i * 2) as u32;
                        mesh.vertices.push(Vertex {
                            pos: pt,
                            uv: egui::epaint::WHITE_UV,
                            color: top_col,
                        });
                        mesh.vertices.push(Vertex {
                            pos: Pos2::new(pt.x, plot_rect.bottom()),
                            uv: egui::epaint::WHITE_UV,
                            color: bot_col,
                        });
                        if i + 1 < pts.len() {
                            mesh.indices.extend_from_slice(&[
                                base,
                                base + 1,
                                base + 2,
                                base + 2,
                                base + 1,
                                base + 3,
                            ]);
                        }
                    }
                    painter.add(Shape::mesh(mesh));
                    painter.add(Shape::line(pts.clone(), Stroke::new(2.0_f32, col)));
                    if let Some(&last_pt) = pts.last() {
                        painter.circle_filled(last_pt, 4.8_f32, col.gamma_multiply(0.24_f32));
                        painter.circle_filled(last_pt, 2.6_f32, col);
                    }
                };

                draw_spline_series(props.up_history, p.upload, 0.14_f32);
                draw_spline_series(props.down_history, p.accent, 0.20_f32);

                if let Some(hover_pos) = chart_resp.hover_pos() {
                    if plot_rect.contains(hover_pos) && props.down_history.len() >= 2 {
                        let n_len = props.down_history.len();
                        let rel_x = ((hover_pos.x - plot_rect.left()) / plot_rect.width())
                            .clamp(0.0_f32, 1.0_f32);
                        let idx = ((rel_x * ((n_len - 1) as f32)).round() as usize).min(n_len - 1);
                        let snap_x = plot_rect.left()
                            + plot_rect.width() * (idx as f32 / ((n_len - 1) as f32));
                        let d_val = props.down_history[idx];
                        let u_val = props.up_history.get(idx).copied().unwrap_or(0);
                        let secs_ago = (n_len - 1).saturating_sub(idx);

                        painter.line_segment(
                            [
                                Pos2::new(snap_x, plot_rect.top()),
                                Pos2::new(snap_x, plot_rect.bottom()),
                            ],
                            Stroke::new(1.0_f32, p.accent.gamma_multiply(0.55_f32)),
                        );
                        let dy = plot_rect.bottom()
                            - plot_rect.height()
                                * ((d_val as f32 / max_bps as f32).clamp(0.0_f32, 1.0_f32));
                        let uy = plot_rect.bottom()
                            - plot_rect.height()
                                * ((u_val as f32 / max_bps as f32).clamp(0.0_f32, 1.0_f32));
                        painter.circle_filled(Pos2::new(snap_x, dy), 4.0_f32, p.accent);
                        painter.circle_filled(Pos2::new(snap_x, uy), 3.6_f32, p.upload);

                        let tip_txt = format!(
                            "-{secs_ago:02}s  ·  ↓ {}  ·  ↑ {}",
                            fmt_bytes_rate(d_val),
                            fmt_bytes_rate(u_val)
                        );
                        let tip_w = 248.0_f32;
                        let tip_x = (snap_x - tip_w * 0.5_f32)
                            .clamp(plot_rect.left() + 4.0_f32, plot_rect.right() - tip_w - 4.0_f32);
                        let tip_rect = Rect::from_min_size(
                            Pos2::new(tip_x, rect.top() + 6.0_f32),
                            Vec2::new(tip_w, 22.0_f32),
                        );
                        painter.rect_filled(tip_rect, Rounding::same(6.0_f32), p.elevated);
                        painter.rect_stroke(
                            tip_rect,
                            Rounding::same(6.0_f32),
                            Stroke::new(1.0_f32, p.border_strong),
                        );
                        painter.text(
                            tip_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            tip_txt,
                            FontId::monospace(10.4_f32),
                            p.text_primary,
                        );
                    }
                }
            });
            #[cfg(test)]
            if let Some(pr) = probe.as_deref_mut() {
                pr.chart_rect = Rect::from_min_max(
                    chart_top_cursor,
                    Pos2::new(chart_top_cursor.x + row_w, ui.cursor().min.y - ui.spacing().item_spacing.y),
                );
            }

            ui.add_space(gap);

            // =========================================================================
            // Row 3: 4 Quick-Action Cards sharing the exact `gap = 12.0` 4-column grid!
            // =========================================================================
            let conn_sub = format!("当前 {} 条并发流", cache.active_conns.len());
            let actions = [
                ("导入本地配置", "支持 .yaml / .conf / 链接", p.accent, 0u8),
                ("刷新 DNS 缓存", "清空 Fake-IP 与 DoH 缓存", p.upload, 1u8),
                ("查看活跃连接", conn_sub.as_str(), p.success, 2u8),
                ("重置全部连接", "立即切断旧会话重选路", p.warning, 3u8),
            ];
            let act_h = 58.0_f32;
            if stack_hero {
                let col_w = (row_w - gap) * 0.5_f32;
                let (grid_r, _) =
                    ui.allocate_exact_size(Vec2::new(row_w, act_h * 2.0_f32 + gap), Sense::hover());
                for (idx, &(title, sub, col, code)) in actions.iter().enumerate() {
                    let cx = if idx % 2 == 0 {
                        grid_r.left()
                    } else {
                        grid_r.right() - col_w
                    };
                    let cy = if idx < 2 {
                        grid_r.top()
                    } else {
                        grid_r.top() + act_h + gap
                    };
                    let card_rect = Rect::from_min_size(Pos2::new(cx, cy), Vec2::new(col_w, act_h));
                    paint_exact_card_shell(ui, card_rect, p.panel, p.border, p.specular_top, p.inner_rounding);
                    let clip = card_rect.shrink2(Vec2::new(13.0_f32, 8.0_f32));
                    paint_clipped_line(
                        ui,
                        clip,
                        Pos2::new(clip.left(), card_rect.center().y - 9.0_f32),
                        title,
                        FontId::proportional(13.0_f32),
                        col,
                    );
                    paint_clipped_line(
                        ui,
                        clip,
                        Pos2::new(clip.left(), card_rect.center().y + 9.5_f32),
                        sub,
                        FontId::proportional(11.0_f32),
                        p.text_secondary,
                    );
                    let r = ui.interact(card_rect, ui.make_persistent_id(("quick_act", code)), Sense::click());
                    if r.clicked() {
                        ev = match code {
                            0 => DashboardEvent::BrowseImportFile,
                            1 => DashboardEvent::FlushDns,
                            2 => DashboardEvent::Navigate(NavPage::Connections),
                            _ => DashboardEvent::KillAllConns,
                        };
                    }
                    #[cfg(test)]
                    if let Some(pr) = probe.as_deref_mut() {
                        pr.action_rects[idx] = card_rect;
                    }
                }
            } else {
                let col_w = (row_w - 3.0_f32 * gap) * 0.25_f32;
                let (bar_r, _) = ui.allocate_exact_size(Vec2::new(row_w, act_h), Sense::hover());
                for (idx, &(title, sub, col, code)) in actions.iter().enumerate() {
                    let cx = if idx == 3 {
                        bar_r.right() - col_w
                    } else {
                        bar_r.left() + (idx as f32) * (col_w + gap)
                    };
                    let card_rect = Rect::from_min_size(Pos2::new(cx, bar_r.top()), Vec2::new(col_w, act_h));
                    paint_exact_card_shell(ui, card_rect, p.panel, p.border, p.specular_top, p.inner_rounding);
                    let clip = card_rect.shrink2(Vec2::new(13.0_f32, 8.0_f32));
                    paint_clipped_line(
                        ui,
                        clip,
                        Pos2::new(clip.left(), card_rect.center().y - 9.0_f32),
                        title,
                        FontId::proportional(13.0_f32),
                        col,
                    );
                    paint_clipped_line(
                        ui,
                        clip,
                        Pos2::new(clip.left(), card_rect.center().y + 9.5_f32),
                        sub,
                        FontId::proportional(11.0_f32),
                        p.text_secondary,
                    );
                    let r = ui.interact(card_rect, ui.make_persistent_id(("quick_act", code)), Sense::click());
                    if r.clicked() {
                        ev = match code {
                            0 => DashboardEvent::BrowseImportFile,
                            1 => DashboardEvent::FlushDns,
                            2 => DashboardEvent::Navigate(NavPage::Connections),
                            _ => DashboardEvent::KillAllConns,
                        };
                    }
                    #[cfg(test)]
                    if let Some(pr) = probe.as_deref_mut() {
                        pr.action_rects[idx] = card_rect;
                    }
                }
            }
        });

    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeManager;

    #[test]
    fn test_dashboard_hero_and_four_kpi_cards_strict_symmetry() {
        let ctx = egui::Context::default();
        let mgr = ThemeManager::new();
        let p = mgr.palette();
        let eng = hajimi_core::RuntimeEngine::new();
        let mut cache = UiRuntimeCache::new(&eng);
        cache.outbound_mode = "rule".to_string();
        cache.active_node_label = "♻ 手动切换 1".to_string();
        cache.active_nqi = 82;
        cache.active_rtt_ms = 180;
        cache.active_jitter_ms = 50;
        let hist: VecDeque<u64> = VecDeque::from(vec![1024; 60]);

        for win_size in [Vec2::new(930.0, 592.0), Vec2::new(1120.0, 851.0)] {
            let mut probe = DashboardLayoutProbe::default();
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, win_size)),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                egui::SidePanel::left("test_sb")
                    .exact_width(170.0)
                    .show(ctx, |_ui| {});
                egui::CentralPanel::default()
                    .frame(egui::Frame::none().inner_margin(Margin::symmetric(22.0, 16.0)))
                    .show(ctx, |ui| {
                        let _ = render_dashboard_inner(
                            ui,
                            DashboardProps {
                                p: &p,
                                cache: &cache,
                                down_history: &hist,
                                up_history: &hist,
                                sys_proxy_enabled: false,
                                tun_enabled: true,
                                tun_activating: false,
                                autostart_enabled: false,
                            },
                            Some(&mut probe),
                        );
                    });
            });

            let h = probe.hero_rect;
            let [k0, k1, k2, k3] = probe.kpi_rects;
            let [a0, a1, a2, a3] = probe.action_rects;

            // 1. Exact top & bottom vertical symmetry between Hero and the 2x2 KPI Grid
            assert!((h.top() - k0.top()).abs() < 0.05, "top mismatch: {h:?} vs {k0:?}");
            assert!((h.top() - k1.top()).abs() < 0.05, "top mismatch: {h:?} vs {k1:?}");
            assert!((h.bottom() - k2.bottom()).abs() < 0.05, "bottom mismatch: {h:?} vs {k2:?}");
            assert!((h.bottom() - k3.bottom()).abs() < 0.05, "bottom mismatch: {h:?} vs {k3:?}");

            // 2. All 4 KPI cards have identical width & height (no NQI card shrinkage!)
            assert!((k0.width() - k1.width()).abs() < 0.05);
            assert!((k0.width() - k2.width()).abs() < 0.05);
            assert!((k0.width() - k3.width()).abs() < 0.05);
            assert!((k0.height() - k1.height()).abs() < 0.05);
            assert!((k0.height() - k2.height()).abs() < 0.05);
            assert!((k0.height() - k3.height()).abs() < 0.05);

            // 3. Exact 50% : 50% horizontal symmetry & 12px uniform gutter alignment across all rows
            let kpi_total_w = k1.right() - k0.left();
            assert!((h.width() - kpi_total_w).abs() < 0.05, "width mismatch: {} vs {}", h.width(), kpi_total_w);
            assert!(((k0.left() - h.right()) - 12.0).abs() < 0.05);
            assert!(((k1.left() - k0.right()) - 12.0).abs() < 0.05);
            assert!(((k2.top() - k0.bottom()) - 12.0).abs() < 0.05);

            // 4. Exact alignment with Chart & Quick-Action columns below
            assert!((h.left() - a0.left()).abs() < 0.05);
            assert!((h.right() - a1.right()).abs() < 0.05);
            assert!((k0.left() - a2.left()).abs() < 0.05);
            assert!((k1.right() - a3.right()).abs() < 0.05);
        }
    }
}
