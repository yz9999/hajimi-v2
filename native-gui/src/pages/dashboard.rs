//! Dashboard View (`v0.9.4`) — Streamlined Header & Single-Mesh GPU-Batched Spline Telemetry.

use crate::components::icons::{draw_hero_status_orb, draw_nqi_arc_gauge};
use crate::components::widgets::{page_header, pill_switch, primary_button, soft_button, SurfaceCard};
use crate::state::{fmt_bytes_rate, fmt_total_bytes, NavPage, UiRuntimeCache};
use crate::theme::Palette;
use eframe::egui::{
    self,
    epaint::{Mesh, Vertex},
    Align, Color32, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Shape, Stroke, Vec2,
};
use hajimi_core::TrafficMorphMode;
use std::collections::VecDeque;

pub enum DashboardEvent {
    None,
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
    pub autostart_enabled: bool,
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

pub fn render_dashboard(ui: &mut egui::Ui, props: DashboardProps<'_>) -> DashboardEvent {
    let p = props.p;
    let cache = props.cache;
    let mut ev = DashboardEvent::None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_max_width((ui.available_width() - 6.0_f32).max(620.0_f32));
            // Streamlined header: removed verbose port/BBR/SNI/TUN prompt and duplicate speedtest button
            page_header(ui, "概览控制台", "", p, |ui| {
                let wiz_lbl = if props.tun_enabled { "TUN 运行中 · 诊断" } else { "TUN 向导" };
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

            let total_w = (ui.available_width() - 8.0_f32).max(600.0_f32);
            let gap = 12.0_f32;
            let left_w = ((total_w - gap) * 0.55_f32).max(330.0_f32);
            let right_w = (total_w - gap - left_w).max(240.0_f32);

            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(left_w, 232.0_f32), Layout::top_down(Align::Min), |ui| {
                    SurfaceCard {
                        fill: p.panel,
                        border: if props.tun_enabled || props.sys_proxy_enabled {
                            p.accent.gamma_multiply(0.48_f32)
                        } else {
                            p.border
                        },
                        specular: p.specular_top,
                        rounding: p.rounding,
                        pad_x: 18.0,
                        pad_y: 14.0,
                    }
                    .show(ui, |ui| {
                        ui.set_min_height(198.0_f32);
                        let active_any = props.sys_proxy_enabled || props.tun_enabled;
                        let orb_col = match cache.outbound_mode.as_str() {
                            "global" => p.upload,
                            "direct" => p.warning,
                            _ => p.accent,
                        };

                        ui.horizontal(|ui| {
                            let (orb_rect, _) = ui.allocate_exact_size(Vec2::splat(62.0_f32), Sense::hover());
                            draw_hero_status_orb(ui.painter(), orb_rect.center(), 28.0_f32, active_any, orb_col);

                            ui.add_space(8.0_f32);
                            ui.vertical(|ui| {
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
                                    ui.label(RichText::new(headline).size(17.2_f32).strong().color(p.text_primary));
                                    let state_txt = if props.tun_enabled {
                                        "TUN 已开启"
                                    } else if props.sys_proxy_enabled {
                                        "系统代理已开启"
                                    } else {
                                        "仅本地端口"
                                    };
                                    egui::Frame::none()
                                        .fill(orb_col.gamma_multiply(0.15_f32))
                                        .rounding(Rounding::same(5.5_f32))
                                        .inner_margin(Margin::symmetric(7.5_f32, 2.0_f32))
                                        .show(ui, |ui| {
                                            ui.label(RichText::new(state_txt).size(10.6_f32).strong().color(orb_col));
                                        });
                                });
                                ui.add_space(2.0_f32);
                                ui.label(RichText::new(mode_desc).size(11.4_f32).color(p.text_secondary));
                            });
                        });

                        ui.add_space(9.0_f32);

                        SurfaceCard::compact(p, true).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("主出站:").size(11.8_f32).color(p.text_secondary));
                                if cache.outbound_mode == "global" {
                                    let mut sel = cache.global_outbound.clone();
                                    egui::ComboBox::from_id_salt("hero_global_node_picker")
                                        .width((ui.available_width() - 96.0_f32).max(110.0_f32))
                                        .selected_text(RichText::new(&sel).size(12.3_f32).strong().color(p.upload))
                                        .show_ui(ui, |ui| {
                                            for n in &cache.proxies {
                                                let lbl = match n.latency_ms {
                                                    Some(ms) => format!("{}  ({ms} ms · {})", n.name, n.proto_badge),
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
                                            .width((ui.available_width() - 96.0_f32).max(110.0_f32))
                                            .selected_text(RichText::new(&sel).size(12.3_f32).strong().color(p.accent))
                                            .show_ui(ui, |ui| {
                                                for m in &first_grp.members {
                                                    ui.selectable_value(&mut sel, m.clone(), m);
                                                }
                                            });
                                        if sel != first_grp.selected {
                                            ev = DashboardEvent::SwitchRulePrimaryNode(first_grp.name.clone(), sel);
                                        }
                                    } else {
                                        ui.label(RichText::new(&cache.active_node_label).size(12.3_f32).strong().color(p.accent));
                                    }
                                } else {
                                    ui.label(RichText::new("DIRECT (直连)").size(12.3_f32).strong().color(p.warning));
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.add(soft_button("节点矩阵", p.accent, p.is_light)).clicked() {
                                        ev = DashboardEvent::Navigate(NavPage::Proxies);
                                    }
                                });
                            });
                        });

                        ui.add_space(8.0_f32);

                        ui.columns(3, |cols| {
                            cols[0].horizontal(|ui| {
                                let mut v = props.sys_proxy_enabled;
                                if pill_switch(ui, "hero_sw_sys", &mut v, p) {
                                    ev = DashboardEvent::ToggleSysProxy(v);
                                }
                                ui.label(RichText::new("系统代理").size(12.2_f32).strong().color(p.text_primary));
                            });
                            cols[1].horizontal(|ui| {
                                let mut v = props.tun_enabled;
                                if pill_switch(ui, "hero_sw_tun", &mut v, p) {
                                    ev = DashboardEvent::ToggleTun(v);
                                }
                                ui.label(RichText::new("TUN 网卡").size(12.2_f32).strong().color(p.text_primary));
                            });
                            cols[2].horizontal(|ui| {
                                let mut v = props.autostart_enabled;
                                if pill_switch(ui, "hero_sw_boot", &mut v, p) {
                                    ev = DashboardEvent::ToggleAutostart(v);
                                }
                                ui.label(RichText::new("开机自启").size(12.2_f32).strong().color(p.text_primary));
                            });
                        });

                        ui.add_space(6.0_f32);

                        ui.horizontal(|ui| {
                            ui.label(RichText::new("包长整形:").size(11.2_f32).color(p.text_muted));
                            for (mode_val, lbl) in [
                                (TrafficMorphMode::Off, "直通 Off"),
                                (TrafficMorphMode::Balanced, "握手重分帧"),
                                (TrafficMorphMode::Stealth, "全周期隐匿"),
                            ] {
                                let is_cur = cache.morph_mode == mode_val;
                                let btn = egui::Button::new(
                                    RichText::new(lbl)
                                        .size(10.5_f32)
                                        .strong()
                                        .color(if is_cur { p.accent_fg } else { p.text_secondary }),
                                )
                                .fill(if is_cur { p.indigo } else { p.muted_panel })
                                .stroke(Stroke::new(1.0_f32, if is_cur { p.indigo } else { p.border }))
                                .rounding(Rounding::same(5.5_f32));
                                if ui.add(btn).clicked() && !is_cur {
                                    ev = DashboardEvent::SetMorphMode(mode_val);
                                }
                            }
                        });
                    });
                });

                ui.add_space(gap);

                ui.allocate_ui_with_layout(Vec2::new(right_w, 232.0_f32), Layout::top_down(Align::Min), |ui| {
                    let snap = &cache.snapshot;

                    ui.columns(2, |cols| {
                        for (col_i, (title, big, sub, val_col)) in [
                            (
                                "实时下行速率",
                                fmt_bytes_rate(snap.downlink_bytes_per_sec),
                                format!("累计 {}", fmt_total_bytes(snap.total_downlink_bytes)),
                                p.accent,
                            ),
                            (
                                "实时上行速率",
                                fmt_bytes_rate(snap.uplink_bytes_per_sec),
                                format!("累计 {}", fmt_total_bytes(snap.total_uplink_bytes)),
                                p.upload,
                            ),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            SurfaceCard {
                                fill: p.panel,
                                border: p.border,
                                specular: p.specular_top,
                                rounding: p.rounding,
                                pad_x: 14.0,
                                pad_y: 12.0,
                            }
                            .show(&mut cols[col_i], |ui| {
                                ui.set_min_height(82.0_f32);
                                ui.horizontal(|ui| {
                                    let bar = ui.allocate_exact_size(Vec2::new(3.0_f32, 12.0_f32), Sense::hover()).0;
                                    ui.painter().rect_filled(bar, Rounding::same(1.5_f32), val_col);
                                    ui.label(RichText::new(title).size(11.4_f32).color(p.text_secondary));
                                });
                                ui.add_space(5.0_f32);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(big).size(18.5_f32).monospace().strong().color(val_col),
                                    )
                                    .truncate(),
                                );
                                ui.add_space(2.0_f32);
                                ui.add(
                                    egui::Label::new(RichText::new(sub).size(10.6_f32).monospace().color(p.text_muted))
                                        .truncate(),
                                );
                            });
                        }
                    });

                    ui.add_space(10.0_f32);

                    ui.columns(2, |cols| {
                        SurfaceCard {
                            fill: p.panel,
                            border: p.border,
                            specular: p.specular_top,
                            rounding: p.rounding,
                            pad_x: 14.0,
                            pad_y: 12.0,
                        }
                        .show(&mut cols[0], |ui| {
                            ui.set_min_height(82.0_f32);
                            ui.horizontal(|ui| {
                                let bar = ui.allocate_exact_size(Vec2::new(3.0_f32, 12.0_f32), Sense::hover()).0;
                                ui.painter().rect_filled(bar, Rounding::same(1.5_f32), p.success);
                                ui.label(RichText::new("活跃并发会话").size(11.4_f32).color(p.text_secondary));
                            });
                            ui.add_space(5.0_f32);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{} 条", snap.active_tcp_sessions))
                                        .size(18.5_f32)
                                        .monospace()
                                        .strong()
                                        .color(p.success),
                                )
                                .truncate(),
                            );
                            ui.add_space(2.0_f32);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("已就绪 {} 节点", cache.proxies.len()))
                                        .size(10.6_f32)
                                        .monospace()
                                        .color(p.text_muted),
                                )
                                .truncate(),
                            );
                        });

                        SurfaceCard {
                            fill: p.panel,
                            border: p.border,
                            specular: p.specular_top,
                            rounding: p.rounding,
                            pad_x: 13.0,
                            pad_y: 11.0,
                        }
                        .show(&mut cols[1], |ui| {
                            ui.set_min_height(82.0_f32);
                            let nqi_col = if cache.active_nqi >= 85 {
                                p.success
                            } else if cache.active_nqi >= 60 {
                                p.warning
                            } else {
                                p.danger
                            };
                            ui.horizontal(|ui| {
                                let (g_rect, _) = ui.allocate_exact_size(Vec2::splat(38.0_f32), Sense::hover());
                                draw_nqi_arc_gauge(
                                    ui.painter(),
                                    g_rect.center(),
                                    15.5_f32,
                                    cache.active_nqi,
                                    nqi_col,
                                    p.border_strong,
                                );
                                ui.painter().text(
                                    g_rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    format!("{}", cache.active_nqi),
                                    egui::FontId::monospace(10.5_f32),
                                    nqi_col,
                                );
                                ui.vertical(|ui| {
                                    ui.label(RichText::new("链路质量 NQI").size(11.3_f32).color(p.text_secondary));
                                    let rtt_sub = if cache.active_rtt_ms > 0 {
                                        format!("{}ms ±{}ms", cache.active_rtt_ms, cache.active_jitter_ms)
                                    } else {
                                        "待测速".to_string()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(rtt_sub)
                                                .size(12.2_f32)
                                                .monospace()
                                                .strong()
                                                .color(p.text_primary),
                                        )
                                        .truncate(),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&cache.active_node_label)
                                                .size(10.2_f32)
                                                .color(p.text_muted),
                                        )
                                        .truncate(),
                                    );
                                });
                            });
                        });
                    });
                });
            });

            ui.add_space(12.0_f32);

            // =========================================================================
            // Row 2: GPU-Batched Single-Mesh Spline Waveform (replaces 472 convex_polygons!)
            // =========================================================================
            SurfaceCard::panel(p).show(ui, |ui| {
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
                let chart_h = 166.0_f32;
                let (rect, chart_resp) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), chart_h), Sense::hover());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, Rounding::same(p.inner_rounding), p.muted_panel);
                painter.rect_stroke(rect, Rounding::same(p.inner_rounding), Stroke::new(1.0_f32, p.border));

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
                        egui::FontId::monospace(10.0_f32),
                        p.text_muted,
                    );
                }

                let draw_spline_series = |history: &VecDeque<u64>, col: Color32, alpha: f32| {
                    if history.len() < 2 {
                        return;
                    }
                    // Fast idle path: if all 60 samples are zero, draw a single 2-vertex baseline!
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
                        let limit = if seg + 2 == raw.len() { sub_steps } else { sub_steps - 1 };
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

                    // Single indexed GPU triangle strip mesh (zero per-segment feathering triangulation!)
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
                        let rel_x = ((hover_pos.x - plot_rect.left()) / plot_rect.width()).clamp(0.0_f32, 1.0_f32);
                        let idx = ((rel_x * ((n_len - 1) as f32)).round() as usize).min(n_len - 1);
                        let snap_x = plot_rect.left() + plot_rect.width() * (idx as f32 / ((n_len - 1) as f32));
                        let d_val = props.down_history[idx];
                        let u_val = props.up_history.get(idx).copied().unwrap_or(0);
                        let secs_ago = (n_len - 1).saturating_sub(idx);

                        painter.line_segment(
                            [Pos2::new(snap_x, plot_rect.top()), Pos2::new(snap_x, plot_rect.bottom())],
                            Stroke::new(1.0_f32, p.accent.gamma_multiply(0.55_f32)),
                        );
                        let dy = plot_rect.bottom()
                            - plot_rect.height() * ((d_val as f32 / max_bps as f32).clamp(0.0_f32, 1.0_f32));
                        let uy = plot_rect.bottom()
                            - plot_rect.height() * ((u_val as f32 / max_bps as f32).clamp(0.0_f32, 1.0_f32));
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
                        painter.rect_stroke(tip_rect, Rounding::same(6.0_f32), Stroke::new(1.0_f32, p.border_strong));
                        painter.text(
                            tip_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            tip_txt,
                            egui::FontId::monospace(10.4_f32),
                            p.text_primary,
                        );
                    }
                }
            });

            ui.add_space(12.0_f32);

            ui.columns(4, |cols| {
                let actions = [
                    ("导入本地配置", "支持 .yaml / .conf / 链接", p.accent, 0u8),
                    ("刷新 DNS 缓存", "清空 Fake-IP 与 DoH 缓存", p.upload, 1u8),
                    ("查看活跃连接", &format!("当前 {} 条并发流", cache.active_conns.len()), p.success, 2u8),
                    ("重置全部连接", "立即切断旧会话重选路", p.warning, 3u8),
                ];
                for (i, (title, sub, col, code)) in actions.into_iter().enumerate() {
                    let resp = SurfaceCard::compact(p, false).show(&mut cols[i], |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(title).size(13.0_f32).strong().color(col));
                        ui.add_space(2.0_f32);
                        ui.add(egui::Label::new(RichText::new(sub).size(11.0_f32).color(p.text_secondary)).truncate());
                    });
                    let r = cols[i].interact(
                        cols[i].min_rect(),
                        cols[i].make_persistent_id(("quick_act", i)),
                        Sense::click(),
                    );
                    let _ = resp;
                    if r.clicked() {
                        ev = match code {
                            0 => DashboardEvent::BrowseImportFile,
                            1 => DashboardEvent::FlushDns,
                            2 => DashboardEvent::Navigate(NavPage::Connections),
                            _ => DashboardEvent::KillAllConns,
                        };
                    }
                }
            });
        });

    ev
}
