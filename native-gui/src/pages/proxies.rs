//! Modern 19-Protocol Node Matrix & Dual-Stack Security Audit Switcher (`v0.9.4`).
//! Features group selector pills, 4-mode smart sorting (`双栈成对` / `延迟最优` / `协议聚类` / `默认`),
//! 4-bar visual signal strength meter, security posture badges, right-click context menu, and Add-Node drawer.

use crate::components::widgets::{
    latency_badge_compact, page_header, pill_switch, primary_button, protocol_badge_compact,
    security_badge_compact, signal_bars_compact, soft_button, SurfaceCard,
};
use crate::state::{short_protocol_badge, NodeSecurityTier, UiRuntimeCache};
use crate::theme::Palette;
use eframe::egui::{self, Align, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NodeSortMode {
    DualStackPair,
    LowestLatency,
    ProtocolCluster,
    OriginalOrder,
}

impl NodeSortMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::DualStackPair => "双栈成对",
            Self::LowestLatency => "延迟最优",
            Self::ProtocolCluster => "协议聚类",
            Self::OriginalOrder => "原始顺序",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::DualStackPair => Self::LowestLatency,
            Self::LowestLatency => Self::ProtocolCluster,
            Self::ProtocolCluster => Self::OriginalOrder,
            Self::OriginalOrder => Self::DualStackPair,
        }
    }
}

pub struct ProxiesPageState {
    pub active_group: String,
    pub search_query: String,
    pub hide_ipv6_nodes: bool,
    pub sort_mode: NodeSortMode,
    pub only_security_warnings: bool,
    pub show_add_node: bool,
    pub new_node_name: String,
    pub new_node_proto: String,
    pub new_node_carrier: String,
    pub new_node_server: String,
    pub new_node_port: String,
    pub new_node_secret: String,
    pub new_node_qveil_sid: String,
    pub new_node_qveil_sni: String,
    pub new_node_qveil_hop: String,
}

impl Default for ProxiesPageState {
    fn default() -> Self {
        Self {
            active_group: "Proxy".to_string(),
            search_query: String::new(),
            hide_ipv6_nodes: false,
            sort_mode: NodeSortMode::DualStackPair,
            only_security_warnings: false,
            show_add_node: false,
            new_node_name: "Tokyo-QVeil-01".to_string(),
            new_node_proto: "qveil".to_string(),
            new_node_carrier: "tcp".to_string(),
            new_node_server: String::new(),
            new_node_port: "38492".to_string(),
            new_node_secret: String::new(),
            new_node_qveil_sid: String::new(),
            new_node_qveil_sni: "www.cloudflare.com".to_string(),
            new_node_qveil_hop: "25000-45000".to_string(),
        }
    }
}

pub enum ProxiesEvent {
    None,
    SelectGroupMember { group: String, member: String },
    SelectGlobalNode(String),
    CopyEndpoint(String),
    TriggerLatencyProbe,
    AddCustomNode,
}

pub fn render_proxies_page(
    ui: &mut egui::Ui,
    p: &Palette,
    cache: &UiRuntimeCache,
    st: &mut ProxiesPageState,
    testing_latency: bool,
) -> ProxiesEvent {
    let mut ev = ProxiesEvent::None;
    let is_global = cache.outbound_mode == "global";

    if !cache.groups.is_empty() && !cache.groups.iter().any(|g| g.name == st.active_group) {
        st.active_group = cache.groups[0].name.clone();
    }

    let warn_count = cache
        .proxies
        .iter()
        .filter(|n| {
            matches!(
                n.security_tier,
                NodeSecurityTier::SkipCertVerify | NodeSecurityTier::WeakOrUnverified
            )
        })
        .count();

    page_header(
        ui,
        if is_global { "节点矩阵 · 全局直选模式" } else { "节点矩阵 · 策略组调度" },
        &format!(
            "19 协议全栈引擎 · 共 {} 个节点（{} 个含免验 CA 或弱加密提醒 · 支持右键快捷操作节点卡片）",
            cache.proxies.len(),
            warn_count
        ),
        p,
        |ui| {
            let add_lbl = if st.show_add_node { "收起添加栏" } else { "+ 添加节点" };
            if ui.add(soft_button(add_lbl, p.accent, p.is_light)).clicked() {
                st.show_add_node = !st.show_add_node;
            }
            let probe_lbl = if testing_latency { "测速中..." } else { "一键并发测速 (⌘R)" };
            if ui.add_enabled(!testing_latency, primary_button(probe_lbl, p)).clicked() {
                ev = ProxiesEvent::TriggerLatencyProbe;
            }
        },
    );

    ui.add_space(10.0_f32);

    if st.show_add_node {
        SurfaceCard::elevated(p).show(ui, |ui| {
            ui.label(RichText::new("手动新建 19 协议出站节点").size(13.5_f32).strong().color(p.text_primary));
            ui.add_space(6.0_f32);
            ui.horizontal(|ui| {
                ui.label(RichText::new("名称:").size(12.0_f32).color(p.text_secondary));
                ui.add(egui::TextEdit::singleline(&mut st.new_node_name).desired_width(130.0_f32));
                ui.label(RichText::new("协议:").size(12.0_f32).color(p.text_secondary));
                egui::ComboBox::from_id_salt("add_node_proto")
                    .selected_text(&st.new_node_proto)
                    .width(105.0_f32)
                    .show_ui(ui, |ui| {
                        for pr in [
                            "qveil", "vless", "vmess", "trojan", "hysteria2", "hysteria", "tuic",
                            "ss2022", "ss", "anytls", "snell", "trusttunnel", "wireguard", "mieru",
                            "sudoku", "ssr", "ssh", "socks5", "https",
                        ] {
                            ui.selectable_value(&mut st.new_node_proto, pr.to_string(), pr);
                        }
                    });
                ui.label(RichText::new("服务器:").size(12.0_f32).color(p.text_secondary));
                ui.add(
                    egui::TextEdit::singleline(&mut st.new_node_server)
                        .hint_text("域名或 IP")
                        .desired_width(160.0_f32),
                );
                ui.label(RichText::new("端口:").size(12.0_f32).color(p.text_secondary));
                ui.add(egui::TextEdit::singleline(&mut st.new_node_port).desired_width(64.0_f32));
            });

            ui.add_space(4.0_f32);
            ui.horizontal(|ui| {
                let sec_label = if st.new_node_proto == "qveil" { "公钥 (Base64):" } else { "密码 / UUID:" };
                ui.label(RichText::new(sec_label).size(12.0_f32).color(p.text_secondary));
                ui.add(egui::TextEdit::singleline(&mut st.new_node_secret).desired_width(210.0_f32));

                if st.new_node_proto == "qveil" {
                    ui.label(RichText::new("SID (16位Hex):").size(12.0_f32).color(p.text_secondary));
                    ui.add(egui::TextEdit::singleline(&mut st.new_node_qveil_sid).desired_width(130.0_f32));
                    ui.label(RichText::new("SNI:").size(12.0_f32).color(p.text_secondary));
                    ui.add(egui::TextEdit::singleline(&mut st.new_node_qveil_sni).desired_width(130.0_f32));
                } else {
                    ui.label(RichText::new("传输层:").size(12.0_f32).color(p.text_secondary));
                    egui::ComboBox::from_id_salt("add_node_carrier")
                        .selected_text(&st.new_node_carrier)
                        .width(90.0_f32)
                        .show_ui(ui, |ui| {
                            for c in ["tcp", "ws", "grpc", "h2", "xhttp", "kcp"] {
                                ui.selectable_value(&mut st.new_node_carrier, c.to_string(), c);
                            }
                        });
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("保存至节点库", p)).clicked() {
                        ev = ProxiesEvent::AddCustomNode;
                    }
                });
            });
        });
        ui.add_space(10.0_f32);
    }

    // Group Tabs + Sort & Security Filter Bar
    SurfaceCard::compact(p, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if is_global {
                egui::Frame::none()
                    .fill(p.upload.gamma_multiply(0.16_f32))
                    .rounding(Rounding::same(6.5_f32))
                    .inner_margin(Margin::symmetric(10.0_f32, 4.0_f32))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("全局直选 · 当前生效: {}", cache.global_outbound))
                                .size(12.0_f32)
                                .strong()
                                .color(p.upload),
                        );
                    });
            } else {
                for grp in &cache.groups {
                    let active = st.active_group == grp.name;
                    let btn = egui::Button::new(
                        RichText::new(format!("{} ({})", grp.name, grp.members.len()))
                            .size(12.0_f32)
                            .strong()
                            .color(if active { p.accent_fg } else { p.text_primary }),
                    )
                    .fill(if active { p.accent } else { p.elevated })
                    .stroke(Stroke::new(1.0_f32, if active { p.accent } else { p.border }))
                    .rounding(Rounding::same(p.inner_rounding));
                    if ui.add(btn).clicked() {
                        st.active_group = grp.name.clone();
                    }
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.search_query)
                        .hint_text("搜索节点 / 协议 / 端口...")
                        .desired_width(168.0_f32),
                );
                ui.add_space(4.0_f32);

                let sort_btn = egui::Button::new(
                    RichText::new(format!("排序: {}", st.sort_mode.label()))
                        .size(11.2_f32)
                        .strong()
                        .color(p.accent_text),
                )
                .fill(p.elevated)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .rounding(Rounding::same(6.0_f32));
                if ui
                    .add(sort_btn)
                    .on_hover_text("点击切换排序模式：双栈成对 / 延迟最优 / 协议聚类 / 原始顺序")
                    .clicked()
                {
                    st.sort_mode = st.sort_mode.next();
                }

                ui.add_space(4.0_f32);
                let mut only_warn = st.only_security_warnings;
                if pill_switch(ui, "sw_only_sec_warn", &mut only_warn, p) {
                    st.only_security_warnings = only_warn;
                }
                ui.label(RichText::new("仅看风险").size(11.3_f32).color(p.text_secondary))
                    .on_hover_text("筛选开启 skip-cert-verify 或使用弱加密/无指纹校验的节点");

                ui.add_space(4.0_f32);
                let mut hide_v6 = st.hide_ipv6_nodes;
                if pill_switch(ui, "sw_hide_v6_nodes", &mut hide_v6, p) {
                    st.hide_ipv6_nodes = hide_v6;
                }
                ui.label(RichText::new("隐藏 IPv6").size(11.3_f32).color(p.text_secondary));
            });
        });
    });

    ui.add_space(10.0_f32);

    let q = st.search_query.trim().to_ascii_lowercase();
    let active_grp_obj = cache.groups.iter().find(|g| g.name == st.active_group);

    #[derive(Clone)]
    struct CardDisplay {
        name: String,
        pair_key: String,
        badge: &'static str,
        subtitle: String,
        latency_ms: Option<u32>,
        is_demo: bool,
        is_ipv6: bool,
        is_selected: bool,
        sec_tier: Option<NodeSecurityTier>,
    }

    let mut cards: Vec<CardDisplay> = Vec::new();
    if is_global || active_grp_obj.is_none() {
        for n in &cache.proxies {
            if st.hide_ipv6_nodes && n.is_ipv6 {
                continue;
            }
            if st.only_security_warnings
                && !matches!(
                    n.security_tier,
                    NodeSecurityTier::SkipCertVerify | NodeSecurityTier::WeakOrUnverified
                )
            {
                continue;
            }
            if !q.is_empty()
                && !n.name.to_ascii_lowercase().contains(&q)
                && !n.proto_badge.to_ascii_lowercase().contains(&q)
                && !n.server.to_ascii_lowercase().contains(&q)
                && !n.port.to_string().contains(&q)
            {
                continue;
            }
            cards.push(CardDisplay {
                name: n.name.clone(),
                pair_key: n.pair_key.clone(),
                badge: n.proto_badge,
                subtitle: format!("{}:{}", n.server, n.port),
                latency_ms: n.latency_ms,
                is_demo: n.is_demo,
                is_ipv6: n.is_ipv6,
                is_selected: cache.global_outbound == n.name,
                sec_tier: Some(n.security_tier),
            });
        }
    } else if let Some(grp) = active_grp_obj {
        for m in &grp.members {
            let node_opt = cache.proxies.iter().find(|n| &n.name == m);
            let is_v6 = node_opt
                .map(|n| n.is_ipv6)
                .unwrap_or_else(|| m.to_ascii_uppercase().contains("IPV6"));
            if st.hide_ipv6_nodes && is_v6 {
                continue;
            }
            if st.only_security_warnings {
                let is_risky = node_opt
                    .map(|n| {
                        matches!(
                            n.security_tier,
                            NodeSecurityTier::SkipCertVerify | NodeSecurityTier::WeakOrUnverified
                        )
                    })
                    .unwrap_or(false);
                if !is_risky {
                    continue;
                }
            }
            let (badge, subtitle, lat, is_demo, pair_key, sec_tier) = if let Some(n) = node_opt {
                (
                    n.proto_badge,
                    format!("{}:{}", n.server, n.port),
                    n.latency_ms,
                    n.is_demo,
                    n.pair_key.clone(),
                    Some(n.security_tier),
                )
            } else if m == "DIRECT" {
                ("DIRECT", "本地物理网卡直连".to_string(), Some(1), false, "000_DIRECT".to_string(), None)
            } else {
                (
                    short_protocol_badge("group"),
                    "子策略组自动选路".to_string(),
                    None,
                    false,
                    format!("001_{m}"),
                    None,
                )
            };
            if !q.is_empty()
                && !m.to_ascii_lowercase().contains(&q)
                && !badge.to_ascii_lowercase().contains(&q)
                && !subtitle.to_ascii_lowercase().contains(&q)
            {
                continue;
            }
            cards.push(CardDisplay {
                name: m.clone(),
                pair_key,
                badge,
                subtitle,
                latency_ms: lat,
                is_demo,
                is_ipv6: is_v6,
                is_selected: grp.selected == *m,
                sec_tier,
            });
        }
    }

    match st.sort_mode {
        NodeSortMode::DualStackPair => {
            cards.sort_by(|a, b| {
                a.pair_key
                    .cmp(&b.pair_key)
                    .then_with(|| a.is_ipv6.cmp(&b.is_ipv6))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        NodeSortMode::LowestLatency => {
            cards.sort_by(|a, b| {
                a.latency_ms
                    .unwrap_or(99_999)
                    .cmp(&b.latency_ms.unwrap_or(99_999))
                    .then_with(|| a.is_ipv6.cmp(&b.is_ipv6))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        NodeSortMode::ProtocolCluster => {
            cards.sort_by(|a, b| {
                a.badge
                    .cmp(b.badge)
                    .then_with(|| a.is_ipv6.cmp(&b.is_ipv6))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        NodeSortMode::OriginalOrder => {}
    }

    let mut filter_proto_to_set: Option<String> = None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_max_width((ui.available_width() - 10.0_f32).max(520.0_f32));
            let cols_n = if ui.available_width() >= 760.0 {
                4usize
            } else if ui.available_width() >= 520.0 {
                3usize
            } else {
                2usize
            };

            for (row_idx, chunk) in cards.chunks(cols_n).enumerate() {
                if row_idx > 0 {
                    ui.add_space(7.5_f32);
                }
                ui.columns(cols_n, |cols| {
                    for (c_i, item) in chunk.iter().enumerate() {
                        let idx = row_idx * cols_n + c_i;
                        let col_ui = &mut cols[c_i];
                        let stroke_col = if item.is_selected {
                            if is_global { p.upload } else { p.accent }
                        } else {
                            p.border
                        };
                        let bg_col = if item.is_selected { p.elevated } else { p.panel };

                        let inner_resp = egui::Frame::none()
                            .fill(bg_col)
                            .rounding(Rounding::same(p.inner_rounding))
                            .stroke(Stroke::new(
                                if item.is_selected { 1.5_f32 } else { 1.0_f32 },
                                stroke_col,
                            ))
                            .inner_margin(Margin::symmetric(9.5_f32, 7.5_f32))
                            .show(col_ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.5_f32;
                                    let name_w = (ui.available_width() - 62.0_f32).max(48.0_f32);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(name_w, 16.0_f32),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.x = 3.5_f32;
                                            if item.is_selected {
                                                let dot = ui
                                                    .allocate_exact_size(Vec2::splat(6.5_f32), Sense::hover())
                                                    .0;
                                                ui.painter().circle_filled(
                                                    dot.center(),
                                                    3.0_f32,
                                                    if is_global { p.upload } else { p.accent },
                                                );
                                            }
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&item.name)
                                                        .size(11.4_f32)
                                                        .strong()
                                                        .color(p.text_primary),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        latency_badge_compact(ui, item.latency_ms, item.is_demo, p);
                                        signal_bars_compact(ui, item.latency_ms, item.is_demo, p);
                                    });
                                });

                                ui.add_space(4.0_f32);

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.5_f32;
                                    protocol_badge_compact(ui, item.badge, p);
                                    if let Some(tier) = item.sec_tier {
                                        security_badge_compact(ui, tier, p);
                                    }
                                    let stack_lbl = if item.is_ipv6 { "v6" } else { "v4" };
                                    let stack_col = if item.is_ipv6 { p.upload } else { p.text_muted };
                                    ui.label(
                                        RichText::new(stack_lbl)
                                            .size(9.0_f32)
                                            .monospace()
                                            .strong()
                                            .color(stack_col),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&item.subtitle)
                                                .size(9.5_f32)
                                                .monospace()
                                                .color(p.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                });
                            });

                        let card_rect = inner_resp.response.rect;
                        if item.is_selected {
                            let bar = Rect::from_min_size(
                                Pos2::new(card_rect.left() + 1.0_f32, card_rect.top() + 6.5_f32),
                                Vec2::new(2.8_f32, (card_rect.height() - 13.0_f32).max(8.0_f32)),
                            );
                            col_ui.painter().rect_filled(
                                bar,
                                Rounding::same(1.5_f32),
                                if is_global { p.upload } else { p.accent },
                            );
                        }

                        let click_r = col_ui.interact(
                            card_rect,
                            col_ui.make_persistent_id(("node_card_clk", idx)),
                            Sense::click(),
                        );
                        if click_r.hovered() {
                            col_ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            col_ui.painter().rect_stroke(
                                card_rect,
                                Rounding::same(p.inner_rounding),
                                Stroke::new(1.0_f32, p.accent.gamma_multiply(0.42_f32)),
                            );
                        }
                        if click_r.clicked() {
                            if is_global {
                                ev = ProxiesEvent::SelectGlobalNode(item.name.clone());
                            } else {
                                ev = ProxiesEvent::SelectGroupMember {
                                    group: st.active_group.clone(),
                                    member: item.name.clone(),
                                };
                            }
                        }

                        click_r.context_menu(|ui| {
                            ui.label(RichText::new(&item.name).size(11.5_f32).strong().color(p.accent));
                            if ui.button("设为全局出站节点").clicked() {
                                ev = ProxiesEvent::SelectGlobalNode(item.name.clone());
                                ui.close_menu();
                            }
                            if ui.button("复制服务器端点 (host:port)").clicked() {
                                ui.ctx().copy_text(item.subtitle.clone());
                                ev = ProxiesEvent::CopyEndpoint(item.subtitle.clone());
                                ui.close_menu();
                            }
                            if ui.button(format!("仅筛选 {} 协议节点", item.badge)).clicked() {
                                filter_proto_to_set = Some(item.badge.to_string());
                                ui.close_menu();
                            }
                        });
                    }
                });
            }
        });

    if let Some(pb) = filter_proto_to_set {
        st.search_query = pb;
    }

    ev
}
