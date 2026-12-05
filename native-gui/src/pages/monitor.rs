//! Live Observability, Diagnostics & 53-Theme Studio Views (`v0.9.4`):
//! - `render_connections_page`: Zero-clipping proportional table with search & 1-click disconnect
//! - `render_logs_page`: Human-readable `HH:MM:SS` timestamps + color-coded `INFO`/`WARN`/`ERROR` badges
//! - `render_diagnostics_page`: TUN readiness cards + v0.9.4 lossless dual-stack ring buffer watermarks
//! - `render_themes_page`: Full 53-theme studio swatches showcasing layout style (`L1`-`L10`), 4-token dots & feature summary

use crate::components::widgets::{page_header, primary_button, soft_button, SurfaceCard};
use crate::state::{fmt_total_bytes, LogLevel, UiRuntimeCache};
use crate::theme::{parse_hex_color, Palette, ThemeManager};
use eframe::egui::{self, Align, Color32, Layout, Margin, RichText, Rounding, Sense, Stroke, Vec2};
use hajimi_core::{ConnectionRecord, RuntimeEngine, TunReadinessStatus};
use std::path::Path;

pub struct MonitorState {
    pub conn_search: String,
    pub log_filter: String,
    pub log_only_errors: bool,
    pub theme_search: String,
    pub demo_conns: bool,
}

impl Default for MonitorState {
    fn default() -> Self {
        Self {
            conn_search: String::new(),
            log_filter: String::new(),
            log_only_errors: false,
            theme_search: String::new(),
            demo_conns: false,
        }
    }
}

pub enum ConnectionsEvent {
    None,
    KillOne(u64),
    KillAll,
}

pub fn render_connections_page(
    ui: &mut egui::Ui,
    p: &Palette,
    cache: &UiRuntimeCache,
    st: &mut MonitorState,
) -> ConnectionsEvent {
    let mut ev = ConnectionsEvent::None;

    let mut active_list: Vec<ConnectionRecord> = cache.active_conns.clone();
    if st.demo_conns && active_list.is_empty() {
        active_list = vec![
            ConnectionRecord {
                id: 108,
                inbound_proto: "tun-tcp".into(),
                client_addr: "198.18.0.1:52410".into(),
                process_name: Some("chrome.exe".into()),
                target: "www.youtube.com:443".into(),
                matched_rule: if cache.outbound_mode == "global" {
                    "MODE-GLOBAL".into()
                } else {
                    "DOMAIN-SUFFIX(youtube.com)".into()
                },
                outbound: cache.active_node_label.clone(),
                upload_bytes: 148_200,
                download_bytes: 6_420_900,
                started_unix_secs: 0,
                active: true,
            },
            ConnectionRecord {
                id: 107,
                inbound_proto: "tun-tcp".into(),
                client_addr: "198.18.0.1:52408".into(),
                process_name: Some("Telegram.exe".into()),
                target: "149.154.167.51:443".into(),
                matched_rule: if cache.outbound_mode == "global" {
                    "MODE-GLOBAL".into()
                } else {
                    "GEOIP,TELEGRAM".into()
                },
                outbound: cache.active_node_label.clone(),
                upload_bytes: 42_100,
                download_bytes: 812_400,
                started_unix_secs: 0,
                active: true,
            },
            ConnectionRecord {
                id: 106,
                inbound_proto: "socks5-udp".into(),
                client_addr: "127.0.0.1:60912".into(),
                process_name: Some("Discord.exe".into()),
                target: "media.discordapp.net:443".into(),
                matched_rule: if cache.outbound_mode == "global" {
                    "MODE-GLOBAL".into()
                } else {
                    "FINAL".into()
                },
                outbound: cache.active_node_label.clone(),
                upload_bytes: 95_400,
                download_bytes: 1_940_000,
                started_unix_secs: 0,
                active: true,
            },
        ];
    }

    page_header(
        ui,
        &format!(
            "实时连接监控 ({} 活跃 / {} 历史)",
            active_list.len(),
            cache.recent_conns.len()
        ),
        "精准追踪本机发起进程 (libproc / ExtendedTcpTable / procfs)、入站协议、分流命中规则与单流熔断",
        p,
        |ui| {
            ui.add_space(4.0_f32);
            if ui.add(soft_button("断开全部活跃", p.danger, p.is_light)).clicked() {
                ev = ConnectionsEvent::KillAll;
            }
            ui.add_space(6.0_f32);
            ui.add(
                egui::TextEdit::singleline(&mut st.conn_search)
                    .hint_text("搜索进程 / 域名 / 节点...")
                    .desired_width(185.0_f32),
            );
        },
    );

    ui.add_space(10.0_f32);

    let q = st.conn_search.trim().to_ascii_lowercase();
    SurfaceCard::panel(p).show(ui, |ui| {
        let total_w = (ui.available_width() - 16.0_f32).max(520.0_f32);
        let w_id = (total_w * 0.06_f32).max(44.0_f32);
        let w_in = (total_w * 0.09_f32).max(62.0_f32);
        let w_proc = (total_w * 0.14_f32).max(88.0_f32);
        let w_rule = (total_w * 0.16_f32).max(96.0_f32);
        let w_out = (total_w * 0.15_f32).max(92.0_f32);
        let w_bytes = (total_w * 0.12_f32).max(78.0_f32);
        let w_act = 66.0_f32;
        let used = w_id + w_in + w_proc + w_rule + w_out + w_bytes + w_act + 56.0_f32;
        let w_dst = (total_w - used).max(120.0_f32);

        ui.horizontal(|ui| {
            ui.add_sized([w_id, 20.0], egui::Label::new(RichText::new("会话").size(11.3).strong().color(p.text_secondary)));
            ui.add_sized([w_in, 20.0], egui::Label::new(RichText::new("入站").size(11.3).strong().color(p.text_secondary)));
            ui.add_sized([w_proc, 20.0], egui::Label::new(RichText::new("本地进程").size(11.3).strong().color(p.text_secondary)));
            ui.add_sized([w_dst, 20.0], egui::Label::new(RichText::new("目标主机").size(11.3).strong().color(p.text_secondary)));
            ui.add_sized([w_rule, 20.0], egui::Label::new(RichText::new("命中规则").size(11.3).strong().color(p.text_secondary)));
            ui.add_sized([w_out, 20.0], egui::Label::new(RichText::new("出站节点").size(11.3).strong().color(p.text_secondary)));
            ui.add_sized([w_bytes, 20.0], egui::Label::new(RichText::new("上下行").size(11.3).strong().color(p.text_secondary)));
            ui.add_sized([w_act, 20.0], egui::Label::new(RichText::new("操作").size(11.3).strong().color(p.text_secondary)));
        });
        ui.add_space(4.0_f32);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut row_idx = 0usize;
                for c in active_list.iter().chain(cache.recent_conns.iter()) {
                    let proc_str = c.process_name.as_deref().unwrap_or("system");
                    if !q.is_empty()
                        && !c.target.to_ascii_lowercase().contains(&q)
                        && !proc_str.to_ascii_lowercase().contains(&q)
                        && !c.outbound.to_ascii_lowercase().contains(&q)
                        && !c.matched_rule.to_ascii_lowercase().contains(&q)
                    {
                        continue;
                    }

                    let row_bg = if row_idx % 2 == 0 {
                        p.muted_panel.gamma_multiply(0.65_f32)
                    } else {
                        Color32::TRANSPARENT
                    };
                    row_idx += 1;

                    let out_col = if c.outbound == "REJECT" {
                        p.danger
                    } else if c.outbound == "DIRECT" {
                        p.warning
                    } else {
                        p.accent
                    };

                    egui::Frame::none()
                        .fill(row_bg)
                        .rounding(Rounding::same(6.0_f32))
                        .inner_margin(Margin::symmetric(6.0_f32, 4.5_f32))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [w_id, 20.0],
                                    egui::Label::new(RichText::new(format!("#{}", c.id)).size(11.2).monospace().color(p.text_muted)),
                                );
                                ui.add_sized(
                                    [w_in, 20.0],
                                    egui::Label::new(RichText::new(&c.inbound_proto).size(11.4).monospace().color(p.upload)).truncate(),
                                );
                                ui.add_sized(
                                    [w_proc, 20.0],
                                    egui::Label::new(RichText::new(proc_str).size(11.8).color(p.text_primary)).truncate(),
                                );
                                ui.add_sized(
                                    [w_dst, 20.0],
                                    egui::Label::new(RichText::new(&c.target).size(11.8).monospace().color(p.text_primary)).truncate(),
                                );
                                ui.add_sized(
                                    [w_rule, 20.0],
                                    egui::Label::new(RichText::new(&c.matched_rule).size(11.2).color(p.text_secondary)).truncate(),
                                );
                                ui.add_sized(
                                    [w_out, 20.0],
                                    egui::Label::new(RichText::new(&c.outbound).size(11.8).strong().color(out_col)).truncate(),
                                );
                                ui.add_sized(
                                    [w_bytes, 20.0],
                                    egui::Label::new(
                                        RichText::new(fmt_total_bytes(c.download_bytes + c.upload_bytes))
                                            .size(11.2)
                                            .monospace()
                                            .color(p.text_secondary),
                                    )
                                    .truncate(),
                                );
                                if c.active {
                                    let kill_btn = egui::Button::new(
                                        RichText::new("断开").size(11.0).strong().color(p.danger),
                                    )
                                    .fill(p.danger.gamma_multiply(0.14_f32))
                                    .stroke(Stroke::new(1.0_f32, p.danger.gamma_multiply(0.38_f32)))
                                    .rounding(Rounding::same(5.0_f32))
                                    .min_size(Vec2::new(50.0_f32, 20.0_f32));
                                    if ui.add(kill_btn).clicked() {
                                        ev = ConnectionsEvent::KillOne(c.id);
                                    }
                                } else {
                                    ui.add_sized(
                                        [50.0, 20.0],
                                        egui::Label::new(
                                            RichText::new(if c.outbound == "REJECT" { "已拦截" } else { "已结束" })
                                                .size(11.0)
                                                .color(p.text_muted),
                                        ),
                                    );
                                }
                            });
                        });
                }

                if row_idx == 0 {
                    ui.add_space(28.0_f32);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("当前暂无匹配的连接记录").size(13.0_f32).color(p.text_muted));
                    });
                    ui.add_space(28.0_f32);
                }
            });
    });

    ev
}

pub fn render_logs_page(
    ui: &mut egui::Ui,
    p: &Palette,
    cache: &mut UiRuntimeCache,
    st: &mut MonitorState,
    raw_total_count: usize,
) {
    let mut clear_clicked = false;
    page_header(
        ui,
        "内核实时结构化日志",
        "展示出站握手、SIP022 / REALITY / QVeil / WireGuard 隧道状态、DNS 防环路与虚拟网卡事件",
        p,
        |ui| {
            ui.add_space(4.0_f32);
            if ui.add(soft_button("清空当前日志", p.text_secondary, p.is_light)).clicked() {
                clear_clicked = true;
            }
            let err_btn = egui::Button::new(
                RichText::new("仅看错误")
                    .size(11.8_f32)
                    .strong()
                    .color(if st.log_only_errors { Color32::WHITE } else { p.danger }),
            )
            .fill(if st.log_only_errors { p.danger } else { p.danger.gamma_multiply(0.14_f32) })
            .rounding(Rounding::same(7.0_f32));
            if ui.add(err_btn).clicked() {
                st.log_only_errors = !st.log_only_errors;
            }
            ui.add(
                egui::TextEdit::singleline(&mut st.log_filter)
                    .hint_text("搜索日志关键字...")
                    .desired_width(185.0_f32),
            );
        },
    );
    if clear_clicked {
        cache.cleared_log_count = raw_total_count;
        cache.logs.clear();
    }

    ui.add_space(10.0_f32);

    let q = st.log_filter.trim().to_ascii_lowercase();
    SurfaceCard::panel(p).show(ui, |ui| {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                let mut shown = 0usize;
                for entry in &cache.logs {
                    if st.log_only_errors && entry.level != LogLevel::Error {
                        continue;
                    }
                    if !q.is_empty() && !entry.message.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    shown += 1;
                    let (lvl_txt, lvl_col) = match entry.level {
                        LogLevel::Error => ("ERROR", p.danger),
                        LogLevel::Warn => ("WARN ", p.warning),
                        LogLevel::Info => ("INFO ", p.accent),
                    };
                    egui::Frame::none()
                        .fill(if shown % 2 == 0 {
                            p.muted_panel.gamma_multiply(0.55_f32)
                        } else {
                            Color32::TRANSPARENT
                        })
                        .rounding(Rounding::same(5.5_f32))
                        .inner_margin(Margin::symmetric(8.0_f32, 4.0_f32))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&entry.time_hms).size(11.2_f32).monospace().color(p.text_muted));
                                egui::Frame::none()
                                    .fill(lvl_col.gamma_multiply(0.16_f32))
                                    .rounding(Rounding::same(4.0_f32))
                                    .inner_margin(Margin::symmetric(5.5_f32, 1.0_f32))
                                    .show(ui, |ui| {
                                        ui.label(RichText::new(lvl_txt).size(10.2_f32).monospace().strong().color(lvl_col));
                                    });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&entry.message)
                                            .size(11.8_f32)
                                            .monospace()
                                            .color(if entry.level == LogLevel::Error {
                                                p.danger
                                            } else {
                                                p.text_primary
                                            }),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                }

                if shown == 0 {
                    ui.add_space(32.0_f32);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("暂无匹配的内核日志记录").size(13.0_f32).color(p.text_muted));
                    });
                    ui.add_space(32.0_f32);
                }
            });
    });
}

pub fn render_diagnostics_page(
    ui: &mut egui::Ui,
    p: &Palette,
    engine: &RuntimeEngine,
    data_dir: &Path,
) -> bool {
    let mut open_wizard = false;
    let readiness: TunReadinessStatus = engine.check_tun_readiness(data_dir);
    let net_env = engine.network_environment_json();

    page_header(
        ui,
        "TUN 双栈增强网卡与网络自检中心",
        "实时核查 Wintun / utun / tun 虚拟网卡驱动、特权守护进程签名边界、物理出口防环路与流控水位",
        p,
        |ui| {
            if ui.add(primary_button("打开 TUN 一键引导向导", p)).clicked() {
                open_wizard = true;
            }
        },
    );

    ui.add_space(12.0_f32);

    ui.columns(3, |cols| {
        for (i, (title, ok, detail)) in [
            ("虚拟网卡内核驱动", readiness.driver_ready, &readiness.driver_detail),
            ("系统路由管理权限", readiness.privilege_ready, &readiness.privilege_detail),
            ("物理出口防环路保护", readiness.egress_ready, &readiness.egress_detail),
        ]
        .into_iter()
        .enumerate()
        {
            SurfaceCard::panel(p).show(&mut cols[i], |ui| {
                ui.set_min_height(96.0_f32);
                let col = if ok { p.success } else { p.warning };
                ui.horizontal(|ui| {
                    let dot = ui.allocate_exact_size(Vec2::splat(9.0_f32), Sense::hover()).0;
                    ui.painter().circle_filled(dot.center(), 4.2_f32, col);
                    ui.label(RichText::new(title).size(13.5_f32).strong().color(p.text_primary));
                });
                ui.add_space(6.0_f32);
                ui.label(
                    RichText::new(if ok { "状态：已就绪" } else { "状态：待引导配置" })
                        .size(12.0_f32)
                        .strong()
                        .color(col),
                );
                ui.add_space(3.0_f32);
                ui.label(RichText::new(detail).size(11.3_f32).color(p.text_secondary));
            });
        }
    });

    ui.add_space(12.0_f32);

    SurfaceCard::panel(p).show(ui, |ui| {
        ui.label(RichText::new("v0.9.4 内核吞吐、内存边界与安全水位").size(14.2_f32).strong().color(p.text_primary));
        ui.add_space(8.0_f32);
        let egress_ip = net_env
            .get("primary_egress_ip")
            .and_then(|v| v.as_str())
            .unwrap_or("自动锁定物理出口网卡");
        let epoch = net_env.get("network_epoch").and_then(|v| v.as_u64()).unwrap_or(1);

        for (k, v) in [
            ("物理出口 IP / 接口绑定", egress_ip.to_string()),
            ("宿主网络切换纪元 (Epoch)", format!("#{epoch} (切换 Wi-Fi / 有线时自动刷新 DNS 与连接池)")),
            ("双栈 TUN Socket 窗口与流控", "IPv4+IPv6 双栈 · 256 KiB 环形窗口 · 512 KiB Poll::Pending 零丢包背压".to_string()),
            ("加密与连接池硬上限", "TLS 会话票据 256 · DoH H2 池 16 · DNS CoW 缓存 4096 · WG 共享隧道自动轮换密钥".to_string()),
            ("三端原生进程匹配器", "macOS libproc 零子进程 + Linux 250ms procfs 快照 + Windows IPv4/IPv6 扩展表".to_string()),
        ] {
            SurfaceCard::compact(p, true).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(k).size(12.2_f32).color(p.text_secondary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(v).size(11.8_f32).monospace().strong().color(p.accent));
                    });
                });
            });
            ui.add_space(5.0_f32);
        }
    });

    open_wizard
}

pub fn render_themes_page(
    ui: &mut egui::Ui,
    p: &Palette,
    tm: &mut ThemeManager,
    st: &mut MonitorState,
) -> Option<String> {
    let mut banner = None;

    page_header(
        ui,
        &format!("主题外观工坊 ({} 款高定全令牌主题)", tm.themes.len()),
        "完整激活圆角梯度、1px 镜面顶缘高光、L1/L2/L3 自适应骨架与双模态品牌徽标（零闪烁即时生效）",
        p,
        |ui| {
            if tm.layout_override.is_some()
                && ui
                    .add(soft_button("恢复主题默认骨架", p.accent, p.is_light))
                    .clicked()
            {
                tm.reset_layout_to_theme();
                banner = Some("已恢复为跟随各款主题自带的推荐导航骨架".to_string());
            }
            ui.add(
                egui::TextEdit::singleline(&mut st.theme_search)
                    .hint_text("搜索编号 / 名称 / 分类 / L1-L10...")
                    .desired_width(210.0_f32),
            );
        },
    );

    ui.add_space(12.0_f32);

    let q = st.theme_search.trim().to_ascii_lowercase();
    let mut picked: Option<usize> = None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            let cols_n = if avail_w >= 880.0 { 3usize } else { 2usize };
            let gap = 10.0_f32;
            let card_w = ((avail_w - gap * ((cols_n - 1) as f32) - 4.0_f32) / (cols_n as f32)).max(210.0_f32);

            egui::Grid::new("hajimi_theme_studio_grid")
                .spacing(Vec2::new(gap, gap))
                .show(ui, |ui| {
                    let mut shown = 0usize;
                    for (idx, t) in tm.themes.iter().enumerate() {
                        if !q.is_empty()
                            && !t.name.to_ascii_lowercase().contains(&q)
                            && !t.english_name.to_ascii_lowercase().contains(&q)
                            && !t.code.to_ascii_lowercase().contains(&q)
                            && !t.category.to_ascii_lowercase().contains(&q)
                            && !t.layout_style.to_ascii_lowercase().contains(&q)
                        {
                            continue;
                        }
                        let is_active = idx == tm.active_idx;
                        let sw_bg = parse_hex_color(&t.panel_hex, Color32::from_rgb(19, 28, 46));
                        let sw_acc = parse_hex_color(&t.accent_hex, Color32::from_rgb(45, 212, 191));
                        let sw_up = parse_hex_color(&t.upload_accent_hex, Color32::from_rgb(96, 165, 250));
                        let sw_ind = parse_hex_color(&t.indigo_accent_hex, Color32::from_rgb(129, 140, 248));
                        let sw_txt = parse_hex_color(&t.text_primary_hex, Color32::WHITE);
                        let sw_sub = parse_hex_color(&t.text_secondary_hex, Color32::GRAY);
                        let sw_rad = t.card_corner_radius.clamp(6.0_f32, 18.0_f32);

                        let inner = egui::Frame::none()
                            .fill(sw_bg)
                            .rounding(Rounding::same(sw_rad))
                            .stroke(Stroke::new(
                                if is_active { 2.0_f32 } else { 1.0_f32 },
                                if is_active { sw_acc } else { sw_sub.gamma_multiply(0.28_f32) },
                            ))
                            .inner_margin(Margin::symmetric(13.0_f32, 11.0_f32))
                            .show(ui, |ui| {
                                ui.set_min_width(card_w - 28.0_f32);
                                ui.set_max_width(card_w - 28.0_f32);
                                ui.horizontal(|ui| {
                                    for dot_c in [sw_acc, sw_up, sw_ind] {
                                        let c_rect = ui.allocate_exact_size(Vec2::splat(10.0_f32), Sense::hover()).0;
                                        ui.painter().circle_filled(c_rect.center(), 4.6_f32, dot_c);
                                    }
                                    ui.label(RichText::new(&t.code).size(11.2_f32).monospace().strong().color(sw_acc));
                                    ui.add(
                                        egui::Label::new(RichText::new(&t.name).size(12.8_f32).strong().color(sw_txt)).truncate(),
                                    );
                                });
                                ui.add_space(4.0_f32);
                                ui.horizontal(|ui| {
                                    egui::Frame::none()
                                        .fill(sw_acc.gamma_multiply(0.15_f32))
                                        .rounding(Rounding::same(4.0_f32))
                                        .inner_margin(Margin::symmetric(5.0_f32, 1.0_f32))
                                        .show(ui, |ui| {
                                            ui.label(RichText::new(&t.layout_style).size(9.6_f32).monospace().color(sw_acc));
                                        });
                                    ui.add(
                                        egui::Label::new(RichText::new(&t.category).size(10.8_f32).color(sw_sub)).truncate(),
                                    );
                                });
                                if !t.feature_summary.is_empty() {
                                    ui.add_space(3.0_f32);
                                    ui.add(
                                        egui::Label::new(RichText::new(&t.feature_summary).size(10.3_f32).color(sw_sub)).truncate(),
                                    );
                                }
                            });

                        let r = ui.interact(
                            inner.response.rect,
                            ui.make_persistent_id(("theme_card", idx)),
                            Sense::click(),
                        );
                        if r.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if r.clicked() {
                            picked = Some(idx);
                        }
                        shown += 1;
                        if shown % cols_n == 0 {
                            ui.end_row();
                        }
                    }
                });
        });

    if let Some(idx) = picked {
        tm.select(idx);
        if let Some(t) = tm.themes.get(idx) {
            banner = Some(format!(
                "已切换界面主题：{} {}（推荐骨架：{}）",
                t.code, t.name, t.layout_style
            ));
        }
    }
    banner
}
