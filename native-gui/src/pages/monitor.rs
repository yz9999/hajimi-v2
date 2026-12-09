//! Live Observability, Kernel Log Export, Diagnostics & Theme Studio Views (`v0.9.4`).

use crate::components::widgets::{page_header, pill_switch, primary_button, soft_button, SurfaceCard};
use crate::state::{fmt_total_bytes, LogLevel, UiRuntimeCache};
use crate::theme::{parse_hex_color, Palette, ThemeManager};
use eframe::egui::{self, Align, Color32, Layout, Margin, RichText, Rounding, Sense, Stroke, Vec2};
use hajimi_core::{ConnectionRecord, RuntimeEngine, TunReadinessStatus};
use std::path::Path;

pub struct MonitorState {
    pub conn_search: String,
    pub log_filter: String,
    pub log_only_errors: bool,
    pub log_auto_scroll: bool,
    pub theme_search: String,
    pub demo_conns: bool,
}

impl Default for MonitorState {
    fn default() -> Self {
        Self {
            conn_search: String::new(),
            log_filter: String::new(),
            log_only_errors: false,
            log_auto_scroll: true,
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

pub enum LogsEvent {
    None,
    ToggleCoreLog(bool),
    ClearLogs,
    ExportLogs(String),
}

pub enum DiagnosticsEvent {
    None,
    OpenWizard,
    ToggleCoreLog(bool),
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
        ];
    }

    page_header(
        ui,
        &format!(
            "活跃连接 ({} 活跃 / {} 历史)",
            active_list.len(),
            cache.recent_conns.len()
        ),
        "",
        p,
        |ui| {
            ui.add_space(4.0_f32);
            if ui.add(soft_button("断开全部", p.danger, p.is_light)).clicked() {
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
        let avail_w = (ui.available_width() - 12.0_f32).max(410.0_f32);
        let w_id = (avail_w * 0.07_f32).max(36.0_f32);
        let w_in = (avail_w * 0.09_f32).max(48.0_f32);
        let w_proc = (avail_w * 0.13_f32).max(60.0_f32);
        let w_rule = (avail_w * 0.16_f32).max(68.0_f32);
        let w_out = (avail_w * 0.15_f32).max(66.0_f32);
        let w_bytes = (avail_w * 0.11_f32).max(58.0_f32);
        let w_act = 54.0_f32;
        let used = w_id + w_in + w_proc + w_rule + w_out + w_bytes + w_act + 54.0_f32;
        let w_dst = (avail_w - used).max(72.0_f32);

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
                        ui.label(RichText::new("暂无匹配的连接记录").size(13.0_f32).color(p.text_muted));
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
) -> LogsEvent {
    let mut ev = LogsEvent::None;
    let mut clear_clicked = false;
    let mut export_clicked = false;
    let mut copy_clicked = false;

    let total_shown_hdr = raw_total_count.max(cache.logs.len());
    let log_enabled = cache.core_log_enabled;
    let hdr_title = if log_enabled {
        format!("内核日志 ({total_shown_hdr})")
    } else {
        "内核日志 (已静默)".to_string()
    };
    page_header(
        ui,
        &hdr_title,
        "",
        p,
        |ui| {
            ui.add_space(4.0_f32);
            let mut sw_val = log_enabled;
            if pill_switch(ui, "sw_kernel_log_master", &mut sw_val, p) {
                ev = LogsEvent::ToggleCoreLog(sw_val);
            }
            ui.label(
                RichText::new(if log_enabled { "日志开启" } else { "彻底静默" })
                    .size(11.6_f32)
                    .strong()
                    .color(if log_enabled { p.accent } else { p.text_muted }),
            );
            if log_enabled {
                ui.add_space(4.0_f32);
                if ui.add(primary_button("导出", p)).clicked() {
                    export_clicked = true;
                }
                if ui.add(soft_button("复制", p.accent, p.is_light)).clicked() {
                    copy_clicked = true;
                }
                if ui.add(soft_button("清空", p.text_secondary, p.is_light)).clicked() {
                    clear_clicked = true;
                }
                let auto_btn = egui::Button::new(
                    RichText::new(if st.log_auto_scroll { "跟随底部" } else { "锁定滚动" })
                        .size(11.4_f32)
                        .strong()
                        .color(if st.log_auto_scroll { p.accent } else { p.text_secondary }),
                )
                .fill(if st.log_auto_scroll {
                    p.accent.gamma_multiply(0.15_f32)
                } else {
                    p.muted_panel
                })
                .rounding(Rounding::same(7.0_f32));
                if ui.add(auto_btn).clicked() {
                    st.log_auto_scroll = !st.log_auto_scroll;
                }
                let err_btn = egui::Button::new(
                    RichText::new("仅错误")
                        .size(11.4_f32)
                        .strong()
                        .color(if st.log_only_errors { Color32::WHITE } else { p.danger }),
                )
                .fill(if st.log_only_errors { p.danger } else { p.danger.gamma_multiply(0.14_f32) })
                .rounding(Rounding::same(7.0_f32));
                if ui.add(err_btn).clicked() {
                    st.log_only_errors = !st.log_only_errors;
                }
                let filter_w = (ui.available_width() - 128.0_f32).clamp(76.0_f32, 155.0_f32);
                ui.add(
                    egui::TextEdit::singleline(&mut st.log_filter)
                        .hint_text("筛选节点 / 模块...")
                        .desired_width(filter_w),
                );
            }
        },
    );

    if clear_clicked {
        st.log_only_errors = false;
        st.log_auto_scroll = true;
        st.log_filter.clear();
        ev = LogsEvent::ClearLogs;
    }

    let q = st.log_filter.trim().to_lowercase();
    let matches_query = |entry: &crate::state::ParsedLogEntry| -> bool {
        if st.log_only_errors && entry.level != LogLevel::Error {
            return false;
        }
        if q.is_empty() {
            return true;
        }
        entry.message.to_lowercase().contains(&q)
            || entry.category.to_lowercase().contains(&q)
            || entry.time_hms.to_lowercase().contains(&q)
    };

    if export_clicked || copy_clicked {
        let mut buf = String::with_capacity(cache.logs.len() * 96 + 128);
        buf.push_str(concat!(
            "# Hajimi Desktop v",
            env!("CARGO_PKG_VERSION"),
            " Kernel Logs Export\n"
        ));
        for entry in &cache.logs {
            if !matches_query(entry) {
                continue;
            }
            let lvl = match entry.level {
                LogLevel::Error => "ERROR",
                LogLevel::Warn => "WARN",
                LogLevel::Info => "INFO",
            };
            buf.push_str(&format!(
                "[{}] [{}] [{}] {}\n",
                entry.time_hms, lvl, entry.category, entry.message
            ));
        }
        if copy_clicked {
            ui.ctx().copy_text(buf);
        } else {
            ev = LogsEvent::ExportLogs(buf);
        }
    }

    ui.add_space(10.0_f32);

    SurfaceCard::panel(p).show(ui, |ui| {
        if !log_enabled {
            let avail_h = ui.available_height().max(180.0_f32);
            ui.add_space((avail_h * 0.24_f32).clamp(24.0_f32, 88.0_f32));
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("内核日志已关闭（彻底静默 · 零性能开销）")
                        .size(15.0_f32)
                        .strong()
                        .color(p.text_primary),
                );
                ui.add_space(8.0_f32);
                ui.label(
                    RichText::new(
                        "日常使用默认关闭内核日志，不执行字符串格式化、时间戳调用、锁同步与后台重绘唤醒。",
                    )
                    .size(12.2_f32)
                    .color(p.text_secondary),
                );
                ui.add_space(4.0_f32);
                ui.label(
                    RichText::new("需要排查节点握手、DNS 解析或分流规则时可一键实时开启，无需重启代理连接。")
                        .size(11.8_f32)
                        .color(p.text_muted),
                );
                ui.add_space(16.0_f32);
                if ui.add(primary_button("开启内核日志", p)).clicked() {
                    ev = LogsEvent::ToggleCoreLog(true);
                }
            });
            ui.add_space((avail_h * 0.20_f32).clamp(20.0_f32, 72.0_f32));
            return;
        }

        // Epoch-keyed ScrollArea guarantees scroll offset resets cleanly to 0 on every `清空` click!
        egui::ScrollArea::vertical()
            .id_salt(("hajimi_kernel_logs_scroll", cache.log_clear_epoch))
            .auto_shrink([false, false])
            .stick_to_bottom(st.log_auto_scroll)
            .show(ui, |ui| {
                let mut shown = 0usize;
                for entry in &cache.logs {
                    if !matches_query(entry) {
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
                                ui.label(RichText::new(&entry.time_hms).size(11.0_f32).monospace().color(p.text_muted));
                                egui::Frame::none()
                                    .fill(lvl_col.gamma_multiply(0.16_f32))
                                    .rounding(Rounding::same(4.0_f32))
                                    .inner_margin(Margin::symmetric(5.0_f32, 1.0_f32))
                                    .show(ui, |ui| {
                                        ui.label(RichText::new(lvl_txt).size(10.0_f32).monospace().strong().color(lvl_col));
                                    });
                                egui::Frame::none()
                                    .fill(p.upload.gamma_multiply(0.13_f32))
                                    .rounding(Rounding::same(4.0_f32))
                                    .inner_margin(Margin::symmetric(4.5_f32, 1.0_f32))
                                    .show(ui, |ui| {
                                        ui.label(RichText::new(&entry.category).size(9.8_f32).monospace().color(p.upload));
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
                        let empty_hint = if cache.logs.is_empty() {
                            "日志缓冲区已就绪，新的代理连接、测速与路由事件将实时显示"
                        } else {
                            "暂无匹配当前筛选条件的内核日志记录"
                        };
                        ui.label(RichText::new(empty_hint).size(13.0_f32).color(p.text_muted));
                    });
                    ui.add_space(32.0_f32);
                }
            });
    });

    ev
}

pub fn render_diagnostics_page(
    ui: &mut egui::Ui,
    p: &Palette,
    engine: &RuntimeEngine,
    data_dir: &Path,
) -> DiagnosticsEvent {
    let mut ev = DiagnosticsEvent::None;
    let readiness: TunReadinessStatus = engine.check_tun_readiness(data_dir);
    let net_env = engine.network_environment_json();

    page_header(ui, "TUN 与网络诊断", "", p, |ui| {
        if ui.add(primary_button("打开 TUN 引导向导", p)).clicked() {
            ev = DiagnosticsEvent::OpenWizard;
        }
    });

    ui.add_space(12.0_f32);

    let diag_items = [
        ("虚拟网卡驱动", readiness.driver_ready, &readiness.driver_detail),
        ("系统路由权限", readiness.privilege_ready, &readiness.privilege_detail),
        ("物理出口防环路", readiness.egress_ready, &readiness.egress_detail),
    ];
    if ui.available_width() < 560.0_f32 {
        for (idx, (title, ok, detail)) in diag_items.into_iter().enumerate() {
            if idx > 0 {
                ui.add_space(8.0_f32);
            }
            SurfaceCard::panel(p).show(ui, |ui| {
                let col = if ok { p.success } else { p.warning };
                ui.horizontal(|ui| {
                    let dot = ui.allocate_exact_size(Vec2::splat(9.0_f32), Sense::hover()).0;
                    ui.painter().circle_filled(dot.center(), 4.2_f32, col);
                    ui.label(RichText::new(title).size(13.5_f32).strong().color(p.text_primary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        egui::Frame::none()
                            .fill(col.gamma_multiply(0.14_f32))
                            .rounding(Rounding::same(5.0_f32))
                            .inner_margin(Margin::symmetric(6.5_f32, 1.5_f32))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(if ok { "已就绪" } else { "待配置" })
                                        .size(10.8_f32)
                                        .strong()
                                        .color(col),
                                );
                            });
                    });
                });
                ui.add_space(5.0_f32);
                ui.add(
                    egui::Label::new(RichText::new(detail).size(11.6_f32).color(p.text_secondary))
                        .truncate(),
                );
            });
        }
    } else {
        ui.columns(3, |cols| {
            for (i, (title, ok, detail)) in diag_items.into_iter().enumerate() {
                SurfaceCard::panel(p).show(&mut cols[i], |ui| {
                    ui.set_min_height(64.0_f32);
                    let col = if ok { p.success } else { p.warning };
                    ui.horizontal(|ui| {
                        let dot = ui.allocate_exact_size(Vec2::splat(9.0_f32), Sense::hover()).0;
                        ui.painter().circle_filled(dot.center(), 4.2_f32, col);
                        ui.label(RichText::new(title).size(13.5_f32).strong().color(p.text_primary));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            egui::Frame::none()
                                .fill(col.gamma_multiply(0.14_f32))
                                .rounding(Rounding::same(5.0_f32))
                                .inner_margin(Margin::symmetric(6.5_f32, 1.5_f32))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(if ok { "已就绪" } else { "待配置" })
                                            .size(10.8_f32)
                                            .strong()
                                            .color(col),
                                    );
                                });
                        });
                    });
                    ui.add_space(8.0_f32);
                    ui.add(
                        egui::Label::new(RichText::new(detail).size(11.8_f32).color(p.text_secondary))
                            .truncate(),
                    );
                });
            }
        });
    }

    ui.add_space(12.0_f32);

    SurfaceCard::panel(p).show(ui, |ui| {
        ui.label(RichText::new("内核运行环境").size(14.2_f32).strong().color(p.text_primary));
        ui.add_space(8.0_f32);
        let egress_ip = net_env
            .get("primary_egress_ip")
            .and_then(|v| v.as_str())
            .unwrap_or("自动绑定默认物理网卡");
        let epoch = net_env.get("network_epoch").and_then(|v| v.as_u64()).unwrap_or(1);

        for (k, v) in [
            ("物理出口地址", egress_ip.to_string()),
            ("网络切换纪元 (Epoch)", format!("#{epoch}")),
            ("双栈 TUN 缓冲", "IPv4 / IPv6 双栈 · 256 KiB 环形窗口".to_string()),
        ] {
            SurfaceCard::compact(p, true).show(ui, |ui| {
                if ui.available_width() < 520.0_f32 {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("{k}:")).size(12.0_f32).color(p.text_secondary));
                        ui.label(RichText::new(v).size(11.6_f32).monospace().strong().color(p.accent));
                    });
                } else {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(k).size(12.2_f32).color(p.text_secondary));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(v).size(11.8_f32).monospace().strong().color(p.accent))
                                    .truncate(),
                            );
                        });
                    });
                }
            });
            ui.add_space(5.0_f32);
        }

        let mut log_en = engine.is_core_log_enabled();
        SurfaceCard::compact(p, true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("内核日志开关").size(12.2_f32).color(p.text_secondary));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if pill_switch(ui, "sw_diag_kernel_log", &mut log_en, p) {
                        ev = DiagnosticsEvent::ToggleCoreLog(log_en);
                    }
                    ui.add_space(8.0_f32);
                    ui.add(
                        egui::Label::new(
                            RichText::new(if log_en {
                                "实时记录中"
                            } else {
                                "已关闭 · 彻底静默零开销"
                            })
                            .size(11.6_f32)
                            .monospace()
                            .strong()
                            .color(if log_en { p.accent } else { p.text_muted }),
                        )
                        .truncate(),
                    );
                });
            });
        });
    });

    ev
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
        &format!("主题外观 ({} 款)", tm.themes.len()),
        "",
        p,
        |ui| {
            if tm.layout_override.is_some()
                && ui
                    .add(soft_button("恢复默认布局", p.accent, p.is_light))
                    .clicked()
            {
                tm.reset_layout_to_theme();
                banner = Some("已恢复为跟随主题默认导航布局".to_string());
            }
            ui.add(
                egui::TextEdit::singleline(&mut st.theme_search)
                    .hint_text("搜索主题编号 / 名称...")
                    .desired_width(200.0_f32),
            );
        },
    );

    ui.add_space(12.0_f32);

    let q = st.theme_search.trim().to_lowercase();
    let filtered: Vec<usize> = tm
        .themes
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            q.is_empty()
                || t.name.to_lowercase().contains(&q)
                || t.english_name.to_lowercase().contains(&q)
                || t.code.to_lowercase().contains(&q)
                || t.category.to_lowercase().contains(&q)
                || t.layout_style.to_lowercase().contains(&q)
        })
        .map(|(idx, _)| idx)
        .collect();

    let mut picked: Option<usize> = None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Reserve scrollbar gutter so right-hand cards never clip or overflow across L1/L2/L3 layouts
            let total_w = (ui.available_width() - 12.0_f32).max(260.0_f32);
            ui.set_max_width(total_w);
            let cols_n = if total_w >= 920.0_f32 {
                3usize
            } else if total_w >= 540.0_f32 {
                2usize
            } else {
                1usize
            };

            for (row_idx, chunk) in filtered.chunks(cols_n).enumerate() {
                if row_idx > 0 {
                    ui.add_space(9.0_f32);
                }
                ui.columns(cols_n, |cols| {
                    for (c_i, &idx) in chunk.iter().enumerate() {
                        let col_ui = &mut cols[c_i];
                        let t = &tm.themes[idx];
                        let is_active = idx == tm.active_idx;
                        let sw_bg = parse_hex_color(&t.panel_hex, Color32::from_rgb(19, 28, 46));
                        let sw_acc = parse_hex_color(&t.accent_hex, Color32::from_rgb(45, 212, 191));
                        let sw_up = parse_hex_color(&t.upload_accent_hex, Color32::from_rgb(96, 165, 250));
                        let sw_ind = parse_hex_color(&t.indigo_accent_hex, Color32::from_rgb(129, 140, 248));
                        let sw_txt = parse_hex_color(&t.text_primary_hex, Color32::WHITE);
                        let sw_sub = parse_hex_color(&t.text_secondary_hex, Color32::GRAY);
                        let sw_rad = t.card_corner_radius.clamp(6.0_f32, 16.0_f32);

                        let col_w = col_ui.available_width().max(160.0_f32);
                        col_ui.set_max_width(col_w);
                        let inner_w = (col_w - 26.0_f32).max(120.0_f32);

                        let inner = egui::Frame::none()
                            .fill(sw_bg)
                            .rounding(Rounding::same(sw_rad))
                            .stroke(Stroke::new(
                                if is_active { 2.0_f32 } else { 1.0_f32 },
                                if is_active { sw_acc } else { sw_sub.gamma_multiply(0.30_f32) },
                            ))
                            .inner_margin(Margin::symmetric(12.0_f32, 10.0_f32))
                            .show(col_ui, |ui| {
                                ui.set_width(inner_w);
                                ui.set_max_width(inner_w);
                                ui.horizontal(|ui| {
                                    ui.set_max_width(inner_w);
                                    ui.spacing_mut().item_spacing.x = 5.0_f32;
                                    for dot_c in [sw_acc, sw_up, sw_ind] {
                                        let c_rect = ui.allocate_exact_size(Vec2::splat(9.5_f32), Sense::hover()).0;
                                        ui.painter().circle_filled(c_rect.center(), 4.3_f32, dot_c);
                                    }
                                    ui.label(RichText::new(&t.code).size(11.0_f32).monospace().strong().color(sw_acc));
                                    let title_txt = if t.english_name.is_empty() || t.name.contains(&t.english_name) {
                                        t.name.clone()
                                    } else {
                                        format!("{} · {}", t.name, t.english_name)
                                    };
                                    ui.add(
                                        egui::Label::new(RichText::new(title_txt).size(12.3_f32).strong().color(sw_txt))
                                            .truncate(),
                                    );
                                });
                                ui.add_space(5.0_f32);
                                ui.horizontal(|ui| {
                                    ui.set_max_width(inner_w);
                                    ui.spacing_mut().item_spacing.x = 6.0_f32;
                                    egui::Frame::none()
                                        .fill(sw_acc.gamma_multiply(0.15_f32))
                                        .rounding(Rounding::same(4.0_f32))
                                        .inner_margin(Margin::symmetric(5.0_f32, 1.5_f32))
                                        .show(ui, |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&t.layout_style).size(9.5_f32).monospace().color(sw_acc),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    ui.add(
                                        egui::Label::new(RichText::new(&t.category).size(10.6_f32).color(sw_sub))
                                            .truncate(),
                                    );
                                });
                            });

                        let r = col_ui.interact(
                            inner.response.rect,
                            col_ui.make_persistent_id(("theme_card", idx)),
                            Sense::click(),
                        );
                        if r.hovered() {
                            col_ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            col_ui.painter().rect_stroke(
                                inner.response.rect,
                                Rounding::same(sw_rad),
                                Stroke::new(1.2_f32, sw_acc.gamma_multiply(0.55_f32)),
                            );
                        }
                        if r.clicked() {
                            picked = Some(idx);
                        }
                    }
                });
            }
        });

    if let Some(idx) = picked {
        tm.select(idx);
        if let Some(t) = tm.themes.get(idx) {
            banner = Some(format!("已切换主题：{} {}", t.code, t.name));
        }
    }
    banner
}
