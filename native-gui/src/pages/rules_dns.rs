//! Routing Rules Studio & Encrypted DNS Engine Settings (`v0.9.4`).

use crate::components::widgets::{page_header, pill_switch, primary_button, soft_button, SurfaceCard};
use crate::state::{RuleViewRow, UiRuntimeCache};
use crate::theme::Palette;
use eframe::egui::{self, Align, Layout, Margin, RichText, Rounding, Stroke, Vec2};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub struct RulesDnsState {
    pub rule_search: String,
    pub cached_rules: Vec<RuleViewRow>,
    pub new_rule_kind: String,
    pub new_rule_pattern: String,
    pub new_rule_policy: String,
    pub ruleset_updating: Arc<AtomicBool>,
    pub geoip_updating: Arc<AtomicBool>,
    pub rules_feedback: Arc<Mutex<Option<(bool, String)>>>,

    pub dns_fake_ip_enabled: bool,
    pub dns_ipv6_enabled: bool,
    pub dns_encrypted_text: String,
    pub dns_direct_text: String,
    pub dns_test_domain: String,
    pub dns_testing: Arc<AtomicBool>,
    pub dns_test_result: Arc<Mutex<Option<(bool, String)>>>,
}

impl Default for RulesDnsState {
    fn default() -> Self {
        Self {
            rule_search: String::new(),
            cached_rules: Vec::new(),
            new_rule_kind: "DOMAIN-SUFFIX".to_string(),
            new_rule_pattern: "openai.com".to_string(),
            new_rule_policy: "Proxy".to_string(),
            ruleset_updating: Arc::new(AtomicBool::new(false)),
            geoip_updating: Arc::new(AtomicBool::new(false)),
            rules_feedback: Arc::new(Mutex::new(None)),
            dns_fake_ip_enabled: true,
            dns_ipv6_enabled: false,
            dns_encrypted_text: "https://dns.alidns.com/dns-query\nhttps://doh.pub/dns-query\nhttps://cloudflare-dns.com/dns-query".to_string(),
            dns_direct_text: "223.5.5.5\n119.29.29.29\n1.1.1.1".to_string(),
            dns_test_domain: "www.cloudflare.com".to_string(),
            dns_testing: Arc::new(AtomicBool::new(false)),
            dns_test_result: Arc::new(Mutex::new(None)),
        }
    }
}

pub enum RulesEvent {
    None,
    AddRule,
    DeleteRule(usize),
    RefreshRuleSets,
    RefreshGeoIp,
}

pub enum DnsEvent {
    None,
    ApplyDnsSettings,
    FlushDnsCache,
    RunDnsTest,
    ApplyPreset(&'static str),
}

pub fn render_rules_page(
    ui: &mut egui::Ui,
    p: &Palette,
    cache: &UiRuntimeCache,
    st: &mut RulesDnsState,
) -> RulesEvent {
    let mut ev = RulesEvent::None;
    let rs_busy = st.ruleset_updating.load(Ordering::Relaxed);
    let geo_busy = st.geoip_updating.load(Ordering::Relaxed);
    let any_busy = rs_busy || geo_busy;

    page_header(
        ui,
        "智能分流规则引擎",
        &format!("共 {} 条规则 · 按序优先匹配", st.cached_rules.len()),
        p,
        |ui| {
            let rs_lbl = if rs_busy { "更新中..." } else { "规则更新" };
            if ui
                .add_enabled(!any_busy, soft_button(rs_lbl, p.accent, p.is_light))
                .on_hover_text("同步配置文件引用的远程 RULE-SET 规则集并热重载")
                .clicked()
            {
                ev = RulesEvent::RefreshRuleSets;
            }
            ui.add_space(6.0_f32);
            let geo_lbl = if geo_busy { "更新中..." } else { "GeoIP更新" };
            if ui
                .add_enabled(!any_busy, soft_button(geo_lbl, p.upload, p.is_light))
                .on_hover_text("在线下载最新 Country.mmdb 本地 IP 库（支持直连/代理自动回退）并即时热生效")
                .clicked()
            {
                ev = RulesEvent::RefreshGeoIp;
            }
        },
    );

    // Clear visual feedback strip for `规则更新` and `GeoIP更新`
    if any_busy {
        ui.add_space(8.0_f32);
        let active_col = if geo_busy { p.upload } else { p.accent };
        let status_txt = if geo_busy {
            "正在下载最新 Country.mmdb 本地 IP 库（支持直连与代理自动回退）..."
        } else {
            "正在并发同步远程 RULE-SET 规则源并重编译分流树..."
        };
        egui::Frame::none()
            .fill(active_col.gamma_multiply(0.12_f32))
            .rounding(Rounding::same(p.inner_rounding))
            .stroke(Stroke::new(1.0_f32, active_col.gamma_multiply(0.45_f32)))
            .inner_margin(Margin::symmetric(12.0_f32, 7.5_f32))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(status_txt).size(12.0_f32).strong().color(active_col));
                });
            });
    } else {
        let fb_opt = st.rules_feedback.lock().ok().and_then(|g| g.clone());
        if let Some((ok, msg)) = fb_opt {
            ui.add_space(8.0_f32);
            let col = if ok { p.success } else { p.danger };
            let mut dismiss = false;
            egui::Frame::none()
                .fill(col.gamma_multiply(0.12_f32))
                .rounding(Rounding::same(p.inner_rounding))
                .stroke(Stroke::new(1.0_f32, col.gamma_multiply(0.45_f32)))
                .inner_margin(Margin::symmetric(12.0_f32, 7.0_f32))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("✕").clicked() {
                                dismiss = true;
                            }
                            let rw = (ui.available_width() - 6.0_f32).max(100.0_f32);
                            ui.allocate_ui_with_layout(
                                Vec2::new(rw, 19.0_f32),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_max_width(rw);
                                    ui.add(
                                        egui::Label::new(RichText::new(&msg).size(12.0_f32).strong().color(col))
                                            .truncate(),
                                    );
                                },
                            );
                        });
                    });
                });
            if dismiss {
                if let Ok(mut g) = st.rules_feedback.lock() {
                    *g = None;
                }
            }
        }
    }

    if cache.outbound_mode != "rule" {
        ui.add_space(8.0_f32);
        let warn_col = if cache.outbound_mode == "global" { p.upload } else { p.warning };
        egui::Frame::none()
            .fill(warn_col.gamma_multiply(0.12_f32))
            .rounding(Rounding::same(p.inner_rounding))
            .stroke(Stroke::new(1.0_f32, warn_col.gamma_multiply(0.45_f32)))
            .inner_margin(Margin::symmetric(12.0_f32, 8.0_f32))
            .show(ui, |ui| {
                let note = if cache.outbound_mode == "global" {
                    format!(
                        "提示：当前处于【全局代理】模式，公网流量统一走 [{}]。",
                        cache.global_outbound
                    )
                } else {
                    "提示：当前处于【全局直连】模式，所有连接均经物理网卡直连透传。".to_string()
                };
                ui.label(RichText::new(note).size(12.0_f32).color(p.text_primary));
            });
    }

    ui.add_space(10.0_f32);

    // Quick Add-Rule Composer + Search Bar
    SurfaceCard::compact(p, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0_f32, 6.0_f32);
            egui::ComboBox::from_id_salt("rule_kind_combo")
                .selected_text(&st.new_rule_kind)
                .width(132.0_f32)
                .truncate()
                .show_ui(ui, |ui| {
                    for k in [
                        "DOMAIN-SUFFIX",
                        "DOMAIN",
                        "DOMAIN-KEYWORD",
                        "GEOSITE",
                        "IP-CIDR",
                        "GEOIP",
                        "PROCESS-NAME",
                        "DST-PORT",
                    ] {
                        ui.selectable_value(&mut st.new_rule_kind, k.to_string(), k);
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut st.new_rule_pattern)
                    .hint_text("匹配内容 (如 google.com)")
                    .desired_width(165.0_f32),
            );
            egui::ComboBox::from_id_salt("rule_policy_combo")
                .selected_text(&st.new_rule_policy)
                .width(114.0_f32)
                .truncate()
                .show_ui(ui, |ui| {
                    for pol in ["Proxy", "DIRECT", "REJECT"] {
                        ui.selectable_value(&mut st.new_rule_policy, pol.to_string(), pol);
                    }
                    for g in &cache.groups {
                        if g.name != "Proxy" {
                            ui.selectable_value(&mut st.new_rule_policy, g.name.clone(), &g.name);
                        }
                    }
                });
            if ui.add(primary_button("+ 插入并热生效", p)).clicked() {
                ev = RulesEvent::AddRule;
            }

            let search_w = (ui.available_width() - 4.0_f32).clamp(130.0_f32, 200.0_f32);
            ui.add(
                egui::TextEdit::singleline(&mut st.rule_search)
                    .hint_text("过滤规则关键字...")
                    .desired_width(search_w),
            );
        });
    });

    ui.add_space(10.0_f32);

    // Rules Table
    let q = st.rule_search.trim().to_ascii_lowercase();
    SurfaceCard::panel(p).show(ui, |ui| {
        let total_w = (ui.available_width() - 8.0_f32).max(400.0_f32);
        let w_idx = 46.0_f32;
        let w_kind = (total_w * 0.24_f32).clamp(104.0_f32, 148.0_f32);
        let w_pol = (total_w * 0.20_f32).clamp(84.0_f32, 132.0_f32);
        let w_act = 56.0_f32;
        let w_pat = (total_w - w_idx - w_kind - w_pol - w_act - 38.0_f32).max(96.0_f32);

        ui.horizontal(|ui| {
            ui.add_sized([w_idx, 20.0], egui::Label::new(RichText::new("序号").size(11.5).strong().color(p.text_secondary)));
            ui.add_sized([w_kind, 20.0], egui::Label::new(RichText::new("规则类型").size(11.5).strong().color(p.text_secondary)));
            ui.add_sized([w_pat, 20.0], egui::Label::new(RichText::new("匹配表达式").size(11.5).strong().color(p.text_secondary)));
            ui.add_sized([w_pol, 20.0], egui::Label::new(RichText::new("出站策略").size(11.5).strong().color(p.text_secondary)));
            ui.add_sized([w_act, 20.0], egui::Label::new(RichText::new("操作").size(11.5).strong().color(p.text_secondary)));
        });
        ui.add_space(4.0_f32);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, r) in st.cached_rules.iter().enumerate() {
                    if !q.is_empty()
                        && !r.kind.to_ascii_lowercase().contains(&q)
                        && !r.pattern.to_ascii_lowercase().contains(&q)
                        && !r.policy.to_ascii_lowercase().contains(&q)
                    {
                        continue;
                    }
                    let row_bg = if i % 2 == 0 {
                        p.muted_panel.gamma_multiply(0.65_f32)
                    } else {
                        egui::Color32::TRANSPARENT
                    };
                    let pol_col = if r.policy.eq_ignore_ascii_case("DIRECT") {
                        p.success
                    } else if r.policy.eq_ignore_ascii_case("REJECT") {
                        p.danger
                    } else {
                        p.accent
                    };
                    let is_final = r.kind.eq_ignore_ascii_case("FINAL") || r.kind.eq_ignore_ascii_case("MATCH");
                    egui::Frame::none()
                        .fill(row_bg)
                        .rounding(Rounding::same(6.0_f32))
                        .inner_margin(Margin::symmetric(6.0_f32, 4.5_f32))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [w_idx - 6.0, 20.0],
                                    egui::Label::new(RichText::new(format!("#{}", i + 1)).size(11.4).monospace().color(p.text_muted)),
                                );
                                ui.add_sized(
                                    [w_kind, 20.0],
                                    egui::Label::new(RichText::new(&r.kind).size(11.6).monospace().strong().color(p.upload)),
                                );
                                ui.add_sized(
                                    [w_pat, 20.0],
                                    egui::Label::new(RichText::new(&r.pattern).size(12.0).monospace().color(p.text_primary)).truncate(),
                                );
                                ui.add_sized(
                                    [w_pol, 20.0],
                                    egui::Label::new(RichText::new(&r.policy).size(11.8).strong().color(pol_col)).truncate(),
                                );
                                if !is_final {
                                    let del_btn = egui::Button::new(
                                        RichText::new("移除").size(10.8_f32).strong().color(p.danger),
                                    )
                                    .fill(p.danger.gamma_multiply(0.12_f32))
                                    .stroke(Stroke::new(1.0_f32, p.danger.gamma_multiply(0.35_f32)))
                                    .rounding(Rounding::same(5.0_f32))
                                    .min_size(Vec2::new(48.0_f32, 19.0_f32));
                                    if ui.add(del_btn).clicked() {
                                        ev = RulesEvent::DeleteRule(i);
                                    }
                                } else {
                                    ui.add_sized(
                                        [48.0, 19.0],
                                        egui::Label::new(RichText::new("保底").size(10.6).color(p.text_muted)),
                                    );
                                }
                            });
                        });
                }
            });
    });

    ev
}

pub fn render_dns_page(
    ui: &mut egui::Ui,
    p: &Palette,
    st: &mut RulesDnsState,
) -> DnsEvent {
    let mut ev = DnsEvent::None;
    let is_testing = st.dns_testing.load(Ordering::Relaxed);

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            page_header(
                ui,
                "加密 DNS 与防环路解析引擎",
                "DoH / DoQ / DoT 加密解析 · Fake-IP 防污染",
                p,
                |ui| {
                    if ui.add(soft_button("清空 DNS 缓存", p.upload, p.is_light)).clicked() {
                        ev = DnsEvent::FlushDnsCache;
                    }
                    if ui.add(primary_button("保存并应用 DNS 设置", p)).clicked() {
                        ev = DnsEvent::ApplyDnsSettings;
                    }
                },
            );

            ui.add_space(12.0_f32);

            let narrow_dns = ui.available_width() < 580.0_f32;
            SurfaceCard::panel(p).show(ui, |ui| {
                if narrow_dns {
                    ui.horizontal(|ui| {
                        let mut f = st.dns_fake_ip_enabled;
                        if pill_switch(ui, "dns_sw_fakeip", &mut f, p) {
                            st.dns_fake_ip_enabled = f;
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Fake-IP 增强模式 (198.18.0.0/15)").size(13.2_f32).strong().color(p.text_primary));
                            ui.label(RichText::new("仅对 QTYPE=A 秒回合成 IP，具备池满自动环绕淘汰与防污染保护").size(11.3_f32).color(p.text_secondary));
                        });
                    });
                    ui.add_space(8.0_f32);
                    ui.horizontal(|ui| {
                        let mut v6 = st.dns_ipv6_enabled;
                        if pill_switch(ui, "dns_sw_ipv6", &mut v6, p) {
                            st.dns_ipv6_enabled = v6;
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new("双栈 AAAA 解析 (Happy Eyeballs v2)").size(13.2_f32).strong().color(p.text_primary));
                            ui.label(RichText::new("开启后同时查询 A 与 AAAA 记录，自动错峰竞速连接").size(11.3_f32).color(p.text_secondary));
                        });
                    });
                } else {
                    ui.columns(2, |cols| {
                        cols[0].horizontal(|ui| {
                            let mut f = st.dns_fake_ip_enabled;
                            if pill_switch(ui, "dns_sw_fakeip", &mut f, p) {
                                st.dns_fake_ip_enabled = f;
                            }
                            ui.vertical(|ui| {
                                ui.label(RichText::new("Fake-IP 增强模式 (198.18.0.0/15)").size(13.2_f32).strong().color(p.text_primary));
                                ui.label(RichText::new("仅对 QTYPE=A 秒回合成 IP，具备池满自动环绕淘汰与防污染保护").size(11.3_f32).color(p.text_secondary));
                            });
                        });

                        cols[1].horizontal(|ui| {
                            let mut v6 = st.dns_ipv6_enabled;
                            if pill_switch(ui, "dns_sw_ipv6", &mut v6, p) {
                                st.dns_ipv6_enabled = v6;
                            }
                            ui.vertical(|ui| {
                                ui.label(RichText::new("双栈 AAAA 解析 (Happy Eyeballs v2)").size(13.2_f32).strong().color(p.text_primary));
                                ui.label(RichText::new("开启后同时查询 A 与 AAAA 记录，自动错峰竞速连接").size(11.3_f32).color(p.text_secondary));
                            });
                        });
                    });
                }

                ui.add_space(10.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0_f32, 6.0_f32);
                    ui.label(RichText::new("一键推荐预设:").size(12.0_f32).color(p.text_secondary));
                    if ui.add(soft_button("国内外高速混合 (推荐)", p.accent, p.is_light)).clicked() {
                        ev = DnsEvent::ApplyPreset("hybrid");
                    }
                    if ui.add(soft_button("纯海外隐私抗污染 (Cloudflare + Google)", p.upload, p.is_light)).clicked() {
                        ev = DnsEvent::ApplyPreset("global");
                    }
                    if ui.add(soft_button("国内极速直连 (阿里 + 腾讯 DNSPod)", p.success, p.is_light)).clicked() {
                        ev = DnsEvent::ApplyPreset("cn");
                    }
                });
            });

            ui.add_space(12.0_f32);

            if narrow_dns {
                SurfaceCard::panel(p).show(ui, |ui| {
                    ui.label(RichText::new("加密 DNS 上游服务器 (每行一个)").size(13.8_f32).strong().color(p.text_primary));
                    ui.label(RichText::new("支持 https:// (DoH H2 复用)、quic:// (DoQ)、tls:// (DoT)").size(11.3_f32).color(p.text_secondary));
                    ui.add_space(6.0_f32);
                    ui.add(
                        egui::TextEdit::multiline(&mut st.dns_encrypted_text)
                            .desired_rows(5)
                            .desired_width(ui.available_width())
                            .font(egui::TextStyle::Monospace),
                    );
                });
                ui.add_space(10.0_f32);
                SurfaceCard::panel(p).show(ui, |ui| {
                    ui.label(RichText::new("基础 Bootstrap UDP/TCP DNS (每行一个)").size(13.8_f32).strong().color(p.text_primary));
                    ui.label(RichText::new("绑定物理网卡出口，专用于解析代理节点自身域名与防环路保底").size(11.3_f32).color(p.text_secondary));
                    ui.add_space(6.0_f32);
                    ui.add(
                        egui::TextEdit::multiline(&mut st.dns_direct_text)
                            .desired_rows(5)
                            .desired_width(ui.available_width())
                            .font(egui::TextStyle::Monospace),
                    );
                });
            } else {
                ui.columns(2, |cols| {
                    SurfaceCard::panel(p).show(&mut cols[0], |ui| {
                        ui.label(RichText::new("加密 DNS 上游服务器 (每行一个)").size(13.8_f32).strong().color(p.text_primary));
                        ui.label(RichText::new("支持 https:// (DoH H2 复用)、quic:// (DoQ)、tls:// (DoT)").size(11.3_f32).color(p.text_secondary));
                        ui.add_space(6.0_f32);
                        ui.add(
                            egui::TextEdit::multiline(&mut st.dns_encrypted_text)
                                .desired_rows(6)
                                .desired_width(ui.available_width())
                                .font(egui::TextStyle::Monospace),
                        );
                    });

                    SurfaceCard::panel(p).show(&mut cols[1], |ui| {
                        ui.label(RichText::new("基础 Bootstrap UDP/TCP DNS (每行一个)").size(13.8_f32).strong().color(p.text_primary));
                        ui.label(RichText::new("绑定物理网卡出口，专用于解析代理节点自身域名与防环路保底").size(11.3_f32).color(p.text_secondary));
                        ui.add_space(6.0_f32);
                        ui.add(
                            egui::TextEdit::multiline(&mut st.dns_direct_text)
                                .desired_rows(6)
                                .desired_width(ui.available_width())
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                });
            }

            ui.add_space(12.0_f32);

            SurfaceCard::panel(p).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0_f32, 6.0_f32);
                    ui.label(RichText::new("实时 DNS 解析探测:").size(13.2_f32).strong().color(p.text_primary));
                    ui.add(
                        egui::TextEdit::singleline(&mut st.dns_test_domain)
                            .hint_text("输入测试域名，例如 www.google.com")
                            .desired_width(210.0_f32),
                    );
                    let btn_txt = if is_testing { "解析中..." } else { "立即测试解析" };
                    if ui.add_enabled(!is_testing, primary_button(btn_txt, p)).clicked() {
                        ev = DnsEvent::RunDnsTest;
                    }

                    if let Ok(guard) = st.dns_test_result.lock() {
                        if let Some((ok, ref msg)) = *guard {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(msg)
                                        .size(12.0_f32)
                                        .monospace()
                                        .color(if ok { p.success } else { p.danger }),
                                )
                                .truncate(),
                            );
                        }
                    }
                });
            });
        });

    ev
}
