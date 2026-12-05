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
            dns_fake_ip_enabled: true,
            dns_ipv6_enabled: false,
            dns_encrypted_text: "https://dns.alidns.com/dns-query\nhttps://cloudflare-dns.com/dns-query\nquic://dns.adguard-dns.com:853".to_string(),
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

    page_header(
        ui,
        "智能分流规则引擎",
        &format!(
            "严格保持 First-Match 顺序的分块前缀树 + CN/LAN/Telegram GeoIP 库 · 共 {} 条热生效规则",
            st.cached_rules.len()
        ),
        p,
        |ui| {
            if ui.add(soft_button("热更新远程 RULE-SET", p.accent, p.is_light)).clicked() {
                ev = RulesEvent::RefreshRuleSets;
            }
        },
    );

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
                        "提示：当前处于【全局代理】模式，内核已自动跳过下方所有分流与 REJECT 阻断规则，公网流量统一走 [{}]。",
                        cache.global_outbound
                    )
                } else {
                    "提示：当前处于【全局直连】模式，所有连接均经本地物理网卡直连透传。".to_string()
                };
                ui.label(RichText::new(note).size(12.0_f32).color(p.text_primary));
            });
    }

    ui.add_space(10.0_f32);

    // Quick Add-Rule Composer + Search Bar
    SurfaceCard::compact(p, false).show(ui, |ui| {
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("rule_kind_combo")
                .selected_text(&st.new_rule_kind)
                .width(136.0_f32)
                .show_ui(ui, |ui| {
                    for k in [
                        "DOMAIN-SUFFIX",
                        "DOMAIN",
                        "DOMAIN-KEYWORD",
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
                    .hint_text("匹配内容 (如 google.com / chrome.exe)")
                    .desired_width(190.0_f32),
            );
            egui::ComboBox::from_id_salt("rule_policy_combo")
                .selected_text(&st.new_rule_policy)
                .width(120.0_f32)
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

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.rule_search)
                        .hint_text("过滤规则关键字...")
                        .desired_width(175.0_f32),
                );
            });
        });
    });

    ui.add_space(10.0_f32);

    // Rules Table
    let q = st.rule_search.trim().to_ascii_lowercase();
    SurfaceCard::panel(p).show(ui, |ui| {
        let total_w = ui.available_width();
        let w_idx = 54.0_f32;
        let w_kind = 148.0_f32;
        let w_pol = 132.0_f32;
        let w_act = 62.0_f32;
        let w_pat = (total_w - w_idx - w_kind - w_pol - w_act - 42.0_f32).max(150.0_f32);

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
                "内置 DoH (HTTP/2 多路复用连接池)、DoQ (QUIC RFC 9250)、DoT (TLS 1.3 会话票据)、Fake-IP 双栈防溢出与物理出口直绑",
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

            SurfaceCard::panel(p).show(ui, |ui| {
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

                ui.add_space(10.0_f32);
                ui.horizontal(|ui| {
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

            ui.add_space(12.0_f32);

            SurfaceCard::panel(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("实时 DNS 解析探测:").size(13.2_f32).strong().color(p.text_primary));
                    ui.add(
                        egui::TextEdit::singleline(&mut st.dns_test_domain)
                            .hint_text("输入测试域名，例如 www.google.com")
                            .desired_width(240.0_f32),
                    );
                    let btn_txt = if is_testing { "解析中..." } else { "立即测试解析" };
                    if ui.add_enabled(!is_testing, primary_button(btn_txt, p)).clicked() {
                        ev = DnsEvent::RunDnsTest;
                    }

                    if let Ok(guard) = st.dns_test_result.lock() {
                        if let Some((ok, ref msg)) = *guard {
                            ui.add_space(8.0_f32);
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
