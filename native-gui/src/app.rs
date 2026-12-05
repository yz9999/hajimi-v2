//! Modular Top-Level Desktop Application Orchestrator (`HajimiApp`, `v0.9.4`).

use crate::components::sidebar::render_sidebar;
use crate::components::titlebar::render_frameless_titlebar;
use crate::components::tun_modal::{render_tun_wizard_modal, TunModalOutcome};
use crate::components::widgets::soft_button;
use crate::pages::dashboard::{render_dashboard, DashboardEvent, DashboardProps};
use crate::pages::monitor::{
    render_connections_page, render_diagnostics_page, render_logs_page, render_themes_page,
    ConnectionsEvent, LogsEvent, MonitorState,
};
use crate::pages::profiles::{render_profiles_page, ProfilesEvent, ProfilesPageState};
use crate::pages::proxies::{render_proxies_page, NodeConfigForm, ProxiesEvent, ProxiesPageState};
use crate::pages::rules_dns::{render_dns_page, render_rules_page, DnsEvent, RulesDnsState, RulesEvent};
use crate::platform;
use crate::state::{parse_rules_from_conf, NavPage, RuleViewRow, UiRuntimeCache};
use crate::theme::{NavLayoutMode, Palette, ThemeManager};
use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, Layout, Margin, Pos2, Rect,
    RichText, Rounding, Sense, Stroke, Vec2,
};
use hajimi_core::{DnsSettingsView, RuntimeEngine, TrafficMorphMode};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_CONF_TEXT: &str = include_str!("../../hajimi.example.conf");

pub struct StartupFlags {
    pub auto_enable_tun: bool,
    pub open_wizard: bool,
    pub demo_wave: bool,
    pub demo_conns: bool,
    pub init_page: NavPage,
    pub init_mode: Option<String>,
    pub import_file: Option<PathBuf>,
}

pub struct HajimiApp {
    pub engine: Arc<RuntimeEngine>,
    data_dir: PathBuf,
    conf_path: PathBuf,

    theme_mgr: ThemeManager,
    cache: UiRuntimeCache,
    page: NavPage,

    last_wave_tick: Instant,
    down_history: VecDeque<u64>,
    up_history: VecDeque<u64>,

    sys_proxy_enabled: bool,
    tun_enabled: bool,
    autostart_enabled: bool,
    show_tun_wizard: bool,
    tun_wizard_last_err: Option<String>,
    testing_latency: Arc<AtomicBool>,

    show_cmd_palette: bool,
    cmd_palette_query: String,
    cmd_palette_focus_pending: bool,

    proxies_st: ProxiesPageState,
    profiles_st: ProfilesPageState,
    rules_dns_st: RulesDnsState,
    monitor_st: MonitorState,

    banner_msg: Arc<Mutex<Option<String>>>,
}

fn load_system_cjk_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\msyh.ttc",
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("cjk_primary".to_owned(), FontData::from_owned(bytes).into());
            if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
                prop.insert(0, "cjk_primary".to_owned());
            }
            if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
                mono.push("cjk_primary".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

impl HajimiApp {
    pub fn new(cc: &eframe::CreationContext<'_>, flags: StartupFlags) -> Self {
        load_system_cjk_fonts(&cc.egui_ctx);

        let data_dir = platform::app_data_dir();
        let conf_path = data_dir.join("hajimi.conf");
        if !conf_path.exists() {
            let _ = fs::write(&conf_path, DEFAULT_CONF_TEXT);
        }
        platform::extract_bundled_windows_binaries(&data_dir);

        let conf_text = fs::read_to_string(&conf_path).unwrap_or_else(|_| DEFAULT_CONF_TEXT.to_string());
        let engine = RuntimeEngine::new();
        let _ = engine.load_config(&conf_text);
        let _ = engine.start();

        let mut down_history = VecDeque::from(vec![0u64; 60]);
        let mut up_history = VecDeque::from(vec![0u64; 60]);
        if flags.demo_wave {
            for i in 0..60 {
                let t = i as f32 * 0.21_f32;
                down_history[i] = ((t.sin() * 0.44_f32 + 0.56_f32) * 4_200_000.0_f32) as u64;
                up_history[i] = (((t * 1.25_f32).cos() * 0.35_f32 + 0.42_f32) * 960_000.0_f32) as u64;
            }
        }

        let mut tun_enabled = false;
        let mut show_tun_wizard = flags.open_wizard;
        let mut tun_wizard_last_err = None;
        let mut init_banner: Option<String> = None;

        if flags.auto_enable_tun {
            match platform::try_activate_tun(&engine, &data_dir) {
                Ok(msg) => {
                    tun_enabled = true;
                    init_banner = Some(msg);
                }
                Err(err) => {
                    show_tun_wizard = true;
                    tun_wizard_last_err = Some(err.clone());
                    init_banner = Some(format!("TUN 启动引导: {err}"));
                }
            }
        }

        let mut theme_mgr = ThemeManager::new();
        theme_mgr.sync_visuals_if_needed(&cc.egui_ctx);
        let cache = UiRuntimeCache::new(&engine);

        let mut profiles_st = ProfilesPageState::default();
        profiles_st.profile_editor_text = conf_text.clone();

        let mut rules_dns_st = RulesDnsState::default();
        rules_dns_st.cached_rules = parse_rules_from_conf(&conf_text);

        let mut monitor_st = MonitorState::default();
        monitor_st.demo_conns = flags.demo_conns;

        let mut app = Self {
            engine,
            data_dir,
            conf_path,
            theme_mgr,
            cache,
            page: flags.init_page,
            last_wave_tick: Instant::now(),
            down_history,
            up_history,
            sys_proxy_enabled: false,
            tun_enabled,
            autostart_enabled: false,
            show_tun_wizard,
            tun_wizard_last_err,
            testing_latency: Arc::new(AtomicBool::new(false)),
            show_cmd_palette: false,
            cmd_palette_query: String::new(),
            cmd_palette_focus_pending: false,
            proxies_st: ProxiesPageState::default(),
            profiles_st,
            rules_dns_st,
            monitor_st,
            banner_msg: Arc::new(Mutex::new(init_banner)),
        };

        app.sync_dns_from_engine();
        app.sync_rules_from_engine();
        app.refresh_saved_profiles();
        if let Some(ref m) = flags.init_mode {
            app.engine.set_outbound_mode(m);
        }
        if let Some(ref imp) = flags.import_file {
            app.import_local_file(imp, false);
        }
        app.cache.refresh_now(&app.engine);
        app
    }

    fn set_banner(&self, msg: impl Into<String>) {
        if let Ok(mut b) = self.banner_msg.lock() {
            *b = Some(msg.into());
        }
    }

    fn current_ports(&self) -> (u16, u16) {
        let (socks_opt, http_opt, _) = self.engine.bound_ports();
        let hp = http_opt.map(|s| s.port()).unwrap_or(7890);
        let sp = socks_opt.map(|s| s.port()).unwrap_or(7891);
        (hp, sp)
    }

    fn apply_mode_change(&mut self, nm: &str) {
        self.engine.set_outbound_mode(nm);
        self.cache.refresh_now(&self.engine);
        let msg = match nm {
            "global" => format!("已切换至全局代理：当前出站 [{}]", self.cache.global_outbound),
            "direct" => "已切换至全局直连".to_string(),
            _ => "已切换至规则分流".to_string(),
        };
        self.set_banner(msg);
    }

    fn apply_morph_mode(&mut self, mode: TrafficMorphMode) {
        self.engine.set_traffic_morph_mode(mode);
        self.cache.refresh_now(&self.engine);
        let desc = match mode {
            TrafficMorphMode::Off => "已切换包长整形为：直通模式",
            TrafficMorphMode::Balanced => "已切换包长整形为：握手重分帧",
            TrafficMorphMode::Stealth => "已切换包长整形为：全周期隐匿",
        };
        self.set_banner(desc);
    }

    fn sync_dns_from_engine(&mut self) {
        let d = self.engine.dns_settings();
        self.rules_dns_st.dns_fake_ip_enabled = d.fake_ip_enabled;
        self.rules_dns_st.dns_ipv6_enabled = d.ipv6_dns_enabled;
        if !d.encrypted_dns_servers.is_empty() {
            self.rules_dns_st.dns_encrypted_text = d.encrypted_dns_servers.join("\n");
        }
        if !d.dns_servers.is_empty() {
            self.rules_dns_st.dns_direct_text = d.dns_servers.join("\n");
        }
    }

    fn refresh_saved_profiles(&mut self) {
        let dir = self.data_dir.join("profiles");
        let _ = fs::create_dir_all(&dir);
        let mut list = Vec::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() {
                    list.push(p);
                }
            }
        }
        list.sort();
        self.profiles_st.saved_local_profiles = list;
    }

    fn sync_rules_from_engine(&mut self) {
        let prof_val = self.engine.current_profile_json();
        if let Some(rules_arr) = prof_val.get("rules").and_then(|v| v.as_array()) {
            let mut rows = Vec::with_capacity(rules_arr.len());
            for r in rules_arr {
                let pol = r
                    .get("target_policy")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Proxy")
                    .to_string();
                if let Some(kobj) = r.get("kind") {
                    if let Some(ks) = kobj.as_str() {
                        rows.push(RuleViewRow {
                            kind: ks.to_uppercase(),
                            pattern: "* (全网默认兜底)".to_string(),
                            policy: pol,
                        });
                    } else if let Some(map) = kobj.as_object() {
                        if let Some((k, v)) = map.iter().next() {
                            let kind_norm = match k.as_str() {
                                "DomainSuffix" | "domain-suffix" => "DOMAIN-SUFFIX",
                                "DomainExact" | "domain" => "DOMAIN",
                                "DomainKeyword" | "domain-keyword" => "DOMAIN-KEYWORD",
                                "IpCidr" | "ip-cidr" => "IP-CIDR",
                                "GeoIp" | "geoip" => "GEOIP",
                                "ProcessName" | "process-name" => "PROCESS-NAME",
                                "DstPort" | "dst-port" => "DST-PORT",
                                "RuleSet" | "rule-set" => "RULE-SET",
                                other => other,
                            };
                            let pat = v
                                .as_str()
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| v.to_string());
                            rows.push(RuleViewRow {
                                kind: kind_norm.to_string(),
                                pattern: pat,
                                policy: pol,
                            });
                        }
                    }
                }
            }
            if !rows.is_empty() {
                self.rules_dns_st.cached_rules = rows;
            }
        }
    }

    fn persist_rule_insert_to_conf(&mut self, rule_line: &str) {
        let mut txt = self.profiles_st.profile_editor_text.clone();
        if let Some(pos) = txt.find("[Rule]") {
            let insert_at = pos + "[Rule]".len();
            txt.insert_str(insert_at, &format!("\n{rule_line}"));
            self.profiles_st.profile_editor_text = txt.clone();
            let _ = fs::write(&self.conf_path, &txt);
        } else if let Some(pos) = txt.find("\nrules:") {
            let insert_at = pos + "\nrules:".len();
            txt.insert_str(insert_at, &format!("\n  - {rule_line}"));
            self.profiles_st.profile_editor_text = txt.clone();
            let _ = fs::write(&self.conf_path, &txt);
        }
    }

    pub fn import_local_file(&mut self, src_path: &Path, save_to_library: bool) {
        let raw = match fs::read_to_string(src_path) {
            Ok(s) => s,
            Err(e) => {
                self.set_banner(format!("读取本地配置文件失败 ({}): {e}", src_path.display()));
                return;
            }
        };
        match self
            .engine
            .import_any_local_profile(&raw, self.profiles_st.local_import_apply_rules)
        {
            Ok((p_cnt, r_cnt, fmt_label)) => {
                if save_to_library {
                    let dir = self.data_dir.join("profiles");
                    let _ = fs::create_dir_all(&dir);
                    if let Some(fname) = src_path.file_name() {
                        let dst = dir.join(fname);
                        if dst != src_path {
                            let _ = fs::write(&dst, &raw);
                        }
                    }
                    self.refresh_saved_profiles();
                }
                if self.profiles_st.local_import_apply_rules
                    && (fmt_label.contains("YAML") || fmt_label.contains(".conf"))
                {
                    self.profiles_st.profile_editor_text = raw.clone();
                    let _ = fs::write(&self.conf_path, &raw);
                }
                self.sync_rules_from_engine();
                self.sync_dns_from_engine();
                self.cache.mark_dirty();
                let fname = src_path
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned())
                    .unwrap_or_else(|| src_path.display().to_string());
                self.set_banner(format!(
                    "已加载 [{fname}] · {fmt_label}（{p_cnt} 个节点 / {r_cnt} 条规则）"
                ));
            }
            Err(e) => self.set_banner(format!("解析本地文件失败: {e}")),
        }
    }

    fn spawn_latency_probe(&mut self, ctx: &egui::Context) {
        if self.testing_latency.swap(true, Ordering::SeqCst) {
            return;
        }
        let eng = self.engine.clone();
        let flag = self.testing_latency.clone();
        let banner = self.banner_msg.clone();
        let ctx_c = ctx.clone();
        self.engine.spawn_async(async move {
            let map = eng.probe_all_nodes_latency().await;
            flag.store(false, Ordering::SeqCst);
            if let Ok(mut b) = banner.lock() {
                *b = Some(format!("并发测速完成：{} 个可达节点已更新延迟", map.len()));
            }
            ctx_c.request_repaint();
        });
    }

    fn handle_open_edit_node(&mut self, node_name: &str) {
        let prof = self.engine.current_profile_json();
        if let Some(arr) = prof.get("proxies").and_then(|v| v.as_array()) {
            if let Some(found) = arr
                .iter()
                .find(|item| item.get("name").and_then(|x| x.as_str()) == Some(node_name))
            {
                self.proxies_st.form = NodeConfigForm::from_node_json(found);
                self.proxies_st.modal_err = None;
                self.proxies_st.show_node_modal = true;
                return;
            }
        }
        self.set_banner(format!("未找到节点 [{node_name}] 的配置项"));
    }

    fn handle_save_node_modal(&mut self, original_name: Option<String>, snippet: &str) {
        let spec_res: Result<hajimi_core::hajimi_protocol::quic_mux::OutboundNodeSpec, String> =
            if snippet.trim_start().contains("://") {
                hajimi_core::config::HajimiProfile::parse_subscription_uris(snippet)
                    .into_iter()
                    .next()
                    .ok_or_else(|| "无法解析节点配置链接，请检查公钥/SID 格式".to_string())
            } else {
                hajimi_core::clash_yaml::parse_clash_yaml_profile(snippet)
                    .map_err(|e| format!("节点参数校验失败: {e}"))
                    .and_then(|(p, _)| {
                        p.proxies
                            .into_iter()
                            .next()
                            .ok_or_else(|| "未能生成有效节点配置".to_string())
                    })
            };

        match spec_res.and_then(|spec| {
            let saved_name = spec.name.clone();
            self.engine
                .upsert_outbound_node(original_name.as_deref(), spec)
                .map(|()| saved_name)
        }) {
            Ok(saved_name) => {
                self.proxies_st.show_node_modal = false;
                self.proxies_st.modal_err = None;
                self.cache.refresh_now(&self.engine);
                self.set_banner(if original_name.is_some() {
                    format!("已更新节点配置 [{saved_name}]")
                } else {
                    format!("已添加节点 [{saved_name}]")
                });
            }
            Err(err) => {
                self.proxies_st.modal_err = Some(err);
            }
        }
    }

    fn handle_import_share_links(&mut self, raw: &str) {
        match self.engine.import_share_links(raw) {
            Ok(names) => {
                let cnt = names.len();
                let preview = names.into_iter().take(3).collect::<Vec<_>>().join("、");
                self.proxies_st.share_links_input.clear();
                self.proxies_st.share_modal_err = None;
                self.proxies_st.show_share_modal = false;
                self.cache.refresh_now(&self.engine);
                self.set_banner(format!("成功通过分享链接导入 {cnt} 个节点（{preview}）"));
            }
            Err(err) => {
                self.proxies_st.share_modal_err = Some(err);
            }
        }
    }

    fn handle_export_logs(&mut self, log_text: &str) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let default_name = format!("hajimi-logs-{ts}.log");
        if let Some(dst) = platform::save_log_file_dialog(&default_name) {
            match fs::write(&dst, log_text) {
                Ok(()) => self.set_banner(format!("日志已导出至: {}", dst.display())),
                Err(e) => self.set_banner(format!("保存日志文件失败: {e}")),
            }
        }
    }

    fn render_command_palette_modal(&mut self, ctx: &egui::Context, p: &Palette) {
        if !self.show_cmd_palette {
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.show_cmd_palette = false;
            return;
        }

        let screen = ctx.screen_rect();
        let backdrop_layer = egui::LayerId::new(egui::Order::Middle, egui::Id::new("hajimi_cmdk_backdrop"));
        ctx.layer_painter(backdrop_layer)
            .rect_filled(screen, Rounding::ZERO, Color32::from_black_alpha(150));

        let mut close_now = false;
        let mut pick_mode: Option<&'static str> = None;
        let mut pick_morph: Option<TrafficMorphMode> = None;
        let mut pick_page: Option<NavPage> = None;
        let mut pick_node: Option<String> = None;
        let mut pick_theme: Option<usize> = None;
        let mut run_probe = false;
        let mut flush_dns = false;

        egui::Window::new("⌘K 快捷命令")
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0_f32, 84.0_f32))
            .fixed_size(Vec2::new(576.0_f32, 410.0_f32))
            .frame(
                egui::Frame::none()
                    .fill(p.panel)
                    .rounding(Rounding::same(p.rounding))
                    .stroke(Stroke::new(1.3_f32, p.accent.gamma_multiply(0.60_f32)))
                    .inner_margin(Margin::symmetric(18.0_f32, 15.0_f32)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("⌘K").size(13.0_f32).monospace().strong().color(p.accent));
                    let edit_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.cmd_palette_query)
                            .hint_text("搜索节点、模式或主题...")
                            .desired_width((ui.available_width() - 68.0_f32).max(200.0_f32)),
                    );
                    if self.cmd_palette_focus_pending {
                        edit_resp.request_focus();
                        self.cmd_palette_focus_pending = false;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(soft_button("ESC", p.text_secondary, p.is_light)).clicked() {
                            close_now = true;
                        }
                    });
                });

                ui.add_space(10.0_f32);
                let q = self.cmd_palette_query.trim().to_ascii_lowercase();

                egui::ScrollArea::vertical()
                    .id_salt("cmdk_results_scroll")
                    .max_height(335.0_f32)
                    .show(ui, |ui| {
                        let quick_cmds: &[(&str, &str, u8)] = &[
                            ("切换为【规则分流】模式", "MODE · RULE", 1),
                            ("切换为【全局代理】模式", "MODE · GLOBAL", 2),
                            ("切换为【全局直连】模式", "MODE · DIRECT", 3),
                            ("执行节点并发测速 (⌘R)", "ACTION · PROBE", 4),
                            ("清空 DNS 缓存", "ACTION · DNS", 5),
                            ("包长整形：握手重分帧 Balanced", "DPI · BALANCED", 9),
                            ("包长整形：全周期隐匿 Stealth", "DPI · STEALTH", 10),
                            ("包长整形：直通模式 Off", "DPI · OFF", 11),
                            ("跳转至节点矩阵 (⌘2)", "NAV · PROXIES", 6),
                            ("跳转至分流规则 (⌘4)", "NAV · RULES", 7),
                            ("跳转至主题外观 (⌘9)", "NAV · THEMES", 8),
                        ];

                        for &(title, tag, code) in quick_cmds {
                            if !q.is_empty()
                                && !title.to_ascii_lowercase().contains(&q)
                                && !tag.to_ascii_lowercase().contains(&q)
                            {
                                continue;
                            }
                            let (r_rect, resp) =
                                ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0_f32), Sense::click());
                            if resp.hovered() {
                                ui.painter().rect_filled(r_rect, Rounding::same(6.5_f32), p.elevated);
                            }
                            ui.painter().text(
                                Pos2::new(r_rect.left() + 10.0_f32, r_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                title,
                                egui::FontId::proportional(12.4_f32),
                                p.text_primary,
                            );
                            ui.painter().text(
                                Pos2::new(r_rect.right() - 10.0_f32, r_rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                tag,
                                egui::FontId::monospace(10.2_f32),
                                p.accent,
                            );
                            if resp.clicked() {
                                match code {
                                    1 => pick_mode = Some("rule"),
                                    2 => pick_mode = Some("global"),
                                    3 => pick_mode = Some("direct"),
                                    4 => run_probe = true,
                                    5 => flush_dns = true,
                                    6 => pick_page = Some(NavPage::Proxies),
                                    7 => pick_page = Some(NavPage::Rules),
                                    9 => pick_morph = Some(TrafficMorphMode::Balanced),
                                    10 => pick_morph = Some(TrafficMorphMode::Stealth),
                                    11 => pick_morph = Some(TrafficMorphMode::Off),
                                    _ => pick_page = Some(NavPage::Settings),
                                }
                                close_now = true;
                            }
                        }

                        let mut shown_nodes = 0usize;
                        for n in &self.cache.proxies {
                            if !q.is_empty()
                                && !n.name.to_ascii_lowercase().contains(&q)
                                && !n.proto_badge.to_ascii_lowercase().contains(&q)
                            {
                                continue;
                            }
                            if q.is_empty() && shown_nodes >= 10 {
                                break;
                            }
                            shown_nodes += 1;
                            let (r_rect, resp) =
                                ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0_f32), Sense::click());
                            if resp.hovered() {
                                ui.painter().rect_filled(r_rect, Rounding::same(6.5_f32), p.elevated);
                            }
                            ui.painter().text(
                                Pos2::new(r_rect.left() + 10.0_f32, r_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                format!("切换主出站 -> {}", n.name),
                                egui::FontId::proportional(12.2_f32),
                                p.text_primary,
                            );
                            let right_meta = match n.latency_ms {
                                Some(ms) => format!("{} · {ms}ms", n.proto_badge),
                                None => n.proto_badge.to_string(),
                            };
                            ui.painter().text(
                                Pos2::new(r_rect.right() - 10.0_f32, r_rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                right_meta,
                                egui::FontId::monospace(10.2_f32),
                                p.upload,
                            );
                            if resp.clicked() {
                                pick_node = Some(n.name.clone());
                                close_now = true;
                            }
                        }

                        if !q.is_empty() {
                            for (idx, t) in self.theme_mgr.themes.iter().enumerate() {
                                if !t.name.to_ascii_lowercase().contains(&q)
                                    && !t.code.to_ascii_lowercase().contains(&q)
                                    && !t.category.to_ascii_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                let (r_rect, resp) =
                                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 29.0_f32), Sense::click());
                                if resp.hovered() {
                                    ui.painter().rect_filled(r_rect, Rounding::same(6.5_f32), p.elevated);
                                }
                                ui.painter().text(
                                    Pos2::new(r_rect.left() + 10.0_f32, r_rect.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    format!("应用主题 {} {}", t.code, t.name),
                                    egui::FontId::proportional(12.0_f32),
                                    p.text_primary,
                                );
                                if resp.clicked() {
                                    pick_theme = Some(idx);
                                    close_now = true;
                                }
                            }
                        }
                    });
            });

        if let Some(m) = pick_mode {
            self.apply_mode_change(m);
        }
        if let Some(mm) = pick_morph {
            self.apply_morph_mode(mm);
        }
        if let Some(pg) = pick_page {
            self.page = pg;
            self.cache.mark_dirty();
        }
        if let Some(node) = pick_node {
            if self.cache.outbound_mode == "global" {
                self.engine.set_global_policy(&node);
            } else if let Some(grp) = self.cache.groups.first() {
                let gname = grp.name.clone();
                if !self.engine.select_group_policy(&gname, &node) {
                    self.engine.set_global_policy(&node);
                }
            } else {
                self.engine.set_global_policy(&node);
            }
            self.cache.refresh_now(&self.engine);
            self.set_banner(format!("已切换出站节点为 [{node}]"));
        }
        if let Some(tidx) = pick_theme {
            self.theme_mgr.select(tidx);
            self.theme_mgr.sync_visuals_if_needed(ctx);
            if let Some(t) = self.theme_mgr.themes.get(tidx) {
                self.set_banner(format!("已应用主题：{} {}", t.code, t.name));
            }
        }
        if run_probe {
            self.spawn_latency_probe(ctx);
        }
        if flush_dns {
            self.engine.flush_dns();
            self.set_banner("已清空加密 DNS 与 Fake-IP 缓存");
        }
        if close_now {
            self.show_cmd_palette = false;
        }
    }
}

impl eframe::App for HajimiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.theme_mgr.sync_visuals_if_needed(ctx);

        if ctx.input(|i| i.viewport().minimized == Some(true)) {
            ctx.request_repaint_after(Duration::from_millis(5000));
            return;
        }

        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::K)) {
            self.show_cmd_palette = !self.show_cmd_palette;
            if self.show_cmd_palette {
                self.cmd_palette_query.clear();
                self.cmd_palette_focus_pending = true;
            }
        } else if !ctx.wants_keyboard_input() {
            let mut trigger_probe = false;
            let mut shortcut_page = None;
            ctx.input(|i| {
                if i.modifiers.command {
                    if i.key_pressed(egui::Key::R) {
                        trigger_probe = true;
                    } else if i.key_pressed(egui::Key::Num1) {
                        shortcut_page = Some(NavPage::Dashboard);
                    } else if i.key_pressed(egui::Key::Num2) {
                        shortcut_page = Some(NavPage::Proxies);
                    } else if i.key_pressed(egui::Key::Num3) {
                        shortcut_page = Some(NavPage::Profiles);
                    } else if i.key_pressed(egui::Key::Num4) {
                        shortcut_page = Some(NavPage::Rules);
                    } else if i.key_pressed(egui::Key::Num5) {
                        shortcut_page = Some(NavPage::Dns);
                    } else if i.key_pressed(egui::Key::Num6) {
                        shortcut_page = Some(NavPage::Connections);
                    } else if i.key_pressed(egui::Key::Num7) {
                        shortcut_page = Some(NavPage::Logs);
                    } else if i.key_pressed(egui::Key::Num8) {
                        shortcut_page = Some(NavPage::Diagnostics);
                    } else if i.key_pressed(egui::Key::Num9) {
                        shortcut_page = Some(NavPage::Settings);
                    }
                }
            });
            if trigger_probe {
                self.spawn_latency_probe(ctx);
            }
            if let Some(pg) = shortcut_page {
                self.page = pg;
                self.cache.mark_dirty();
            }
        }

        self.cache.refresh_if_due(&self.engine, self.page);
        let traffic_idle = self.cache.is_traffic_idle();
        let focused = ctx.input(|i| i.focused);

        if self.last_wave_tick.elapsed() >= Duration::from_secs(1) {
            let snap = &self.cache.snapshot;
            let wave_already_zero = traffic_idle
                && self.down_history.iter().all(|&v| v == 0)
                && self.up_history.iter().all(|&v| v == 0);
            if !wave_already_zero {
                if self.down_history.len() >= 60 {
                    self.down_history.pop_front();
                }
                if self.up_history.len() >= 60 {
                    self.up_history.pop_front();
                }
                self.down_history.push_back(snap.downlink_bytes_per_sec);
                self.up_history.push_back(snap.uplink_bytes_per_sec);
            }
            self.last_wave_tick = Instant::now();
        }

        // Low-power GPU scheduling: up to 5s sleep when unfocused & idle, zero 60FPS runaway loops!
        let repaint_ms = if !focused && traffic_idle {
            5000
        } else if !focused {
            2500
        } else if traffic_idle {
            match self.page {
                NavPage::Dashboard | NavPage::Connections | NavPage::Logs => 2200,
                _ => 4000,
            }
        } else {
            match self.page {
                NavPage::Dashboard | NavPage::Connections | NavPage::Logs => 1000,
                _ => 2500,
            }
        };
        ctx.request_repaint_after(Duration::from_millis(repaint_ms));

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for df in dropped {
            if let Some(path) = df.path {
                self.profiles_st.local_file_path_input = path.display().to_string();
                self.import_local_file(&path, true);
            } else if let Some(bytes) = df.bytes {
                if let Ok(raw_s) = std::str::from_utf8(&bytes) {
                    if let Ok((pc, rc, fmt)) = self
                        .engine
                        .import_any_local_profile(raw_s, self.profiles_st.local_import_apply_rules)
                    {
                        self.sync_dns_from_engine();
                        self.sync_rules_from_engine();
                        self.cache.mark_dirty();
                        self.set_banner(format!("拖拽导入成功 · {fmt}（{pc} 个节点 / {rc} 条规则）"));
                    }
                }
            }
        }

        let mut p = self.theme_mgr.palette();
        let (http_port, socks_port) = self.current_ports();
        let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

        let tb_out = render_frameless_titlebar(
            ctx,
            &p,
            self.page,
            &self.cache,
            self.sys_proxy_enabled,
            self.tun_enabled,
        );
        if tb_out.open_cmd_palette {
            self.show_cmd_palette = true;
            self.cmd_palette_query.clear();
            self.cmd_palette_focus_pending = true;
        }
        if tb_out.cycle_layout {
            let next_lay = self.theme_mgr.cycle_layout_override();
            p = self.theme_mgr.palette();
            self.set_banner(format!("已切换导航布局：{}", next_lay.label()));
        }
        if let Some(np) = tb_out.nav_page {
            self.page = np;
            self.cache.mark_dirty();
        }
        if let Some(nm) = tb_out.new_mode {
            self.apply_mode_change(nm);
        }

        let sb_act = render_sidebar(ctx, &p, self.page, &self.cache, http_port, socks_port);
        if sb_act.toggle_rail {
            let target_lay = if p.nav_layout == NavLayoutMode::CompactRail {
                NavLayoutMode::StandardSidebar
            } else {
                NavLayoutMode::CompactRail
            };
            self.theme_mgr.layout_override = Some(target_lay);
            p = self.theme_mgr.palette();
        }
        if let Some(np) = sb_act.new_page {
            self.page = np;
            self.cache.mark_dirty();
        }
        if let Some(nm) = sb_act.new_mode {
            self.apply_mode_change(nm);
        }

        if let Ok(guard) = self.banner_msg.lock() {
            if let Some(ref msg) = *guard {
                egui::TopBottomPanel::bottom("hajimi_footer_status")
                    .frame(
                        egui::Frame::none()
                            .fill(p.sidebar)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .inner_margin(Margin::symmetric(18.0_f32, 6.5_f32)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            let dot = ui.allocate_exact_size(Vec2::splat(7.0_f32), Sense::hover()).0;
                            ui.painter().circle_filled(dot.center(), 3.2_f32, p.accent);
                            ui.add(
                                egui::Label::new(RichText::new(msg).size(11.8_f32).color(p.text_secondary))
                                    .truncate(),
                            );
                        });
                    });
            }
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(p.workspace)
                    .inner_margin(Margin::symmetric(22.0_f32, 16.0_f32)),
            )
            .show(ctx, |ui| match self.page {
                NavPage::Dashboard => {
                    let ev = render_dashboard(
                        ui,
                        DashboardProps {
                            p: &p,
                            cache: &self.cache,
                            down_history: &self.down_history,
                            up_history: &self.up_history,
                            sys_proxy_enabled: self.sys_proxy_enabled,
                            tun_enabled: self.tun_enabled,
                            autostart_enabled: self.autostart_enabled,
                        },
                    );
                    match ev {
                        DashboardEvent::None => {}
                        DashboardEvent::ToggleSysProxy(v) => {
                            self.sys_proxy_enabled = v;
                            platform::set_os_system_proxy(v, http_port);
                            self.set_banner(if v {
                                format!("已开启系统代理 (127.0.0.1:{http_port})")
                            } else {
                                "已关闭系统代理".to_string()
                            });
                        }
                        DashboardEvent::ToggleTun(v) => {
                            if v {
                                match platform::try_activate_tun(&self.engine, &self.data_dir) {
                                    Ok(msg) => {
                                        self.tun_enabled = true;
                                        self.tun_wizard_last_err = None;
                                        self.set_banner(msg);
                                    }
                                    Err(err) => {
                                        self.tun_enabled = false;
                                        self.tun_wizard_last_err = Some(err);
                                        self.show_tun_wizard = true;
                                    }
                                }
                            } else {
                                platform::deactivate_tun(&self.engine);
                                self.tun_enabled = false;
                                self.set_banner("已关闭 TUN 虚拟网卡");
                            }
                        }
                        DashboardEvent::ToggleAutostart(v) => {
                            self.autostart_enabled = v;
                            platform::set_os_autostart(v);
                            self.set_banner(if v { "已启用开机自启" } else { "已关闭开机自启" });
                        }
                        DashboardEvent::SetMorphMode(mode) => self.apply_morph_mode(mode),
                        DashboardEvent::OpenTunWizard => self.show_tun_wizard = true,
                        DashboardEvent::SwitchGlobalNode(node) => {
                            self.engine.set_global_policy(&node);
                            let _ = self.engine.kill_all_connections();
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("全局节点已切换为 [{node}]"));
                        }
                        DashboardEvent::SwitchRulePrimaryNode(grp, node) => {
                            self.engine.select_group_policy(&grp, &node);
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("策略组 [{grp}] 已切换为 [{node}]"));
                        }
                        DashboardEvent::Navigate(pg) => self.page = pg,
                        DashboardEvent::BrowseImportFile => {
                            if let Some(picked) = platform::pick_local_subscription_file() {
                                self.profiles_st.local_file_path_input = picked.display().to_string();
                                self.import_local_file(&picked, true);
                            } else {
                                self.page = NavPage::Profiles;
                            }
                        }
                        DashboardEvent::FlushDns => {
                            self.engine.flush_dns();
                            self.set_banner("已刷新 DNS 缓存");
                        }
                        DashboardEvent::KillAllConns => {
                            let n = self.engine.kill_all_connections();
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("已重置 {n} 条活跃连接"));
                        }
                    }
                }
                NavPage::Proxies => {
                    let ev = render_proxies_page(
                        ui,
                        &p,
                        &self.cache,
                        &mut self.proxies_st,
                        self.testing_latency.load(Ordering::Relaxed),
                    );
                    match ev {
                        ProxiesEvent::None => {}
                        ProxiesEvent::SelectGlobalNode(node) => {
                            self.engine.set_global_policy(&node);
                            let _ = self.engine.kill_all_connections();
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("全局出站节点已切换至: {node}"));
                        }
                        ProxiesEvent::SelectGroupMember { group, member } => {
                            self.engine.select_group_policy(&group, &member);
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("策略组 [{group}] 已切换至: {member}"));
                        }
                        ProxiesEvent::CopyEndpoint(ep) => {
                            self.set_banner(format!("已复制端点地址: {ep}"));
                        }
                        ProxiesEvent::TriggerLatencyProbe => self.spawn_latency_probe(ctx),
                        ProxiesEvent::OpenEditNodeModal(node) => self.handle_open_edit_node(&node),
                        ProxiesEvent::SaveNodeModal {
                            original_name,
                            snippet,
                        } => self.handle_save_node_modal(original_name, &snippet),
                        ProxiesEvent::DeleteNode(node) => {
                            if self.engine.delete_outbound_node(&node) {
                                self.cache.refresh_now(&self.engine);
                                self.set_banner(format!("已删除节点 [{node}]"));
                            }
                        }
                        ProxiesEvent::ImportShareLinks(raw) => self.handle_import_share_links(&raw),
                    }
                }
                NavPage::Profiles => {
                    let ev = render_profiles_page(ui, &p, &mut self.profiles_st);
                    match ev {
                        ProfilesEvent::None => {}
                        ProfilesEvent::PickLocalFile => {
                            if let Some(picked) = platform::pick_local_subscription_file() {
                                self.profiles_st.local_file_path_input = picked.display().to_string();
                                self.import_local_file(&picked, true);
                            }
                        }
                        ProfilesEvent::ImportLocalPath(pb) => self.import_local_file(&pb, true),
                        ProfilesEvent::DeleteSavedProfile(pb) => {
                            let _ = fs::remove_file(&pb);
                            self.refresh_saved_profiles();
                            self.set_banner("已移除配置存档");
                        }
                        ProfilesEvent::FetchRemoteUrl => {
                            let url = self.profiles_st.sub_url_input.trim().to_string();
                            if !url.is_empty() {
                                let eng = self.engine.clone();
                                let banner = self.banner_msg.clone();
                                let ctx_c = ctx.clone();
                                self.engine.spawn_async(async move {
                                    match hajimi_core::ruleset::fetch_remote_ruleset(&url, Some(0x1a71)).await {
                                        Ok(body) => {
                                            let msg = match eng.import_any_local_profile(&body, true) {
                                                Ok((pc, rc, fmt)) => format!(
                                                    "在线订阅拉取成功 · {fmt}（{pc} 个节点 / {rc} 条规则）"
                                                ),
                                                Err(e) => format!("订阅解析失败: {e}"),
                                            };
                                            if let Ok(mut b) = banner.lock() {
                                                *b = Some(msg);
                                            }
                                        }
                                        Err(e) => {
                                            if let Ok(mut b) = banner.lock() {
                                                *b = Some(format!("拉取在线订阅失败: {e}"));
                                            }
                                        }
                                    }
                                    ctx_c.request_repaint();
                                });
                            }
                        }
                        ProfilesEvent::ImportPastedText => {
                            let raw = self.profiles_st.sub_paste_input.trim().to_string();
                            if !raw.is_empty() {
                                match self.engine.import_any_local_profile(&raw, false) {
                                    Ok((pc, _, fmt)) => {
                                        self.profiles_st.sub_paste_input.clear();
                                        self.cache.mark_dirty();
                                        self.set_banner(format!("成功导入 {pc} 个节点 ({fmt})"));
                                    }
                                    Err(e) => self.set_banner(format!("粘贴内容解析失败: {e}")),
                                }
                            }
                        }
                        ProfilesEvent::ApplyEditorConfig => {
                            let txt = self.profiles_st.profile_editor_text.clone();
                            match self.engine.import_any_local_profile(&txt, true) {
                                Ok((pc, rc, fmt)) => {
                                    let _ = fs::write(&self.conf_path, &txt);
                                    self.sync_rules_from_engine();
                                    self.sync_dns_from_engine();
                                    self.cache.mark_dirty();
                                    self.set_banner(format!("配置已保存并生效 ({fmt} · {pc} 节点 / {rc} 规则)"));
                                }
                                Err(e) => self.set_banner(format!("配置校验未通过: {e}")),
                            }
                        }
                    }
                }
                NavPage::Rules => {
                    let ev = render_rules_page(ui, &p, &self.cache, &mut self.rules_dns_st);
                    match ev {
                        RulesEvent::None => {}
                        RulesEvent::AddRule => {
                            let kind = self.rules_dns_st.new_rule_kind.clone();
                            let pat = self.rules_dns_st.new_rule_pattern.trim().to_string();
                            let pol = self.rules_dns_st.new_rule_policy.clone();
                            if !pat.is_empty() {
                                match self.engine.add_routing_rule(&kind, &pat, &pol) {
                                    Ok(line) => {
                                        self.persist_rule_insert_to_conf(&line);
                                        self.sync_rules_from_engine();
                                        self.set_banner(format!("已添加分流规则: {line}"));
                                    }
                                    Err(e) => self.set_banner(format!("插入规则失败: {e}")),
                                }
                            }
                        }
                        RulesEvent::DeleteRule(idx) => {
                            if self.engine.remove_routing_rule(idx) {
                                self.sync_rules_from_engine();
                                self.set_banner(format!("已移除第 #{} 条规则", idx + 1));
                            }
                        }
                        RulesEvent::RefreshRuleSets => {
                            let eng = self.engine.clone();
                            let banner = self.banner_msg.clone();
                            let ctx_c = ctx.clone();
                            self.engine.spawn_async(async move {
                                let n = eng.refresh_remote_rulesets_now().await;
                                if let Ok(mut b) = banner.lock() {
                                    *b = Some(format!("已完成远程规则集同步（共 {n} 个源）"));
                                }
                                ctx_c.request_repaint();
                            });
                        }
                    }
                }
                NavPage::Dns => {
                    let ev = render_dns_page(ui, &p, &mut self.rules_dns_st);
                    match ev {
                        DnsEvent::None => {}
                        DnsEvent::ApplyPreset(preset) => {
                            match preset {
                                "global" => {
                                    self.rules_dns_st.dns_encrypted_text =
                                        "https://cloudflare-dns.com/dns-query\nhttps://dns.google/dns-query\nquic://dns.adguard-dns.com:853".to_string();
                                    self.rules_dns_st.dns_direct_text = "1.1.1.1\n8.8.8.8".to_string();
                                }
                                "cn" => {
                                    self.rules_dns_st.dns_encrypted_text =
                                        "https://dns.alidns.com/dns-query\nhttps://doh.pub/dns-query".to_string();
                                    self.rules_dns_st.dns_direct_text = "223.5.5.5\n119.29.29.29".to_string();
                                }
                                _ => {
                                    self.rules_dns_st.dns_encrypted_text =
                                        "https://dns.alidns.com/dns-query\nhttps://cloudflare-dns.com/dns-query\nquic://dns.adguard-dns.com:853".to_string();
                                    self.rules_dns_st.dns_direct_text =
                                        "223.5.5.5\n119.29.29.29\n1.1.1.1".to_string();
                                }
                            }
                            self.set_banner("已载入 DNS 预设方案，点击保存即可生效");
                        }
                        DnsEvent::FlushDnsCache => {
                            self.engine.flush_dns();
                            self.set_banner("已清空 DNS 缓存");
                        }
                        DnsEvent::ApplyDnsSettings => {
                            let view = DnsSettingsView {
                                fake_ip_enabled: self.rules_dns_st.dns_fake_ip_enabled,
                                ipv6_dns_enabled: self.rules_dns_st.dns_ipv6_enabled,
                                encrypted_dns_servers: self
                                    .rules_dns_st
                                    .dns_encrypted_text
                                    .lines()
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect(),
                                dns_servers: self
                                    .rules_dns_st
                                    .dns_direct_text
                                    .lines()
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect(),
                            };
                            match self.engine.apply_dns_settings(view) {
                                Ok(()) => self.set_banner("DNS 设置已生效"),
                                Err(e) => self.set_banner(format!("保存 DNS 设置失败: {e}")),
                            }
                        }
                        DnsEvent::RunDnsTest => {
                            if !self.rules_dns_st.dns_testing.swap(true, Ordering::SeqCst) {
                                let dom = self.rules_dns_st.dns_test_domain.clone();
                                let eng = self.engine.clone();
                                let flag = self.rules_dns_st.dns_testing.clone();
                                let out_slot = self.rules_dns_st.dns_test_result.clone();
                                let ctx_c = ctx.clone();
                                std::thread::spawn(move || {
                                    let res = eng.test_dns_query_sync(&dom);
                                    flag.store(false, Ordering::SeqCst);
                                    if let Ok(mut g) = out_slot.lock() {
                                        *g = Some(match res {
                                            Ok((ips, ms)) => {
                                                let joined: Vec<String> =
                                                    ips.iter().take(3).map(|i| i.to_string()).collect();
                                                (true, format!("✓ {} ms -> {}", ms, joined.join(", ")))
                                            }
                                            Err(e) => (false, format!("✗ {e}")),
                                        });
                                    }
                                    ctx_c.request_repaint();
                                });
                            }
                        }
                    }
                }
                NavPage::Connections => {
                    let ev = render_connections_page(ui, &p, &self.cache, &mut self.monitor_st);
                    match ev {
                        ConnectionsEvent::None => {}
                        ConnectionsEvent::KillOne(id) => {
                            self.engine.kill_connection(id);
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("已断开连接 #{id}"));
                        }
                        ConnectionsEvent::KillAll => {
                            let n = self.engine.kill_all_connections();
                            self.monitor_st.demo_conns = false;
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("已断开全部 {n} 条活跃连接"));
                        }
                    }
                }
                NavPage::Logs => {
                    let raw_cnt = self.engine.recent_logs().len();
                    match render_logs_page(ui, &p, &mut self.cache, &mut self.monitor_st, raw_cnt) {
                        LogsEvent::None => {}
                        LogsEvent::ExportLogs(content) => self.handle_export_logs(&content),
                    }
                }
                NavPage::Diagnostics => {
                    if render_diagnostics_page(ui, &p, &self.engine, &self.data_dir) {
                        self.show_tun_wizard = true;
                    }
                }
                NavPage::Settings => {
                    if let Some(msg) = render_themes_page(ui, &p, &mut self.theme_mgr, &mut self.monitor_st) {
                        self.theme_mgr.sync_visuals_if_needed(ctx);
                        self.set_banner(msg);
                    }
                }
            });

        match render_tun_wizard_modal(
            ctx,
            self.show_tun_wizard,
            &mut self.tun_wizard_last_err,
            &p,
            &self.engine,
            &self.data_dir,
        ) {
            TunModalOutcome::None => {}
            TunModalOutcome::Close => self.show_tun_wizard = false,
            TunModalOutcome::Activated(msg) => {
                self.tun_enabled = true;
                self.show_tun_wizard = false;
                self.set_banner(msg);
            }
            TunModalOutcome::Banner(msg) => self.set_banner(msg),
            TunModalOutcome::ExitForElevation => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        self.render_command_palette_modal(ctx, &p);

        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let screen = ctx.screen_rect();
            let layer = egui::LayerId::new(egui::Order::Foreground, egui::Id::new("hajimi_drop_overlay"));
            let painter = ctx.layer_painter(layer);
            painter.rect_filled(screen, Rounding::ZERO, Color32::from_black_alpha(165));
            painter.rect_stroke(
                screen.shrink(18.0_f32),
                Rounding::same(14.0_f32),
                Stroke::new(2.2_f32, p.accent),
            );
            painter.text(
                screen.center(),
                egui::Align2::CENTER_CENTER,
                "松开鼠标导入配置文件",
                egui::FontId::proportional(19.0_f32),
                p.accent,
            );
        }

        // Frameless resize grips with `.constrain(false)` to prevent 2-pass Area bounds clamping repaints
        if !is_maximized {
            let sr = ctx.screen_rect();
            let b = 5.0_f32;
            let c_sz = 12.0_f32;
            let zones = [
                ("rz_nw", Rect::from_min_size(sr.left_top(), Vec2::splat(c_sz)), egui::ResizeDirection::NorthWest, egui::CursorIcon::ResizeNwSe),
                ("rz_ne", Rect::from_min_size(Pos2::new(sr.right() - c_sz, sr.top()), Vec2::splat(c_sz)), egui::ResizeDirection::NorthEast, egui::CursorIcon::ResizeNeSw),
                ("rz_sw", Rect::from_min_size(Pos2::new(sr.left(), sr.bottom() - c_sz), Vec2::splat(c_sz)), egui::ResizeDirection::SouthWest, egui::CursorIcon::ResizeNeSw),
                ("rz_se", Rect::from_min_size(Pos2::new(sr.right() - c_sz, sr.bottom() - c_sz), Vec2::splat(c_sz)), egui::ResizeDirection::SouthEast, egui::CursorIcon::ResizeNwSe),
                ("rz_n", Rect::from_min_max(Pos2::new(sr.left() + c_sz, sr.top()), Pos2::new(sr.right() - c_sz, sr.top() + b)), egui::ResizeDirection::North, egui::CursorIcon::ResizeVertical),
                ("rz_s", Rect::from_min_max(Pos2::new(sr.left() + c_sz, sr.bottom() - b), Pos2::new(sr.right() - c_sz, sr.bottom())), egui::ResizeDirection::South, egui::CursorIcon::ResizeVertical),
                ("rz_w", Rect::from_min_max(Pos2::new(sr.left(), sr.top() + c_sz), Pos2::new(sr.left() + b, sr.bottom() - c_sz)), egui::ResizeDirection::West, egui::CursorIcon::ResizeHorizontal),
                ("rz_e", Rect::from_min_max(Pos2::new(sr.right() - b, sr.top() + c_sz), Pos2::new(sr.right(), sr.bottom() - c_sz)), egui::ResizeDirection::East, egui::CursorIcon::ResizeHorizontal),
            ];
            egui::Area::new(egui::Id::new("hajimi_frameless_resize_grips"))
                .order(egui::Order::Foreground)
                .fixed_pos(Pos2::ZERO)
                .constrain(false)
                .interactable(true)
                .show(ctx, |ui| {
                    ui.set_clip_rect(sr);
                    for (id_s, z_rect, dir, cur) in zones {
                        let r = ui.interact(z_rect, ui.make_persistent_id(id_s), Sense::drag());
                        if r.hovered() {
                            ctx.set_cursor_icon(cur);
                        }
                        if r.drag_started_by(egui::PointerButton::Primary) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
                        }
                    }
                });

            let fg_layer = egui::LayerId::new(egui::Order::Foreground, egui::Id::new("hajimi_frameless_stroke"));
            ctx.layer_painter(fg_layer)
                .rect_stroke(sr, Rounding::ZERO, Stroke::new(1.0_f32, p.border_strong));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.sys_proxy_enabled {
            let (hp, _) = self.current_ports();
            platform::set_os_system_proxy(false, hp);
        }
        if self.tun_enabled {
            platform::deactivate_tun(&self.engine);
        }
        self.engine.stop();
    }
}
