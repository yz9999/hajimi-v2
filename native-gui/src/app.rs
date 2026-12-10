//! Modular Top-Level Desktop Application Orchestrator (`HajimiApp`, `v1.0.3`).

use crate::components::sidebar::render_sidebar;
use crate::components::titlebar::render_frameless_titlebar;
use crate::components::tun_modal::{render_tun_wizard_modal, TunModalOutcome};
use crate::components::widgets::{modal_window_frame, render_modal_backdrop, soft_button};
use crate::pages::dashboard::{render_dashboard, DashboardEvent, DashboardProps};
use crate::pages::monitor::{
    render_connections_page, render_diagnostics_page, render_logs_page, render_themes_page,
    ConnectionsEvent, DiagnosticsEvent, LogsEvent, MonitorState,
};
use crate::pages::profiles::{
    render_profiles_page, ProfilesEvent, ProfilesPageState, SavedSubscriptionEntry,
    SubscriptionStoreFile,
};
use crate::pages::proxies::{
    render_proxies_page, NodeConfigForm, NodeSortMode, PolicyGroupForm, ProxiesEvent,
    ProxiesPageState,
};
use crate::pages::rules_dns::{render_dns_page, render_rules_page, DnsEvent, RulesDnsState, RulesEvent};
use crate::platform;
use crate::state::{parse_rules_from_conf, NavPage, RuleViewRow, UiRuntimeCache};
use crate::theme::{NavLayoutMode, Palette, ThemeManager};
use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, Layout, Margin, Pos2, Rect,
    RichText, Rounding, Sense, Stroke, Vec2,
};
use hajimi_core::{DnsSettingsView, FetchedSubscriptionResult, RuntimeEngine, TrafficMorphMode};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_CONF_TEXT: &str = include_str!("../../hajimi.example.conf");

#[derive(Debug, Clone)]
struct SubFetchJob {
    url: String,
    preferred_name: Option<String>,
    existing_filename: Option<String>,
    apply_to_engine: bool,
    is_auto: bool,
}

fn current_local_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day_s = (secs + 8 * 3600) % 86400;
    format!("{:02}:{:02}:{:02}", (day_s / 3600) % 24, (day_s % 3600) / 60, day_s % 60)
}

fn is_file_newer_than(candidate: &Path, reference: &Path, slack: Duration) -> bool {
    let Ok(cand_m) = fs::metadata(candidate).and_then(|m| m.modified()) else {
        return false;
    };
    let Ok(ref_m) = fs::metadata(reference).and_then(|m| m.modified()) else {
        return false;
    };
    cand_m
        .duration_since(ref_m)
        .map(|diff| diff > slack)
        .unwrap_or(false)
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct DesktopSettingsFile {
    #[serde(default)]
    core_log_enabled: bool,
    #[serde(default)]
    outbound_mode: Option<String>,
    #[serde(default)]
    global_outbound: Option<String>,
    #[serde(default)]
    group_selections: BTreeMap<String, String>,
    #[serde(default)]
    active_group_tab: Option<String>,
    #[serde(default)]
    traffic_morph_mode: Option<String>,
    #[serde(default)]
    hide_ipv6_nodes: bool,
    #[serde(default)]
    global_sort_mode: Option<String>,
    #[serde(default)]
    rule_sort_mode: Option<String>,
    #[serde(default)]
    theme_code: Option<String>,
    #[serde(default)]
    nav_layout_override: Option<String>,
}

pub struct StartupFlags {
    pub auto_enable_tun: bool,
    pub force_enable_core_log: bool,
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
    core_log_enabled: bool,
    tun_enabled: bool,
    tun_activating: Arc<AtomicBool>,
    tun_async_result: Arc<Mutex<Option<Result<String, String>>>>,
    pending_startup_tun: bool,
    autostart_enabled: bool,
    show_tun_wizard: bool,
    tun_wizard_last_err: Option<String>,
    testing_latency: Arc<AtomicBool>,
    fetching_sub: Arc<AtomicBool>,
    sub_fetch_result: Arc<Mutex<Option<(SubFetchJob, Result<FetchedSubscriptionResult, String>)>>>,
    pending_sub_jobs: VecDeque<SubFetchJob>,
    last_auto_sub_check: Instant,
    cache_dirty_async: Arc<AtomicBool>,

    show_cmd_palette: bool,
    cmd_palette_query: String,
    cmd_palette_focus_pending: bool,

    proxies_st: ProxiesPageState,
    profiles_st: ProfilesPageState,
    rules_dns_st: RulesDnsState,
    monitor_st: MonitorState,

    file_dialog_busy: Arc<AtomicBool>,
    picked_import_file_result: Arc<Mutex<Option<(Option<PathBuf>, bool)>>>,
    banner_msg: Arc<Mutex<Option<String>>>,
}

fn load_system_cjk_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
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
        let recovered_orphan_proxy = platform::recover_orphaned_system_proxy_on_startup(&data_dir);
        let conf_path = data_dir.join("hajimi.conf");
        if !conf_path.exists() {
            let _ = platform::write_private_atomic(&conf_path, DEFAULT_CONF_TEXT.as_bytes());
        }
        let _ = platform::extract_bundled_windows_binaries(&data_dir);

        let ui_settings_path = data_dir.join("ui_settings.json");
        let saved_ui_settings: DesktopSettingsFile = fs::read_to_string(&ui_settings_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let core_log_enabled = flags.force_enable_core_log || saved_ui_settings.core_log_enabled;

        let mut profiles_st = ProfilesPageState::default();
        let sub_store_path = data_dir.join("subscriptions.json");
        if let Ok(raw_subs) = fs::read_to_string(&sub_store_path) {
            if let Ok(mut parsed_store) = serde_json::from_str::<SubscriptionStoreFile>(&raw_subs) {
                // SEC-H04: scrub any path-traversal or malformed filenames in persisted subscription metadata.
                parsed_store.items.retain_mut(|it| {
                    if let Some(clean_fn) = platform::sanitize_safe_profile_filename(&it.filename) {
                        it.filename = clean_fn;
                        true
                    } else {
                        false
                    }
                });
                parsed_store.active_filename = parsed_store
                    .active_filename
                    .and_then(|f| platform::sanitize_safe_profile_filename(&f));
                parsed_store.local_source_paths.retain(|k, v| {
                    platform::sanitize_safe_profile_filename(k).is_some() && !v.trim().is_empty()
                });
                parsed_store.sub_overrides.retain(|k, _| {
                    platform::sanitize_safe_profile_filename(k).is_some()
                });
                profiles_st.sub_store = parsed_store;
            }
        }

        let conf_text = fs::read_to_string(&conf_path).unwrap_or_else(|_| DEFAULT_CONF_TEXT.to_string());
        let engine = RuntimeEngine::new();
        engine.set_core_log_enabled(core_log_enabled);
        let cache_dirty_async = Arc::new(AtomicBool::new(false));
        {
            let wakeup_ctx = cc.egui_ctx.clone();
            let wakeup_dirty = cache_dirty_async.clone();
            engine.set_log_wakeup(Arc::new(move || {
                wakeup_dirty.store(true, Ordering::Release);
                wakeup_ctx.request_repaint();
            }));
        }
        let _ = engine.try_load_mmdb_from_dir(&data_dir);
        if engine.load_config(&conf_text).is_err() {
            let mut recovered = false;
            if let Some(ref active_fn) = profiles_st.sub_store.active_filename {
                let fallback_p = data_dir.join("profiles").join(active_fn);
                if let Ok(arch_txt) = fs::read_to_string(&fallback_p) {
                    recovered = engine.import_any_local_profile(&arch_txt, true).is_ok();
                }
            }
            if !recovered {
                let _ = engine.load_config(DEFAULT_CONF_TEXT);
            }
        }

        // Bidirectional external profile sync on startup: if the user edited the linked external
        // `.yaml` / `.conf` file in an external editor while Hajimi was closed, pick up their edits!
        let mut ext_sync_banner: Option<String> = None;
        if flags.import_file.is_none() && profiles_st.sub_store.sync_back_external_file {
            if let Some(ref active_fn) = profiles_st.sub_store.active_filename {
                let is_url_sub = profiles_st
                    .sub_store
                    .items
                    .iter()
                    .any(|it| &it.filename == active_fn);
                if !is_url_sub {
                    if let Some(ext_str) = profiles_st.sub_store.local_source_paths.get(active_fn) {
                        let ext_pb = PathBuf::from(ext_str);
                        if ext_pb != conf_path
                            && ext_pb.is_file()
                            && is_file_newer_than(&ext_pb, &conf_path, Duration::from_secs(2))
                        {
                            if let Ok(ext_raw) = fs::read_to_string(&ext_pb) {
                                match engine.import_any_local_profile(&ext_raw, true) {
                                    Ok(_) => {
                                        let profiles_dir = data_dir.join("profiles");
                                        let _ = platform::create_private_dir_all(&profiles_dir);
                                        let _ = platform::write_private_atomic(
                                            &profiles_dir.join(active_fn),
                                            ext_raw.as_bytes(),
                                        );
                                        if let Ok(js) = engine.export_profile_json_pretty() {
                                            let _ = platform::write_private_atomic(&conf_path, js.as_bytes());
                                        }
                                        ext_sync_banner = Some(format!(
                                            "检测到原外部配置文件 [{active_fn}] 已更新，已自动同步最新修改"
                                        ));
                                    }
                                    Err(e) => {
                                        ext_sync_banner = Some(format!(
                                            "原外部配置文件语法有误，已保留上次有效配置: {e}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Restore persisted kernel routing & DPI morphing state before binding inbound ports
        if let Some(ref mm) = saved_ui_settings.traffic_morph_mode {
            engine.set_traffic_morph_mode(TrafficMorphMode::from_str_opt(mm));
        }
        if let Some(ref saved_mode) = saved_ui_settings.outbound_mode {
            engine.set_outbound_mode(saved_mode);
        }
        for (gname, member) in &saved_ui_settings.group_selections {
            let _ = engine.select_group_policy(gname, member);
        }
        if let Some(ref go) = saved_ui_settings.global_outbound {
            if go == "DIRECT"
                || engine.get_outbound_node(go).is_some()
                || engine.get_policy_group(go).is_some()
            {
                engine.set_global_policy(go);
            }
        }
        engine.set_core_log_enabled(core_log_enabled);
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

        let tun_enabled = false;
        let show_tun_wizard = flags.open_wizard;
        let tun_wizard_last_err = None;
        let init_banner: Option<String> = if flags.auto_enable_tun {
            Some("正在后台激活 TUN 虚拟网卡...".to_string())
        } else if recovered_orphan_proxy {
            Some("检测到上次异常退出残留的系统代理，已自动为您恢复直连网络".to_string())
        } else {
            ext_sync_banner
        };

        let mut theme_mgr = ThemeManager::new();
        if let Some(ref tcode) = saved_ui_settings.theme_code {
            theme_mgr.select_by_code(tcode);
        }
        if let Some(ref lay_key) = saved_ui_settings.nav_layout_override {
            theme_mgr.layout_override = NavLayoutMode::from_key(lay_key);
        }
        theme_mgr.sync_visuals_if_needed(&cc.egui_ctx);
        let cache = UiRuntimeCache::new(&engine);

        let mut proxies_st = ProxiesPageState::default();
        if let Some(ref ag) = saved_ui_settings.active_group_tab {
            if !ag.trim().is_empty() {
                proxies_st.active_group = ag.clone();
            }
        }
        proxies_st.hide_ipv6_nodes = saved_ui_settings.hide_ipv6_nodes;
        if let Some(ref gs) = saved_ui_settings.global_sort_mode {
            proxies_st.global_sort_mode = NodeSortMode::from_key(gs);
        }
        if let Some(ref rs) = saved_ui_settings.rule_sort_mode {
            proxies_st.rule_sort_mode = NodeSortMode::from_key(rs);
        }

        let mut rules_dns_st = RulesDnsState::default();
        rules_dns_st.cached_rules = parse_rules_from_conf(&conf_text);

        let mut monitor_st = MonitorState::default();
        monitor_st.demo_conns = flags.demo_conns;
        let autostart_enabled = platform::query_os_autostart_enabled();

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
            core_log_enabled,
            tun_enabled,
            tun_activating: Arc::new(AtomicBool::new(false)),
            tun_async_result: Arc::new(Mutex::new(None)),
            pending_startup_tun: flags.auto_enable_tun,
            autostart_enabled,
            show_tun_wizard,
            tun_wizard_last_err,
            testing_latency: Arc::new(AtomicBool::new(false)),
            fetching_sub: Arc::new(AtomicBool::new(false)),
            sub_fetch_result: Arc::new(Mutex::new(None)),
            pending_sub_jobs: VecDeque::new(),
            last_auto_sub_check: Instant::now(),
            cache_dirty_async,
            show_cmd_palette: false,
            cmd_palette_query: String::new(),
            cmd_palette_focus_pending: false,
            proxies_st,
            profiles_st,
            rules_dns_st,
            monitor_st,
            file_dialog_busy: Arc::new(AtomicBool::new(false)),
            picked_import_file_result: Arc::new(Mutex::new(None)),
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
        self.save_desktop_settings();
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
        self.save_desktop_settings();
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

    fn save_subscription_store(&self) {
        let path = self.data_dir.join("subscriptions.json");
        match serde_json::to_string_pretty(&self.profiles_st.sub_store) {
            Ok(json_s) => {
                if let Err(e) = platform::write_private_atomic(&path, json_s.as_bytes()) {
                    self.set_banner(format!("保存订阅列表失败 ({}): {e}", path.display()));
                }
            }
            Err(e) => self.set_banner(format!("序列化订阅列表失败: {e}")),
        }
    }

    fn enqueue_sub_job(&mut self, job: SubFetchJob, ctx: &egui::Context) {
        self.pending_sub_jobs.push_back(job);
        self.kick_next_sub_job(ctx);
    }

    fn kick_next_sub_job(&mut self, ctx: &egui::Context) {
        if self.fetching_sub.load(Ordering::Acquire) {
            return;
        }
        let Some(job) = self.pending_sub_jobs.pop_front() else {
            self.profiles_st.updating_sub_url = None;
            return;
        };
        if self.fetching_sub.swap(true, Ordering::SeqCst) {
            self.pending_sub_jobs.push_front(job);
            return;
        }
        self.profiles_st.fetching_remote_sub = true;
        self.profiles_st.updating_sub_url = Some(job.url.clone());
        if !job.is_auto {
            self.profiles_st.sub_feedback = None;
            self.set_banner(format!("正在同步订阅 {} ...", job.preferred_name.as_deref().unwrap_or(&job.url)));
        }
        let eng = self.engine.clone();
        let busy_flag = self.fetching_sub.clone();
        let out_slot = self.sub_fetch_result.clone();
        let ctx_c = ctx.clone();
        let url_to_fetch = job.url.clone();

        self.engine.spawn_async(async move {
            // Fetch and validate in an isolated parse pass (`apply_to_engine = false`) so the UI thread
            // can atomically merge user subscription overrides & preserve policy selections on completion.
            let res = eng.fetch_subscription_with_apply(&url_to_fetch, false).await;
            if let Ok(mut slot) = out_slot.lock() {
                *slot = Some((job, res));
            }
            busy_flag.store(false, Ordering::SeqCst);
            ctx_c.request_repaint();
        });
    }

    fn refresh_saved_profiles(&mut self) {
        let dir = self.data_dir.join("profiles");
        let _ = platform::create_private_dir_all(&dir);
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
                                "Domain" | "DomainExact" | "domain" => "DOMAIN",
                                "DomainKeyword" | "domain-keyword" => "DOMAIN-KEYWORD",
                                "GeoSite" | "geosite" => "GEOSITE",
                                "IpCidr" | "ip-cidr" => "IP-CIDR",
                                "GeoIp" | "geoip" => "GEOIP",
                                "ProcessName" | "process-name" => "PROCESS-NAME",
                                "DstPort" | "dst-port" => "DST-PORT",
                                "NetworkProto" | "network" => "NETWORK",
                                "RuleSet" | "rule-set" => "RULE-SET",
                                other => other,
                            };
                            let pat = if let Some(s) = v.as_str() {
                                s.to_string()
                            } else if let Some(obj) = v.as_object() {
                                if let (Some(net), Some(plen)) = (
                                    obj.get("network").and_then(|x| x.as_str()),
                                    obj.get("prefix_len").and_then(|x| x.as_u64()),
                                ) {
                                    format!("{net}/{plen}")
                                } else {
                                    v.to_string()
                                }
                            } else {
                                v.to_string()
                            };
                            rows.push(RuleViewRow {
                                kind: kind_norm.to_string(),
                                pattern: pat,
                                policy: pol,
                            });
                        }
                    }
                }
            }
            self.rules_dns_st.cached_rules = rows;
        }
    }

    fn active_url_subscription_filename(&self) -> Option<String> {
        let active_fn = self.profiles_st.sub_store.active_filename.as_deref()?;
        if self
            .profiles_st
            .sub_store
            .items
            .iter()
            .any(|it| it.filename == active_fn)
        {
            Some(active_fn.to_string())
        } else {
            None
        }
    }

    /// Re-applies user-customized overrides (`deleted_nodes`, `renamed_from`, `edited_nodes`,
    /// `custom_nodes`, and `relay_overrides` / `underlying-proxy`) onto `eng` after a URL
    /// subscription refresh so airport updates never wipe local edits.
    fn merge_subscription_overrides_on_engine(&self, eng: &RuntimeEngine, sub_fn: &str) -> usize {
        let Some(ov) = self.profiles_st.sub_store.sub_overrides.get(sub_fn) else {
            return 0;
        };
        let mod_cnt = ov.modification_count();
        if mod_cnt == 0 && ov.renamed_from.is_empty() {
            return 0;
        }

        // 1. Re-delete nodes explicitly removed by the user
        for del_name in &ov.deleted_nodes {
            let _ = eng.delete_outbound_node(del_name);
        }

        // 2. Pass 1: materialize renamed, edited, and custom nodes (temporarily deferring relay
        //    links to Pass 2 so cross-references between custom & renamed nodes always resolve).
        let mut rotated_remote_nodes: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for (orig_name, new_name) in &ov.renamed_from {
            if let Some(mut fresh_orig) = eng.get_outbound_node(orig_name) {
                if let Some(edited_spec) = ov.edited_nodes.get(new_name) {
                    if fresh_orig.server != edited_spec.server || fresh_orig.port != edited_spec.port {
                        // Airport rotated server IP/port: keep fresh endpoint/credentials under user's chosen name
                        fresh_orig.name = new_name.clone();
                        fresh_orig.extra.remove("underlying-proxy");
                        fresh_orig.extra.remove("dialer-proxy");
                        let _ = eng.upsert_outbound_node(Some(orig_name), fresh_orig);
                        rotated_remote_nodes.insert(new_name.clone());
                    } else {
                        let mut spec_no_relay = edited_spec.clone();
                        spec_no_relay.extra.remove("underlying-proxy");
                        spec_no_relay.extra.remove("dialer-proxy");
                        let _ = eng.upsert_outbound_node(Some(orig_name), spec_no_relay);
                    }
                } else {
                    fresh_orig.name = new_name.clone();
                    let _ = eng.upsert_outbound_node(Some(orig_name), fresh_orig);
                }
            }
        }

        for (name, edited_spec) in &ov.edited_nodes {
            if rotated_remote_nodes.contains(name) {
                continue;
            }
            if let Some(fresh_spec) = eng.get_outbound_node(name) {
                if fresh_spec.server == edited_spec.server && fresh_spec.port == edited_spec.port {
                    let mut spec_no_relay = edited_spec.clone();
                    spec_no_relay.extra.remove("underlying-proxy");
                    spec_no_relay.extra.remove("dialer-proxy");
                    let _ = eng.upsert_outbound_node(Some(name), spec_no_relay);
                }
            }
        }

        for custom_spec in ov.custom_nodes.values() {
            let mut c_no_relay = custom_spec.clone();
            c_no_relay.extra.remove("underlying-proxy");
            c_no_relay.extra.remove("dialer-proxy");
            let _ = eng.upsert_outbound_node(None, c_no_relay);
        }

        // 3. Pass 2: re-attach `underlying-proxy` (`代理转发`) links across custom & subscription nodes
        for (name, custom_spec) in &ov.custom_nodes {
            if let Some(raw_relay) = custom_spec
                .opt("underlying-proxy")
                .or_else(|| custom_spec.opt("dialer-proxy"))
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
            {
                let mapped_relay = ov
                    .renamed_from
                    .get(raw_relay)
                    .cloned()
                    .unwrap_or_else(|| raw_relay.to_string());
                if let Some(mut cur_spec) = eng.get_outbound_node(name) {
                    cur_spec
                        .extra
                        .insert("underlying-proxy".to_string(), mapped_relay.clone());
                    cur_spec
                        .extra
                        .insert("dialer-proxy".to_string(), mapped_relay);
                    let _ = eng.upsert_outbound_node(Some(name), cur_spec);
                }
            }
        }

        for (name, relay_target) in &ov.relay_overrides {
            if let Some(mut cur_spec) = eng.get_outbound_node(name) {
                if relay_target.trim().is_empty() {
                    cur_spec.extra.remove("underlying-proxy");
                    cur_spec.extra.remove("dialer-proxy");
                } else {
                    let mapped_relay = ov
                        .renamed_from
                        .get(relay_target.trim())
                        .cloned()
                        .unwrap_or_else(|| relay_target.trim().to_string());
                    cur_spec
                        .extra
                        .insert("underlying-proxy".to_string(), mapped_relay.clone());
                    cur_spec
                        .extra
                        .insert("dialer-proxy".to_string(), mapped_relay);
                }
                let _ = eng.upsert_outbound_node(Some(name), cur_spec);
            }
        }

        mod_cnt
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
                let profiles_dir = self.data_dir.join("profiles");
                let canon_profiles = profiles_dir.canonicalize().ok();
                let canon_src = src_path.canonicalize().ok();
                let is_inside_profiles_dir = src_path.parent() == Some(profiles_dir.as_path())
                    || canon_src
                        .as_ref()
                        .zip(canon_profiles.as_ref())
                        .map(|(sp, pd)| sp.parent() == Some(pd.as_path()))
                        .unwrap_or(false);
                let is_conf_file = src_path == self.conf_path
                    || canon_src
                        .as_ref()
                        .zip(self.conf_path.canonicalize().ok().as_ref())
                        .map(|(a, b)| a == b)
                        .unwrap_or(false);
                let is_external_source = !is_inside_profiles_dir && !is_conf_file;

                let raw_fname = src_path
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "local_profile.yaml".to_string());
                let mut archive_fname = platform::sanitize_safe_profile_filename(&raw_fname)
                    .unwrap_or_else(|| "local_profile.yaml".to_string());
                if is_external_source
                    && self
                        .profiles_st
                        .sub_store
                        .items
                        .iter()
                        .any(|it| it.filename == archive_fname)
                {
                    if let Some(prefixed) =
                        platform::sanitize_safe_profile_filename(&format!("local_{archive_fname}"))
                    {
                        archive_fname = prefixed;
                    }
                }

                if is_external_source {
                    let resolved_ext = if src_path.is_absolute() {
                        src_path.to_path_buf()
                    } else {
                        std::env::current_dir()
                            .map(|cwd| cwd.join(src_path))
                            .unwrap_or_else(|_| src_path.to_path_buf())
                    };
                    self.profiles_st
                        .sub_store
                        .local_source_paths
                        .insert(archive_fname.clone(), resolved_ext.to_string_lossy().into_owned());
                }

                let mut write_warn: Option<String> = None;
                if save_to_library || is_external_source {
                    if let Err(e) = platform::create_private_dir_all(&profiles_dir) {
                        write_warn = Some(format!("创建配置库目录失败: {e}"));
                    } else {
                        let dst = profiles_dir.join(&archive_fname);
                        if dst != src_path {
                            let to_save = if self.profiles_st.local_import_apply_rules {
                                Ok(raw.clone())
                            } else {
                                self.engine.export_profile_for_filename(&archive_fname)
                            };
                            match to_save {
                                Ok(txt) => {
                                    if let Err(e) = platform::write_private_atomic(&dst, txt.as_bytes()) {
                                        write_warn = Some(format!("保存配置存档失败: {e}"));
                                    }
                                }
                                Err(e) => write_warn = Some(e),
                            }
                        }
                    }
                    self.refresh_saved_profiles();
                }

                match self.engine.export_profile_json_pretty() {
                    Ok(js) => {
                        if let Err(e) = platform::write_private_atomic(&self.conf_path, js.as_bytes()) {
                            write_warn = Some(format!("写入主配置失败: {e}"));
                        }
                    }
                    Err(e) => write_warn = Some(format!("导出主配置失败: {e}")),
                }

                self.sync_rules_from_engine();
                self.sync_dns_from_engine();
                self.cache.refresh_now(&self.engine);
                self.profiles_st.sub_store.active_filename = Some(archive_fname.clone());
                self.profiles_st.sub_url_input.clear();
                let mut ok_msg = format!(
                    "✓ 已加载 [{archive_fname}] · {fmt_label}（{p_cnt} 个节点 / {r_cnt} 条规则）"
                );
                if let Some(w) = write_warn {
                    ok_msg.push_str(&format!("（注意：{w}）"));
                }
                self.profiles_st.sub_feedback = Some((true, ok_msg.clone()));
                self.set_banner(ok_msg);
                self.save_subscription_store();
                self.save_desktop_settings();
            }
            Err(e) => self.set_banner(format!("解析本地文件失败: {e}")),
        }
    }

    fn spawn_tun_activation(&mut self, ctx: &egui::Context) {
        if self.tun_enabled || self.tun_activating.swap(true, Ordering::SeqCst) {
            return;
        }
        self.tun_wizard_last_err = None;
        self.set_banner("正在后台创建 TUN 虚拟网卡并配置防环路系统路由...");
        let eng = self.engine.clone();
        let dir = self.data_dir.clone();
        let active_flag = self.tun_activating.clone();
        let res_slot = self.tun_async_result.clone();
        let ctx_c = ctx.clone();

        let _ = std::thread::Builder::new()
            .name("hajimi-tun-activator".to_string())
            .spawn(move || {
                let res = platform::try_activate_tun(&eng, &dir);
                if let Ok(mut g) = res_slot.lock() {
                    *g = Some(res);
                }
                active_flag.store(false, Ordering::SeqCst);
                ctx_c.request_repaint();
            });
    }

    fn spawn_unix_service_install_and_activate(&mut self, ctx: &egui::Context) {
        #[cfg(not(windows))]
        {
            if self.tun_activating.swap(true, Ordering::SeqCst) {
                return;
            }
            self.tun_wizard_last_err = None;
            self.set_banner("请在系统弹窗中确认管理员授权以启用特权守护服务...");
            let eng = self.engine.clone();
            let dir = self.data_dir.clone();
            let active_flag = self.tun_activating.clone();
            let res_slot = self.tun_async_result.clone();
            let ctx_c = ctx.clone();

            let _ = std::thread::Builder::new()
                .name("hajimi-unix-elevate".to_string())
                .spawn(move || {
                    let res = platform::install_and_start_unix_service_blocking(&dir)
                        .and_then(|()| platform::try_activate_tun(&eng, &dir));
                    if let Ok(mut g) = res_slot.lock() {
                        *g = Some(res);
                    }
                    active_flag.store(false, Ordering::SeqCst);
                    ctx_c.request_repaint();
                });
        }
        #[cfg(windows)]
        {
            let _ = ctx;
        }
    }

    fn handle_windows_uac_relaunch(&mut self, ctx: &egui::Context) {
        // Clear OS system proxy before stopping ports so neither UAC cancellation nor the new
        // TUN-mode instance can leave an orphaned 127.0.0.1 proxy entry (audit 4.1).
        if self.sys_proxy_enabled {
            let (hp, _) = self.current_ports();
            platform::set_os_system_proxy(false, hp);
            self.sys_proxy_enabled = false;
        }
        // Release proxy ports BEFORE spawning the elevated instance so it binds 7890/7891 with zero conflict!
        self.engine.stop();
        if platform::relaunch_self_elevated_for_tun(&self.data_dir) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            let _ = self.engine.start();
            self.set_banner("已取消 UAC 管理员提权授权");
        }
    }

    fn save_desktop_settings(&self) {
        let morph_key = match self.engine.traffic_morph_mode() {
            TrafficMorphMode::Off => "off",
            TrafficMorphMode::Balanced => "balanced",
            TrafficMorphMode::Stealth => "stealth",
        };
        let st = DesktopSettingsFile {
            core_log_enabled: self.core_log_enabled,
            outbound_mode: Some(self.engine.outbound_mode()),
            global_outbound: Some(self.engine.global_policy()),
            group_selections: self.engine.group_selections_snapshot(),
            active_group_tab: if self.proxies_st.active_group.trim().is_empty() {
                None
            } else {
                Some(self.proxies_st.active_group.clone())
            },
            traffic_morph_mode: Some(morph_key.to_string()),
            hide_ipv6_nodes: self.proxies_st.hide_ipv6_nodes,
            global_sort_mode: Some(self.proxies_st.global_sort_mode.as_key().to_string()),
            rule_sort_mode: Some(self.proxies_st.rule_sort_mode.as_key().to_string()),
            theme_code: self.theme_mgr.active_theme_code().map(str::to_string),
            nav_layout_override: self
                .theme_mgr
                .layout_override
                .map(|m| m.as_key().to_string()),
        };
        if let Ok(raw) = serde_json::to_string_pretty(&st) {
            let path = self.data_dir.join("ui_settings.json");
            if let Err(e) = platform::write_private_atomic(&path, raw.as_bytes()) {
                self.set_banner(format!("保存界面设置失败 ({}): {e}", path.display()));
            }
        }
    }

    fn apply_core_log_enabled(&mut self, enabled: bool) {
        self.core_log_enabled = enabled;
        self.engine.set_core_log_enabled(enabled);
        if !enabled {
            self.monitor_st.log_only_errors = false;
            self.monitor_st.log_filter.clear();
        }
        self.cache.refresh_now(&self.engine);
        self.set_banner(if enabled {
            "已开启内核日志实时记录"
        } else {
            "已关闭内核日志（彻底静默 · 零性能损耗）"
        });
        self.save_desktop_settings();
    }

    fn try_persist_active_profile_to_disk(&mut self) -> Result<(), String> {
        let mut non_fatal_warns: Vec<String> = Vec::new();

        if let Some(raw_active) = self.profiles_st.sub_store.active_filename.clone() {
            if let Some(safe_fn) = platform::sanitize_safe_profile_filename(&raw_active) {
                let is_url_sub = self
                    .profiles_st
                    .sub_store
                    .items
                    .iter()
                    .any(|it| it.filename == safe_fn);

                // 1) Sync back to original external configuration file first (keeps `conf_path` mtime >= `ext_path` mtime)
                if !is_url_sub && self.profiles_st.sub_store.sync_back_external_file {
                    if let Some(ext_str) = self
                        .profiles_st
                        .sub_store
                        .local_source_paths
                        .get(&safe_fn)
                        .cloned()
                    {
                        let ext_path = PathBuf::from(&ext_str);
                        if ext_path != self.conf_path
                            && ext_path.parent().map(|p| p.is_dir()).unwrap_or(false)
                        {
                            match self.engine.export_profile_for_filename(&ext_str) {
                                Ok(ext_text) => {
                                    if let Err(e) =
                                        platform::write_private_atomic(&ext_path, ext_text.as_bytes())
                                            .or_else(|_| fs::write(&ext_path, ext_text.as_bytes()))
                                    {
                                        non_fatal_warns.push(format!(
                                            "回写原外部文件失败 ({}): {e}",
                                            ext_path.display()
                                        ));
                                    }
                                }
                                Err(e) => non_fatal_warns.push(format!("生成原格式配置失败: {e}")),
                            }
                        }
                    }
                }

                // 2) Sync internal library archive `data_dir/profiles/<safe_fn>` in its native extension format
                let profiles_dir = self.data_dir.join("profiles");
                if let Err(e) = platform::create_private_dir_all(&profiles_dir) {
                    non_fatal_warns.push(format!("创建配置库目录失败: {e}"));
                } else {
                    let archive_path = profiles_dir.join(&safe_fn);
                    match self.engine.export_profile_for_filename(&safe_fn) {
                        Ok(arch_text) => {
                            if let Err(e) =
                                platform::write_private_atomic(&archive_path, arch_text.as_bytes())
                            {
                                non_fatal_warns.push(format!("更新配置库存档失败: {e}"));
                            }
                        }
                        Err(e) => non_fatal_warns.push(format!("导出配置库存档失败: {e}")),
                    }
                }

                // 3) Keep URL subscription card's displayed node/rule counts accurate after local edits
                if is_url_sub {
                    let (p_cnt, r_cnt) = self.engine.profile_counts();
                    let mut changed_meta = false;
                    for it in &mut self.profiles_st.sub_store.items {
                        if it.filename == safe_fn
                            && (it.proxy_count != p_cnt || it.rule_count != r_cnt)
                        {
                            it.proxy_count = p_cnt;
                            it.rule_count = r_cnt;
                            changed_meta = true;
                        }
                    }
                    if changed_meta {
                        self.save_subscription_store();
                    }
                }
            }
        }

        // 4) Always write primary runtime snapshot (`data_dir/hajimi.conf`) last
        let json_text = self
            .engine
            .export_profile_json_pretty()
            .map_err(|e| format!("导出当前配置失败: {e}"))?;
        platform::write_private_atomic(&self.conf_path, json_text.as_bytes())
            .map_err(|e| format!("保存当前配置失败 ({}): {e}", self.conf_path.display()))?;

        if non_fatal_warns.is_empty() {
            Ok(())
        } else {
            Err(non_fatal_warns.join("；"))
        }
    }

    fn persist_active_profile_to_disk(&mut self) {
        if let Err(e) = self.try_persist_active_profile_to_disk() {
            self.set_banner(e);
        }
    }

    fn spawn_latency_probe(&mut self, ctx: &egui::Context) {
        if self.testing_latency.swap(true, Ordering::SeqCst) {
            return;
        }
        self.set_banner("正在执行全节点延迟测试...");
        let eng = self.engine.clone();
        let flag = self.testing_latency.clone();
        let dirty_flag = self.cache_dirty_async.clone();
        let banner = self.banner_msg.clone();
        let ctx_c = ctx.clone();
        self.engine.spawn_async(async move {
            let map = eng.probe_all_nodes_latency().await;
            let ok_cnt = map
                .values()
                .filter(|&&v| v < hajimi_core::LATENCY_TIMEOUT_MS)
                .count();
            let timeout_cnt = map.len().saturating_sub(ok_cnt);
            flag.store(false, Ordering::SeqCst);
            dirty_flag.store(true, Ordering::SeqCst);
            if let Ok(mut b) = banner.lock() {
                *b = Some(if timeout_cnt == 0 {
                    format!("延迟测试完成：全部 {ok_cnt} 个节点可达")
                } else {
                    format!("延迟测试完成：{ok_cnt} 个节点可达，{timeout_cnt} 个超时")
                });
            }
            ctx_c.request_repaint();
        });
    }

    fn handle_open_edit_node(&mut self, node_name: &str) {
        if let Some(spec) = self.engine.get_outbound_node(node_name) {
            self.proxies_st.form = NodeConfigForm::from_node_spec(&spec);
            self.proxies_st.relay_search_query.clear();
            self.proxies_st.modal_err = None;
            self.proxies_st.show_node_modal = true;
            return;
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
                if let Some(sub_fn) = self.active_url_subscription_filename() {
                    if let Some(saved_spec) = self.engine.get_outbound_node(&saved_name) {
                        let relay_val = saved_spec
                            .opt("underlying-proxy")
                            .or_else(|| saved_spec.opt("dialer-proxy"))
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
                            .unwrap_or("")
                            .to_string();
                        let ov = self
                            .profiles_st
                            .sub_store
                            .sub_overrides
                            .entry(sub_fn)
                            .or_default();
                        ov.deleted_nodes.remove(&saved_name);
                        if let Some(ref old_name) = original_name {
                            let old_trimmed = old_name.trim();
                            if !old_trimmed.is_empty() && old_trimmed != saved_name {
                                ov.deleted_nodes.remove(old_trimmed);
                                let was_custom = ov.custom_nodes.remove(old_trimmed).is_some();
                                ov.edited_nodes.remove(old_trimmed);
                                ov.relay_overrides.remove(old_trimmed);
                                for r in ov.relay_overrides.values_mut() {
                                    if r == old_trimmed {
                                        *r = saved_name.clone();
                                    }
                                }
                                for cspec in ov.custom_nodes.values_mut().chain(ov.edited_nodes.values_mut()) {
                                    if cspec.opt("underlying-proxy") == Some(old_trimmed)
                                        || cspec.opt("dialer-proxy") == Some(old_trimmed)
                                    {
                                        cspec
                                            .extra
                                            .insert("underlying-proxy".to_string(), saved_name.clone());
                                        cspec
                                            .extra
                                            .insert("dialer-proxy".to_string(), saved_name.clone());
                                    }
                                }
                                if was_custom {
                                    ov.custom_nodes.insert(saved_name.clone(), saved_spec);
                                } else {
                                    let mut updated_existing_origin = false;
                                    for v in ov.renamed_from.values_mut() {
                                        if v == old_trimmed {
                                            *v = saved_name.clone();
                                            updated_existing_origin = true;
                                        }
                                    }
                                    if !updated_existing_origin {
                                        ov.renamed_from
                                            .insert(old_trimmed.to_string(), saved_name.clone());
                                    }
                                    ov.edited_nodes.insert(saved_name.clone(), saved_spec);
                                    ov.relay_overrides.insert(saved_name.clone(), relay_val);
                                }
                            } else if ov.custom_nodes.contains_key(&saved_name) {
                                ov.custom_nodes.insert(saved_name.clone(), saved_spec);
                            } else {
                                ov.edited_nodes.insert(saved_name.clone(), saved_spec);
                                ov.relay_overrides.insert(saved_name.clone(), relay_val);
                            }
                        } else {
                            ov.custom_nodes.insert(saved_name.clone(), saved_spec);
                        }
                        self.save_subscription_store();
                    }
                }
                self.proxies_st.show_node_modal = false;
                self.proxies_st.modal_err = None;
                self.cache.refresh_now(&self.engine);
                self.set_banner(if original_name.is_some() {
                    format!("已更新节点配置 [{saved_name}]")
                } else {
                    format!("已添加节点 [{saved_name}]")
                });
                self.persist_active_profile_to_disk();
                self.save_desktop_settings();
            }
            Err(err) => {
                self.proxies_st.modal_err = Some(err);
            }
        }
    }

    fn handle_open_new_group(&mut self) {
        let mut gf = PolicyGroupForm::default();
        if let Some(first_node) = self.cache.proxies.first() {
            gf.members = vec![first_node.name.clone(), "DIRECT".to_string()];
        }
        self.proxies_st.group_form = gf;
        self.proxies_st.group_modal_err = None;
        self.proxies_st.show_group_modal = true;
    }

    fn handle_open_edit_group(&mut self, group_name: &str) {
        if let Some(spec) = self.engine.get_policy_group(group_name) {
            self.proxies_st.group_form = PolicyGroupForm::from_group_spec(&spec, false, None);
            self.proxies_st.group_modal_err = None;
            self.proxies_st.show_group_modal = true;
        } else {
            self.set_banner(format!("未找到策略组 [{group_name}]"));
        }
    }

    fn handle_duplicate_group(&mut self, group_name: &str) {
        if let Some(spec) = self.engine.get_policy_group(group_name) {
            let copy_name = self.engine.unique_policy_group_copy_name(group_name);
            self.proxies_st.group_form = PolicyGroupForm::from_group_spec(&spec, true, Some(copy_name));
            self.proxies_st.group_modal_err = None;
            self.proxies_st.show_group_modal = true;
        } else {
            self.set_banner(format!("未找到要复制的策略组 [{group_name}]"));
        }
    }

    fn handle_save_group_modal(
        &mut self,
        original_name: Option<String>,
        spec: hajimi_core::config::PolicyGroupSpec,
    ) {
        let saved_name = spec.name.clone();
        match self.engine.upsert_policy_group(original_name.as_deref(), spec) {
            Ok(()) => {
                self.proxies_st.show_group_modal = false;
                self.proxies_st.group_modal_err = None;
                self.proxies_st.active_group = saved_name.clone();
                self.sync_rules_from_engine();
                self.cache.refresh_now(&self.engine);
                self.set_banner(if original_name.is_some() {
                    format!("已保存并应用策略组 [{saved_name}]")
                } else {
                    format!("已新增并应用策略组 [{saved_name}]")
                });
                self.persist_active_profile_to_disk();
                self.save_desktop_settings();
            }
            Err(err) => {
                self.proxies_st.group_modal_err = Some(err);
            }
        }
    }

    fn handle_delete_group(&mut self, group_name: &str) {
        match self.engine.delete_policy_group(group_name) {
            Ok(msg) => {
                self.sync_rules_from_engine();
                self.cache.refresh_now(&self.engine);
                if let Some(first_g) = self.cache.groups.first() {
                    if !self.cache.groups.iter().any(|g| g.name == self.proxies_st.active_group) {
                        self.proxies_st.active_group = first_g.name.clone();
                    }
                }
                self.set_banner(msg);
                self.persist_active_profile_to_disk();
                self.save_desktop_settings();
            }
            Err(err) => {
                self.set_banner(format!("删除策略组失败: {err}"));
            }
        }
    }

    fn handle_remove_member_from_group(&mut self, group_name: &str, member: &str) {
        let Some(mut spec) = self.engine.get_policy_group(group_name) else {
            return;
        };
        if spec.members.len() <= 1 {
            self.set_banner("策略组至少需保留 1 个成员".to_string());
            return;
        }
        spec.members.retain(|m| m != member);
        if let Err(e) = self.engine.upsert_policy_group(Some(group_name), spec) {
            self.set_banner(format!("移除策略组成员失败: {e}"));
        } else {
            self.cache.refresh_now(&self.engine);
            self.set_banner(format!("已从策略组 [{group_name}] 移除 [{member}]"));
            self.persist_active_profile_to_disk();
        }
    }

    fn handle_import_share_links(&mut self, raw: &str) {
        match self.engine.import_share_links(raw) {
            Ok(names) => {
                if let Some(sub_fn) = self.active_url_subscription_filename() {
                    let ov = self
                        .profiles_st
                        .sub_store
                        .sub_overrides
                        .entry(sub_fn)
                        .or_default();
                    for n in &names {
                        if let Some(spec) = self.engine.get_outbound_node(n) {
                            ov.deleted_nodes.remove(n);
                            ov.custom_nodes.insert(n.clone(), spec);
                        }
                    }
                    self.save_subscription_store();
                }
                let cnt = names.len();
                let preview = names.into_iter().take(3).collect::<Vec<_>>().join("、");
                self.proxies_st.share_links_input.clear();
                self.proxies_st.share_modal_err = None;
                self.proxies_st.show_share_modal = false;
                self.cache.refresh_now(&self.engine);
                self.set_banner(format!("成功通过分享链接导入 {cnt} 个节点（{preview}）"));
                self.persist_active_profile_to_disk();
                self.save_desktop_settings();
            }
            Err(err) => {
                self.proxies_st.share_modal_err = Some(err);
            }
        }
    }

    fn spawn_pick_import_file_dialog(&mut self, ctx: &egui::Context, fallback_to_profiles: bool) {
        if self.file_dialog_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let busy = self.file_dialog_busy.clone();
        let slot = self.picked_import_file_result.clone();
        let ctx_c = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("hajimi-file-picker".to_string())
            .spawn(move || {
                let picked = platform::pick_local_subscription_file();
                if let Ok(mut g) = slot.lock() {
                    *g = Some((picked, fallback_to_profiles));
                }
                busy.store(false, Ordering::SeqCst);
                ctx_c.request_repaint();
            });
    }

    fn handle_export_logs(&mut self, ctx: &egui::Context, log_text: String) {
        if self.file_dialog_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let default_name = format!("hajimi-logs-{ts}.log");
        let busy = self.file_dialog_busy.clone();
        let banner = self.banner_msg.clone();
        let ctx_c = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("hajimi-log-export".to_string())
            .spawn(move || {
                if let Some(dst) = platform::save_log_file_dialog(&default_name) {
                    let msg = match fs::write(&dst, log_text) {
                        Ok(()) => format!("日志已导出至: {}", dst.display()),
                        Err(e) => format!("保存日志文件失败: {e}"),
                    };
                    if let Ok(mut b) = banner.lock() {
                        *b = Some(msg);
                    }
                }
                busy.store(false, Ordering::SeqCst);
                ctx_c.request_repaint();
            });
    }

    fn render_command_palette_modal(&mut self, ctx: &egui::Context, p: &Palette) {
        if !self.show_cmd_palette {
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.show_cmd_palette = false;
            return;
        }

        let backdrop_clicked = render_modal_backdrop(ctx, "hajimi_cmdk_backdrop", p);

        let mut close_now = false;
        let mut pick_mode: Option<&'static str> = None;
        let mut pick_morph: Option<TrafficMorphMode> = None;
        let mut pick_page: Option<NavPage> = None;
        let mut pick_node: Option<String> = None;
        let mut pick_theme: Option<usize> = None;
        let mut run_probe = false;
        let mut flush_dns = false;
        let mut toggle_core_log: Option<bool> = None;

        let scr = ctx.screen_rect();
        let cmdk_w = (scr.width() - 48.0_f32).clamp(420.0_f32, 560.0_f32);
        let cmdk_h = (scr.height() - 96.0_f32).clamp(300.0_f32, 390.0_f32);
        let k_sc = platform::shortcut_label("K");
        let win_resp = egui::Window::new(format!("{k_sc} 快捷命令"))
            .id(egui::Id::new("hajimi_cmdk_modal_win"))
            .order(egui::Order::Middle)
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0_f32, 48.0_f32))
            .fixed_size(Vec2::new(cmdk_w, cmdk_h))
            .frame(modal_window_frame(p, 18.0_f32, 15.0_f32))
            .show(ctx, |ui| {
                ui.visuals_mut().extreme_bg_color = if p.is_light { p.elevated } else { p.panel };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&k_sc).size(13.0_f32).monospace().strong().color(p.accent));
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
                    .max_height((cmdk_h - 68.0_f32).max(200.0_f32))
                    .show(ui, |ui| {
                        let cmd_r = format!("执行节点延迟测试 ({})", platform::shortcut_label("R"));
                        let cmd_2 = format!("跳转至节点矩阵 ({})", platform::shortcut_label("2"));
                        let cmd_4 = format!("跳转至分流规则 ({})", platform::shortcut_label("4"));
                        let cmd_7 = format!("跳转至内核日志 ({})", platform::shortcut_label("7"));
                        let cmd_9 = format!("跳转至主题外观 ({})", platform::shortcut_label("9"));
                        let log_toggle_lbl = if self.core_log_enabled {
                            "关闭内核日志（彻底静默省性能）"
                        } else {
                            "开启内核日志实时记录"
                        };
                        let quick_cmds: [(&str, &str, u8); 13] = [
                            ("切换为【规则分流】模式", "MODE · RULE", 1),
                            ("切换为【全局代理】模式", "MODE · GLOBAL", 2),
                            ("切换为【全局直连】模式", "MODE · DIRECT", 3),
                            (cmd_r.as_str(), "ACTION · PROBE", 4),
                            ("清空 DNS 缓存", "ACTION · DNS", 5),
                            (log_toggle_lbl, "ACTION · LOG", 12),
                            ("包长整形：握手重分帧 Balanced", "DPI · BALANCED", 9),
                            ("包长整形：全周期隐匿 Stealth", "DPI · STEALTH", 10),
                            ("包长整形：直通模式 Off", "DPI · OFF", 11),
                            (cmd_2.as_str(), "NAV · PROXIES", 6),
                            (cmd_4.as_str(), "NAV · RULES", 7),
                            (cmd_7.as_str(), "NAV · LOGS", 13),
                            (cmd_9.as_str(), "NAV · THEMES", 8),
                        ];

                        for (title, tag, code) in quick_cmds {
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
                                    12 => toggle_core_log = Some(!self.core_log_enabled),
                                    13 => pick_page = Some(NavPage::Logs),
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
                                Some(ms) if ms == hajimi_core::LATENCY_TIMEOUT_MS => {
                                    format!("{} · 超时", n.proto_badge)
                                }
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
            self.save_desktop_settings();
        }
        if let Some(tidx) = pick_theme {
            self.theme_mgr.select(tidx);
            self.theme_mgr.sync_visuals_if_needed(ctx);
            if let Some(t) = self.theme_mgr.themes.get(tidx) {
                self.set_banner(format!("已应用主题：{} {}", t.code, t.name));
            }
            self.save_desktop_settings();
        }
        if run_probe {
            self.spawn_latency_probe(ctx);
        }
        if flush_dns {
            self.engine.flush_dns();
            self.set_banner("已清空加密 DNS 与 Fake-IP 缓存");
        }
        if let Some(en) = toggle_core_log {
            self.apply_core_log_enabled(en);
        }
        if backdrop_clicked {
            if let Some(ref inner) = win_resp {
                if !ctx
                    .input(|i| i.pointer.interact_pos())
                    .map(|pos| inner.response.rect.contains(pos))
                    .unwrap_or(false)
                {
                    close_now = true;
                }
            }
        }
        if close_now {
            self.show_cmd_palette = false;
        }
    }
}

impl eframe::App for HajimiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.theme_mgr.sync_visuals_if_needed(ctx);

        if self.pending_startup_tun {
            self.pending_startup_tun = false;
            self.spawn_tun_activation(ctx);
        }

        let picked_import = self
            .picked_import_file_result
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some((picked_opt, fallback_to_profiles)) = picked_import {
            if let Some(picked) = picked_opt {
                self.profiles_st.local_file_path_input = picked.display().to_string();
                self.import_local_file(&picked, true);
            } else if fallback_to_profiles {
                self.page = NavPage::Profiles;
                self.cache.mark_dirty();
            }
        }

        if let Ok(mut slot) = self.tun_async_result.lock() {
            if let Some(res) = slot.take() {
                match res {
                    Ok(msg) => {
                        self.tun_enabled = true;
                        self.show_tun_wizard = false;
                        self.tun_wizard_last_err = None;
                        self.cache.refresh_now(&self.engine);
                        self.set_banner(msg);
                    }
                    Err(err) => {
                        self.tun_enabled = false;
                        hajimi_core::klog!(self.engine, "ERROR", "TUN activation failed: {err}");
                        self.tun_wizard_last_err = Some(err.clone());
                        self.show_tun_wizard = true;
                        self.cache.refresh_now(&self.engine);
                        self.set_banner(format!("TUN 开启未完成: {err}"));
                    }
                }
            }
        }

        self.profiles_st.fetching_remote_sub = self.fetching_sub.load(Ordering::Relaxed);
        let completed_sub = self
            .sub_fetch_result
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some((job, sub_outcome)) = completed_sub {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            match sub_outcome {
                Ok(res) => {
                    let target_filename = job
                        .existing_filename
                        .as_deref()
                        .and_then(platform::sanitize_safe_profile_filename)
                        .or_else(|| platform::sanitize_safe_profile_filename(&res.suggested_filename))
                        .unwrap_or_else(|| "subscription.yaml".to_string());
                    let display_name = job.preferred_name.clone().unwrap_or_else(|| {
                        target_filename
                            .strip_suffix(".yaml")
                            .or_else(|| target_filename.strip_suffix(".yml"))
                            .or_else(|| target_filename.strip_suffix(".conf"))
                            .or_else(|| target_filename.strip_suffix(".txt"))
                            .unwrap_or(&target_filename)
                            .to_string()
                    });
                    self.profiles_st
                        .sub_store
                        .local_source_paths
                        .remove(&target_filename);

                    let was_same_active = self.profiles_st.sub_store.active_filename.as_deref()
                        == Some(target_filename.as_str());
                    let mut merged_proxy_cnt = res.proxy_count;
                    let mut merged_rule_cnt = res.rule_count;
                    let mut merged_ov_cnt = 0usize;
                    let mut disk_err: Option<String> = None;

                    if job.apply_to_engine {
                        let prev_dns = self.engine.dns_settings();
                        let prev_groups = self.engine.group_selections_snapshot();
                        let prev_global = self.engine.global_policy();

                        match self.engine.import_any_local_profile(&res.raw_content, true) {
                            Ok(_) => {
                                let _ = self.engine.apply_dns_settings(prev_dns);
                                merged_ov_cnt = self
                                    .merge_subscription_overrides_on_engine(&self.engine, &target_filename);
                                if was_same_active {
                                    let renamed_map = self
                                        .profiles_st
                                        .sub_store
                                        .sub_overrides
                                        .get(&target_filename)
                                        .map(|o| &o.renamed_from);
                                    for (g, m) in prev_groups {
                                        let mapped_m = renamed_map
                                            .and_then(|rm| rm.get(&m))
                                            .unwrap_or(&m);
                                        let _ = self.engine.select_group_policy(&g, mapped_m);
                                    }
                                    let mapped_global = renamed_map
                                        .and_then(|rm| rm.get(&prev_global))
                                        .cloned()
                                        .unwrap_or(prev_global);
                                    if mapped_global == "DIRECT"
                                        || self.engine.get_outbound_node(&mapped_global).is_some()
                                        || self.engine.get_policy_group(&mapped_global).is_some()
                                    {
                                        self.engine.set_global_policy(&mapped_global);
                                    }
                                }
                                let (pc, rc) = self.engine.profile_counts();
                                merged_proxy_cnt = pc;
                                merged_rule_cnt = rc;
                            }
                            Err(e) => {
                                disk_err = Some(format!("应用订阅配置失败: {e}"));
                            }
                        }
                    }

                    if let Some(existing) = self
                        .profiles_st
                        .sub_store
                        .items
                        .iter_mut()
                        .find(|it| it.url == job.url)
                    {
                        existing.proxy_count = merged_proxy_cnt;
                        existing.rule_count = merged_rule_cnt;
                        existing.updated_unix_secs = now_unix;
                    } else {
                        self.profiles_st.sub_store.items.push(SavedSubscriptionEntry {
                            name: display_name.clone(),
                            url: job.url.clone(),
                            filename: target_filename.clone(),
                            proxy_count: merged_proxy_cnt,
                            rule_count: merged_rule_cnt,
                            updated_unix_secs: now_unix,
                        });
                        self.profiles_st.sub_url_input.clear();
                    }

                    if job.apply_to_engine {
                        self.profiles_st.sub_store.active_filename = Some(target_filename.clone());
                        if let Err(e) = self.try_persist_active_profile_to_disk() {
                            disk_err = Some(e);
                        }
                        self.sync_rules_from_engine();
                        self.sync_dns_from_engine();
                        self.cache.refresh_now(&self.engine);
                        self.save_desktop_settings();
                    } else {
                        let profiles_dir = self.data_dir.join("profiles");
                        if let Err(e) = platform::create_private_dir_all(&profiles_dir) {
                            disk_err = Some(format!("创建配置目录失败: {e}"));
                        } else {
                            let saved_path = profiles_dir.join(&target_filename);
                            let has_overrides = self
                                .profiles_st
                                .sub_store
                                .sub_overrides
                                .get(&target_filename)
                                .map(|ov| ov.modification_count() > 0 || !ov.renamed_from.is_empty())
                                .unwrap_or(false);
                            let content_to_write = if has_overrides {
                                let tmp_eng = RuntimeEngine::new();
                                if tmp_eng.import_any_local_profile(&res.raw_content, true).is_ok() {
                                    merged_ov_cnt =
                                        self.merge_subscription_overrides_on_engine(&tmp_eng, &target_filename);
                                    let (pc, rc) = tmp_eng.profile_counts();
                                    if let Some(it) = self
                                        .profiles_st
                                        .sub_store
                                        .items
                                        .iter_mut()
                                        .find(|i| i.filename == target_filename)
                                    {
                                        it.proxy_count = pc;
                                        it.rule_count = rc;
                                        merged_proxy_cnt = pc;
                                        merged_rule_cnt = rc;
                                    }
                                    tmp_eng
                                        .export_profile_for_filename(&target_filename)
                                        .unwrap_or_else(|_| res.raw_content.clone())
                                } else {
                                    res.raw_content.clone()
                                }
                            } else {
                                res.raw_content.clone()
                            };
                            if let Err(e) =
                                platform::write_private_atomic(&saved_path, content_to_write.as_bytes())
                            {
                                disk_err = Some(format!("保存订阅缓存失败: {e}"));
                            }
                        }
                    }

                    self.refresh_saved_profiles();

                    let route_note = match res.via_proxy {
                        Some(ref p) => format!("经代理 [{p}]"),
                        None => "直连".to_string(),
                    };
                    let ov_note = if merged_ov_cnt > 0 {
                        format!(" · 已保留 {merged_ov_cnt} 项本地编辑")
                    } else {
                        String::new()
                    };
                    let mut msg = format!(
                        "✓ 订阅 [{display_name}] 更新成功 · {merged_proxy_cnt} 节点 / {merged_rule_cnt} 规则{ov_note} ({route_note})"
                    );
                    if let Some(de) = disk_err {
                        msg.push_str(&format!("（注意：{de}）"));
                    }
                    self.profiles_st.sub_feedback = Some((true, msg.clone()));
                    self.set_banner(msg);
                    self.save_subscription_store();
                }
                Err(err) => {
                    let fail_msg = format!("✗ 订阅更新失败: {err}");
                    if !job.is_auto {
                        self.profiles_st.sub_feedback = Some((false, fail_msg.clone()));
                    }
                    self.set_banner(fail_msg);
                }
            }
            self.profiles_st.fetching_remote_sub = !self.pending_sub_jobs.is_empty();
            self.kick_next_sub_job(ctx);
        }

        // Periodic background auto-update check for saved URL subscriptions
        if self.profiles_st.sub_store.auto_update_enabled
            && !self.fetching_sub.load(Ordering::Relaxed)
            && self.pending_sub_jobs.is_empty()
            && self.last_auto_sub_check.elapsed() >= Duration::from_secs(20)
        {
            self.last_auto_sub_check = Instant::now();
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let interval_secs = (self.profiles_st.sub_store.auto_update_interval_mins.max(15) as u64) * 60;
            let active_fn = self.profiles_st.sub_store.active_filename.clone();
            let mut due_jobs = Vec::new();
            for item in &mut self.profiles_st.sub_store.items {
                if now_unix.saturating_sub(item.updated_unix_secs) >= interval_secs {
                    // Advance timestamp upfront so transient network errors wait before retrying
                    item.updated_unix_secs = now_unix;
                    let apply_now = active_fn.as_deref() == Some(item.filename.as_str());
                    due_jobs.push(SubFetchJob {
                        url: item.url.clone(),
                        preferred_name: Some(item.name.clone()),
                        existing_filename: Some(item.filename.clone()),
                        apply_to_engine: apply_now,
                        is_auto: true,
                    });
                }
            }
            if !due_jobs.is_empty() {
                self.save_subscription_store();
                for jb in due_jobs {
                    self.pending_sub_jobs.push_back(jb);
                }
                self.kick_next_sub_job(ctx);
            }
        }

        if ctx.input(|i| i.viewport().minimized == Some(true)) {
            ctx.request_repaint_after(Duration::from_millis(5000));
            return;
        }

        if ctx.input(|i| platform::is_primary_shortcut_mod(&i.modifiers) && i.key_pressed(egui::Key::K)) {
            self.show_cmd_palette = !self.show_cmd_palette;
            if self.show_cmd_palette {
                self.cmd_palette_query.clear();
                self.cmd_palette_focus_pending = true;
            }
        } else if !ctx.wants_keyboard_input() {
            let mut trigger_probe = false;
            let mut shortcut_page = None;
            ctx.input(|i| {
                if platform::is_primary_shortcut_mod(&i.modifiers) {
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

        if self.cache_dirty_async.swap(false, Ordering::SeqCst) {
            self.cache.mark_dirty();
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
        let is_tun_busy = self.tun_activating.load(Ordering::Relaxed);
        let is_sub_busy = self.fetching_sub.load(Ordering::Relaxed);
        let is_rules_busy = self.rules_dns_st.ruleset_updating.load(Ordering::Relaxed)
            || self.rules_dns_st.geoip_updating.load(Ordering::Relaxed);
        let repaint_ms = if is_tun_busy || is_sub_busy || is_rules_busy {
            100
        } else if !focused && traffic_idle {
            5000
        } else if !focused {
            2500
        } else if traffic_idle {
            match self.page {
                NavPage::Logs if self.cache.core_log_enabled => 550,
                NavPage::Dashboard | NavPage::Connections => 2000,
                _ => 4000,
            }
        } else {
            match self.page {
                NavPage::Logs if self.cache.core_log_enabled => 450,
                NavPage::Dashboard | NavPage::Connections => 900,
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
                        self.persist_active_profile_to_disk();
                    }
                }
            }
        }

        let mut p = self.theme_mgr.palette();
        crate::platform::ensure_windows_hwnd_class_icon_once();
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
            self.save_desktop_settings();
        }
        if let Some(np) = tb_out.nav_page {
            self.page = np;
            self.cache.mark_dirty();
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
            self.save_desktop_settings();
        }
        if let Some(np) = sb_act.new_page {
            self.page = np;
            self.cache.mark_dirty();
        }

        let banner_snapshot = self.banner_msg.lock().ok().and_then(|g| g.clone());
        if let Some(msg) = banner_snapshot {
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
                            egui::Label::new(RichText::new(&msg).size(11.8_f32).color(p.text_secondary))
                                .truncate(),
                        );
                    });
                });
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
                            tun_activating: is_tun_busy,
                            autostart_enabled: self.autostart_enabled,
                        },
                    );
                    match ev {
                        DashboardEvent::None => {}
                        DashboardEvent::SetOutboundMode(m) => self.apply_mode_change(m),
                        DashboardEvent::ToggleSysProxy(v) => {
                            self.sys_proxy_enabled = v;
                            platform::set_os_system_proxy_async(v, http_port);
                            if v {
                                hajimi_core::klog!(self.engine, "INFO", "System proxy enabled (127.0.0.1:{http_port})");
                            } else {
                                hajimi_core::klog!(self.engine, "INFO", "System proxy disabled");
                            }
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(if v {
                                format!("已开启系统代理 (127.0.0.1:{http_port})")
                            } else {
                                "已关闭系统代理".to_string()
                            });
                        }
                        DashboardEvent::ToggleTun(v) => {
                            if v {
                                let rd = self.engine.check_tun_readiness(&self.data_dir);
                                if rd.driver_ready && rd.privilege_ready && rd.egress_ready {
                                    self.spawn_tun_activation(ctx);
                                } else {
                                    self.show_tun_wizard = true;
                                }
                            } else {
                                platform::deactivate_tun(&self.engine);
                                self.tun_enabled = false;
                                self.set_banner("已关闭 TUN 虚拟网卡");
                            }
                        }
                        DashboardEvent::ToggleAutostart(v) => {
                            self.autostart_enabled = v;
                            platform::set_os_autostart_async(v);
                            self.set_banner(if v { "已启用开机自启" } else { "已关闭开机自启" });
                        }
                        DashboardEvent::SetMorphMode(mode) => self.apply_morph_mode(mode),
                        DashboardEvent::OpenTunWizard => self.show_tun_wizard = true,
                        DashboardEvent::SwitchGlobalNode(node) => {
                            self.engine.set_global_policy(&node);
                            let _ = self.engine.kill_all_connections();
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("全局节点已切换为 [{node}]"));
                            self.save_desktop_settings();
                        }
                        DashboardEvent::SwitchRulePrimaryNode(grp, node) => {
                            self.engine.select_group_policy(&grp, &node);
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("策略组 [{grp}] 已切换为 [{node}]"));
                            self.save_desktop_settings();
                        }
                        DashboardEvent::Navigate(pg) => self.page = pg,
                        DashboardEvent::BrowseImportFile => {
                            self.spawn_pick_import_file_dialog(ctx, true);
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
                    let prev_proxies_prefs = (
                        self.proxies_st.active_group.clone(),
                        self.proxies_st.hide_ipv6_nodes,
                        self.proxies_st.global_sort_mode,
                        self.proxies_st.rule_sort_mode,
                    );
                    let ev = render_proxies_page(
                        ui,
                        &p,
                        &self.cache,
                        &mut self.proxies_st,
                        self.testing_latency.load(Ordering::Relaxed),
                    );
                    let cur_proxies_prefs = (
                        self.proxies_st.active_group.as_str(),
                        self.proxies_st.hide_ipv6_nodes,
                        self.proxies_st.global_sort_mode,
                        self.proxies_st.rule_sort_mode,
                    );
                    let mut prefs_dirty = (
                        prev_proxies_prefs.0.as_str(),
                        prev_proxies_prefs.1,
                        prev_proxies_prefs.2,
                        prev_proxies_prefs.3,
                    ) != cur_proxies_prefs;
                    match ev {
                        ProxiesEvent::None => {}
                        ProxiesEvent::SelectGlobalNode(node) => {
                            self.engine.set_global_policy(&node);
                            let _ = self.engine.kill_all_connections();
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("全局出站节点已切换至: {node}"));
                            prefs_dirty = true;
                        }
                        ProxiesEvent::SelectGroupMember { group, member } => {
                            self.engine.select_group_policy(&group, &member);
                            self.cache.refresh_now(&self.engine);
                            self.set_banner(format!("策略组 [{group}] 已切换至: {member}"));
                            prefs_dirty = true;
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
                                if let Some(sub_fn) = self.active_url_subscription_filename() {
                                    let ov = self
                                        .profiles_st
                                        .sub_store
                                        .sub_overrides
                                        .entry(sub_fn)
                                        .or_default();
                                    let was_custom = ov.custom_nodes.remove(&node).is_some();
                                    ov.edited_nodes.remove(&node);
                                    ov.relay_overrides.remove(&node);
                                    let mut orig_to_delete: Vec<String> = Vec::new();
                                    ov.renamed_from.retain(|orig, cur_name| {
                                        if cur_name == &node {
                                            orig_to_delete.push(orig.clone());
                                            false
                                        } else {
                                            true
                                        }
                                    });
                                    if !orig_to_delete.is_empty() {
                                        for orig in orig_to_delete {
                                            ov.deleted_nodes.insert(orig);
                                        }
                                    } else if !was_custom {
                                        ov.deleted_nodes.insert(node.clone());
                                    }
                                    ov.relay_overrides.retain(|_, r| r != &node);
                                    for spec in
                                        ov.edited_nodes.values_mut().chain(ov.custom_nodes.values_mut())
                                    {
                                        if spec.opt("underlying-proxy") == Some(node.as_str())
                                            || spec.opt("dialer-proxy") == Some(node.as_str())
                                        {
                                            spec.extra.remove("underlying-proxy");
                                            spec.extra.remove("dialer-proxy");
                                        }
                                    }
                                    self.save_subscription_store();
                                }
                                self.cache.refresh_now(&self.engine);
                                self.set_banner(format!("已删除节点 [{node}]"));
                                self.persist_active_profile_to_disk();
                                prefs_dirty = true;
                            }
                        }
                        ProxiesEvent::OpenNewGroupModal => self.handle_open_new_group(),
                        ProxiesEvent::OpenEditGroupModal(grp) => self.handle_open_edit_group(&grp),
                        ProxiesEvent::DuplicateGroupModal(grp) => self.handle_duplicate_group(&grp),
                        ProxiesEvent::SaveGroupModal { original_name, spec } => {
                            self.handle_save_group_modal(original_name, spec)
                        }
                        ProxiesEvent::DeleteGroup(grp) => self.handle_delete_group(&grp),
                        ProxiesEvent::RemoveMemberFromGroup { group, member } => {
                            self.handle_remove_member_from_group(&group, &member)
                        }
                        ProxiesEvent::ImportShareLinks(raw) => self.handle_import_share_links(&raw),
                    }
                    if prefs_dirty {
                        self.save_desktop_settings();
                    }
                }
                NavPage::Profiles => {
                    let ev = render_profiles_page(ui, &p, &mut self.profiles_st);
                    match ev {
                        ProfilesEvent::None => {}
                        ProfilesEvent::PickLocalFile => {
                            self.spawn_pick_import_file_dialog(ctx, false);
                        }
                        ProfilesEvent::ImportLocalPath(pb) => {
                            let profiles_dir = self.data_dir.join("profiles");
                            let reload_target = if pb.parent() == Some(profiles_dir.as_path()) {
                                let fn_opt = pb
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .and_then(platform::sanitize_safe_profile_filename);
                                let is_currently_active = fn_opt.as_deref()
                                    == self.profiles_st.sub_store.active_filename.as_deref();
                                fn_opt
                                    .and_then(|f| {
                                        self.profiles_st.sub_store.local_source_paths.get(&f)
                                    })
                                    .map(PathBuf::from)
                                    .filter(|ext_p| {
                                        self.profiles_st.sub_store.sync_back_external_file
                                            && ext_p.is_file()
                                            && (is_currently_active
                                                || is_file_newer_than(
                                                    ext_p,
                                                    &pb,
                                                    Duration::from_secs(1),
                                                ))
                                    })
                                    .unwrap_or(pb)
                            } else {
                                pb
                            };
                            self.import_local_file(&reload_target, true);
                        }
                        ProfilesEvent::DeleteSavedProfile(pb) => {
                            let profiles_dir = self.data_dir.join("profiles");
                            let valid_name = pb
                                .file_name()
                                .and_then(|s| s.to_str())
                                .and_then(platform::sanitize_safe_profile_filename);
                            if pb.parent() == Some(profiles_dir.as_path()) {
                                if let Some(fname) = valid_name {
                                    let mut store_dirty = false;
                                    if self.profiles_st.sub_store.active_filename.as_deref()
                                        == Some(fname.as_str())
                                    {
                                        self.profiles_st.sub_store.active_filename = None;
                                        store_dirty = true;
                                    }
                                    if self
                                        .profiles_st
                                        .sub_store
                                        .local_source_paths
                                        .remove(&fname)
                                        .is_some()
                                    {
                                        store_dirty = true;
                                    }
                                    if self
                                        .profiles_st
                                        .sub_store
                                        .sub_overrides
                                        .remove(&fname)
                                        .is_some()
                                    {
                                        store_dirty = true;
                                    }
                                    if store_dirty {
                                        self.save_subscription_store();
                                    }
                                    let _ = fs::remove_file(profiles_dir.join(&fname));
                                    self.refresh_saved_profiles();
                                    self.set_banner("已移除本地配置存档");
                                }
                            }
                        }
                        ProfilesEvent::FetchRemoteUrl => {
                            let url = self.profiles_st.sub_url_input.trim().to_string();
                            if !url.is_empty() {
                                let existing = self
                                    .profiles_st
                                    .sub_store
                                    .items
                                    .iter()
                                    .find(|it| it.url == url)
                                    .cloned();
                                self.enqueue_sub_job(
                                    SubFetchJob {
                                        url,
                                        preferred_name: existing.as_ref().map(|x| x.name.clone()),
                                        existing_filename: existing.as_ref().map(|x| x.filename.clone()),
                                        apply_to_engine: true,
                                        is_auto: false,
                                    },
                                    ctx,
                                );
                            }
                        }
                        ProfilesEvent::ManualUpdateSubscription(idx) => {
                            if let Some(item) = self.profiles_st.sub_store.items.get(idx).cloned() {
                                let apply_now = self.profiles_st.sub_store.active_filename.as_deref()
                                    == Some(item.filename.as_str())
                                    || self.profiles_st.sub_store.active_filename.is_none();
                                self.enqueue_sub_job(
                                    SubFetchJob {
                                        url: item.url,
                                        preferred_name: Some(item.name),
                                        existing_filename: Some(item.filename),
                                        apply_to_engine: apply_now,
                                        is_auto: false,
                                    },
                                    ctx,
                                );
                            }
                        }
                        ProfilesEvent::UpdateAllSubscriptions => {
                            let items = self.profiles_st.sub_store.items.clone();
                            let active_fn = self.profiles_st.sub_store.active_filename.clone();
                            for item in items {
                                let apply_now = active_fn.as_deref() == Some(item.filename.as_str());
                                self.pending_sub_jobs.push_back(SubFetchJob {
                                    url: item.url,
                                    preferred_name: Some(item.name),
                                    existing_filename: Some(item.filename),
                                    apply_to_engine: apply_now,
                                    is_auto: false,
                                });
                            }
                            self.profiles_st.updating_sub_url = Some("*".to_string());
                            self.kick_next_sub_job(ctx);
                        }
                        ProfilesEvent::ActivateSubscription(idx) => {
                            if let Some(item) = self.profiles_st.sub_store.items.get(idx).cloned() {
                                let safe_fn = platform::sanitize_safe_profile_filename(&item.filename);
                                let pbuf_opt = safe_fn.as_ref().map(|f| self.data_dir.join("profiles").join(f));
                                if let Some(pbuf) = pbuf_opt.filter(|p| p.is_file()) {
                                    self.import_local_file(&pbuf, false);
                                } else {
                                    self.enqueue_sub_job(
                                        SubFetchJob {
                                            url: item.url,
                                            preferred_name: Some(item.name),
                                            existing_filename: safe_fn,
                                            apply_to_engine: true,
                                            is_auto: false,
                                        },
                                        ctx,
                                    );
                                }
                            }
                        }
                        ProfilesEvent::DeleteSubscription(idx) => {
                            if idx < self.profiles_st.sub_store.items.len() {
                                let removed = self.profiles_st.sub_store.items.remove(idx);
                                if self.profiles_st.sub_store.active_filename.as_deref()
                                    == Some(removed.filename.as_str())
                                {
                                    self.profiles_st.sub_store.active_filename = None;
                                }
                                self.profiles_st
                                    .sub_store
                                    .sub_overrides
                                    .remove(&removed.filename);
                                self.profiles_st
                                    .sub_store
                                    .local_source_paths
                                    .remove(&removed.filename);
                                if let Some(safe_fn) = platform::sanitize_safe_profile_filename(&removed.filename) {
                                    let _ = fs::remove_file(self.data_dir.join("profiles").join(safe_fn));
                                }
                                self.save_subscription_store();
                                self.refresh_saved_profiles();
                                self.set_banner(format!("已删除订阅 [{}]", removed.name));
                            }
                        }
                        ProfilesEvent::SaveAutoUpdateSettings => {
                            let msg = if self.profiles_st.sub_store.auto_update_enabled {
                                format!(
                                    "已开启 URL 订阅自动更新（每 {} 小时检测同步）",
                                    self.profiles_st.sub_store.auto_update_interval_mins / 60
                                )
                            } else {
                                "已关闭 URL 订阅自动更新".to_string()
                            };
                            self.set_banner(msg);
                            self.save_subscription_store();
                        }
                        ProfilesEvent::SaveSyncExternalSetting => {
                            self.save_subscription_store();
                            if self.profiles_st.sub_store.sync_back_external_file {
                                match self.try_persist_active_profile_to_disk() {
                                    Ok(()) => self.set_banner(
                                        "已开启自动回写原外部配置文件（当前配置改动已同步写回）",
                                    ),
                                    Err(e) => self.set_banner(format!(
                                        "已开启自动回写原外部配置文件（注意：{e}）"
                                    )),
                                }
                            } else {
                                self.set_banner(
                                    "已关闭回写原外部配置文件（后续编辑仅保存在软件内部配置库）",
                                );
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
                                        self.sync_rules_from_engine();
                                        self.set_banner(format!("已添加分流规则: {line}"));
                                        self.persist_active_profile_to_disk();
                                    }
                                    Err(e) => self.set_banner(format!("插入规则失败: {e}")),
                                }
                            }
                        }
                        RulesEvent::DeleteRule(idx) => {
                            if self.engine.remove_routing_rule(idx) {
                                self.sync_rules_from_engine();
                                self.set_banner(format!("已移除第 #{} 条规则", idx + 1));
                                self.persist_active_profile_to_disk();
                            }
                        }
                        RulesEvent::RefreshRuleSets => {
                            if !self.rules_dns_st.ruleset_updating.swap(true, Ordering::SeqCst) {
                                if let Ok(mut fb) = self.rules_dns_st.rules_feedback.lock() {
                                    *fb = None;
                                }
                                self.set_banner("正在并发更新远程规则集...");
                                ctx.request_repaint();
                                let eng = self.engine.clone();
                                let flag = self.rules_dns_st.ruleset_updating.clone();
                                let fb_slot = self.rules_dns_st.rules_feedback.clone();
                                let banner = self.banner_msg.clone();
                                let dirty = self.cache_dirty_async.clone();
                                let ctx_c = ctx.clone();
                                self.engine.spawn_async(async move {
                                    let (ok_cnt, total_cnt) = eng.refresh_remote_rulesets_detailed().await;
                                    let hms = current_local_hms();
                                    let (is_ok, msg) = if total_cnt == 0 {
                                        (true, format!("✓ 当前配置无远程规则源，已刷新本地分流规则 ({hms})"))
                                    } else if ok_cnt > 0 {
                                        (true, format!("✓ 规则更新完成 · 已同步 {ok_cnt}/{total_cnt} 个规则源 ({hms})"))
                                    } else {
                                        (false, format!("✗ 规则更新失败（共 {total_cnt} 个规则源均未响应，请检查网络或代理节点）"))
                                    };
                                    if let Ok(mut fb) = fb_slot.lock() {
                                        *fb = Some((is_ok, msg.clone()));
                                    }
                                    if let Ok(mut b) = banner.lock() {
                                        *b = Some(msg);
                                    }
                                    dirty.store(true, Ordering::SeqCst);
                                    flag.store(false, Ordering::SeqCst);
                                    ctx_c.request_repaint();
                                });
                            }
                        }
                        RulesEvent::RefreshGeoIp => {
                            if !self.rules_dns_st.geoip_updating.swap(true, Ordering::SeqCst) {
                                if let Ok(mut fb) = self.rules_dns_st.rules_feedback.lock() {
                                    *fb = None;
                                }
                                self.set_banner("正在在线下载最新 Country.mmdb 本地 IP 库...");
                                ctx.request_repaint();
                                let eng = self.engine.clone();
                                let save_dir = self.data_dir.clone();
                                let flag = self.rules_dns_st.geoip_updating.clone();
                                let fb_slot = self.rules_dns_st.rules_feedback.clone();
                                let banner = self.banner_msg.clone();
                                let dirty = self.cache_dirty_async.clone();
                                let ctx_c = ctx.clone();
                                self.engine.spawn_async(async move {
                                    let res = eng.update_geoip_mmdb_online(&save_dir).await;
                                    let hms = current_local_hms();
                                    let (is_ok, msg) = match res {
                                        Ok((bytes_len, via_opt)) => {
                                            let mb = bytes_len as f64 / 1_048_576.0_f64;
                                            let route = match via_opt {
                                                Some(p) => format!("经代理 [{p}]"),
                                                None => "直连".to_string(),
                                            };
                                            (
                                                true,
                                                format!("✓ GeoIP更新完成 · Country.mmdb ({mb:.2} MB · {route}) 已热生效 ({hms})"),
                                            )
                                        }
                                        Err(e) => (false, format!("✗ GeoIP更新失败: {e}")),
                                    };
                                    if let Ok(mut fb) = fb_slot.lock() {
                                        *fb = Some((is_ok, msg.clone()));
                                    }
                                    if let Ok(mut b) = banner.lock() {
                                        *b = Some(msg);
                                    }
                                    dirty.store(true, Ordering::SeqCst);
                                    flag.store(false, Ordering::SeqCst);
                                    ctx_c.request_repaint();
                                });
                            }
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
                                Ok(()) => {
                                    self.set_banner("DNS 设置已生效并保存");
                                    self.persist_active_profile_to_disk();
                                }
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
                    let raw_cnt = self.cache.total_kernel_logs;
                    match render_logs_page(ui, &p, &mut self.cache, &mut self.monitor_st, raw_cnt) {
                        LogsEvent::None => {}
                        LogsEvent::ToggleCoreLog(en) => self.apply_core_log_enabled(en),
                        LogsEvent::ClearLogs => {
                            self.engine.clear_logs();
                            self.monitor_st.log_only_errors = false;
                            self.monitor_st.log_auto_scroll = true;
                            self.monitor_st.log_filter.clear();
                            self.cache.refresh_now(&self.engine);
                            self.set_banner("已清空内核日志，后续新日志将继续实时记录");
                        }
                        LogsEvent::ExportLogs(content) => self.handle_export_logs(ctx, content),
                    }
                }
                NavPage::Diagnostics => match render_diagnostics_page(ui, &p, &self.engine, &self.data_dir) {
                    DiagnosticsEvent::None => {}
                    DiagnosticsEvent::OpenWizard => self.show_tun_wizard = true,
                    DiagnosticsEvent::ToggleCoreLog(en) => self.apply_core_log_enabled(en),
                },
                NavPage::Settings => {
                    if let Some(msg) = render_themes_page(ui, &p, &mut self.theme_mgr, &mut self.monitor_st) {
                        self.theme_mgr.sync_visuals_if_needed(ctx);
                        self.set_banner(msg);
                        self.save_desktop_settings();
                    }
                }
            });

        match render_tun_wizard_modal(
            ctx,
            self.show_tun_wizard,
            is_tun_busy,
            &mut self.tun_wizard_last_err,
            &p,
            &self.engine,
            &self.data_dir,
        ) {
            TunModalOutcome::None => {}
            TunModalOutcome::Close => self.show_tun_wizard = false,
            TunModalOutcome::RequestAsyncActivate => self.spawn_tun_activation(ctx),
            TunModalOutcome::RequestUnixInstallAndActivate => self.spawn_unix_service_install_and_activate(ctx),
            TunModalOutcome::RequestWindowsElevation => self.handle_windows_uac_relaunch(ctx),
            TunModalOutcome::DeactivateNow => {
                platform::deactivate_tun(&self.engine);
                self.tun_enabled = false;
                self.set_banner("已关闭 TUN 虚拟网卡");
            }
            TunModalOutcome::Banner(msg) => self.set_banner(msg),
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
        self.save_desktop_settings();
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
