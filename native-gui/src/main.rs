//! Hajimi Desktop v1.0.4 — Pure-Rust Modular Cross-Platform Desktop Client (Windows / macOS / Linux).

#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod components;
mod pages;
mod platform;
mod state;
mod theme;

use app::{HajimiApp, StartupFlags};
use eframe::egui;
use state::NavPage;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;

const WINDOW_ICON_PNG: &[u8] = include_bytes!("../../ui/assets/images/hajimi_logo.png");
const APP_WINDOW_TITLE: &str = concat!("Hajimi Desktop v", env!("CARGO_PKG_VERSION"));

fn install_system_proxy_panic_guard() {
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::panic::catch_unwind(|| {
            platform::disable_system_proxy_if_active_best_effort();
        });
        prev_hook(info);
    }));
}

fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(WINDOW_ICON_PNG).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn main() -> eframe::Result<()> {
    install_system_proxy_panic_guard();

    let args: Vec<String> = env::args().collect();
    let auto_enable_tun = args.iter().any(|a| a == "--enable-tun");
    let force_enable_core_log = args.iter().any(|a| a == "--enable-core-log");
    let demo_wave = args.iter().any(|a| a == "--demo-wave");
    let demo_conns = args.iter().any(|a| a == "--demo-conns");
    let open_wizard = args.iter().any(|a| a == "--open-tun-wizard");

    let mut init_page = NavPage::Dashboard;
    let mut init_mode: Option<String> = None;
    let mut import_file: Option<PathBuf> = None;

    for (idx, a) in args.iter().enumerate() {
        match a.as_str() {
            "--page" => {
                if let Some(p) = args.get(idx + 1) {
                    init_page = match p.as_str() {
                        "proxies" => NavPage::Proxies,
                        "profiles" => NavPage::Profiles,
                        "rules" => NavPage::Rules,
                        "dns" => NavPage::Dns,
                        "connections" => NavPage::Connections,
                        "logs" => NavPage::Logs,
                        "diagnostics" => NavPage::Diagnostics,
                        "settings" => NavPage::Settings,
                        _ => NavPage::Dashboard,
                    };
                }
            }
            "--mode" => {
                if let Some(m) = args.get(idx + 1) {
                    init_mode = Some(m.clone());
                }
            }
            "--import-file" => {
                if let Some(f) = args.get(idx + 1) {
                    import_file = Some(PathBuf::from(f));
                }
            }
            _ => {}
        }
    }

    let flags = StartupFlags {
        auto_enable_tun,
        force_enable_core_log,
        open_wizard,
        demo_wave,
        demo_conns,
        init_page,
        init_mode,
        import_file,
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("hajimi-desktop")
        .with_decorations(false)
        .with_inner_size([930.0_f32, 592.0_f32])
        .with_min_inner_size([735.0_f32, 480.0_f32])
        .with_title(APP_WINDOW_TITLE);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    // Low-power 2D swapchain configuration: disable MSAA, depth, and stencil renderbuffers
    // to eliminate unnecessary GPU memory bandwidth and compositor load when idle.
    let options = eframe::NativeOptions {
        viewport,
        vsync: true,
        multisampling: 0,
        depth_buffer: 0,
        stencil_buffer: 0,
        hardware_acceleration: eframe::HardwareAcceleration::Preferred,
        ..Default::default()
    };

    eframe::run_native(
        "Hajimi Desktop",
        options,
        Box::new(move |cc| Ok(Box::new(HajimiApp::new(cc, flags)))),
    )
}

#[cfg(test)]
mod tests {
    use crate::pages::proxies::{NodeSortMode, ProxiesPageState};
    use crate::state::UiRuntimeCache;
    use crate::theme::{NavLayoutMode, ThemeManager};
    use hajimi_core::RuntimeEngine;

    #[test]
    fn test_fix2_global_and_rule_default_sort_mode_is_original_order() {
        let st = ProxiesPageState::default();
        assert!(st.global_sort_mode == NodeSortMode::OriginalOrder);
        assert!(st.rule_sort_mode == NodeSortMode::OriginalOrder);
        assert_eq!(st.global_sort_mode.label(), "原始顺序");
        assert_eq!(st.rule_sort_mode.label(), "原始顺序");
    }

    #[test]
    fn test_fix3_ui_runtime_cache_preserves_exact_group_declaration_order() {
        let eng = RuntimeEngine::new();
        eng.import_any_local_profile(
            r#"
[Proxy]
N1 = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=p
[Proxy Group]
Omega = select, N1
Beta = select, N1
Proxy = select, Omega, N1
Alpha = url-test, N1
[Rule]
FINAL, Omega
"#,
            true,
        )
        .unwrap();
        let cache = UiRuntimeCache::new(&eng);
        let group_names: Vec<&str> = cache.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(group_names, vec!["Omega", "Beta", "Proxy", "Alpha"]);
    }

    #[test]
    fn test_fix4_default_theme_is_31_rainbow_frame_with_standard_sidebar() {
        let mgr = ThemeManager::new();
        let active = &mgr.themes[mgr.active_idx];
        assert_eq!(active.code, "#31");
        assert!(active.name.contains("彩虹画框"));
        assert_eq!(
            NavLayoutMode::from_layout_code(&active.layout_style),
            NavLayoutMode::StandardSidebar
        );
        assert_eq!(mgr.palette().nav_layout, NavLayoutMode::StandardSidebar);
        assert_eq!(mgr.palette().nav_layout.label(), "L1 宽栏导航");
    }

    #[test]
    fn test_core_log_switch_cache_and_headless_ui_render() {
        use crate::pages::monitor::{render_logs_page, MonitorState};
        use eframe::egui;

        let eng = RuntimeEngine::new();
        let mut cache = UiRuntimeCache::new(&eng);
        assert!(!cache.core_log_enabled);
        assert!(cache.logs.is_empty());

        eng.push_log("ERROR", "silent-drop");
        cache.refresh_now(&eng);
        assert!(!cache.core_log_enabled);
        assert!(cache.logs.is_empty());

        let mgr = ThemeManager::new();
        let pal = mgr.palette();
        let mut mon_st = MonitorState::default();
        let ctx = egui::Context::default();
        for sz in [egui::vec2(930.0, 592.0), egui::vec2(735.0, 480.0)] {
            let raw_in = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, sz)),
                ..Default::default()
            };
            let _ = ctx.run(raw_in, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let cnt = cache.total_kernel_logs;
                    let _ = render_logs_page(ui, &pal, &mut cache, &mut mon_st, cnt);
                });
            });
        }

        eng.set_core_log_enabled(true);
        eng.push_log("INFO", "[TCP] #1 example.com:443 -> Proxy (12ms)");
        cache.refresh_now(&eng);
        assert!(cache.core_log_enabled);
        assert_eq!(cache.logs.len(), 1);

        eng.set_core_log_enabled(false);
        cache.refresh_now(&eng);
        assert!(!cache.core_log_enabled);
        assert!(cache.logs.is_empty());
        assert_eq!(cache.total_kernel_logs, 0);
    }

    #[test]
    fn test_window_title_tracks_cargo_pkg_version() {
        assert!(!env!("CARGO_PKG_VERSION").is_empty());
        assert_eq!(
            super::APP_WINDOW_TITLE,
            format!("Hajimi Desktop v{}", env!("CARGO_PKG_VERSION"))
        );
    }
}
