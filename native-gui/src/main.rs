//! Hajimi Desktop v0.9.4 — Pure-Rust Modular Cross-Platform Desktop Client (Windows / macOS / Linux).
//! Architecture:
//! - `theme`: High-order token engine (3 studio flagships + 50 official themes + L1/L2/L3 navigation layouts)
//! - `state`: Adaptive `UiRuntimeCache`, `NodeSecurityTier` grading, and dual-stack pair key extraction
//! - `platform`: Native Win32/macOS/Linux file dialogs, system proxy, WHQL `wintun.dll` & UAC elevation
//! - `components/*`: `icons`, `widgets`, `titlebar`, `sidebar`, `tun_modal`
//! - `pages/*`: `dashboard`, `proxies`, `profiles`, `rules_dns`, `monitor`
//! - `app`: Top-level `eframe::App` orchestrator with `⌘K` Command Palette & `<0.2%` idle GPU scheduling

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

const WINDOW_ICON_PNG: &[u8] = include_bytes!("../../ui/assets/images/tray_icon.png");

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
    let args: Vec<String> = env::args().collect();
    let auto_enable_tun = args.iter().any(|a| a == "--enable-tun");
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
        open_wizard,
        demo_wave,
        demo_conns,
        init_page,
        init_mode,
        import_file,
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_decorations(false)
        .with_inner_size([1240.0_f32, 790.0_f32])
        .with_min_inner_size([980.0_f32, 640.0_f32])
        .with_title("哈基米 (Hajimi) Desktop v0.9.4 — 纯 Rust 19 协议三端统一客户端");
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        vsync: true,
        ..Default::default()
    };

    eframe::run_native(
        "Hajimi Desktop",
        options,
        Box::new(move |cc| Ok(Box::new(HajimiApp::new(cc, flags)))),
    )
}
