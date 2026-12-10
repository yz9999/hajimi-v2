//! Guided 3-Step TUN Readiness & Async Non-Blocking One-Click Activation Modal (`v1.0.3`).
//! Uses `Order::PanelResizeLine` backdrop + `Order::Middle` bright elevated modal frame so modal is never dimmed.

use crate::components::widgets::{
    modal_window_frame, primary_button, render_modal_backdrop, soft_button, SurfaceCard,
};
use crate::platform;
use crate::theme::Palette;
use eframe::egui::{self, Align, Layout, Margin, RichText, Rounding, Sense, Stroke, Vec2};
use hajimi_core::{RuntimeEngine, TunReadinessStatus};
use std::path::Path;
use std::sync::Arc;

pub enum TunModalOutcome {
    None,
    Close,
    RequestAsyncActivate,
    RequestUnixInstallAndActivate,
    RequestWindowsElevation,
    DeactivateNow,
    Banner(String),
}

pub fn render_tun_wizard_modal(
    ctx: &egui::Context,
    show: bool,
    tun_activating: bool,
    last_err: &mut Option<String>,
    p: &Palette,
    engine: &Arc<RuntimeEngine>,
    data_dir: &Path,
) -> TunModalOutcome {
    if !show {
        return TunModalOutcome::None;
    }

    if !tun_activating && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return TunModalOutcome::Close;
    }

    let readiness: TunReadinessStatus = engine.check_tun_readiness(data_dir);
    let all_ready = readiness.driver_ready && readiness.privilege_ready && readiness.egress_ready;
    let mut outcome = TunModalOutcome::None;

    let backdrop_clicked = render_modal_backdrop(ctx, "hajimi_tun_backdrop", p);

    let win_resp = egui::Window::new("TUN 虚拟网卡环境引导向导")
        .id(egui::Id::new("hajimi_tun_wizard_modal_win"))
        .order(egui::Order::Middle)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new((ctx.screen_rect().width() - 48.0_f32).clamp(430.0_f32, 540.0_f32), (ctx.screen_rect().height() - 56.0_f32).clamp(360.0_f32, 410.0_f32)))
        .frame(modal_window_frame(p, 22.0_f32, 18.0_f32))
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("TUN 增强网卡一键环境向导")
                            .size(18.0_f32)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new("核查网卡驱动、系统权限与物理出口防环路状态")
                            .size(12.0_f32)
                            .color(p.text_secondary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !tun_activating && ui.add(soft_button("关闭", p.text_secondary, p.is_light)).clicked() {
                        outcome = TunModalOutcome::Close;
                    }
                });
            });

            ui.add_space(12.0_f32);

            let card_bg = if p.is_light { p.elevated } else { p.panel };
            for (step_no, title, ok, detail) in [
                ("1", "虚拟网卡驱动", readiness.driver_ready, &readiness.driver_detail),
                ("2", "系统路由权限", readiness.privilege_ready, &readiness.privilege_detail),
                ("3", "物理出口防环路", readiness.egress_ready, &readiness.egress_detail),
            ] {
                SurfaceCard {
                    fill: card_bg,
                    border: p.border_strong,
                    specular: p.specular_top,
                    rounding: p.inner_rounding,
                    pad_x: 13.0,
                    pad_y: 10.0,
                }
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let col = if ok { p.success } else { p.warning };
                        let dot = ui.allocate_exact_size(Vec2::splat(22.0_f32), Sense::hover()).0;
                        ui.painter().circle_filled(dot.center(), 10.5_f32, col.gamma_multiply(0.22_f32));
                        ui.painter().text(
                            dot.center(),
                            egui::Align2::CENTER_CENTER,
                            if ok { "✓" } else { step_no },
                            egui::FontId::proportional(12.0_f32),
                            col,
                        );
                        ui.add_space(4.0_f32);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(title).size(13.0_f32).strong().color(p.text_primary));
                            ui.label(RichText::new(detail).size(11.5_f32).color(p.text_secondary));
                        });
                    });
                });
                ui.add_space(7.0_f32);
            }

            if let Some(ref err) = last_err {
                egui::Frame::none()
                    .fill(p.danger.gamma_multiply(if p.is_light { 0.10_f32 } else { 0.16_f32 }))
                    .rounding(Rounding::same(8.0_f32))
                    .stroke(Stroke::new(1.0_f32, p.danger.gamma_multiply(0.55_f32)))
                    .inner_margin(Margin::symmetric(12.0_f32, 8.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(11.8_f32).color(p.danger));
                    });
                ui.add_space(8.0_f32);
            }

            ui.add_space(6.0_f32);
            ui.horizontal(|ui| {
                if tun_activating {
                    ui.spinner();
                    ui.label(
                        RichText::new("正在后台创建虚拟网卡并配置防环路系统路由，请稍候...")
                            .size(12.4_f32)
                            .strong()
                            .color(p.accent),
                    );
                } else if readiness.tun_active {
                    ui.label(
                        RichText::new("✓ TUN 虚拟网卡当前正在运行中")
                            .size(12.4_f32)
                            .strong()
                            .color(p.success),
                    );
                    ui.add_space(8.0_f32);
                    if ui.add(soft_button("停用 TUN 网卡", p.danger, p.is_light)).clicked() {
                        outcome = TunModalOutcome::DeactivateNow;
                    }
                } else if !readiness.driver_ready && cfg!(windows) {
                    if ui.add(primary_button("离线释放内置 WHQL wintun.dll", p)).clicked() {
                        match platform::extract_bundled_windows_binaries(data_dir) {
                            Ok(()) => {
                                *last_err = None;
                                outcome = TunModalOutcome::Banner(
                                    "已释放内置 WireGuard WHQL wintun.dll 驱动文件".to_string(),
                                );
                            }
                            Err(e) => {
                                *last_err = Some(e.clone());
                                outcome = TunModalOutcome::Banner(e);
                            }
                        }
                    }
                } else if !readiness.privilege_ready {
                    if cfg!(windows) {
                        if ui.add(primary_button("一键 UAC 提权并自动激活 TUN", p)).clicked() {
                            *last_err = None;
                            outcome = TunModalOutcome::RequestWindowsElevation;
                        }
                    } else if ui.add(primary_button("一键授权安装守护服务并开启 TUN", p)).clicked() {
                        *last_err = None;
                        outcome = TunModalOutcome::RequestUnixInstallAndActivate;
                    }
                } else if all_ready {
                    if ui.add(primary_button("立即激活 TUN 增强网卡", p)).clicked() {
                        *last_err = None;
                        outcome = TunModalOutcome::RequestAsyncActivate;
                    }
                }
            });
        });

    if backdrop_clicked && !tun_activating {
        if let Some(ref inner) = win_resp {
            if !ctx
                .input(|i| i.pointer.interact_pos())
                .map(|pos| inner.response.rect.contains(pos))
                .unwrap_or(false)
            {
                outcome = TunModalOutcome::Close;
            }
        }
    }

    outcome
}
