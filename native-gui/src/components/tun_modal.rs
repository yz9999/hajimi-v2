//! Guided 3-Step TUN Readiness & One-Click Activation Modal (`v0.7.0`).

use crate::components::widgets::{primary_button, soft_button, SurfaceCard};
use crate::platform;
use crate::theme::Palette;
use eframe::egui::{self, Align, Color32, Layout, Margin, RichText, Rounding, Sense, Stroke, Vec2};
use hajimi_core::{RuntimeEngine, TunReadinessStatus};
use std::path::Path;
use std::sync::Arc;

pub enum TunModalOutcome {
    None,
    Close,
    Activated(String),
    Banner(String),
    ExitForElevation,
}

pub fn render_tun_wizard_modal(
    ctx: &egui::Context,
    show: bool,
    last_err: &mut Option<String>,
    p: &Palette,
    engine: &Arc<RuntimeEngine>,
    data_dir: &Path,
) -> TunModalOutcome {
    if !show {
        return TunModalOutcome::None;
    }

    let readiness: TunReadinessStatus = engine.check_tun_readiness(data_dir);
    let all_ready = readiness.driver_ready && readiness.privilege_ready && readiness.egress_ready;
    let mut outcome = TunModalOutcome::None;

    let screen = ctx.screen_rect();
    let backdrop_layer = egui::LayerId::new(egui::Order::Middle, egui::Id::new("hajimi_tun_backdrop"));
    ctx.layer_painter(backdrop_layer)
        .rect_filled(screen, Rounding::ZERO, Color32::from_black_alpha(150));

    egui::Window::new("TUN 虚拟网卡环境引导向导")
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(560.0_f32, 410.0_f32))
        .frame(
            egui::Frame::none()
                .fill(p.panel)
                .rounding(Rounding::same(14.0_f32))
                .stroke(Stroke::new(1.2_f32, p.accent.gamma_multiply(0.55_f32)))
                .inner_margin(Margin::symmetric(22.0_f32, 18.0_f32)),
        )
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
                        RichText::new("自动核查内核驱动、管理员权限与物理网卡出口防环路绑定")
                            .size(12.0_f32)
                            .color(p.text_secondary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(soft_button("关闭", p.text_secondary, p.is_light)).clicked() {
                        outcome = TunModalOutcome::Close;
                    }
                });
            });

            ui.add_space(12.0_f32);

            for (step_no, title, ok, detail) in [
                ("1", "内核虚拟网卡驱动 (Wintun / utun / tun)", readiness.driver_ready, &readiness.driver_detail),
                ("2", "系统网络路由特权 (Administrator / Root)", readiness.privilege_ready, &readiness.privilege_detail),
                ("3", "物理网卡防回环锁定 (IP_UNICAST_IF / SO_MARK)", readiness.egress_ready, &readiness.egress_detail),
            ] {
                SurfaceCard::compact(p, true).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let col = if ok { p.success } else { p.warning };
                        let dot = ui.allocate_exact_size(Vec2::splat(22.0_f32), Sense::hover()).0;
                        ui.painter().circle_filled(dot.center(), 10.5_f32, col.gamma_multiply(0.18_f32));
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
                    .fill(p.danger.gamma_multiply(0.12_f32))
                    .rounding(Rounding::same(8.0_f32))
                    .stroke(Stroke::new(1.0_f32, p.danger.gamma_multiply(0.40_f32)))
                    .inner_margin(Margin::symmetric(12.0_f32, 8.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(err).size(11.8_f32).color(p.danger));
                    });
                ui.add_space(8.0_f32);
            }

            ui.add_space(6.0_f32);
            ui.horizontal(|ui| {
                if !readiness.driver_ready && cfg!(windows) {
                    if ui.add(primary_button("离线释放内置 WHQL wintun.dll", p)).clicked() {
                        platform::extract_bundled_windows_binaries(data_dir);
                        *last_err = None;
                        outcome = TunModalOutcome::Banner("已释放内置 WireGuard WHQL wintun.dll 驱动文件".to_string());
                    }
                } else if !readiness.privilege_ready {
                    if ui.add(primary_button("一键 UAC 提权并自动激活 TUN", p)).clicked() {
                        if platform::relaunch_self_elevated_for_tun(data_dir) {
                            outcome = TunModalOutcome::ExitForElevation;
                        } else {
                            outcome = TunModalOutcome::Banner("已发起管理员权限授权请求，请在系统弹窗中确认".to_string());
                        }
                    }
                } else if all_ready {
                    if ui.add(primary_button("立即激活 TUN 增强网卡", p)).clicked() {
                        match platform::try_activate_tun(engine, data_dir) {
                            Ok(msg) => {
                                *last_err = None;
                                outcome = TunModalOutcome::Activated(msg);
                            }
                            Err(e) => {
                                *last_err = Some(e);
                            }
                        }
                    }
                }
            });
        });

    outcome
}
