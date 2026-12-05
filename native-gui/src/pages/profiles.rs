//! Subscription Studio & Local Profile Hub (`v0.7.0`).
//! Supports 1-click native file dialog, drag-and-drop import, saved profile library switching,
//! remote HTTP(S) subscription fetching, QVeil/URI/Base64 paste import, and raw `.conf`/`.yaml` editor.

use crate::components::widgets::{page_header, pill_switch, primary_button, soft_button, SurfaceCard};
use crate::theme::Palette;
use eframe::egui::{self, Align, Layout, RichText, Vec2};
use std::path::PathBuf;

pub struct ProfilesPageState {
    pub local_file_path_input: String,
    pub local_import_apply_rules: bool,
    pub saved_local_profiles: Vec<PathBuf>,
    pub sub_url_input: String,
    pub sub_paste_input: String,
    pub profile_editor_text: String,
}

impl Default for ProfilesPageState {
    fn default() -> Self {
        Self {
            local_file_path_input: String::new(),
            local_import_apply_rules: true,
            saved_local_profiles: Vec::new(),
            sub_url_input: String::new(),
            sub_paste_input: String::new(),
            profile_editor_text: String::new(),
        }
    }
}

pub enum ProfilesEvent {
    None,
    PickLocalFile,
    ImportLocalPath(PathBuf),
    DeleteSavedProfile(PathBuf),
    FetchRemoteUrl,
    ImportPastedText,
    ApplyEditorConfig,
}

pub fn render_profiles_page(
    ui: &mut egui::Ui,
    p: &Palette,
    st: &mut ProfilesPageState,
) -> ProfilesEvent {
    let mut ev = ProfilesEvent::None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            page_header(
                ui,
                "订阅与配置中心",
                "原生支持 Clash.Meta YAML、Surge/Hajimi .conf、QVeil JSONC/URI 及 Base64 全协议订阅导入（亦支持窗口任意位置拖放文件）",
                p,
                |ui| {
                    if ui.add(primary_button("浏览选择本地文件...", p)).clicked() {
                        ev = ProfilesEvent::PickLocalFile;
                    }
                },
            );

            ui.add_space(12.0_f32);

            // Top Dual-Column Cards: Left = Local File & Library | Right = Remote URL & Quick Paste
            ui.columns(2, |cols| {
                // LEFT: Local File Import & Saved Profile Library
                SurfaceCard::panel(p).show(&mut cols[0], |ui| {
                    ui.set_min_height(185.0_f32);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("本地配置文件导入").size(14.5_f32).strong().color(p.text_primary));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let mut v = st.local_import_apply_rules;
                            if pill_switch(ui, "sw_apply_full_rules", &mut v, p) {
                                st.local_import_apply_rules = v;
                            }
                            ui.label(RichText::new("同步导入规则组").size(11.5_f32).color(p.text_secondary));
                        });
                    });
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new("支持 .yaml / .yml / .conf / .jsonc / .txt 文件一键解析或直接拖入主窗口")
                            .size(11.5_f32)
                            .color(p.text_secondary),
                    );
                    ui.add_space(8.0_f32);

                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut st.local_file_path_input)
                                .hint_text("输入本地路径，或点击右侧按钮浏览...")
                                .desired_width((ui.available_width() - 148.0_f32).max(110.0_f32)),
                        );
                        if ui.add(soft_button("浏览...", p.accent, p.is_light)).clicked() {
                            ev = ProfilesEvent::PickLocalFile;
                        }
                        if ui.add(primary_button("导入", p)).clicked() && !st.local_file_path_input.trim().is_empty() {
                            ev = ProfilesEvent::ImportLocalPath(PathBuf::from(st.local_file_path_input.trim()));
                        }
                    });

                    ui.add_space(10.0_f32);
                    ui.label(
                        RichText::new(format!("已保存的本地配置库 ({})", st.saved_local_profiles.len()))
                            .size(11.8_f32)
                            .strong()
                            .color(p.text_secondary),
                    );
                    ui.add_space(4.0_f32);

                    if st.saved_local_profiles.is_empty() {
                        ui.label(
                            RichText::new("尚无历史存档，导入任意本地配置后将自动归档至此以便一键切换")
                                .size(11.2_f32)
                                .color(p.text_muted),
                        );
                    } else {
                        for pbuf in st.saved_local_profiles.clone() {
                            let fname = pbuf
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| pbuf.display().to_string());
                            SurfaceCard::compact(p, true).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&fname).size(12.2_f32).strong().color(p.text_primary),
                                        )
                                        .truncate(),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.add(soft_button("删除", p.danger, p.is_light)).clicked() {
                                            ev = ProfilesEvent::DeleteSavedProfile(pbuf.clone());
                                        }
                                        if ui.add(soft_button("激活此配置", p.accent, p.is_light)).clicked() {
                                            ev = ProfilesEvent::ImportLocalPath(pbuf);
                                        }
                                    });
                                });
                            });
                            ui.add_space(4.0_f32);
                        }
                    }
                });

                // RIGHT: Remote Subscription URL & Share Link / QVeil Quick Paste
                SurfaceCard::panel(p).show(&mut cols[1], |ui| {
                    ui.set_min_height(185.0_f32);
                    ui.label(RichText::new("在线机场订阅 & 分享链接导入").size(14.5_f32).strong().color(p.text_primary));
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new("支持 HTTP(S) 在线订阅链接，以及 qveil://、vless://、hy2://、vmess://、ss:// 批量粘贴")
                            .size(11.5_f32)
                            .color(p.text_secondary),
                    );
                    ui.add_space(8.0_f32);

                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut st.sub_url_input)
                                .hint_text("https://example.com/api/v1/client/subscribe?token=...")
                                .desired_width((ui.available_width() - 92.0_f32).max(120.0_f32)),
                        );
                        if ui.add(primary_button("拉取订阅", p)).clicked() {
                            ev = ProfilesEvent::FetchRemoteUrl;
                        }
                    });

                    ui.add_space(8.0_f32);
                    ui.add(
                        egui::TextEdit::multiline(&mut st.sub_paste_input)
                            .desired_rows(4)
                            .desired_width(ui.available_width())
                            .font(egui::TextStyle::Monospace)
                            .hint_text("在此粘贴 qveil://、vless://、hy2://、tuic://、ss:// 节点链接、QVeil JSONC 或 Base64 文本..."),
                    );
                    ui.add_space(6.0_f32);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(soft_button("解析并合并至节点库", p.accent, p.is_light)).clicked() {
                            ev = ProfilesEvent::ImportPastedText;
                        }
                    });
                });
            });

            ui.add_space(12.0_f32);

            // Bottom Card: Live Profile Source Editor
            SurfaceCard::panel(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("当前生效配置源码编辑器").size(14.2_f32).strong().color(p.text_primary));
                        ui.label(
                            RichText::new("可直接检视或微调当前生效的 .conf / Clash YAML 配置并一键热重载（零重启无感生效）")
                                .size(11.5_f32)
                                .color(p.text_secondary),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(primary_button("保存并热重载内核", p)).clicked() {
                            ev = ProfilesEvent::ApplyEditorConfig;
                        }
                    });
                });
                ui.add_space(8.0_f32);
                egui::ScrollArea::vertical()
                    .id_salt("profile_raw_editor_scroll")
                    .max_height(260.0_f32)
                    .show(ui, |ui| {
                        ui.add_sized(
                            Vec2::new(ui.available_width(), 240.0_f32),
                            egui::TextEdit::multiline(&mut st.profile_editor_text)
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        );
                    });
            });
        });

    ev
}
