//! Unified Subscription & Local Profile Hub (`v1.0.3`).
//! Combines URL subscription management (manual update, batch update, scheduled auto-update)
//! and local profile file import (`.yaml` / `.conf` / `.jsonc` / `.txt` + drag-and-drop)
//! into a single clean, unified card without redundant header buttons or source-editor clutter.

use crate::components::widgets::{page_header, pill_switch, primary_button, soft_button, SurfaceCard};
use crate::theme::Palette;
use eframe::egui::{self, Align, Layout, Margin, RichText, Rounding, Stroke, Vec2};
use hajimi_core::hajimi_protocol::quic_mux::OutboundNodeSpec;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn default_auto_interval_mins() -> u32 {
    360
}

fn default_sync_external_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubscriptionOverrideSet {
    /// Explicit `underlying-proxy` (`代理转发`) override per node name (`""` = explicitly cleared).
    #[serde(default)]
    pub relay_overrides: BTreeMap<String, String>,
    /// User-edited remote subscription nodes keyed by current node name.
    #[serde(default)]
    pub edited_nodes: BTreeMap<String, OutboundNodeSpec>,
    /// Maps original remote node name -> renamed local node name when user renames a subscription node.
    #[serde(default)]
    pub renamed_from: BTreeMap<String, String>,
    /// User-created custom nodes (`+ 新建节点` / `分享链接导入`) preserved across subscription updates.
    #[serde(default)]
    pub custom_nodes: BTreeMap<String, OutboundNodeSpec>,
    /// Remote subscription node names explicitly deleted by the user.
    #[serde(default)]
    pub deleted_nodes: BTreeSet<String>,
}

impl SubscriptionOverrideSet {
    pub fn modification_count(&self) -> usize {
        let mut touched: HashSet<&str> = HashSet::new();
        for k in self.relay_overrides.keys() {
            touched.insert(k.as_str());
        }
        for k in self.edited_nodes.keys() {
            touched.insert(k.as_str());
        }
        for k in self.custom_nodes.keys() {
            touched.insert(k.as_str());
        }
        touched.len() + self.deleted_nodes.len()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedSubscriptionEntry {
    pub name: String,
    pub url: String,
    pub filename: String,
    pub proxy_count: usize,
    pub rule_count: usize,
    pub updated_unix_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionStoreFile {
    #[serde(default)]
    pub auto_update_enabled: bool,
    #[serde(default = "default_auto_interval_mins")]
    pub auto_update_interval_mins: u32,
    #[serde(default)]
    pub active_filename: Option<String>,
    #[serde(default = "default_sync_external_true")]
    pub sync_back_external_file: bool,
    #[serde(default)]
    pub local_source_paths: BTreeMap<String, String>,
    #[serde(default)]
    pub sub_overrides: BTreeMap<String, SubscriptionOverrideSet>,
    #[serde(default)]
    pub items: Vec<SavedSubscriptionEntry>,
}

impl Default for SubscriptionStoreFile {
    fn default() -> Self {
        Self {
            auto_update_enabled: false,
            auto_update_interval_mins: default_auto_interval_mins(),
            active_filename: None,
            sync_back_external_file: true,
            local_source_paths: BTreeMap::new(),
            sub_overrides: BTreeMap::new(),
            items: Vec::new(),
        }
    }
}

pub struct ProfilesPageState {
    pub local_file_path_input: String,
    pub local_import_apply_rules: bool,
    pub saved_local_profiles: Vec<PathBuf>,
    pub sub_url_input: String,
    pub fetching_remote_sub: bool,
    pub updating_sub_url: Option<String>,
    pub sub_feedback: Option<(bool, String)>,
    pub sub_store: SubscriptionStoreFile,
}

impl Default for ProfilesPageState {
    fn default() -> Self {
        Self {
            local_file_path_input: String::new(),
            local_import_apply_rules: true,
            saved_local_profiles: Vec::new(),
            sub_url_input: String::new(),
            fetching_remote_sub: false,
            updating_sub_url: None,
            sub_feedback: None,
            sub_store: SubscriptionStoreFile::default(),
        }
    }
}

pub enum ProfilesEvent {
    None,
    PickLocalFile,
    ImportLocalPath(PathBuf),
    DeleteSavedProfile(PathBuf),
    FetchRemoteUrl,
    ManualUpdateSubscription(usize),
    UpdateAllSubscriptions,
    ActivateSubscription(usize),
    DeleteSubscription(usize),
    SaveAutoUpdateSettings,
    SaveSyncExternalSetting,
}

fn format_relative_update_time(updated_unix_secs: u64) -> String {
    if updated_unix_secs == 0 {
        return "待更新".to_string();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let diff = now.saturating_sub(updated_unix_secs);
    if diff < 60 {
        "刚刚更新".to_string()
    } else if diff < 3600 {
        format!("{} 分钟前更新", diff / 60)
    } else if diff < 86400 {
        format!("{} 小时前更新", diff / 3600)
    } else {
        format!("{} 天前更新", diff / 86400)
    }
}

fn interval_label(mins: u32) -> &'static str {
    match mins {
        60 => "每 1 小时",
        180 => "每 3 小时",
        360 => "每 6 小时",
        720 => "每 12 小时",
        1440 => "每 24 小时",
        _ => "每 6 小时",
    }
}

pub fn render_profiles_page(
    ui: &mut egui::Ui,
    p: &Palette,
    st: &mut ProfilesPageState,
) -> ProfilesEvent {
    let mut ev = ProfilesEvent::None;

    page_header(
        ui,
        "订阅与配置",
        "",
        p,
        |ui| {
            if !st.sub_store.items.is_empty() {
                if ui
                    .add_enabled(!st.fetching_remote_sub, soft_button("全部更新", p.upload, p.is_light))
                    .clicked()
                {
                    ev = ProfilesEvent::UpdateAllSubscriptions;
                }
            }
        },
    );

    ui.add_space(12.0_f32);

    // Unified Top Input & Settings Card (URL Subscription + Local File Import in one cohesive module)
    SurfaceCard::panel(p).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0_f32, 6.0_f32);
            ui.label(RichText::new("添加订阅或导入配置").size(14.0_f32).strong().color(p.text_primary));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let cur_mins = st.sub_store.auto_update_interval_mins;
                let mut next_mins = cur_mins;
                egui::ComboBox::from_id_salt("sub_auto_interval_combo")
                    .selected_text(interval_label(cur_mins))
                    .width(86.0_f32)
                    .show_ui(ui, |ui| {
                        for m in [60u32, 180, 360, 720, 1440] {
                            ui.selectable_value(&mut next_mins, m, interval_label(m));
                        }
                    });
                if next_mins != cur_mins {
                    st.sub_store.auto_update_interval_mins = next_mins;
                    ev = ProfilesEvent::SaveAutoUpdateSettings;
                }

                let mut auto_on = st.sub_store.auto_update_enabled;
                if pill_switch(ui, "sw_sub_auto_update", &mut auto_on, p) {
                    st.sub_store.auto_update_enabled = auto_on;
                    ev = ProfilesEvent::SaveAutoUpdateSettings;
                }
                ui.label(RichText::new("自动更新").size(11.5_f32).color(p.text_secondary));

                ui.add_space(10.0_f32);
                let mut sync_rules = st.local_import_apply_rules;
                if pill_switch(ui, "sw_apply_full_rules", &mut sync_rules, p) {
                    st.local_import_apply_rules = sync_rules;
                }
                ui.label(RichText::new("同步导入规则组").size(11.5_f32).color(p.text_secondary));

                ui.add_space(10.0_f32);
                let mut sync_ext = st.sub_store.sync_back_external_file;
                if pill_switch(ui, "sw_sync_back_ext_file", &mut sync_ext, p) {
                    st.sub_store.sync_back_external_file = sync_ext;
                    ev = ProfilesEvent::SaveSyncExternalSetting;
                }
                ui.label(RichText::new("回写原文件").size(11.5_f32).color(p.text_secondary))
                    .on_hover_text("开启后，在软件内编辑节点、代理转发、策略组、规则或 DNS 时，自动将改动按原格式（YAML / .conf）同步保存回原外部配置文件及配置库存档");
            });
        });

        ui.add_space(8.0_f32);

        ui.horizontal(|ui| {
            let trimmed_in = st.sub_url_input.trim().to_string();
            let is_url = trimmed_in.starts_with("https://") || trimmed_in.starts_with("http://");
            let btn_lbl = if st.fetching_remote_sub {
                "拉取中..."
            } else if is_url || trimmed_in.is_empty() {
                "添加订阅"
            } else {
                "导入文件"
            };

            let input_w = (ui.available_width() - 166.0_f32).max(140.0_f32);
            let inp_resp = ui.add(
                egui::TextEdit::singleline(&mut st.sub_url_input)
                    .hint_text("输入 https:// 在线订阅链接，或输入本地 .yaml / .conf 文件路径（支持拖入窗口）...")
                    .desired_width(input_w),
            );
            if ui.add(soft_button("浏览...", p.accent, p.is_light)).clicked() {
                ev = ProfilesEvent::PickLocalFile;
            }
            let pressed_enter = inp_resp.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                && !st.fetching_remote_sub
                && !trimmed_in.is_empty();
            if (ui.add_enabled(!st.fetching_remote_sub, primary_button(btn_lbl, p)).clicked() || pressed_enter)
                && !trimmed_in.is_empty()
            {
                if is_url {
                    ev = ProfilesEvent::FetchRemoteUrl;
                } else {
                    ev = ProfilesEvent::ImportLocalPath(PathBuf::from(&trimmed_in));
                }
            }
        });

        if st.fetching_remote_sub {
            ui.add_space(8.0_f32);
            egui::Frame::none()
                .fill(p.accent.gamma_multiply(0.12_f32))
                .rounding(Rounding::same(6.0_f32))
                .stroke(Stroke::new(1.0_f32, p.accent.gamma_multiply(0.40_f32)))
                .inner_margin(Margin::symmetric(11.0_f32, 6.5_f32))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("正在通过 HTTP/2 同步在线订阅配置（支持自动 UA 轮询与代理隧道回退）...")
                                .size(11.6_f32)
                                .strong()
                                .color(p.accent),
                        );
                    });
                });
        } else if let Some((ok, ref msg)) = st.sub_feedback.clone() {
            ui.add_space(8.0_f32);
            let col = if ok { p.success } else { p.danger };
            let mut dismiss = false;
            egui::Frame::none()
                .fill(col.gamma_multiply(0.12_f32))
                .rounding(Rounding::same(6.0_f32))
                .stroke(Stroke::new(1.0_f32, col.gamma_multiply(0.40_f32)))
                .inner_margin(Margin::symmetric(11.0_f32, 6.0_f32))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("✕").clicked() {
                                dismiss = true;
                            }
                            let rw = (ui.available_width() - 6.0_f32).max(100.0_f32);
                            ui.allocate_ui_with_layout(
                                Vec2::new(rw, 18.0_f32),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_max_width(rw);
                                    ui.add(
                                        egui::Label::new(RichText::new(msg).size(11.6_f32).strong().color(col))
                                            .truncate(),
                                    );
                                },
                            );
                        });
                    });
                });
            if dismiss {
                st.sub_feedback = None;
            }
        }
    });

    ui.add_space(12.0_f32);

    // Unified Saved Subscriptions & Local Profiles List
    let sub_filenames: HashSet<String> = st
        .sub_store
        .items
        .iter()
        .map(|it| it.filename.clone())
        .collect();
    let standalone_local_files: Vec<PathBuf> = st
        .saved_local_profiles
        .iter()
        .filter(|pb| {
            pb.file_name()
                .map(|n| !sub_filenames.contains(&n.to_string_lossy().into_owned()))
                .unwrap_or(true)
        })
        .cloned()
        .collect();
    let total_saved = st.sub_store.items.len() + standalone_local_files.len();
    let active_fname_opt = st.sub_store.active_filename.clone();

    SurfaceCard::panel(p).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("已保存的订阅与配置 ({total_saved})"))
                    .size(13.8_f32)
                    .strong()
                    .color(p.text_primary),
            );
        });
        ui.add_space(8.0_f32);

        egui::ScrollArea::vertical()
            .id_salt("unified_profiles_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if total_saved == 0 {
                    ui.add_space(28.0_f32);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new("暂无订阅或配置存档，可在上方输入 URL 添加订阅，或点击「浏览...」/ 拖入文件导入")
                                .size(12.2_f32)
                                .color(p.text_muted),
                        );
                    });
                    ui.add_space(28.0_f32);
                    return;
                }

                // 1. URL Subscriptions (with Manual Update / Activate / Delete)
                let items_snap = st.sub_store.items.clone();
                for (idx, item) in items_snap.iter().enumerate() {
                    let is_active = active_fname_opt.as_deref() == Some(item.filename.as_str());
                    let this_updating = st.fetching_remote_sub
                        && (st.updating_sub_url.as_deref() == Some(item.url.as_str())
                            || st.updating_sub_url.as_deref() == Some("*"));

                    SurfaceCard::compact(p, true).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add_enabled(!st.fetching_remote_sub, soft_button("删除", p.danger, p.is_light))
                                    .clicked()
                                {
                                    ev = ProfilesEvent::DeleteSubscription(idx);
                                }
                                if !is_active
                                    && ui
                                        .add_enabled(!st.fetching_remote_sub, soft_button("激活", p.accent, p.is_light))
                                        .clicked()
                                {
                                    ev = ProfilesEvent::ActivateSubscription(idx);
                                }
                                let upd_lbl = if this_updating { "更新中..." } else { "更新" };
                                if ui
                                    .add_enabled(!st.fetching_remote_sub, soft_button(upd_lbl, p.upload, p.is_light))
                                    .clicked()
                                {
                                    ev = ProfilesEvent::ManualUpdateSubscription(idx);
                                }

                                let rem = (ui.available_width() - 8.0_f32).max(100.0_f32);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(rem, 36.0_f32),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_max_width(rem);
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0_f32;
                                            if is_active {
                                                egui::Frame::none()
                                                    .fill(p.success.gamma_multiply(0.15_f32))
                                                    .rounding(Rounding::same(4.0_f32))
                                                    .inner_margin(Margin::symmetric(5.5_f32, 1.0_f32))
                                                    .show(ui, |ui| {
                                                        ui.label(
                                                            RichText::new("当前使用")
                                                                .size(9.8_f32)
                                                                .strong()
                                                                .color(p.success),
                                                        );
                                                    });
                                            }
                                            egui::Frame::none()
                                                .fill(p.upload.gamma_multiply(0.14_f32))
                                                .rounding(Rounding::same(4.0_f32))
                                                .inner_margin(Margin::symmetric(5.5_f32, 1.0_f32))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new("URL 订阅")
                                                            .size(9.8_f32)
                                                            .strong()
                                                            .color(p.upload),
                                                    );
                                                });
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&item.name)
                                                        .size(12.6_f32)
                                                        .strong()
                                                        .color(p.text_primary),
                                                )
                                                .truncate(),
                                            );
                                        });
                                        let ov_cnt = st
                                            .sub_store
                                            .sub_overrides
                                            .get(&item.filename)
                                            .map(SubscriptionOverrideSet::modification_count)
                                            .unwrap_or(0);
                                        let ov_note = if ov_cnt > 0 {
                                            format!(" · 已保留 {ov_cnt} 项本地编辑")
                                        } else {
                                            String::new()
                                        };
                                        let meta = format!(
                                            "{} 节点 · {} 规则{} · {} · {}",
                                            item.proxy_count,
                                            item.rule_count,
                                            ov_note,
                                            format_relative_update_time(item.updated_unix_secs),
                                            item.url
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(meta)
                                                    .size(10.8_f32)
                                                    .color(p.text_secondary),
                                            )
                                            .truncate(),
                                        );
                                    },
                                );
                            });
                        });
                    });
                    ui.add_space(5.0_f32);
                }

                // 2. Local Profile Files (Activate / Reload / Delete)
                for pbuf in standalone_local_files {
                    let fname = pbuf
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| pbuf.display().to_string());
                    let is_active = active_fname_opt.as_deref() == Some(fname.as_str());

                    SurfaceCard::compact(p, true).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(soft_button("删除", p.danger, p.is_light)).clicked() {
                                    ev = ProfilesEvent::DeleteSavedProfile(pbuf.clone());
                                }
                                let act_lbl = if is_active { "重载" } else { "激活" };
                                if ui.add(soft_button(act_lbl, p.accent, p.is_light)).clicked() {
                                    ev = ProfilesEvent::ImportLocalPath(pbuf);
                                }

                                let rem = (ui.available_width() - 8.0_f32).max(100.0_f32);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(rem, 24.0_f32),
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        ui.set_max_width(rem);
                                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                                        if is_active {
                                            egui::Frame::none()
                                                .fill(p.success.gamma_multiply(0.15_f32))
                                                .rounding(Rounding::same(4.0_f32))
                                                .inner_margin(Margin::symmetric(5.5_f32, 1.0_f32))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new("当前使用")
                                                            .size(9.8_f32)
                                                            .strong()
                                                            .color(p.success),
                                                    );
                                                });
                                        }
                                        egui::Frame::none()
                                            .fill(p.accent.gamma_multiply(0.12_f32))
                                            .rounding(Rounding::same(4.0_f32))
                                            .inner_margin(Margin::symmetric(5.5_f32, 1.0_f32))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new("本地配置")
                                                        .size(9.8_f32)
                                                        .strong()
                                                        .color(p.accent),
                                                );
                                            });
                                        let linked_ext = st.sub_store.local_source_paths.get(&fname);
                                        let disp_lbl = if let Some(ext_p) = linked_ext {
                                            if st.sub_store.sync_back_external_file {
                                                format!("{fname}  ·  同步原文件: {ext_p}")
                                            } else {
                                                fname.clone()
                                            }
                                        } else {
                                            fname.clone()
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(disp_lbl)
                                                    .size(12.5_f32)
                                                    .strong()
                                                    .color(p.text_primary),
                                            )
                                            .truncate(),
                                        );
                                    },
                                );
                            });
                        });
                    });
                    ui.add_space(5.0_f32);
                }
            });
    });

    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_subscription_store_persistence_and_relative_time() {
        let mut store = SubscriptionStoreFile::default();
        assert!(!store.auto_update_enabled);
        assert_eq!(store.auto_update_interval_mins, 360);
        assert!(store.sync_back_external_file);
        store.auto_update_enabled = true;
        store.auto_update_interval_mins = 720;
        store.active_filename = Some("liangxin.yaml".to_string());
        store
            .local_source_paths
            .insert("my_local.yaml".to_string(), r"D:\configs\my_local.yaml".to_string());

        let mut ov = SubscriptionOverrideSet::default();
        ov.relay_overrides
            .insert("HK-01".to_string(), "JP-Entry".to_string());
        let mut edited = hajimi_core::config::HajimiProfile::parse_subscription_uris(
            "trojan://secretpass@hk.example.com:443#HK-01",
        )
        .into_iter()
        .next()
        .unwrap();
        edited
            .extra
            .insert("underlying-proxy".to_string(), "JP-Entry".to_string());
        ov.edited_nodes.insert("HK-01".to_string(), edited);
        let custom = hajimi_core::config::HajimiProfile::parse_subscription_uris(
            "socks5://user:pass@198.51.100.8:1080#Self-Hosted-Landing",
        )
        .into_iter()
        .next()
        .unwrap();
        ov.custom_nodes
            .insert("Self-Hosted-Landing".to_string(), custom);
        ov.deleted_nodes.insert("Expired-Node".to_string());
        // `HK-01` is in both `relay_overrides` and `edited_nodes` and must count once (1 + 1 custom + 1 deleted = 3)
        assert_eq!(ov.modification_count(), 3);
        store.sub_overrides.insert("liangxin.yaml".to_string(), ov);

        store.items.push(SavedSubscriptionEntry {
            name: "良心云".to_string(),
            url: "https://example.com/api/v1/sub".to_string(),
            filename: "liangxin.yaml".to_string(),
            proxy_count: 62,
            rule_count: 2,
            updated_unix_secs: 1_700_000_000,
        });

        let json = serde_json::to_string_pretty(&store).unwrap();
        let decoded: SubscriptionStoreFile = serde_json::from_str(&json).unwrap();
        assert!(decoded.auto_update_enabled);
        assert!(decoded.sync_back_external_file);
        assert_eq!(decoded.auto_update_interval_mins, 720);
        assert_eq!(decoded.active_filename.as_deref(), Some("liangxin.yaml"));
        assert_eq!(
            decoded.local_source_paths.get("my_local.yaml").map(String::as_str),
            Some(r"D:\configs\my_local.yaml")
        );
        let dec_ov = decoded.sub_overrides.get("liangxin.yaml").unwrap();
        assert_eq!(dec_ov.modification_count(), 3);
        assert_eq!(
            dec_ov.relay_overrides.get("HK-01").map(String::as_str),
            Some("JP-Entry")
        );
        assert!(dec_ov.custom_nodes.contains_key("Self-Hosted-Landing"));
        assert!(dec_ov.deleted_nodes.contains("Expired-Node"));
        assert_eq!(decoded.items.len(), 1);
        assert_eq!(decoded.items[0].name, "良心云");
        assert_eq!(interval_label(720), "每 12 小时");
        assert_eq!(format_relative_update_time(0), "待更新");

        // Legacy `v1.0.2` subscriptions.json without the new fields must default `sync_back_external_file` to `true`
        let legacy_json = r#"{"auto_update_enabled":false,"auto_update_interval_mins":360,"active_filename":"a.yaml","items":[]}"#;
        let legacy_decoded: SubscriptionStoreFile = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy_decoded.sync_back_external_file);
        assert!(legacy_decoded.local_source_paths.is_empty());
        assert!(legacy_decoded.sub_overrides.is_empty());
    }
}
