//! Crash-Safe Rollback State Journal.
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkRollbackJournal {
    pub dirty: bool,
    pub previous_proxy_enabled: bool,
    pub previous_dns_servers: Vec<String>,
    pub mutated_interface: Option<String>,
}

impl NetworkRollbackJournal {
    pub fn journal_path() -> PathBuf {
        if cfg!(target_os = "macos") {
            PathBuf::from("/Library/Application Support/Hajimi/rollback_journal.json")
        } else if cfg!(target_os = "windows") {
            PathBuf::from(r"C:\ProgramData\Hajimi\rollback_journal.json")
        } else {
            PathBuf::from("/var/lib/hajimi/rollback_journal.json")
        }
    }

    pub fn load() -> Self {
        let p = Self::journal_path();
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let p = Self::journal_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self)?;
        fs::write(p, body)
    }

    pub fn mark_clean(&mut self) -> std::io::Result<()> {
        self.dirty = false;
        self.save()
    }
}
