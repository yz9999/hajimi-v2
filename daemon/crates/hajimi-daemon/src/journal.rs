//! Crash-Safe Rollback State Journal (D4, D8: atomic write + symlink/reparse-point refusal).
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Rejects symlinks on all OSes and NTFS reparse points / junctions (`FILE_ATTRIBUTE_REPARSE_POINT`)
/// on Windows. Missing paths (`NotFound`) are allowed so callers can validate before creation.
pub fn ensure_not_symlink_or_reparse(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink at {}", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing NTFS reparse point / junction at {}", path.display()),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkRollbackJournal {
    pub dirty: bool,
    pub previous_proxy_enabled: bool,
    pub previous_dns_servers: Vec<String>,
    pub mutated_interface: Option<String>,
    pub phys_bypass_ipv4: Option<String>,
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
        Self::load_from(&Self::journal_path())
    }

    pub fn load_from(p: &Path) -> Self {
        if let Some(parent) = p.parent() {
            if ensure_not_symlink_or_reparse(parent).is_err() {
                return Self::default();
            }
        }
        if ensure_not_symlink_or_reparse(p).is_err() {
            return Self::default();
        }
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_to(&Self::journal_path())
    }

    pub fn save_to(&self, p: &Path) -> io::Result<()> {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_not_symlink_or_reparse(parent)?;
                fs::create_dir_all(parent)?;
                ensure_not_symlink_or_reparse(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }
        ensure_not_symlink_or_reparse(p)?;

        let mut tmp_os = p.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        ensure_not_symlink_or_reparse(&tmp_path)?;
        if fs::symlink_metadata(&tmp_path).is_ok() {
            let _ = fs::remove_file(&tmp_path);
        }

        let body = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            if let Err(e) = file.write_all(body.as_bytes()).and_then(|()| file.sync_all()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }

        if let Err(e) = ensure_not_symlink_or_reparse(p) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_path, p) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }

    pub fn mark_clean(&mut self) -> io::Result<()> {
        self.dirty = false;
        self.previous_dns_servers.clear();
        self.mutated_interface = None;
        self.phys_bypass_ipv4 = None;
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("hajimi-journal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let jpath = dir.join("rollback_journal.json");

        let mut j = NetworkRollbackJournal {
            dirty: true,
            previous_proxy_enabled: false,
            previous_dns_servers: vec!["Wi-Fi\t1.1.1.1".to_string()],
            mutated_interface: Some("hajimi0".to_string()),
            phys_bypass_ipv4: Some("192.168.1.10".to_string()),
        };
        j.save_to(&jpath).expect("initial save_to");
        assert!(!dir.join("rollback_journal.json.tmp").exists());

        let loaded = NetworkRollbackJournal::load_from(&jpath);
        assert!(loaded.dirty);
        assert_eq!(loaded.mutated_interface.as_deref(), Some("hajimi0"));
        assert_eq!(loaded.phys_bypass_ipv4.as_deref(), Some("192.168.1.10"));
        assert_eq!(loaded.previous_dns_servers, vec!["Wi-Fi\t1.1.1.1".to_string()]);

        j.dirty = false;
        j.save_to(&jpath).expect("overwrite save_to");
        let loaded2 = NetworkRollbackJournal::load_from(&jpath);
        assert!(!loaded2.dirty);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_journal_and_parent() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("hajimi-journal-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let victim = base.join("victim.txt");
        fs::write(&victim, b"DO_NOT_OVERWRITE").unwrap();

        let sym_journal = base.join("rollback_journal.json");
        symlink(&victim, &sym_journal).unwrap();

        let j = NetworkRollbackJournal {
            dirty: true,
            ..Default::default()
        };
        assert!(j.save_to(&sym_journal).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_OVERWRITE");

        let real_dir = base.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = base.join("sym_parent");
        symlink(&real_dir, &sym_dir).unwrap();
        assert!(j.save_to(&sym_dir.join("rollback_journal.json")).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
