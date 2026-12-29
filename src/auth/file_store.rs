use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::Credential;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Guard holding the cross-process OAuth refresh lock file.
pub struct RefreshLockGuard(fs::File);

impl Drop for RefreshLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// File-based credential storage (fallback when keyring is unavailable)
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    pub fn new() -> Result<Self> {
        // NOTE: legacy directory — config.toml lives under "bitbucket-cli"
        // (config::settings::APP_NAME). Existing credential files keep this
        // path until a migration consolidates the two directories.
        let config_dir = dirs::config_dir()
            .context("Could not determine config directory")?
            .join("bitbucket");

        // Create config directory if it doesn't exist
        fs::create_dir_all(&config_dir).context("Failed to create config directory")?;

        let path = config_dir.join("credentials.json");

        Ok(Self { path })
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    fn ensure_parent_dir(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).context("Failed to create config directory")?;
        }
        Ok(())
    }

    /// Store credentials atomically via temp file + rename
    pub fn store_credential(&self, credential: &Credential) -> Result<()> {
        let json =
            serde_json::to_string_pretty(credential).context("Failed to serialize credential")?;

        self.ensure_parent_dir()?;

        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".credentials.{}.{}.tmp", std::process::id(), seq);
        let tmp_path = self.path.with_file_name(tmp_name);

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let mut file = options
            .open(&tmp_path)
            .context("Failed to create temporary credential file")?;

        let write_result = (|| -> Result<()> {
            file.write_all(json.as_bytes())
                .context("Failed to write credential file")?;
            file.sync_all().context("Failed to sync credential file")?;
            Ok(())
        })();

        drop(file);

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).context("Failed to replace credential file");
        }

        Ok(())
    }

    /// Get credentials from the file
    pub fn get_credential(&self) -> Result<Option<Credential>> {
        if !self.path.exists() {
            return Ok(None);
        }

        let json = fs::read_to_string(&self.path).context("Failed to read credential file")?;

        let credential: Credential =
            serde_json::from_str(&json).context("Failed to parse stored credential")?;

        Ok(Some(credential))
    }

    /// Delete credentials from the file
    pub fn delete_credential(&self) -> Result<()> {
        if self.path.exists() {
            fs::remove_file(&self.path).context("Failed to delete credential file")?;
        }
        Ok(())
    }

    /// Acquire an exclusive cross-process lock to serialize OAuth token refresh
    pub fn lock_refresh(&self) -> Result<RefreshLockGuard> {
        self.ensure_parent_dir()?;
        let lock_path = self.path.with_file_name("credentials.lock");

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let file = options
            .open(&lock_path)
            .context("Failed to open credential refresh lock file")?;
        file.lock()
            .context("Failed to acquire credential refresh lock")?;

        Ok(RefreshLockGuard(file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "bitbucket-cli-{}-{}-{}-{}",
                prefix,
                std::process::id(),
                nanos,
                seq
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_credential() -> Credential {
        Credential::ApiKey {
            username: "alice".to_string(),
            api_key: "token".to_string(),
        }
    }

    #[test]
    fn store_get_delete_is_atomic_and_cleans_tmp() {
        let dir = TempDir::new("file-store");
        let cred_path = dir.0.join("credentials.json");
        let store = FileStore::with_path(cred_path.clone());

        assert!(store.get_credential().unwrap().is_none());

        store.store_credential(&sample_credential()).unwrap();
        let loaded = store.get_credential().unwrap().unwrap();
        assert_eq!(loaded.username(), Some("alice"));

        let entries: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec!["credentials.json"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cred_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        store.delete_credential().unwrap();
        assert!(store.get_credential().unwrap().is_none());
    }

    #[test]
    fn lock_refresh_serializes_concurrent_callers() {
        let dir = TempDir::new("refresh-lock");
        let cred_path = dir.0.join("credentials.json");
        let store = Arc::new(FileStore::with_path(cred_path));

        let guard = store.lock_refresh().unwrap();
        let store2 = Arc::clone(&store);
        let (tx, rx) = mpsc::channel();

        let handle = std::thread::spawn(move || {
            let _guard2 = store2.lock_refresh().unwrap();
            tx.send(()).unwrap();
        });

        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());

        drop(guard);
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        handle.join().unwrap();
    }
}
