use anyhow::Result;
use std::sync::OnceLock;

use super::{Credential, FileStore, KeyringStore, RefreshLockGuard};
use crate::config::{Config, CredentialStoreMode};

/// Backend from which a credential was loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    Keyring,
    File,
}

static CREDENTIAL_STORE_OVERRIDE: OnceLock<CredentialStoreMode> = OnceLock::new();

/// Record the global `--credential-store` choice for this process.
pub fn set_credential_store_override(mode: Option<CredentialStoreMode>) {
    if let Some(mode) = mode {
        let _ = CREDENTIAL_STORE_OVERRIDE.set(mode);
    }
}

/// Resolve credential storage backend: CLI override > env var > config > auto.
pub fn resolve_credential_store_mode() -> Result<CredentialStoreMode> {
    if let Some(mode) = CREDENTIAL_STORE_OVERRIDE.get().copied() {
        return Ok(mode);
    }

    if let Ok(value) = std::env::var("BITBUCKET_CREDENTIAL_STORE")
        && !value.is_empty()
    {
        return value.parse();
    }

    Ok(Config::load()
        .ok()
        .and_then(|c| c.credential_store())
        .unwrap_or_default())
}

trait SecretBackend: Send + Sync {
    fn get_credential(&self) -> Result<Option<Credential>>;
    fn store_credential(&self, credential: &Credential) -> Result<()>;
    fn delete_credential(&self) -> Result<()>;
}

impl SecretBackend for KeyringStore {
    fn get_credential(&self) -> Result<Option<Credential>> {
        self.get_credential()
    }

    fn store_credential(&self, credential: &Credential) -> Result<()> {
        self.store_credential(credential)
    }

    fn delete_credential(&self) -> Result<()> {
        self.delete_credential()
    }
}

/// Credential storage that uses the platform secret store (macOS Keychain,
/// Windows Credential Manager, GNOME Keyring / KDE Wallet), with file-based
/// fallback for headless environments.
pub struct CredentialStore {
    mode: CredentialStoreMode,
    file: FileStore,
    keyring: Option<Box<dyn SecretBackend>>,
}

impl CredentialStore {
    pub fn new() -> Result<Self> {
        Self::with_mode(resolve_credential_store_mode()?)
    }

    pub fn with_mode(mode: CredentialStoreMode) -> Result<Self> {
        let keyring: Option<Box<dyn SecretBackend>> = match mode {
            CredentialStoreMode::File => None,
            CredentialStoreMode::Keyring => Some(Box::new(KeyringStore::new()?)),
            CredentialStoreMode::Auto => {
                KeyringStore::new().ok().map(|k| Box::new(k) as Box<dyn SecretBackend>)
            }
        };

        Ok(Self {
            mode,
            file: FileStore::new()?,
            keyring,
        })
    }

    #[cfg(test)]
    fn with_backends(
        mode: CredentialStoreMode,
        file: FileStore,
        keyring: Option<Box<dyn SecretBackend>>,
    ) -> Self {
        Self {
            mode,
            file,
            keyring,
        }
    }

    pub fn get_credential_with_source(&self) -> Result<Option<(Credential, CredentialSource)>> {
        match self.mode {
            CredentialStoreMode::File => Ok(self
                .file
                .get_credential()?
                .map(|c| (c, CredentialSource::File))),
            CredentialStoreMode::Keyring => {
                let keyring = self
                    .keyring
                    .as_ref()
                    .expect("keyring backend initialized in keyring mode");
                Ok(keyring
                    .get_credential()?
                    .map(|c| (c, CredentialSource::Keyring)))
            }
            CredentialStoreMode::Auto => {
                if let Some(keyring) = &self.keyring
                    && let Ok(Some(credential)) = keyring.get_credential()
                {
                    return Ok(Some((credential, CredentialSource::Keyring)));
                }

                // Do not migrate file credentials back into keyring on read; on
                // headless hosts a locked keyring triggers a failing prompt on
                // every command and concurrent prompts can wedge gnome-keyring-daemon.
                Ok(self
                    .file
                    .get_credential()?
                    .map(|c| (c, CredentialSource::File)))
            }
        }
    }

    pub fn get_credential(&self) -> Result<Option<Credential>> {
        Ok(self.get_credential_with_source()?.map(|(c, _)| c))
    }

    pub fn store_credential(&self, credential: &Credential) -> Result<()> {
        match self.mode {
            CredentialStoreMode::File => self.file.store_credential(credential),
            CredentialStoreMode::Keyring => {
                let keyring = self
                    .keyring
                    .as_ref()
                    .expect("keyring backend initialized in keyring mode");
                keyring.store_credential(credential)?;
                let _ = self.file.delete_credential();
                Ok(())
            }
            CredentialStoreMode::Auto => {
                if let Some(keyring) = &self.keyring
                    && keyring.store_credential(credential).is_ok()
                {
                    let _ = self.file.delete_credential();
                    return Ok(());
                }

                self.file.store_credential(credential)
            }
        }
    }

    pub fn store_credential_in(
        &self,
        credential: &Credential,
        source: CredentialSource,
    ) -> Result<()> {
        match (self.mode, source) {
            (CredentialStoreMode::File, _)
            | (CredentialStoreMode::Auto, CredentialSource::File) => {
                self.file.store_credential(credential)
            }
            (CredentialStoreMode::Keyring, _)
            | (CredentialStoreMode::Auto, CredentialSource::Keyring) => {
                self.store_credential(credential)
            }
        }
    }

    pub fn delete_credential(&self) -> Result<()> {
        match self.mode {
            CredentialStoreMode::File => self.file.delete_credential(),
            CredentialStoreMode::Keyring => {
                let keyring = self
                    .keyring
                    .as_ref()
                    .expect("keyring backend initialized in keyring mode");
                keyring.delete_credential()?;
                let _ = self.file.delete_credential();
                Ok(())
            }
            CredentialStoreMode::Auto => {
                if let Some(keyring) = &self.keyring {
                    let _ = keyring.delete_credential();
                }
                self.file.delete_credential()
            }
        }
    }

    pub fn lock_refresh(&self) -> Result<RefreshLockGuard> {
        self.file.lock_refresh()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "bitbucket-cli-cred-store-{}-{}-{}",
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

    #[derive(Default)]
    struct FakeState {
        credential: Mutex<Option<Credential>>,
        fail_get: bool,
        fail_store: bool,
        get_calls: AtomicUsize,
        store_calls: AtomicUsize,
        delete_calls: AtomicUsize,
    }

    struct FakeKeyring(Arc<FakeState>);

    impl SecretBackend for FakeKeyring {
        fn get_credential(&self) -> Result<Option<Credential>> {
            self.0.get_calls.fetch_add(1, Ordering::SeqCst);
            if self.0.fail_get {
                anyhow::bail!("keyring get failed");
            }
            Ok(self.0.credential.lock().unwrap().clone())
        }

        fn store_credential(&self, credential: &Credential) -> Result<()> {
            self.0.store_calls.fetch_add(1, Ordering::SeqCst);
            if self.0.fail_store {
                anyhow::bail!("keyring store failed");
            }
            *self.0.credential.lock().unwrap() = Some(credential.clone());
            Ok(())
        }

        fn delete_credential(&self) -> Result<()> {
            self.0.delete_calls.fetch_add(1, Ordering::SeqCst);
            *self.0.credential.lock().unwrap() = None;
            Ok(())
        }
    }

    fn cred(name: &str) -> Credential {
        Credential::ApiKey {
            username: name.to_string(),
            api_key: "secret".to_string(),
        }
    }

    #[test]
    fn auto_fallback_read_never_writes_to_keyring() {
        let dir = TempDir::new();
        let path = dir.0.join("credentials.json");
        let file = FileStore::with_path(path.clone());
        file.store_credential(&cred("from-file")).unwrap();

        let state = Arc::new(FakeState::default());
        let store = CredentialStore::with_backends(
            CredentialStoreMode::Auto,
            file,
            Some(Box::new(FakeKeyring(Arc::clone(&state)))),
        );

        let (loaded, source) = store.get_credential_with_source().unwrap().unwrap();
        assert_eq!(source, CredentialSource::File);
        assert_eq!(loaded.username(), Some("from-file"));
        assert_eq!(state.get_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.store_calls.load(Ordering::SeqCst), 0);
        assert!(path.exists());
    }

    #[test]
    fn auto_store_in_respects_source_backend() {
        let dir = TempDir::new();
        let path = dir.0.join("credentials.json");
        let state = Arc::new(FakeState::default());
        let store = CredentialStore::with_backends(
            CredentialStoreMode::Auto,
            FileStore::with_path(path.clone()),
            Some(Box::new(FakeKeyring(Arc::clone(&state)))),
        );

        store
            .store_credential_in(&cred("file-user"), CredentialSource::File)
            .unwrap();
        assert_eq!(state.store_calls.load(Ordering::SeqCst), 0);
        assert!(path.exists());

        store
            .store_credential_in(&cred("keyring-user"), CredentialSource::Keyring)
            .unwrap();
        assert_eq!(state.store_calls.load(Ordering::SeqCst), 1);
        assert!(!path.exists());
    }

    #[test]
    fn file_mode_never_touches_keyring() {
        let dir = TempDir::new();
        let state = Arc::new(FakeState {
            credential: Mutex::new(Some(cred("keyring-user"))),
            ..Default::default()
        });
        let store = CredentialStore::with_backends(
            CredentialStoreMode::File,
            FileStore::with_path(dir.0.join("credentials.json")),
            Some(Box::new(FakeKeyring(Arc::clone(&state)))),
        );

        assert!(store.get_credential_with_source().unwrap().is_none());
        store.store_credential(&cred("file-user")).unwrap();
        store
            .store_credential_in(&cred("file-user-2"), CredentialSource::Keyring)
            .unwrap();
        let (loaded, source) = store.get_credential_with_source().unwrap().unwrap();
        assert_eq!(source, CredentialSource::File);
        assert_eq!(loaded.username(), Some("file-user-2"));
        store.delete_credential().unwrap();

        assert_eq!(state.get_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.store_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.delete_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn keyring_mode_errors_without_falling_back_to_file() {
        let dir = TempDir::new();
        let file = FileStore::with_path(dir.0.join("credentials.json"));
        file.store_credential(&cred("file-user")).unwrap();

        let state = Arc::new(FakeState {
            fail_get: true,
            fail_store: true,
            ..Default::default()
        });
        let store = CredentialStore::with_backends(
            CredentialStoreMode::Keyring,
            file,
            Some(Box::new(FakeKeyring(Arc::clone(&state)))),
        );

        assert!(store.get_credential_with_source().is_err());
        assert!(store.store_credential(&cred("new-user")).is_err());
        assert_eq!(state.get_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.store_calls.load(Ordering::SeqCst), 1);
    }
}
