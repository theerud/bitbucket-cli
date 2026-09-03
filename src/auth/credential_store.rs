use anyhow::Result;

use super::{Credential, FileStore, KeyringStore};

/// Credential storage that uses the platform secret store (macOS Keychain,
/// Windows Credential Manager, GNOME Keyring / KDE Wallet), with file-based
/// fallback for migration and headless environments.
pub struct CredentialStore {
    file: FileStore,
    keyring: Option<KeyringStore>,
}

impl CredentialStore {
    pub fn new() -> Result<Self> {
        Ok(Self {
            file: FileStore::new()?,
            keyring: KeyringStore::new().ok(),
        })
    }

    pub fn get_credential(&self) -> Result<Option<Credential>> {
        if let Some(keyring) = &self.keyring {
            if let Ok(Some(credential)) = keyring.get_credential() {
                return Ok(Some(credential));
            }

            // Fallback to file store if keyring is empty or unreachable
            if let Ok(Some(credential)) = self.file.get_credential() {
                // Attempt migration to keyring if it succeeds
                if keyring.store_credential(&credential).is_ok() {
                    let _ = self.file.delete_credential();
                }
                return Ok(Some(credential));
            }

            return Ok(None);
        }

        self.file.get_credential()
    }

    pub fn store_credential(&self, credential: &Credential) -> Result<()> {
        if let Some(keyring) = &self.keyring {
            if keyring.store_credential(credential).is_ok() {
                let _ = self.file.delete_credential();
                return Ok(());
            }
        }

        self.file.store_credential(credential)
    }

    pub fn delete_credential(&self) -> Result<()> {
        if let Some(keyring) = &self.keyring {
            let _ = keyring.delete_credential();
        }

        self.file.delete_credential()
    }
}
