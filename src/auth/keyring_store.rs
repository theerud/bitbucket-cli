use anyhow::{Context, Result};
use keyring::Entry;
use std::io::IsTerminal;
use std::sync::mpsc;
use std::time::Duration;

use super::Credential;

const SERVICE_NAME: &str = "bitbucket-cli";
const CREDENTIAL_KEY: &str = "credentials";
const HEADLESS_TIMEOUT: Duration = Duration::from_secs(3);
const INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(30);

fn resolve_timeout(has_display: bool, is_terminal: bool) -> Duration {
    if has_display && is_terminal {
        INTERACTIVE_TIMEOUT
    } else {
        HEADLESS_TIMEOUT
    }
}

fn default_keyring_timeout() -> Duration {
    let is_terminal = std::io::stdin().is_terminal();

    #[cfg(target_os = "linux")]
    let has_display = ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()));

    #[cfg(not(target_os = "linux"))]
    let has_display = true;

    resolve_timeout(has_display, is_terminal)
}

// Run blocking keyring calls on a detached std::thread rather than
// tokio::task::spawn_blocking so Tokio runtime drop never hangs on a wedged daemon.
fn run_with_timeout<T, F>(timeout: Duration, op_name: &'static str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name(format!("keyring-{}", op_name))
        .spawn(move || {
            let _ = tx.send(f());
        })
        .context("Failed to spawn keyring worker thread")?;

    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            anyhow::bail!("Keyring {} timed out after {}s", op_name, timeout.as_secs())
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            anyhow::bail!("Keyring {} worker thread terminated unexpectedly", op_name)
        }
    }
}

/// Secure credential storage using the platform secret store
/// (macOS Keychain, Windows Credential Manager, freedesktop Secret Service).
pub struct KeyringStore {
    service: String,
    key: String,
    timeout: Duration,
}

impl KeyringStore {
    pub fn new() -> Result<Self> {
        Ok(Self::with_timeout(default_keyring_timeout()))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            service: SERVICE_NAME.to_string(),
            key: CREDENTIAL_KEY.to_string(),
            timeout,
        }
    }

    /// Store credentials in the keyring
    pub fn store_credential(&self, credential: &Credential) -> Result<()> {
        let json = serde_json::to_string(credential).context("Failed to serialize credential")?;
        let service = self.service.clone();
        let key = self.key.clone();

        run_with_timeout(self.timeout, "store", move || {
            let entry = Entry::new(&service, &key).context("Failed to create keyring entry")?;
            entry
                .set_password(&json)
                .context("Failed to store credential in keyring")?;
            Ok(())
        })
    }

    /// Get credentials from the keyring
    pub fn get_credential(&self) -> Result<Option<Credential>> {
        let service = self.service.clone();
        let key = self.key.clone();

        run_with_timeout(self.timeout, "get", move || {
            let entry = Entry::new(&service, &key).context("Failed to create keyring entry")?;
            match entry.get_password() {
                Ok(json) => {
                    let credential: Credential =
                        serde_json::from_str(&json).context("Failed to parse stored credential")?;
                    Ok(Some(credential))
                }
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(anyhow::anyhow!(
                    "Failed to get credential from keyring: {}",
                    e
                )),
            }
        })
    }

    /// Delete credentials from the keyring
    pub fn delete_credential(&self) -> Result<()> {
        let service = self.service.clone();
        let key = self.key.clone();

        run_with_timeout(self.timeout, "delete", move || {
            let entry = Entry::new(&service, &key).context("Failed to create keyring entry")?;
            match entry.delete_credential() {
                Ok(()) => Ok(()),
                Err(keyring::Error::NoEntry) => Ok(()), // Already deleted
                Err(e) => Err(anyhow::anyhow!(
                    "Failed to delete credential from keyring: {}",
                    e
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn resolve_timeout_handles_all_combinations() {
        assert_eq!(resolve_timeout(true, true), INTERACTIVE_TIMEOUT);
        assert_eq!(resolve_timeout(true, false), HEADLESS_TIMEOUT);
        assert_eq!(resolve_timeout(false, true), HEADLESS_TIMEOUT);
        assert_eq!(resolve_timeout(false, false), HEADLESS_TIMEOUT);
    }

    #[test]
    fn run_with_timeout_returns_value_on_success() {
        let value = run_with_timeout(Duration::from_secs(1), "test", || Ok(42)).unwrap();
        assert_eq!(value, 42);
    }

    #[test]
    fn run_with_timeout_errors_promptly_on_timeout() {
        let start = Instant::now();
        let err = run_with_timeout(Duration::from_millis(50), "test", || {
            std::thread::sleep(Duration::from_secs(5));
            Ok(())
        })
        .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(err.to_string().contains("timed out"));
    }
}
