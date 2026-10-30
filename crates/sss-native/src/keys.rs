//! Master-key provisioning for the encrypted store.
//!
//! The store's security is that of this key. [`DevKeyFile`] exists so that the
//! project works end to end on a developer machine; it is a plain file on the
//! same disk as the database, and so protects against little beyond a stolen
//! database file. Production deployments implement [`MasterKeySource`] over an OS
//! keychain, an HSM or Lair. See `docs/SECURITY.md`.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{Error, Result};

/// A 256-bit store key. Neither `Clone` nor `Debug`.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    /// Generates a key from the operating-system CSPRNG.
    pub fn generate() -> Self {
        Self(sss_core::generate_key())
    }

    /// Wraps bytes from a trusted key service. Must be uniformly random; never a
    /// password, and never derived from a public value. Rejects all zeros.
    pub fn from_bytes(key: [u8; 32]) -> Result<Self> {
        if key == [0; 32] {
            return Err(Error::MasterKey("all-zero key"));
        }
        Ok(Self(Zeroizing::new(key)))
    }

    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Supplies the store's master key.
pub trait MasterKeySource {
    /// Loads the key, creating it if this source supports that.
    fn load(&self) -> Result<MasterKey>;
}

/// Development-only source: a 32-byte file with owner-only permissions.
pub struct DevKeyFile {
    path: PathBuf,
}

impl DevKeyFile {
    /// A source backed by `path`.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }
}

impl MasterKeySource for DevKeyFile {
    fn load(&self) -> Result<MasterKey> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) => {
                if !metadata.is_file() {
                    return Err(Error::MasterKey("key path is not a regular file"));
                }
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(Error::MasterKey("key file is accessible to other users"));
                }
                if metadata.len() != 32 {
                    return Err(Error::MasterKey("key file is not 32 bytes"));
                }
                let mut key = Zeroizing::new([0u8; 32]);
                OpenOptions::new()
                    .read(true)
                    .open(&self.path)
                    .and_then(|mut file| file.read_exact(key.as_mut_slice()))
                    .map_err(|_| Error::MasterKey("key file is unreadable"))?;
                MasterKey::from_bytes(*key)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = sss_core::generate_key();
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&self.path)
                    .and_then(|mut file| {
                        file.write_all(key.as_slice())?;
                        file.sync_all()
                    })
                    .map_err(|_| Error::MasterKey("key file cannot be created"))?;
                MasterKey::from_bytes(*key)
            }
            Err(_) => Err(Error::MasterKey("key file is inaccessible")),
        }
    }
}
