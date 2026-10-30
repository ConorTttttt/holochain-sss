//! The development key file: what it accepts, and everything it must refuse.
//!
//! Compiled only with `insecure-dev-keyfile`. `scripts/check-key-boundary.sh`
//! proves that the feature is off by default and refused in release builds.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sss_native::keys::{DevKeyFile, MasterKeySource};
use sss_native::store::SecureStore;
use sss_native::Error;

fn refused(path: &Path) -> bool {
    matches!(
        DevKeyFile::insecure_for_development(path).load(),
        Err(Error::MasterKey(_))
    )
}

fn write_key_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn dev_key_file_persists_with_owner_only_permissions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dev.masterkey");
    let source = DevKeyFile::insecure_for_development(&path);
    let first = source.load().unwrap();
    let second = source.load().unwrap();

    let store_path = directory.path().join("store.sqlite");
    drop(SecureStore::open(&store_path, first).unwrap());
    SecureStore::open(&store_path, second).unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
}

#[test]
fn dev_key_file_refuses_any_access_for_other_users() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dev.masterkey");
    DevKeyFile::insecure_for_development(&path).load().unwrap();
    for mode in [0o644, 0o640, 0o604, 0o620, 0o602, 0o610, 0o601] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(refused(&path), "mode {mode:o} must be refused");
    }
}

#[test]
fn dev_key_file_refuses_wrong_lengths_and_symlinks() {
    let directory = tempfile::tempdir().unwrap();
    let short = directory.path().join("short.masterkey");
    write_key_file(&short, &[1; 31]);
    assert!(refused(&short));
    let long = directory.path().join("long.masterkey");
    write_key_file(&long, &[1; 33]);
    assert!(refused(&long));

    // A 32-byte target, so that only the symlink check can refuse this.
    let target = directory.path().join("target.masterkey");
    write_key_file(&target, &[1; 32]);
    DevKeyFile::insecure_for_development(&target)
        .load()
        .unwrap();
    let link = directory.path().join("link.masterkey");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    // Named, as the permission and length checks would refuse a symlink too.
    assert!(matches!(
        DevKeyFile::insecure_for_development(&link).load(),
        Err(Error::MasterKey("key path is not a regular file"))
    ));
}

#[test]
fn dev_key_file_refuses_an_all_zero_key_and_a_directory() {
    let directory = tempfile::tempdir().unwrap();
    let zero = directory.path().join("zero.masterkey");
    write_key_file(&zero, &[0; 32]);
    assert!(refused(&zero));
    assert!(refused(directory.path()));
}

#[test]
fn a_different_dev_key_file_cannot_open_the_store() {
    let directory = tempfile::tempdir().unwrap();
    let store_path = directory.path().join("store.sqlite");
    let right = DevKeyFile::insecure_for_development(directory.path().join("a.masterkey"));
    let wrong = DevKeyFile::insecure_for_development(directory.path().join("b.masterkey"));
    drop(SecureStore::open(&store_path, right.load().unwrap()).unwrap());
    assert!(SecureStore::open(&store_path, wrong.load().unwrap()).is_err());
}
