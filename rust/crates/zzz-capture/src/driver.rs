//! The WinDivert driver, embedded in the executable.
//!
//! WinDivert has to exist on disk: the loader finds `WinDivert.dll` in the folder
//! of the running executable, and the DLL loads `WinDivert64.sys` from the folder
//! *it* sits in. Neither can be used from memory, so both are compiled into the
//! binary (`build.rs` stages them in `OUT_DIR`) and written next to the executable
//! the first time a capture starts. That is what makes a release one file with no
//! download.
//!
//! A file that is already there is left alone. A copy the user placed themselves
//! — a different WinDivert build, or one whose driver is signed for their machine
//! — therefore stays in charge, and an install that already has the files from an
//! earlier release does no work at all.

use std::io;
use std::path::{Path, PathBuf};

/// The files this build carries, and the bytes to write. Empty on anything but
/// Windows: Linux links libpcap, and the archive that ships it stays an archive.
#[cfg(windows)]
const EMBEDDED: &[(&str, &[u8])] = &[
    (
        "WinDivert.dll",
        include_bytes!(concat!(env!("OUT_DIR"), "/WinDivert.dll")),
    ),
    (
        "WinDivert64.sys",
        include_bytes!(concat!(env!("OUT_DIR"), "/WinDivert64.sys")),
    ),
];

#[cfg(not(windows))]
const EMBEDDED: &[(&str, &[u8])] = &[];

/// Writes the embedded files that are missing from `dir`, and returns their
/// names. An empty answer means the folder already had everything.
pub fn install_into(dir: &Path) -> io::Result<Vec<&'static str>> {
    install_files(dir, EMBEDDED)
}

/// [`install_into`] the folder the running executable lives in, which is where
/// the loader looks.
pub fn install_driver() -> io::Result<Vec<&'static str>> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} has no folder", exe.display()),
        )
    })?;
    install_into(dir)
}

fn install_files(dir: &Path, files: &[(&'static str, &[u8])]) -> io::Result<Vec<&'static str>> {
    let mut written = Vec::new();
    for (name, bytes) in files {
        let target = dir.join(name);
        if target.exists() {
            continue;
        }
        write_new(&target, bytes)?;
        written.push(*name);
    }
    Ok(written)
}

/// Writes `bytes` to `target`, to the side first, so a half-written driver is
/// never what the loader finds. Nothing is replaced.
fn write_new(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let staged = staging_path(target);
    std::fs::write(&staged, bytes)?;
    match std::fs::rename(&staged, target) {
        Ok(()) => Ok(()),
        // Another process got there first; its copy is as good as ours.
        Err(error) if target.exists() => {
            let _ = std::fs::remove_file(&staged);
            let _ = error;
            Ok(())
        }
        Err(error) => {
            let _ = std::fs::remove_file(&staged);
            Err(error)
        }
    }
}

fn staging_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    target.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zzz-capture-driver-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writes_only_what_is_missing_and_leaves_a_placed_copy_alone() {
        let dir = scratch_dir("missing");
        // A file the user supplied is not ours to overwrite.
        std::fs::write(dir.join("WinDivert.dll"), b"placed by hand").unwrap();
        let files: &[(&'static str, &[u8])] = &[
            ("WinDivert.dll", b"embedded dll"),
            ("WinDivert64.sys", b"embedded sys"),
        ];

        let written = install_files(&dir, files).unwrap();

        assert_eq!(written, vec!["WinDivert64.sys"]);
        assert_eq!(
            fs::read(dir.join("WinDivert.dll")).unwrap(),
            b"placed by hand"
        );
        assert_eq!(
            fs::read(dir.join("WinDivert64.sys")).unwrap(),
            b"embedded sys"
        );
        // Nothing is left staged, so the loader cannot find a half-written file.
        assert!(!staging_path(&dir.join("WinDivert64.sys")).exists());

        // A second run has nothing to do.
        assert!(install_files(&dir, files).unwrap().is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_complete_install_writes_nothing() {
        let dir = scratch_dir("complete");
        std::fs::write(dir.join("a.dll"), b"there").unwrap();
        let written = install_files(&dir, &[("a.dll", b"embedded")]).unwrap();
        assert!(written.is_empty());
        assert_eq!(fs::read(dir.join("a.dll")).unwrap(), b"there");
        std::fs::remove_dir_all(&dir).ok();
    }
}
