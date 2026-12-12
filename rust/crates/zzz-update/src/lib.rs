//! Self-update: find the newest release, verify it, swap it in place.
//!
//! Game-version updates are data (`zzz-gamedata::refresh` pulls `datamine.json`
//! and friends; a build never has to be downloaded for those). This crate is the
//! other half: a change to the code itself, delivered as a new executable
//! without asking the user to find the releases page and unpack an archive.
//!
//! # The contract with the release workflow
//!
//! Every release carries `latest.json`, a list of published files and their
//! SHA-256 digests, at a URL that always points at the newest release:
//!
//! ```text
//! https://github.com/<repo>/releases/latest/download/latest.json
//! {
//!   "app_version": "3.5.0",
//!   "published_at": "2026-12-05T12:00:00Z",
//!   "windows": { "zzzgui.exe": "<sha256>", "zzzcli.exe": "<sha256>" },
//!   "linux":   { "zzzgui": "<sha256>", "zzzcli": "<sha256>" }
//! }
//! ```
//!
//! The files themselves sit next to it as release assets, downloaded from
//! `.../releases/latest/download/<name>`. No API call, no token, no rate limit —
//! which is why `releases/latest/download/` is used instead of the GitHub API.
//!
//! # One file is the download
//!
//! The Windows release is `zzzgui.exe` alone: the data files are compiled in
//! (`zzz-gamedata`) and the WinDivert driver is embedded in the executable
//! (`zzz-capture`), so a manifest entry is only ever an executable the updater
//! swaps in — and an update never plants a `zzzcli.exe` in an install that has
//! none.
//!
//! # Staging, then applying
//!
//! [`stage`] downloads and verifies into `<name>.update` next to the running
//! executable and touches nothing that is in use; a download that fails or does
//! not match its digest leaves no files behind. [`apply`] is the only step that
//! renames anything, and it works while the app is running: a running image may
//! not be *overwritten*, but it may be renamed, so the old build becomes
//! `<name>.old` and the new one takes its name. A file that cannot be replaced
//! (a `zzzcli` still in use) is left staged.
//!
//! [`cleanup`] runs at startup and is the other half of that promise: it applies
//! what was left staged, removes the previous image, and — if an install died
//! between the two renames — puts the previous image back.

pub mod fetch;
pub mod sha256;
pub mod version;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

pub use fetch::{Downloader, FetchError, HttpDownloader, StaticDownloader};
pub use sha256::sha256;
pub use version::Version;

/// The version this build reports: a release tag (`3.4.0`), or the nearest tag
/// with a describe suffix for a working copy. See `build.rs`.
pub const VERSION: &str = env!("ZZZ_APP_VERSION");

/// Whether this build came from a tag. A development build still *can* check,
/// but the GUI does not do it by itself: "3.4.0-3-gabc123" would compare against
/// a release it is not.
pub const IS_DEV_BUILD: bool = option_env!("ZZZ_APP_RELEASE").is_none();

const REPO: &str = "https://github.com/pingwinekZ/zzz_packet_capture_0delay";

/// Where the release workflow publishes the manifest. `latest/download/` always
/// resolves to the newest published release, so the URL never changes.
pub const LATEST_URL: &str = concat!(
    "https://github.com/pingwinekZ/zzz_packet_capture_0delay",
    "/releases/latest/download/latest.json"
);

/// The two binaries a release ships.
pub const GUI_BASE: &str = "zzzgui";
pub const CLI_BASE: &str = "zzzcli";

/// The file name a binary has on this platform, as the release names it.
pub fn binary_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// The key `latest.json` uses for this platform. Only Windows and Linux are
/// built; anything else would be a source build and never reaches this code.
fn platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

fn download_url(name: &str) -> String {
    format!("{REPO}/releases/latest/download/{name}")
}

/// The published manifest, exactly as the release workflow writes it.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct LatestManifest {
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub windows: BTreeMap<String, String>,
    #[serde(default)]
    pub linux: BTreeMap<String, String>,
}

impl LatestManifest {
    fn from_json(body: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(body)
            .map_err(|_| Error::Json("latest.json is not UTF-8".to_string()))?;
        serde_json::from_str(text).map_err(|error| Error::Json(format!("latest.json: {error}")))
    }

    fn platform_files(&self) -> &BTreeMap<String, String> {
        if cfg!(windows) {
            &self.windows
        } else {
            &self.linux
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Fetch(String),
    Json(String),
    Io { path: PathBuf, source: io::Error },
    Verify(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(message) => write!(f, "{message}"),
            Self::Json(message) => write!(f, "{message}"),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Verify(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Error {}

/// One file of a newer release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateFile {
    /// The file name, as both the release asset and the install call it.
    pub name: String,
    pub sha256: String,
    pub url: String,
}

/// A newer release than this build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub version: String,
    pub files: Vec<UpdateFile>,
}

/// Asks the published manifest whether there is a newer release.
///
/// `Ok(None)` covers "the manifest is this build's version", "the manifest is
/// older" (a re-run never offers a downgrade) and "no manifest is published
/// yet" — a release that predates this feature has no `latest.json`, which is
/// not a failure worth interrupting the user with.
///
/// `install_dir` is where the update would be installed, and only decides
/// whether the console tool is part of this install: the Windows download is
/// `zzzgui.exe` alone, so an update must not add a `zzzcli.exe` the user never
/// had. `None` means "this install has both", which is the case for `zzzcli`
/// updating itself.
pub fn check(
    downloader: &dyn Downloader,
    install_dir: Option<&Path>,
) -> Result<Option<Update>, Error> {
    let body = match downloader.get(LATEST_URL) {
        Ok(body) => body,
        Err(FetchError::Missing) => return Ok(None),
        Err(error) => return Err(Error::Fetch(error.to_string())),
    };
    let manifest = LatestManifest::from_json(&body)?;
    check_manifest(&manifest, install_dir)
}

fn check_manifest(
    manifest: &LatestManifest,
    install_dir: Option<&Path>,
) -> Result<Option<Update>, Error> {
    let latest = Version::parse(&manifest.app_version).ok_or_else(|| {
        Error::Json(format!(
            "latest.json has no usable app_version ({:?})",
            manifest.app_version
        ))
    })?;
    let current = Version::parse(VERSION).ok_or_else(|| {
        Error::Json(format!(
            "this build's version ({VERSION}) is not comparable"
        ))
    })?;
    if !latest.is_newer_than(&current) {
        return Ok(None);
    }

    let published = manifest.platform_files();
    let mut files = Vec::new();
    for base in [GUI_BASE, CLI_BASE] {
        let name = binary_name(base);
        // The console tool is optional: an install that is `zzzgui.exe` only
        // does not get one added, while an install that has it keeps it
        // current.
        if base == CLI_BASE && install_dir.is_some_and(|dir| !dir.join(name.as_str()).exists()) {
            continue;
        }
        let sha256 = published.get(&name).ok_or_else(|| {
            Error::Json(format!(
                "latest.json has no digest for {name} on {}",
                platform()
            ))
        })?;
        files.push(UpdateFile {
            url: download_url(&name),
            name,
            sha256: sha256.to_ascii_lowercase(),
        });
    }

    Ok(Some(Update {
        version: manifest.app_version.clone(),
        files,
    }))
}

/// A downloaded, verified file waiting to be renamed into place.
#[derive(Debug, Clone)]
pub struct StagedFile {
    pub name: String,
    /// The executable it will replace.
    pub target: PathBuf,
    /// The verified copy next to it, named `<target>.update`.
    pub staged: PathBuf,
}

/// A whole release downloaded and verified, not yet installed.
#[derive(Debug, Clone)]
pub struct Staged {
    pub install_dir: PathBuf,
    pub version: String,
    pub files: Vec<StagedFile>,
}

/// Downloads every file of `update` next to the executables and verifies each.
///
/// Everything is fetched and verified before the first byte is written, so a
/// failure part-way leaves nothing for the next start to finish: either all the
/// files are staged or none are.
pub fn stage(
    downloader: &dyn Downloader,
    update: &Update,
    install_dir: &Path,
) -> Result<Staged, Error> {
    let mut downloads = Vec::new();
    for file in &update.files {
        let bytes = downloader
            .get(&file.url)
            .map_err(|error| Error::Fetch(error.to_string()))?;
        verify(&file.name, &bytes, &file.sha256)?;
        downloads.push((file, bytes));
    }

    let mut files: Vec<StagedFile> = Vec::new();
    for (file, bytes) in &downloads {
        let target = install_dir.join(&file.name);
        let staged = staging_path(&target);
        if let Err(error) = write_staged(&staged, bytes) {
            // Do not leave half a release behind: the next start applies
            // whatever it finds staged.
            for written in &files {
                let _ = fs::remove_file(&written.staged);
            }
            return Err(error);
        }
        files.push(StagedFile {
            name: file.name.clone(),
            target,
            staged,
        });
    }

    Ok(Staged {
        install_dir: install_dir.to_path_buf(),
        version: update.version.clone(),
        files,
    })
}

fn write_staged(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    fs::write(path, bytes).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|source| {
            Error::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn verify(name: &str, bytes: &[u8], expected: &str) -> Result<(), Error> {
    if bytes.is_empty() {
        return Err(Error::Verify(format!("{name}: the download is empty")));
    }
    let magic: &[u8] = if cfg!(windows) { b"MZ" } else { b"\x7fELF" };
    if !bytes.starts_with(magic) {
        return Err(Error::Verify(format!(
            "{name}: the download is not a {} executable",
            if cfg!(windows) { "Windows" } else { "Linux" }
        )));
    }
    let actual = sha256::hex(&sha256(bytes));
    if actual != expected {
        return Err(Error::Verify(format!(
            "{name}: sha256 is {actual}, the manifest says {expected}"
        )));
    }
    Ok(())
}

/// What [`apply`] managed to replace.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub replaced: Vec<String>,
    /// Files that are still staged, with why: normally another process holds
    /// them (`zzzcli` running while the GUI updates) and the next start
    /// finishes the job.
    pub deferred: Vec<(String, String)>,
}

impl ApplyReport {
    pub fn replaced_contains(&self, name: &str) -> bool {
        self.replaced.iter().any(|replaced| replaced == name)
    }
}

/// Moves the verified copies into place, deferring anything in use.
pub fn apply(staged: &Staged) -> ApplyReport {
    let mut report = ApplyReport::default();
    for file in &staged.files {
        if !file.staged.exists() {
            // Already applied by an earlier attempt.
            continue;
        }
        match install_file(file) {
            Ok(()) => report.replaced.push(file.name.clone()),
            Err(error) => report.deferred.push((file.name.clone(), error.to_string())),
        }
    }
    report
}

/// Puts one staged file in place.
///
/// On Unix the rename is atomic and the running process keeps its old inode. On
/// Windows `fs::rename` replaces an existing file, so the atomic path works for
/// every binary that is not the one running; only the running image needs the
/// two-step dance below, and [`cleanup`] recovers if the process dies between
/// the two calls.
fn install_file(file: &StagedFile) -> io::Result<()> {
    if !cfg!(windows) {
        return fs::rename(&file.staged, &file.target);
    }

    if fs::rename(&file.staged, &file.target).is_ok() {
        return Ok(());
    }

    let previous = backup_path(&file.target);
    let _ = fs::remove_file(&previous);
    fs::rename(&file.target, &previous)?;
    if let Err(error) = fs::rename(&file.staged, &file.target) {
        // Put the old build back rather than leaving a gap.
        let _ = fs::rename(&previous, &file.target);
        return Err(error);
    }
    Ok(())
}

/// Where the replaced image sits until the next start deletes it.
fn backup_path(target: &Path) -> PathBuf {
    target.with_file_name(format!("{}.old", file_name(target)))
}

/// The path a download sits at until it is applied.
pub fn staging_path(target: &Path) -> PathBuf {
    target.with_file_name(format!("{}.update", file_name(target)))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Finishes last time's work: removes the previous images and applies anything
/// that was left staged because another process held it.
///
/// Call once at startup, before anything reads the executables. Order matters: a
/// previous image is only deleted after the target is known to exist, because an
/// install interrupted between the two renames leaves the old build *only* under
/// that name.
pub fn cleanup(install_dir: &Path) {
    let running = std::env::current_exe().ok();
    cleanup_with(install_dir, running.as_deref());
}

fn cleanup_with(install_dir: &Path, running: Option<&Path>) {
    for base in [GUI_BASE, CLI_BASE] {
        let name = binary_name(base);
        let target = install_dir.join(&name);
        let previous = backup_path(&target);

        if !target.exists() && previous.exists() {
            // Half-finished install: the old build is still here, under the
            // backup name. Restore it before anything else, and leave it for the
            // next start if it is still locked.
            if fs::rename(&previous, &target).is_err() {
                continue;
            }
        }
        remove_previous(&previous);

        let staged = staging_path(&target);
        if !staged.exists() {
            continue;
        }
        // Never touch the image this process is running: a staged copy for it
        // means the user declined the restart.
        if running.is_some_and(|path| path == target) {
            continue;
        }
        let _ = install_file(&StagedFile {
            name,
            target,
            staged,
        });
    }
}

/// Deletes the previous image, and keeps trying for a few seconds if it is
/// still locked.
///
/// The new build is started before the old one exits, so this first attempt —
/// milliseconds later, at startup — can find the old image still running, and
/// Windows refuses to delete a running executable. The lock goes away as soon
/// as that process is gone, so retry in the background instead of leaving
/// `<name>.old` in the install folder until the next launch.
fn remove_previous(previous: &Path) {
    if fs::remove_file(previous).is_ok() || !previous.exists() {
        return;
    }
    let previous = previous.to_path_buf();
    let _ = std::thread::Builder::new()
        .name("zzz-update-cleanup".to_string())
        .spawn(move || {
            for _ in 0..100 {
                std::thread::sleep(Duration::from_millis(100));
                if fs::remove_file(&previous).is_ok() || !previous.exists() {
                    return;
                }
            }
        });
}

/// The directory the running executable lives in, which is where an update is
/// staged and installed.
pub fn current_exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
}

/// Starts the freshly installed GUI.
///
/// The child inherits elevation, so a capture-capable build stays capture-capable.
pub fn restart(staged: &Staged) -> io::Result<()> {
    let gui = staged.install_dir.join(binary_name(GUI_BASE));
    std::process::Command::new(&gui)
        .current_dir(&staged.install_dir)
        .spawn()
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zzz-update-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Bytes that look like a native executable to `verify`.
    fn fake_exe(tag: u8) -> Vec<u8> {
        let mut bytes = if cfg!(windows) {
            b"MZ".to_vec()
        } else {
            b"\x7fELF".to_vec()
        };
        bytes.extend(std::iter::repeat_n(tag, 64));
        bytes
    }

    fn manifest(version: &str, gui: &[u8], cli: &[u8]) -> String {
        serde_json::json!({
            "app_version": version,
            "published_at": "2026-12-05T12:00:00Z",
            platform(): {
                binary_name(GUI_BASE): sha256::hex(&sha256(gui)),
                binary_name(CLI_BASE): sha256::hex(&sha256(cli)),
            },
        })
        .to_string()
    }

    fn update_for(gui: &[u8], cli: &[u8], version: &str) -> (Update, StaticDownloader) {
        let downloader = StaticDownloader::new()
            .with(LATEST_URL, manifest(version, gui, cli))
            .with(download_url(&binary_name(GUI_BASE)), gui.to_vec())
            .with(download_url(&binary_name(CLI_BASE)), cli.to_vec());
        let update = check(&downloader, None).unwrap().expect("newer release");
        (update, downloader)
    }

    #[test]
    fn offers_a_newer_release_and_names_both_binaries() {
        let gui = fake_exe(1);
        let cli = fake_exe(2);
        let (update, _) = update_for(&gui, &cli, "99.0.0");

        assert_eq!(update.version, "99.0.0");
        assert_eq!(
            update
                .files
                .iter()
                .map(|file| file.name.as_str())
                .collect::<Vec<_>>(),
            vec![
                binary_name(GUI_BASE).as_str(),
                binary_name(CLI_BASE).as_str()
            ]
        );
        assert!(update.files[0].url.ends_with(&binary_name(GUI_BASE)));
    }

    #[test]
    fn never_offers_the_same_or_an_older_release() {
        let gui = fake_exe(1);
        let cli = fake_exe(2);
        // Relative to this build: a source build reports `0.0.0-g<sha>`, so a
        // fixed "0.0.1" is newer than it, not older.
        let current = Version::parse(VERSION).expect("this build's version parses");
        let older = format!("{}.0.0", current.major.saturating_sub(1));
        for version in [VERSION, older.as_str()] {
            let downloader =
                StaticDownloader::new().with(LATEST_URL, manifest(version, &gui, &cli));
            assert_eq!(check(&downloader, None).unwrap(), None, "version {version}");
        }
    }

    #[test]
    fn reports_no_manifest_as_nothing_to_do() {
        // The state of every release published before the updater existed.
        let downloader = StaticDownloader::new().missing(LATEST_URL);
        assert_eq!(check(&downloader, None).unwrap(), None);
    }

    #[test]
    fn reports_an_unusable_manifest() {
        let downloader = StaticDownloader::new().with(LATEST_URL, "{}");
        assert!(matches!(
            check(&downloader, None).unwrap_err(),
            Error::Json(_)
        ));

        let downloader = StaticDownloader::new().with(LATEST_URL, "not json");
        assert!(matches!(
            check(&downloader, None).unwrap_err(),
            Error::Json(_)
        ));

        // A manifest that describes only the other platform is a refusal, not a
        // half-updated install.
        let downloader = StaticDownloader::new().with(
            LATEST_URL,
            r#"{"app_version":"99.0.0","windows":{},"linux":{}}"#,
        );
        assert!(matches!(
            check(&downloader, None).unwrap_err(),
            Error::Json(_)
        ));
    }

    #[test]
    fn an_update_does_not_add_the_console_tool_to_a_single_exe_install() {
        let dir = scratch_dir("gui-only");
        let gui = fake_exe(1);
        let cli = fake_exe(2);
        let downloader = StaticDownloader::new().with(LATEST_URL, manifest("99.0.0", &gui, &cli));

        // The install is `zzzgui.exe` alone: only it is replaced.
        fs::write(dir.join(binary_name(GUI_BASE)), fake_exe(0)).unwrap();
        let update = check(&downloader, Some(&dir))
            .unwrap()
            .expect("newer release");
        assert_eq!(
            update
                .files
                .iter()
                .map(|file| file.name.as_str())
                .collect::<Vec<_>>(),
            vec![binary_name(GUI_BASE).as_str()]
        );

        // A `zzzcli.exe` that is there keeps being kept up to date.
        fs::write(dir.join(binary_name(CLI_BASE)), fake_exe(0)).unwrap();
        let update = check(&downloader, Some(&dir))
            .unwrap()
            .expect("newer release");
        assert_eq!(update.files.len(), 2);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stages_every_file_next_to_the_targets() {
        let dir = scratch_dir("stage");
        let gui = fake_exe(1);
        let cli = fake_exe(2);
        let (update, downloader) = update_for(&gui, &cli, "99.0.0");

        let staged = stage(&downloader, &update, &dir).unwrap();
        assert_eq!(staged.version, "99.0.0");
        for (index, file) in staged.files.iter().enumerate() {
            let expected = if index == 0 { &gui } else { &cli };
            assert_eq!(&fs::read(&file.staged).unwrap(), expected);
            assert!(!file.target.exists(), "staging must not touch the install");
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refuses_a_download_whose_digest_is_wrong() {
        let dir = scratch_dir("bad-digest");
        let gui = fake_exe(1);
        let cli = fake_exe(2);
        let (update, _) = update_for(&gui, &cli, "99.0.0");
        // Same length, different bytes: only the digest can tell.
        let downloader = StaticDownloader::new()
            .with(download_url(&binary_name(GUI_BASE)), fake_exe(9))
            .with(download_url(&binary_name(CLI_BASE)), cli.clone());

        let error = stage(&downloader, &update, &dir).unwrap_err();
        assert!(matches!(error, Error::Verify(_)), "{error}");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            0,
            "a refused file must not be left behind"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refuses_a_download_that_is_not_an_executable() {
        let dir = scratch_dir("not-exe");
        let gui = b"<html>rate limited</html>".to_vec();
        let cli = fake_exe(2);
        let (update, downloader) = update_for(&gui, &cli, "99.0.0");

        let error = stage(&downloader, &update, &dir).unwrap_err();
        assert!(matches!(error, Error::Verify(_)), "{error}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failed_download_leaves_nothing_staged() {
        let dir = scratch_dir("partial");
        let gui = fake_exe(1);
        let cli = fake_exe(2);
        let (update, _) = update_for(&gui, &cli, "99.0.0");
        // The first file is fine, the second is missing: the whole stage must
        // fail cleanly, or the next start would install half a release.
        let downloader = StaticDownloader::new()
            .with(download_url(&binary_name(GUI_BASE)), gui.clone())
            .missing(download_url(&binary_name(CLI_BASE)));

        let error = stage(&downloader, &update, &dir).unwrap_err();
        assert!(matches!(error, Error::Fetch(_)), "{error}");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn applies_over_an_installed_copy() {
        let dir = scratch_dir("apply");
        let gui = fake_exe(1);
        let cli = fake_exe(2);
        let (update, downloader) = update_for(&gui, &cli, "99.0.0");

        // An older install already sits there.
        let gui_target = dir.join(binary_name(GUI_BASE));
        let cli_target = dir.join(binary_name(CLI_BASE));
        fs::write(&gui_target, b"old gui").unwrap();
        fs::write(&cli_target, b"old cli").unwrap();

        let staged = stage(&downloader, &update, &dir).unwrap();
        let report = apply(&staged);

        assert_eq!(report.replaced.len(), 2, "{report:?}");
        assert!(report.deferred.is_empty(), "{report:?}");
        assert_eq!(fs::read(&gui_target).unwrap(), gui);
        assert_eq!(fs::read(&cli_target).unwrap(), cli);
        assert!(!staging_path(&gui_target).exists());

        cleanup_with(&dir, Some(&gui_target));
        assert!(!backup_path(&gui_target).exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cleanup_finishes_a_staged_install_it_can_replace() {
        let dir = scratch_dir("cleanup");
        let gui_target = dir.join(binary_name(GUI_BASE));
        fs::write(&gui_target, b"old gui").unwrap();
        let staged = staging_path(&gui_target);
        fs::write(&staged, fake_exe(7)).unwrap();

        // `zzzcli` is the running image, so the GUI's staged copy is applied.
        cleanup_with(&dir, Some(&dir.join(binary_name(CLI_BASE))));
        assert_eq!(fs::read(&gui_target).unwrap(), fake_exe(7));
        assert!(!staged.exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cleanup_leaves_the_running_image_alone() {
        let dir = scratch_dir("cleanup-running");
        let gui_target = dir.join(binary_name(GUI_BASE));
        fs::write(&gui_target, b"old gui").unwrap();
        let staged = staging_path(&gui_target);
        fs::write(&staged, fake_exe(7)).unwrap();

        cleanup_with(&dir, Some(&gui_target));
        assert_eq!(fs::read(&gui_target).unwrap(), b"old gui");
        assert!(staged.exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cleanup_removes_the_orphaned_previous_image() {
        let dir = scratch_dir("cleanup-previous");
        let gui_target = dir.join(binary_name(GUI_BASE));
        // What a finished update leaves behind when the first delete attempt hit
        // the still-running old process.
        fs::write(&gui_target, b"new gui").unwrap();
        fs::write(backup_path(&gui_target), b"old gui").unwrap();

        cleanup_with(&dir, Some(&gui_target));

        assert!(!backup_path(&gui_target).exists());
        assert_eq!(fs::read(&gui_target).unwrap(), b"new gui");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cleanup_restores_an_install_interrupted_between_the_renames() {
        let dir = scratch_dir("cleanup-interrupted");
        let gui_target = dir.join(binary_name(GUI_BASE));
        // What the two-step rename leaves behind if the process dies in the
        // middle: no target, the old build under the backup name, and nothing
        // staged.
        fs::write(backup_path(&gui_target), b"old gui").unwrap();

        cleanup_with(&dir, Some(&dir.join(binary_name(CLI_BASE))));

        assert_eq!(fs::read(&gui_target).unwrap(), b"old gui");
        assert!(!backup_path(&gui_target).exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cleanup_finishes_an_interrupted_install_from_the_staged_copy() {
        let dir = scratch_dir("cleanup-interrupted-staged");
        let gui_target = dir.join(binary_name(GUI_BASE));
        fs::write(backup_path(&gui_target), b"old gui").unwrap();
        fs::write(staging_path(&gui_target), fake_exe(7)).unwrap();

        cleanup_with(&dir, Some(&dir.join(binary_name(CLI_BASE))));

        // Restored, then upgraded: the interrupted install ends as a finished
        // one rather than a broken one.
        assert_eq!(fs::read(&gui_target).unwrap(), fake_exe(7));
        assert!(!backup_path(&gui_target).exists());
        fs::remove_dir_all(&dir).ok();
    }
}
