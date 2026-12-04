//! Embeds the version this binary reports.
//!
//! A release is built from a tag, so `git describe --tags --exact-match` is the
//! authoritative answer: `v3.4.0` becomes `3.4.0`. Anything else — a checkout
//! between tags, a dirty tree, no git at all — is a development build, which is
//! reported as `ZZZ_APP_VERSION` but *not* marked as a release, so the updater
//! leaves it alone instead of trying to turn a working copy into a release.
//!
//! `ZZZ_APP_VERSION` in the environment overrides the tag, for a build server
//! that already knows the version it is publishing.
//!
//! `--always` prints a bare commit hash when no tag is reachable at all — a
//! shallow checkout, which is what CI makes of a branch. A hash is not a
//! version: `58555e9` parses as 58555.0.0, which claims to be newer than every
//! release and would refuse every update, so it is reported as `0.0.0-g58555e9`
//! instead, where any published release is an upgrade.

use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=ZZZ_APP_VERSION");
    watch_git_head();

    let (version, release) = match std::env::var("ZZZ_APP_VERSION") {
        Ok(version) if !version.trim().is_empty() => (version.trim().to_string(), true),
        _ => match git(&["describe", "--tags", "--exact-match", "--dirty"]) {
            Some(tag) if !tag.ends_with("-dirty") => (strip_v(&tag), true),
            _ => (
                git(&["describe", "--tags", "--always", "--dirty"])
                    .map(|described| as_version(&described))
                    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
                false,
            ),
        },
    };

    println!("cargo:rustc-env=ZZZ_APP_VERSION={version}");
    if release {
        println!("cargo:rustc-env=ZZZ_APP_RELEASE=1");
    }
}

/// Rebuild when the checked-out ref moves, so a fresh tag is not baked in stale.
fn watch_git_head() {
    let git_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.git");
    for path in [git_dir.join("HEAD"), git_dir.join("refs/tags")] {
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// A `git describe` result as a version `Version::parse` can compare.
///
/// `<tag>-<count>-g<sha>` and a tag that carries its own numbers are kept. A
/// bare commit hash (no tag reachable) is pushed under `0.0.0` so it sorts
/// below every release.
fn as_version(described: &str) -> String {
    let text = strip_v(described);
    let (base, dirty) = match text.strip_suffix("-dirty") {
        Some(base) => (base, "-dirty"),
        None => (text.as_str(), ""),
    };
    if base.contains('-') || base.contains('.') {
        text
    } else {
        format!("0.0.0-g{base}{dirty}")
    }
}

fn strip_v(tag: &str) -> String {
    tag.strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag)
        .to_string()
}
