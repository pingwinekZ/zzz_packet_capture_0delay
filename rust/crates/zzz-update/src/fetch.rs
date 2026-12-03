//! What this crate needs from the outside world.
//!
//! Same seam as `zzz-gamedata::fetch`, except the bodies are bytes: an update is
//! an executable, not JSON. [`Downloader`] is what the checking and staging code
//! talks to, [`HttpDownloader`] is the real implementation, and
//! [`StaticDownloader`] is what the tests use, so nothing in the suite touches
//! the network or GitHub.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

/// The largest single file an update may carry. `zzzgui` is under 10 MB today;
/// this is a ceiling that stops a wrong URL from filling a disk, not a target.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Why a download did not return bytes.
///
/// `Missing` is separate from every other failure because it is the expected
/// answer before the first release carries an updater: there is simply no
/// manifest published yet, which is not an error to show the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The server says the URL does not exist (HTTP 404).
    Missing,
    Other(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "not published"),
            Self::Other(message) => write!(f, "{message}"),
        }
    }
}

pub trait Downloader {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError>;
}

/// A [`Downloader`] backed by a fixed set of URLs, for tests and offline runs.
#[derive(Debug, Default, Clone)]
pub struct StaticDownloader {
    responses: HashMap<String, Vec<u8>>,
    /// URLs that answer 404, for the "nothing published yet" case.
    missing: std::collections::HashSet<String>,
}

impl StaticDownloader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        self.responses.insert(url.into(), body.into());
        self
    }

    /// Registers `url` as answering 404 rather than as an unregistered URL.
    pub fn missing(mut self, url: impl Into<String>) -> Self {
        self.missing.insert(url.into());
        self
    }
}

impl Downloader for StaticDownloader {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        if let Some(body) = self.responses.get(url) {
            return Ok(body.clone());
        }
        if self.missing.contains(url) {
            return Err(FetchError::Missing);
        }
        Err(FetchError::Other(format!("no canned response for {url}")))
    }
}

/// The real [`Downloader`]: HTTPS through `ureq`, with a ceiling on both the
/// wait and the body size.
#[derive(Debug, Clone)]
pub struct HttpDownloader {
    agent: ureq::Agent,
}

impl HttpDownloader {
    /// A downloader with a 60-second ceiling per request — generous, because an
    /// update is several megabytes, and short enough that a dead connection does
    /// not leave the UI's spinner running forever.
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(60))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .user_agent(concat!("zzzcap/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: config.into(),
        }
    }
}

impl Default for HttpDownloader {
    fn default() -> Self {
        Self::new()
    }
}

impl Downloader for HttpDownloader {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        // `call` fails on 4xx and 5xx as well as transport errors: a 404 for a
        // release asset must not be mistaken for an empty file. A 404 on the
        // manifest is the one expected miss (a release that predates the
        // updater has no `latest.json`), so it is reported as `Missing`.
        let mut response = self.agent.get(url).call().map_err(|error| match error {
            ureq::Error::StatusCode(404) => FetchError::Missing,
            other => FetchError::Other(format!("GET {url}: {other}")),
        })?;
        response
            .body_mut()
            .with_config()
            .limit(MAX_BYTES)
            .read_to_vec()
            .map_err(|error| FetchError::Other(format!("GET {url}: {error}")))
    }
}
