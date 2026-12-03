//! The data files the parser depends on, embedded in the binary.
//!
//! `assets/` at the repository root is the single source of truth, and
//! `include_str!` puts `datamine.json`, `nap.json` and `nanokaData.json` into the
//! executable. An install therefore has no data directory and no first-run
//! download: the data a build uses is exactly the data it was built from. A game
//! update is a new `assets/` plus a new build, which is in any case the only way
//! new field numbers or names can reach the parser.
//!
//! The C++ build scattered the same files over three function-local `static`s
//! (`Datamine::get`, `Proto::get`, `NanokaData::get`) that each did their own
//! hidden network fetch and threw on failure. Here the three files are parsed
//! once into one [`GameData`] value, and nothing in this crate touches the
//! network or the filesystem.

pub mod datamine;
pub mod nanoka;

use std::fmt;

pub use datamine::Datamine;
pub use nanoka::NanokaData;
pub use zzz_wire::{ProtoEntry, Protonap};

/// The committed files, as this build was compiled with them. The path is
/// relative to `src/`: crate -> crates -> rust -> repository root.
const DATAMINE_JSON: &str = include_str!("../../../../assets/datamine.json");
const NAP_JSON: &str = include_str!("../../../../assets/nap.json");
const NANOKA_JSON: &str = include_str!("../../../../assets/nanokaData.json");

#[derive(Debug)]
pub enum DataError {
    Json {
        file: &'static str,
        source: serde_json::Error,
    },
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json { file, source } => write!(f, "embedded {file}: {source}"),
        }
    }
}

impl std::error::Error for DataError {}

/// Everything the parser needs, as compiled into this build.
#[derive(Debug)]
pub struct GameData {
    pub datamine: Datamine,
    pub proto_entries: Vec<ProtoEntry>,
    pub nap: Protonap,
    pub nanoka: NanokaData,
}

impl GameData {
    /// The data this build carries. No filesystem, no network, no fallback.
    ///
    /// The `Result` is for a build whose committed files do not parse. This
    /// crate's tests parse them, so that is a broken build rather than a broken
    /// install — but it is reported here instead of panicking wherever the data
    /// is first used.
    pub fn load() -> Result<Self, DataError> {
        let datamine = Datamine::parse(DATAMINE_JSON).map_err(|source| DataError::Json {
            file: "datamine.json",
            source,
        })?;
        let entries: Vec<ProtoEntry> =
            serde_json::from_str(NAP_JSON).map_err(|source| DataError::Json {
                file: "nap.json",
                source,
            })?;
        let nanoka: NanokaData =
            serde_json::from_str(NANOKA_JSON).map_err(|source| DataError::Json {
                file: "nanokaData.json",
                source,
            })?;

        Ok(Self {
            datamine,
            nap: Protonap::new(entries.clone()),
            proto_entries: entries,
            nanoka,
        })
    }

    pub fn seed_for_region(&self, region: &str) -> Option<u64> {
        self.datamine.seed_for_region(region)
    }

    pub fn region_for_seed(&self, seed: u64) -> Option<&str> {
        self.datamine.region_for_seed(seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_data_parses_and_is_consistent() {
        let data = GameData::load().expect("the data embedded in this build loads");

        assert_eq!(data.datamine.cmd_player_sync_sc_notify, 3283);
        assert!(!data.proto_entries.is_empty());
        assert_eq!(data.nap.entries().len(), data.proto_entries.len());
        assert_eq!(data.seed_for_region("Asia"), Some(0x1A7E_69FE_2F49_590A));
        // The name cache ships with the build, so the export's keys can be
        // derived on a machine that has never been online.
        assert!(!data.nanoka.characters.is_empty());
        assert!(!data.nanoka.weapons.is_empty());
        assert!(!data.nanoka.equipment.is_empty());
    }
}
