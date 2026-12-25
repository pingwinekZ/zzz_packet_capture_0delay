//! `data::ExportSettings` — which parts of the inventory are written.
//!
//! There are two kinds of switch here. The three `export_*` fields select a
//! whole category: off means the key is absent from the JSON, which the site
//! reads as "keep what was imported last time". The two `*_equip_status` fields
//! decide whether an item's equip link is written at all: off means the
//! `location` key is omitted, so the site sees the item as unequipped. The sixth
//! adds the capture's uids, which the site ignores but a bug report or a diff
//! against another capture needs.

/// `data::ExportSettings`, reduced to the filters this port offers, plus the
/// two capture-only extras (uids and materials) that the reference never writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportSettings {
    pub export_discs: bool,
    pub export_agents: bool,
    pub export_engines: bool,
    /// Write each disc's `location` — the agent wearing it, or `""` in the bag.
    /// Off omits the key, so the site sees every disc as unequipped.
    pub export_disc_equip_status: bool,
    /// Write each w-engine's `location`, and each agent's `wengineKey` /
    /// `wenginePhase`. Off omits all three, so the site sees no equip links.
    pub export_engine_equip_status: bool,
    /// Write every record's capture uid — each disc's and w-engine's `uid`, each
    /// agent's avatar id — and the player's `playerUid` at the top level. On by
    /// default, because a uid is what makes a record identifiable across two
    /// captures; turn it off for a file that must match the reference's bytes.
    pub export_uids: bool,
    /// Write the captured Dennies and Plating Agent balances as a top-level
    /// `materials` object. On by default; turn it off for a file that must
    /// match the reference's bytes.
    pub export_materials: bool,
}

impl Default for ExportSettings {
    fn default() -> Self {
        Self {
            export_discs: true,
            export_agents: true,
            export_engines: true,
            export_disc_equip_status: true,
            export_engine_equip_status: true,
            export_uids: true,
            export_materials: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_filter_is_on_by_default() {
        let settings = ExportSettings::default();
        assert!(settings.export_discs);
        assert!(settings.export_agents);
        assert!(settings.export_engines);
        assert!(settings.export_disc_equip_status);
        assert!(settings.export_engine_equip_status);
        // The uids are on too: they are not in the reference's file, but they are
        // what makes a record identifiable across captures.
        assert!(settings.export_uids);
        // And so are the captured material balances.
        assert!(settings.export_materials);
    }
}
