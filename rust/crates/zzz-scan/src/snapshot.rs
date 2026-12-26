//! Port of `src/pcap/sync.hpp` plus the extraction the message handler in
//! `src/pcap/pcap.hpp` does inline.
//!
//! The original splits this in two: a `SyncApplier` constructed per message that
//! borrows the three vectors `Pcap` owns, and a handful of `if (commandId == ...)`
//! blocks in `processMessageBody` that upsert straight into the same vectors.
//! [`Inventory`] owns the state and carries all of it, so replaying a dump leaves
//! a value behind instead of a pile of side effects on a capture object.
//!
//! The command ids and field numbers all come from `assets/datamine.json`, so a
//! game update is a data change. The one piece of genuine trickiness is the
//! fallback in [`Inventory::apply_item_sync`]: when the `deletedEquips` field
//! moved between versions the original starts probing *every other* field of
//! `ItemSync` for a uid it recognises, and says so when it hits. That is how the
//! new field number gets discovered, and it is kept intact.

use std::collections::BTreeMap;

use zzz_gamedata::Datamine;
use zzz_wire::proto::{Message, Value};

use crate::model::{AgentInfo, DiscInfo, DressedEquip, WeaponInfo};

/// Item id of Dennies, the game's credits.
pub const MATERIAL_DENNIES: u32 = 10;
/// Item id of the Molded Plating Agent (100 Drive Disc EXP).
pub const MATERIAL_MOLDED_PLATING_AGENT: u32 = 302001;
/// Item id of the Crystallized Plating Agent (500 Drive Disc EXP).
pub const MATERIAL_CRYSTALLIZED_PLATING_AGENT: u32 = 302002;
/// Item id of the Ether Plating Agent (2000 Drive Disc EXP).
pub const MATERIAL_ETHER_PLATING_AGENT: u32 = 302003;
/// Item id of the Hi-Fi Master Copy (used to modify w-engines).
pub const MATERIAL_HIFI_MASTER_COPY: u32 = 103040;

/// `pcap::SyncResult`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncResult {
    /// Whether anything was inserted, replaced or removed.
    pub changed: bool,
    /// Entries inserted or replaced.
    pub upserts: u32,
    /// Entries removed.
    pub removals: u32,
}

impl SyncResult {
    fn absorb(&mut self, other: Self) {
        self.changed |= other.changed;
        self.upserts += other.upserts;
        self.removals += other.removals;
    }
}

/// One item-level change, for a live view of *what* changed.
///
/// The summary counters say how much moved; these say what. An equip move, a
/// dismantled disc, a new pull — each becomes one of these, in capture order.
/// Names are attached by the caller (the GUI, mostly) because `zzz-scan` has no
/// access to the name tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemChange {
    /// A disc arrived for the first time: a new pull, or the login's own load.
    DiscAdded {
        uid: u32,
        id: u32,
        level: u32,
        rarity: u32,
    },
    /// A disc's record changed: levelled up, locked, or re-rolled its stats.
    DiscUpdated {
        uid: u32,
        id: u32,
        level: u32,
        rarity: u32,
        /// The level before this update, for "levelled up from … to …" lines.
        previous_level: u32,
        /// The padlock state after this update.
        lock: bool,
        /// The discard-mark state after this update.
        trash: bool,
        /// The padlock state before this update.
        previous_lock: bool,
        /// The discard-mark state before this update.
        previous_trash: bool,
    },
    /// A disc left the inventory: dismantled, consumed, or traded in.
    DiscRemoved { uid: u32, id: u32 },
    /// A w-engine arrived for the first time.
    EngineAdded {
        uid: u32,
        id: u32,
        level: u32,
        phase: u32,
    },
    /// A w-engine's record changed.
    EngineUpdated {
        uid: u32,
        id: u32,
        level: u32,
        phase: u32,
        /// The level before this update.
        previous_level: u32,
        /// The phase before this update.
        previous_phase: u32,
    },
    /// A w-engine left the inventory.
    EngineRemoved { uid: u32, id: u32 },
    /// An agent arrived for the first time.
    AgentAdded {
        id: u32,
        level: u32,
        weapon_uid: u32,
    },
    /// An agent's record changed — level, mindscape, their w-engine, or their
    /// discs. The previous loadout is carried so the log can say what they
    /// swapped rather than printing the old and new disc records separately.
    AgentUpdated {
        id: u32,
        level: u32,
        /// The level before this change.
        previous_level: u32,
        /// The engine they wore before this change, if they wore one.
        previous_weapon_uid: u32,
        weapon_uid: u32,
        /// The discs they wore before this change, by slot.
        previous_dressed_equips: Vec<DressedEquip>,
        /// The discs they wear after this change, by slot.
        dressed_equips: Vec<DressedEquip>,
    },
    /// An agent left the inventory. In practice this does not happen — the game
    /// keeps owned agents — but the sync carries it, so it is reported.
    AgentRemoved { id: u32 },
    /// A currency or material balance arrived, or changed after a spend or a
    /// reward. `count` is the new total, not a delta.
    MaterialUpdated { item_id: u32, count: u64 },
}

impl ItemChange {
    /// The disc uid the change is about, when it is a disc change.
    pub fn disc_uid(&self) -> Option<u32> {
        match self {
            Self::DiscAdded { uid, .. }
            | Self::DiscUpdated { uid, .. }
            | Self::DiscRemoved { uid, .. } => Some(*uid),
            _ => None,
        }
    }

    /// The w-engine uid the change is about, when it is an engine change.
    pub fn engine_uid(&self) -> Option<u32> {
        match self {
            Self::EngineAdded { uid, .. }
            | Self::EngineUpdated { uid, .. }
            | Self::EngineRemoved { uid, .. } => Some(*uid),
            _ => None,
        }
    }

    /// The agent id the change is about, when it is an agent change.
    pub fn agent_id(&self) -> Option<u32> {
        match self {
            Self::AgentAdded { id, .. }
            | Self::AgentUpdated { id, .. }
            | Self::AgentRemoved { id } => Some(*id),
            _ => None,
        }
    }
}

/// Something an extraction pass did that is worth reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractEvent {
    /// `PlayerSyncScNotify`.
    PlayerSync(SyncResult),
    /// `DismantleEquipCsReq`.
    Dismantle(SyncResult),
    /// A load response carried the whole inventory: `GetEquipDataScRsp`.
    Discs { upserted: usize },
    /// `GetWeaponDataScRsp`.
    Weapons { upserted: usize },
    /// `GetAvatarDataScRsp`.
    Avatars { upserted: usize },
    /// `PlayerBagScRsp` (command 7812): the login bag response carrying every
    /// currency and material balance.
    Bag { materials: usize },
    /// The `deletedEquips` field number moved and a uid was recognised in
    /// another field of `ItemSync`. The C++ prints this line, and it is how the
    /// next game version's field number gets found, so it is kept as an event.
    FallbackRemoval { uid: u32, field: u32 },
    /// Every item-level change a message produced, in field order. Emitted for
    /// every extraction message, including the initial load responses — the
    /// consumer can show or suppress those with the `load` event alongside.
    Changes(Vec<ItemChange>),
}

/// What a whole replay extracted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExtractSummary {
    pub player_syncs: u64,
    pub sync_upserts: u64,
    pub sync_removals: u64,
    pub dismantles: u64,
    pub dismantle_removals: u64,
    pub disc_loads: u64,
    pub weapon_loads: u64,
    pub avatar_loads: u64,
    pub bag_loads: u64,
    /// Every fallback removal, in capture order. Bounded by how often the
    /// original's probe actually matched, which is rare.
    pub fallback_removals: Vec<(u32, u32)>,
    // The item-level counters, filled by `Changes` events. `*_added` counts
    // records that were not there before, which during a login includes the
    // whole inventory.
    pub discs_added: u64,
    pub discs_updated: u64,
    pub discs_removed: u64,
    pub engines_added: u64,
    pub engines_updated: u64,
    pub engines_removed: u64,
    pub agents_added: u64,
    pub agents_updated: u64,
    pub agents_removed: u64,
    pub materials_updated: u64,
}

impl ExtractSummary {
    /// Fold one pass's events in.
    pub fn absorb(&mut self, events: &[ExtractEvent]) {
        for event in events {
            match event {
                ExtractEvent::PlayerSync(result) => {
                    self.player_syncs += 1;
                    self.sync_upserts += u64::from(result.upserts);
                    self.sync_removals += u64::from(result.removals);
                }
                ExtractEvent::Dismantle(result) => {
                    self.dismantles += 1;
                    self.dismantle_removals += u64::from(result.removals);
                }
                ExtractEvent::Discs { .. } => self.disc_loads += 1,
                ExtractEvent::Weapons { .. } => self.weapon_loads += 1,
                ExtractEvent::Avatars { .. } => self.avatar_loads += 1,
                ExtractEvent::Bag { .. } => self.bag_loads += 1,
                ExtractEvent::FallbackRemoval { uid, field } => {
                    self.fallback_removals.push((*uid, *field));
                }
                ExtractEvent::Changes(changes) => {
                    for change in changes {
                        match change {
                            ItemChange::DiscAdded { .. } => self.discs_added += 1,
                            ItemChange::DiscUpdated { .. } => self.discs_updated += 1,
                            ItemChange::DiscRemoved { .. } => self.discs_removed += 1,
                            ItemChange::EngineAdded { .. } => self.engines_added += 1,
                            ItemChange::EngineUpdated { .. } => self.engines_updated += 1,
                            ItemChange::EngineRemoved { .. } => self.engines_removed += 1,
                            ItemChange::AgentAdded { .. } => self.agents_added += 1,
                            ItemChange::AgentUpdated { .. } => self.agents_updated += 1,
                            ItemChange::AgentRemoved { .. } => self.agents_removed += 1,
                            ItemChange::MaterialUpdated { .. } => self.materials_updated += 1,
                        }
                    }
                }
            }
        }
    }
}

/// The player's discs, w-engines and agents.
///
/// Whether an upsert added a record or replaced one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upsert {
    Added,
    Updated,
}

/// Upserts keep the original's semantics exactly, which means an upsert reports
/// `true` even when the entry is identical to the one it replaced. That is
/// deliberate there — it drives a UI refresh, and a false negative would leave
/// the window stale — so it is not "optimised" away here.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub discs: Vec<DiscInfo>,
    pub engines: Vec<WeaponInfo>,
    pub agents: Vec<AgentInfo>,
    /// The player's own uid — the number the game shows — from the message that
    /// carries it. Absent when the capture started after the login, which is how
    /// a capture of a running game begins.
    pub player_uid: Option<u32>,
    /// Currency and material balances by item id, as last sent by the game:
    /// Dennies ([`MATERIAL_DENNIES`]), the three Plating Agents
    /// ([`MATERIAL_MOLDED_PLATING_AGENT`], [`MATERIAL_CRYSTALLIZED_PLATING_AGENT`],
    /// [`MATERIAL_ETHER_PLATING_AGENT`]) and the Hi-Fi Master Copy
    /// ([`MATERIAL_HIFI_MASTER_COPY`]), plus any other item the login bag or sync
    /// reports.
    pub materials: BTreeMap<u32, u64>,
}

impl Inventory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.discs.is_empty()
            && self.engines.is_empty()
            && self.agents.is_empty()
            && self.materials.is_empty()
    }

    /// `SyncApplier::upsertDisc`.
    ///
    /// The `bool` is the reference's "did this count as a change"; the [`Upsert`]
    /// says whether it was an addition or a replacement, which the change log
    /// needs and the counters summarize.
    pub fn upsert_disc(&mut self, disc: DiscInfo) -> (bool, Upsert) {
        match self.discs.iter_mut().find(|held| held.uid == disc.uid) {
            Some(held) => {
                let kind = Upsert::Updated;
                *held = disc;
                (true, kind)
            }
            None => {
                self.discs.push(disc);
                (true, Upsert::Added)
            }
        }
    }

    /// `SyncApplier::upsertEngine`.
    pub fn upsert_engine(&mut self, engine: WeaponInfo) -> (bool, Upsert) {
        match self.engines.iter_mut().find(|held| held.uid == engine.uid) {
            Some(held) => {
                let kind = Upsert::Updated;
                *held = engine;
                (true, kind)
            }
            None => {
                self.engines.push(engine);
                (true, Upsert::Added)
            }
        }
    }

    /// `SyncApplier::upsertAgent`.
    ///
    /// Unlike the item upserts this one reports the engine the agent wore before,
    /// because "who equips the w-engine" is the question the change log exists
    /// to answer.
    pub fn upsert_agent(&mut self, agent: AgentInfo) -> (bool, Upsert, u32) {
        match self.agents.iter_mut().find(|held| held.id == agent.id) {
            Some(held) => {
                let previous = held.weapon_uid;
                let kind = Upsert::Updated;
                *held = agent;
                (true, kind, previous)
            }
            None => {
                self.agents.push(agent);
                (true, Upsert::Added, 0)
            }
        }
    }

    pub fn remove_disc(&mut self, uid: u32) -> bool {
        match self.discs.iter().position(|held| held.uid == uid) {
            Some(index) => {
                self.discs.remove(index);
                true
            }
            None => false,
        }
    }

    pub fn remove_engine(&mut self, uid: u32) -> bool {
        match self.engines.iter().position(|held| held.uid == uid) {
            Some(index) => {
                self.engines.remove(index);
                true
            }
            None => false,
        }
    }

    pub fn remove_agent(&mut self, id: u32) -> bool {
        match self.agents.iter().position(|held| held.id == id) {
            Some(index) => {
                self.agents.remove(index);
                true
            }
            None => false,
        }
    }

    /// `SyncApplier::applyPlayerSync` — `PlayerSyncScNotify`.
    ///
    /// Only length-delimited fields are considered, as in the original.
    pub fn apply_player_sync(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        events: &mut Vec<ExtractEvent>,
        changes: &mut Vec<ItemChange>,
    ) -> SyncResult {
        let mut result = SyncResult::default();
        for field in &message.fields {
            let Some(nested) = field.value.as_message() else {
                continue;
            };
            if field.number == datamine.sync_avatar_data.avatar_sync {
                result.absorb(self.apply_avatar_sync(&nested, datamine, changes));
            } else if field.number == datamine.sync_item_data.item_sync {
                result.absorb(self.apply_item_sync(&nested, datamine, events, changes));
            }
        }
        result
    }

    /// `SyncApplier::applyAvatarSync`.
    fn apply_avatar_sync(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        changes: &mut Vec<ItemChange>,
    ) -> SyncResult {
        let mut result = SyncResult::default();
        for field in &message.fields {
            if field.number == datamine.sync_avatar_data.avatars {
                if let Some(nested) = field.value.as_message() {
                    let agent = AgentInfo::from_message(&nested, datamine);
                    let previous = self
                        .agents
                        .iter()
                        .find(|held| held.id == agent.id)
                        .cloned();
                    let (changed, kind, _) = self.upsert_agent(agent.clone());
                    if changed {
                        result.changed = true;
                        result.upserts += 1;
                    }
                    if let Some(change) = agent_change(previous.as_ref(), &agent, kind) {
                        changes.push(change);
                    }
                }
            } else if field.number == datamine.sync_avatar_data.dels {
                for id in collect_uints(&field.value) {
                    if self.remove_agent(id) {
                        result.changed = true;
                        result.removals += 1;
                        changes.push(ItemChange::AgentRemoved { id });
                    }
                }
            }
        }
        result
    }

    /// `SyncApplier::applyItemSync`.
    fn apply_item_sync(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        events: &mut Vec<ExtractEvent>,
        changes: &mut Vec<ItemChange>,
    ) -> SyncResult {
        let mut result = SyncResult::default();
        for field in &message.fields {
            if field.number == datamine.sync_item_data.equips {
                if let Some(nested) = field.value.as_message() {
                    let disc = DiscInfo::from_message(&nested, datamine);
                    let previous = self
                        .discs
                        .iter()
                        .find(|held| held.uid == disc.uid)
                        .cloned();
                    let (changed, kind) = self.upsert_disc(disc.clone());
                    if changed {
                        result.changed = true;
                        result.upserts += 1;
                    }
                    if let Some(change) = disc_change(previous.as_ref(), &disc, kind) {
                        changes.push(change);
                    }
                }
            } else if field.number == datamine.sync_item_data.weapons {
                if let Some(nested) = field.value.as_message() {
                    let engine = WeaponInfo::from_message(&nested, datamine);
                    let previous = self
                        .engines
                        .iter()
                        .find(|held| held.uid == engine.uid)
                        .cloned();
                    let (changed, kind) = self.upsert_engine(engine.clone());
                    if changed {
                        result.changed = true;
                        result.upserts += 1;
                    }
                    if let Some(change) = engine_change(previous.as_ref(), &engine, kind) {
                        changes.push(change);
                    }
                }
            } else if field.number == datamine.sync_item_data.materials {
                // A repeated `{materialCount, materialId}` message. Missing
                // varints default to zero: a spent-out balance (0 Dennies, or
                // the last Plating Agent used) is sent without the count field.
                self.apply_material_entry(
                    &field.value,
                    datamine.sync_item_data.material_count,
                    datamine.sync_item_data.material_id,
                    &mut result,
                    changes,
                );
            } else if field.number == datamine.sync_item_data.deleted_equips {
                for uid in collect_uints(&field.value) {
                    let removed = self.discs.iter().find(|disc| disc.uid == uid).cloned();
                    if self.remove_disc(uid) {
                        result.changed = true;
                        result.removals += 1;
                        let (id, _) = removed
                            .map(|disc| (disc.id, disc))
                            .unwrap_or((0, DiscInfo::default()));
                        changes.push(ItemChange::DiscRemoved { uid, id });
                    }
                }
            } else {
                // The bring-up fallback: an unknown field may carry deleted disc
                // uids under a new number. It only acts on a uid it recognises,
                // so a hit is evidence rather than a guess.
                if !matches!(field.value, Value::Varint(_) | Value::LengthDelimited(_)) {
                    continue;
                }
                // A length-delimited value that parses as a nested message is a
                // message, not a packed uid list. Since 3.4 the item sync carries
                // material/currency updates as `{9: count, 10: item id}` messages
                // next to the discs, and read as packed varints their count can
                // equal a disc uid: an enhancement then "deleted" a random disc
                // from the export while the game still had it. Skipping messages
                // can only miss a removal (the disc stays until the next login),
                // never invent one.
                if matches!(field.value, Value::LengthDelimited(_))
                    && field
                        .value
                        .as_message()
                        .is_some_and(|nested| !nested.is_empty())
                {
                    continue;
                }
                for uid in collect_uints(&field.value) {
                    let removed = self.discs.iter().find(|disc| disc.uid == uid).cloned();
                    if self.remove_disc(uid) {
                        result.changed = true;
                        result.removals += 1;
                        events.push(ExtractEvent::FallbackRemoval {
                            uid,
                            field: field.number,
                        });
                        changes.push(ItemChange::DiscRemoved {
                            uid,
                            id: removed.map_or(0, |disc| disc.id),
                        });
                    }
                }
            }
        }
        result
    }

    /// Read one `{materialCount, materialId}` entry and store its balance.
    /// Missing varints default to zero, matching the sync.
    fn apply_material_entry(
        &mut self,
        value: &Value,
        count_field: u32,
        id_field: u32,
        result: &mut SyncResult,
        changes: &mut Vec<ItemChange>,
    ) -> bool {
        let Some(nested) = value.as_message() else {
            return false;
        };
        let mut item_id = 0u32;
        let mut count = 0u64;
        for nested_field in &nested.fields {
            let Value::Varint(value) = nested_field.value else {
                continue;
            };
            if nested_field.number == id_field {
                item_id = value as u32;
            } else if nested_field.number == count_field {
                count = value;
            }
        }
        if item_id == 0 {
            return false;
        }
        self.materials.insert(item_id, count);
        result.changed = true;
        changes.push(ItemChange::MaterialUpdated { item_id, count });
        true
    }

    /// `PlayerBagScRsp` (command 7812): the login bag response, a repeated
    /// `{materialCount, materialId}` field carrying every balance at once.
    pub fn apply_player_bag(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        changes: &mut Vec<ItemChange>,
    ) -> usize {
        let mut result = SyncResult::default();
        let mut updated = 0;
        for field in &message.fields {
            if field.number != datamine.player_bag.materials {
                continue;
            }
            if self.apply_material_entry(
                &field.value,
                datamine.player_bag.material_count,
                datamine.player_bag.material_id,
                &mut result,
                changes,
            ) {
                updated += 1;
            }
        }
        updated
    }

    /// `SyncApplier::applyEquipDismantle` — `DismantleEquipCsReq`.
    ///
    /// Note the original's `removeDisc(uid) | removeEngine(uid)`: a bitwise or, so
    /// *both* are attempted and a uid present in both lists is removed from both.
    /// Short-circuiting here would change behaviour.
    pub fn apply_equip_dismantle(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        changes: &mut Vec<ItemChange>,
    ) -> SyncResult {
        let mut result = SyncResult::default();
        let mut uids = Vec::new();
        for field in &message.fields {
            if field.number == datamine.equip_dismantle.uid
                || field.number == datamine.equip_dismantle.uids
            {
                uids.extend(collect_uints(&field.value));
            }
        }
        for uid in uids {
            let disc = self.discs.iter().find(|disc| disc.uid == uid).cloned();
            let engine = self.engines.iter().find(|held| held.uid == uid).cloned();
            let removed_disc = self.remove_disc(uid);
            let removed_engine = self.remove_engine(uid);
            if removed_disc | removed_engine {
                result.changed = true;
                result.removals += 1;
            }
            if removed_disc {
                changes.push(ItemChange::DiscRemoved {
                    uid,
                    id: disc.map_or(0, |disc| disc.id),
                });
            }
            if removed_engine {
                changes.push(ItemChange::EngineRemoved {
                    uid,
                    id: engine.map_or(0, |engine| engine.id),
                });
            }
        }
        result
    }

    /// `cmdGetEquipDataScRsp`: the whole disc inventory arrives as repeated
    /// nested `equipData.discs`.
    pub fn apply_equip_data(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        changes: &mut Vec<ItemChange>,
    ) -> usize {
        let mut upserted = 0;
        for field in &message.fields {
            if field.number != datamine.equip_data.discs {
                continue;
            }
            if let Some(nested) = field.value.as_message() {
                let disc = DiscInfo::from_message(&nested, datamine);
                let previous = self
                    .discs
                    .iter()
                    .find(|held| held.uid == disc.uid)
                    .cloned();
                let (_, kind) = self.upsert_disc(disc.clone());
                if let Some(change) = disc_change(previous.as_ref(), &disc, kind) {
                    changes.push(change);
                }
                upserted += 1;
            }
        }
        upserted
    }

    /// `cmdGetWeaponDataScRsp`.
    pub fn apply_weapon_data(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        changes: &mut Vec<ItemChange>,
    ) -> usize {
        let mut upserted = 0;
        for field in &message.fields {
            if field.number != datamine.weapon_data.weapons {
                continue;
            }
            if let Some(nested) = field.value.as_message() {
                let engine = WeaponInfo::from_message(&nested, datamine);
                let previous = self
                    .engines
                    .iter()
                    .find(|held| held.uid == engine.uid)
                    .cloned();
                let (_, kind) = self.upsert_engine(engine.clone());
                if let Some(change) = engine_change(previous.as_ref(), &engine, kind) {
                    changes.push(change);
                }
                upserted += 1;
            }
        }
        upserted
    }

    /// `cmdGetAvatarDataScRsp`.
    pub fn apply_avatar_data(
        &mut self,
        message: &Message,
        datamine: &Datamine,
        changes: &mut Vec<ItemChange>,
    ) -> usize {
        let mut upserted = 0;
        for field in &message.fields {
            if field.number != datamine.agent_data.agents {
                continue;
            }
            if let Some(nested) = field.value.as_message() {
                let agent = AgentInfo::from_message(&nested, datamine);
                let previous = self
                    .agents
                    .iter()
                    .find(|held| held.id == agent.id)
                    .cloned();
                let (_, kind, _) = self.upsert_agent(agent.clone());
                if let Some(change) = agent_change(previous.as_ref(), &agent, kind) {
                    changes.push(change);
                }
                upserted += 1;
            }
        }
        upserted
    }

    /// The extraction the message handler in `pcap.hpp` does once a message has
    /// decoded and its field numbers have been XORed back.
    ///
    /// Returns no events for the commands that extract nothing, which is most of
    /// them.
    pub fn apply(
        &mut self,
        command_id: u16,
        message: &Message,
        datamine: &Datamine,
    ) -> Vec<ExtractEvent> {
        let command = u32::from(command_id);
        let mut events = Vec::new();
        let mut changes = Vec::new();

        if command == datamine.cmd_player_sync_sc_notify {
            let result = self.apply_player_sync(message, datamine, &mut events, &mut changes);
            events.push(ExtractEvent::PlayerSync(result));
        } else if command == datamine.cmd_dismantle_equip_cs_req {
            events.push(ExtractEvent::Dismantle(self.apply_equip_dismantle(
                message,
                datamine,
                &mut changes,
            )));
        } else if command == datamine.cmd_get_equip_data_sc_rsp {
            events.push(ExtractEvent::Discs {
                upserted: self.apply_equip_data(message, datamine, &mut changes),
            });
        } else if command == datamine.cmd_get_weapon_data_sc_rsp {
            events.push(ExtractEvent::Weapons {
                upserted: self.apply_weapon_data(message, datamine, &mut changes),
            });
        } else if command == datamine.cmd_get_avatar_data_sc_rsp {
            events.push(ExtractEvent::Avatars {
                upserted: self.apply_avatar_data(message, datamine, &mut changes),
            });
        } else if command == datamine.cmd_player_bag_sc_rsp {
            events.push(ExtractEvent::Bag {
                materials: self.apply_player_bag(message, datamine, &mut changes),
            });
        }

        // Every message that extracted anything reports its item-level changes,
        // even when that list is empty: the consumer keys the "what changed"
        // display off this event's presence.
        events.push(ExtractEvent::Changes(changes));
        events
    }
}

/// The change to report for a disc upsert, if it is real.
///
/// An upsert still reports "changed" for the inventory's sake, but the game
/// echoes unchanged disc records along with a player sync (for example the two
/// discs involved in an equip swap). Logging those as disc updates hides the
/// swap itself, so a record identical to the one already held produces nothing.
fn disc_change(
    previous: Option<&DiscInfo>,
    disc: &DiscInfo,
    kind: Upsert,
) -> Option<ItemChange> {
    match kind {
        Upsert::Added => Some(ItemChange::DiscAdded {
            uid: disc.uid,
            id: disc.id,
            level: disc.level,
            rarity: disc.rarity(),
        }),
        Upsert::Updated => {
            let previous = previous?;
            if previous == disc {
                return None;
            }
            Some(ItemChange::DiscUpdated {
                uid: disc.uid,
                id: disc.id,
                level: disc.level,
                rarity: disc.rarity(),
                previous_level: previous.level,
                lock: disc.lock,
                trash: disc.trash,
                previous_lock: previous.lock,
                previous_trash: previous.trash,
            })
        }
    }
}

/// The change to report for a w-engine upsert, if it is real. An identical
/// echo (the game sends the equipped engine again when it is moved) is skipped
/// for the same reason as [`disc_change`].
fn engine_change(
    previous: Option<&WeaponInfo>,
    engine: &WeaponInfo,
    kind: Upsert,
) -> Option<ItemChange> {
    match kind {
        Upsert::Added => Some(ItemChange::EngineAdded {
            uid: engine.uid,
            id: engine.id,
            level: engine.level,
            phase: engine.phase,
        }),
        Upsert::Updated => {
            let previous = previous?;
            if previous == engine {
                return None;
            }
            Some(ItemChange::EngineUpdated {
                uid: engine.uid,
                id: engine.id,
                level: engine.level,
                phase: engine.phase,
                previous_level: previous.level,
                previous_phase: previous.phase,
            })
        }
    }
}

/// The change to report for an agent upsert, carrying the previous loadout so
/// the log can describe disc and w-engine swaps in one line.
fn agent_change(
    previous: Option<&AgentInfo>,
    agent: &AgentInfo,
    kind: Upsert,
) -> Option<ItemChange> {
    match kind {
        Upsert::Added => Some(ItemChange::AgentAdded {
            id: agent.id,
            level: agent.level,
            weapon_uid: agent.weapon_uid,
        }),
        Upsert::Updated => {
            let previous = previous?;
            if previous == agent {
                return None;
            }
            Some(ItemChange::AgentUpdated {
                id: agent.id,
                level: agent.level,
                previous_level: previous.level,
                previous_weapon_uid: previous.weapon_uid,
                weapon_uid: agent.weapon_uid,
                previous_dressed_equips: previous.dressed_equips.clone(),
                dressed_equips: agent.dressed_equips.clone(),
            })
        }
    }
}

/// `SyncApplier::collectUints` — a repeated `uint32`, packed or not.
///
/// A varint field contributes one value; a length-delimited one is read as a
/// packed list, stopping at an unterminated varint exactly as the original does.
pub fn collect_uints(value: &Value) -> Vec<u32> {
    match value {
        Value::Varint(word) => vec![*word as u32],
        Value::LengthDelimited(data) => {
            let mut out = Vec::new();
            let mut pos = 0usize;
            while pos < data.len() {
                let mut word = 0u64;
                let mut shift = 0u32;
                let mut complete = false;
                while pos < data.len() && shift < 64 {
                    let byte = data[pos];
                    pos += 1;
                    word |= u64::from(byte & 0x7F) << shift;
                    if byte & 0x80 == 0 {
                        complete = true;
                        break;
                    }
                    shift += 7;
                }
                if !complete {
                    break;
                }
                out.push(word as u32);
            }
            out
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zzz_wire::proto::Field;

    fn datamine() -> Datamine {
        Datamine::parse(include_str!("../../../../assets/datamine.json")).expect("assets")
    }

    /// Varint-encode, so a packed repeated `uint32` can be built by hand.
    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7F) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    fn packed(values: &[u32]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| varint(u64::from(*value)))
            .collect()
    }

    fn disc(uid: u64, id: u64, level: u64) -> Vec<u8> {
        let datamine = datamine();
        Message {
            fields: vec![
                Field::new(datamine.disc_info.uid, Value::Varint(uid)),
                Field::new(datamine.disc_info.id, Value::Varint(id)),
                Field::new(datamine.disc_info.level, Value::Varint(level)),
            ],
        }
        .encode()
    }

    fn engine(uid: u64, id: u64) -> Vec<u8> {
        let datamine = datamine();
        Message {
            fields: vec![
                Field::new(datamine.weapon_info.uid, Value::Varint(uid)),
                Field::new(datamine.weapon_info.id, Value::Varint(id)),
            ],
        }
        .encode()
    }

    fn agent(id: u64, level: u64) -> Vec<u8> {
        let datamine = datamine();
        Message {
            fields: vec![
                Field::new(datamine.agent_info.id, Value::Varint(id)),
                Field::new(datamine.agent_info.level, Value::Varint(level)),
            ],
        }
        .encode()
    }

    fn agent_with_equips(id: u64, level: u64, equips: &[(u64, u64)]) -> Vec<u8> {
        let datamine = datamine();
        let mut fields = vec![
            Field::new(datamine.agent_info.id, Value::Varint(id)),
            Field::new(datamine.agent_info.level, Value::Varint(level)),
        ];
        for &(uid, slot) in equips {
            let nested = Message {
                fields: vec![
                    Field::new(datamine.agent_equip.uid, Value::Varint(uid)),
                    Field::new(datamine.agent_equip.slot, Value::Varint(slot)),
                ],
            };
            fields.push(Field::new(
                datamine.agent_info.dressed_equips,
                Value::LengthDelimited(nested.encode()),
            ));
        }
        Message { fields }.encode()
    }

    /// `PlayerSyncScNotify` with both submessages present.
    fn player_sync(
        discs: &[Vec<u8>],
        engines: &[Vec<u8>],
        deleted_discs: &[u32],
        agents: &[Vec<u8>],
        deleted_agents: &[u32],
    ) -> Message {
        let datamine = datamine();
        let mut item_fields = Vec::new();
        for bytes in discs {
            item_fields.push(Field::new(
                datamine.sync_item_data.equips,
                Value::LengthDelimited(bytes.clone()),
            ));
        }
        for bytes in engines {
            item_fields.push(Field::new(
                datamine.sync_item_data.weapons,
                Value::LengthDelimited(bytes.clone()),
            ));
        }
        if !deleted_discs.is_empty() {
            item_fields.push(Field::new(
                datamine.sync_item_data.deleted_equips,
                Value::LengthDelimited(packed(deleted_discs)),
            ));
        }

        let mut avatar_fields = Vec::new();
        for bytes in agents {
            avatar_fields.push(Field::new(
                datamine.sync_avatar_data.avatars,
                Value::LengthDelimited(bytes.clone()),
            ));
        }
        if !deleted_agents.is_empty() {
            avatar_fields.push(Field::new(
                datamine.sync_avatar_data.dels,
                Value::LengthDelimited(packed(deleted_agents)),
            ));
        }

        Message {
            fields: vec![
                Field::new(
                    datamine.sync_avatar_data.avatar_sync,
                    Value::LengthDelimited(
                        Message {
                            fields: avatar_fields,
                        }
                        .encode(),
                    ),
                ),
                Field::new(
                    datamine.sync_item_data.item_sync,
                    Value::LengthDelimited(
                        Message {
                            fields: item_fields,
                        }
                        .encode(),
                    ),
                ),
            ],
        }
    }

    #[test]
    fn an_upsert_replaces_in_place_and_always_reports_changed() {
        let mut inventory = Inventory::new();
        assert_eq!(
            inventory.upsert_disc(DiscInfo {
                uid: 1,
                level: 5,
                ..DiscInfo::default()
            }),
            (true, Upsert::Added)
        );
        // The original returns `true` unconditionally, even when nothing moved:
        // it drives a UI refresh, and a false negative would leave it stale.
        assert_eq!(
            inventory.upsert_disc(DiscInfo {
                uid: 1,
                level: 9,
                ..DiscInfo::default()
            }),
            (true, Upsert::Updated)
        );
        assert_eq!(inventory.discs.len(), 1);
        assert_eq!(inventory.discs[0].level, 9);

        assert_eq!(
            inventory.upsert_engine(WeaponInfo {
                uid: 2,
                ..WeaponInfo::default()
            }),
            (true, Upsert::Added)
        );
        let (changed, kind, _) = inventory.upsert_agent(AgentInfo {
            id: 3,
            ..AgentInfo::default()
        });
        assert!(changed);
        assert_eq!(kind, Upsert::Added);
        assert!(!inventory.is_empty());
        // Removal reports whether anything matched, which is what the callers
        // count as a removal.
        assert!(inventory.remove_disc(1));
        assert!(!inventory.remove_disc(1));
        assert!(inventory.remove_engine(2));
        assert!(inventory.remove_agent(3));
        assert!(inventory.is_empty());
    }

    #[test]
    fn a_player_sync_upserts_discs_engines_and_agents() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        let message = player_sync(
            &[disc(15916, 31204, 15), disc(15917, 31204, 12)],
            &[engine(15031, 15031)],
            &[],
            &[agent(1581, 60)],
            &[],
        );

        let mut events = Vec::new();
        let mut changes = Vec::new();
        let result = inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);
        assert!(result.changed);
        // Two discs, one engine and one agent: the avatar sync upserts too.
        assert_eq!(result.upserts, 4);
        assert_eq!(result.removals, 0);
        assert!(events.is_empty(), "no fallback was needed: {events:?}");
        assert_eq!(inventory.discs.len(), 2);
        assert_eq!(inventory.discs[0].uid, 15916);
        assert_eq!(inventory.discs[0].id, 31204);
        assert_eq!(inventory.discs[0].level, 15);
        assert_eq!(inventory.engines.len(), 1);
        assert_eq!(inventory.engines[0].id, 15031);
        assert_eq!(inventory.agents.len(), 1);
        assert_eq!(inventory.agents[0].id, 1581);
        assert_eq!(inventory.agents[0].level, 60);
    }

    #[test]
    fn a_disc_swap_is_one_loadout_change_not_two_phantom_disc_updates() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        inventory.upsert_disc(DiscInfo {
            uid: 18879,
            id: 33742,
            level: 3,
            ..DiscInfo::default()
        });
        inventory.upsert_disc(DiscInfo {
            uid: 13808,
            id: 33742,
            level: 15,
            ..DiscInfo::default()
        });
        inventory.upsert_agent(AgentInfo {
            id: 1661,
            level: 60,
            dressed_equips: vec![DressedEquip { uid: 18879, slot: 2 }],
            ..AgentInfo::default()
        });

        // Swapping a disc sends the agent's new loadout plus the two disc
        // records involved. The discs themselves did not change, so only the
        // agent update is a real change.
        let message = player_sync(
            &[disc(18879, 33742, 3), disc(13808, 33742, 15)],
            &[],
            &[],
            &[agent_with_equips(1661, 60, &[(13808, 2)])],
            &[],
        );
        let mut events = Vec::new();
        let mut changes = Vec::new();
        inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);

        assert_eq!(
            changes,
            vec![ItemChange::AgentUpdated {
                id: 1661,
                level: 60,
                previous_level: 60,
                previous_weapon_uid: 0,
                weapon_uid: 0,
                previous_dressed_equips: vec![DressedEquip { uid: 18879, slot: 2 }],
                dressed_equips: vec![DressedEquip { uid: 13808, slot: 2 }],
            }],
            "the swapped discs must not also be logged as disc updates"
        );
    }

    #[test]
    fn a_sync_that_only_toggles_lock_or_trash_still_upserts_the_disc() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        inventory.upsert_disc(DiscInfo {
            uid: 16388,
            id: 34241,
            ..DiscInfo::default()
        });

        // A lock or discard toggle arrives as the same full disc message with
        // the bool set; everything else is unchanged.
        let toggled = Message {
            fields: vec![
                Field::new(datamine.disc_info.uid, Value::Varint(16388)),
                Field::new(datamine.disc_info.id, Value::Varint(34241)),
                Field::new(datamine.disc_info.lock, Value::Varint(1)),
                Field::new(datamine.disc_info.trash, Value::Varint(1)),
            ],
        }
        .encode();

        let message = player_sync(&[toggled], &[], &[], &[], &[]);
        let mut events = Vec::new();
        let mut changes = Vec::new();
        let result = inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);

        assert_eq!(result.upserts, 1);
        assert_eq!(inventory.discs.len(), 1);
        assert!(inventory.discs[0].lock);
        assert!(inventory.discs[0].trash);
        assert!(matches!(
            changes.as_slice(),
            [ItemChange::DiscUpdated { uid: 16388, .. }]
        ));
    }

    #[test]
    fn a_player_sync_deletes_discs_and_agents() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        inventory.upsert_disc(DiscInfo {
            uid: 15916,
            ..DiscInfo::default()
        });
        inventory.upsert_disc(DiscInfo {
            uid: 4242,
            ..DiscInfo::default()
        });
        inventory.upsert_agent(AgentInfo {
            id: 1700,
            ..AgentInfo::default()
        });

        let message = player_sync(&[], &[], &[15916], &[], &[1700]);
        let mut events = Vec::new();
        let mut changes = Vec::new();
        let result = inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);

        assert!(result.changed);
        assert_eq!(result.upserts, 0);
        assert_eq!(result.removals, 2, "one disc and one agent");
        assert_eq!(inventory.discs.len(), 1);
        assert_eq!(inventory.discs[0].uid, 4242);
        assert!(inventory.agents.is_empty());
    }

    #[test]
    fn the_fallback_finds_a_deleted_equips_field_that_moved() {
        // The 3.2 bring-up case: the uids arrive under a field number datamine
        // does not know yet. The original probes every other field and acts only
        // on a uid it recognises, which is how the new number gets discovered.
        let datamine = datamine();
        let mut inventory = Inventory::new();
        inventory.upsert_disc(DiscInfo {
            uid: 15916,
            ..DiscInfo::default()
        });

        let mut message = player_sync(&[], &[], &[], &[], &[]);
        // A second item sync carrying the uid in an unknown field, plus a uid
        // that matches nothing and must be ignored.
        let moved = Message {
            fields: vec![Field::new(
                99,
                Value::LengthDelimited(packed(&[15916, 777])),
            )],
        };
        message.fields.push(Field::new(
            datamine.sync_item_data.item_sync,
            Value::LengthDelimited(moved.encode()),
        ));

        let mut events = Vec::new();
        let mut changes = Vec::new();
        let result = inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);
        assert!(result.changed);
        assert_eq!(result.removals, 1, "only the uid that exists is removed");
        assert!(inventory.discs.is_empty());
        assert_eq!(
            events,
            vec![ExtractEvent::FallbackRemoval {
                uid: 15916,
                field: 99
            }]
        );
    }

    #[test]
    fn the_fallback_ignores_item_updates_whose_count_matches_a_disc_uid() {
        // 3.4: an enhancement's sync carries the spent materials as nested
        // `{9: count, 10: item id}` messages in item sync field 15. Read as
        // packed varints the count 2373 is a disc uid; the disc must survive
        // (captured 2026-12-04: the game still listed it), and the balance
        // itself is now captured instead of skipped.
        let datamine = datamine();
        let mut inventory = Inventory::new();
        inventory.upsert_disc(DiscInfo {
            uid: 2373,
            ..DiscInfo::default()
        });

        let item = Message {
            fields: vec![
                Field::new(9, Value::Varint(2373)),
                Field::new(10, Value::Varint(302003)),
            ],
        };
        let mut message = player_sync(&[], &[], &[], &[], &[]);
        let sync = Message {
            fields: vec![Field::new(15, Value::LengthDelimited(item.encode()))],
        };
        message.fields.push(Field::new(
            datamine.sync_item_data.item_sync,
            Value::LengthDelimited(sync.encode()),
        ));

        let mut events = Vec::new();
        let mut changes = Vec::new();
        let result = inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);
        assert!(result.changed, "a material balance is a change");
        assert_eq!(inventory.discs.len(), 1, "the disc must survive");
        assert_eq!(inventory.materials.get(&302003), Some(&2373));
        assert_eq!(
            changes,
            vec![ItemChange::MaterialUpdated {
                item_id: 302003,
                count: 2373,
            }]
        );
        assert!(events.is_empty());
    }

    #[test]
    fn material_updates_take_the_new_total_and_default_a_missing_count_to_zero() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        let entry = |count: Option<u64>, id: u64| {
            let mut fields = Vec::new();
            if let Some(count) = count {
                fields.push(Field::new(9, Value::Varint(count)));
            }
            fields.push(Field::new(10, Value::Varint(id)));
            Field::new(15, Value::LengthDelimited(Message { fields }.encode()))
        };
        let sync = |fields: Vec<Field>| Message {
            fields: vec![Field::new(
                datamine.sync_item_data.item_sync,
                Value::LengthDelimited(Message { fields }.encode()),
            )],
        };

        let message = sync(vec![
            entry(None, 302001),
            entry(Some(20_872_138), 10),
            entry(Some(2373), 302003),
        ]);
        let mut events = Vec::new();
        let mut changes = Vec::new();
        let result = inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);
        assert!(result.changed);
        // The first entry has no count: the balance is 0, not "unchanged" or 1.
        assert_eq!(inventory.materials.get(&302001), Some(&0));
        assert_eq!(inventory.materials.get(&10), Some(&20_872_138));
        assert_eq!(inventory.materials.get(&302003), Some(&2373));
        assert_eq!(
            changes,
            vec![
                ItemChange::MaterialUpdated {
                    item_id: 302001,
                    count: 0,
                },
                ItemChange::MaterialUpdated {
                    item_id: 10,
                    count: 20_872_138,
                },
                ItemChange::MaterialUpdated {
                    item_id: 302003,
                    count: 2373,
                },
            ]
        );

        // A second sync replaces the totals; it does not add to them.
        changes.clear();
        let message = sync(vec![entry(Some(271), 302003)]);
        inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);
        assert_eq!(inventory.materials.get(&302003), Some(&271));
        assert_eq!(
            inventory.materials.get(&10),
            Some(&20_872_138),
            "an item absent from a later sync keeps its last total"
        );
    }

    #[test]
    fn the_fallback_ignores_wire_types_it_cannot_read() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        inventory.upsert_disc(DiscInfo {
            uid: 15916,
            ..DiscInfo::default()
        });

        let mut message = player_sync(&[], &[], &[], &[], &[]);
        // A fixed32 field whose bits happen to equal the uid: the original skips
        // these before collecting, so the disc must survive.
        let moved = Message {
            fields: vec![Field::new(99, Value::Fixed32(15916))],
        };
        message.fields.push(Field::new(
            datamine.sync_item_data.item_sync,
            Value::LengthDelimited(moved.encode()),
        ));

        let mut events = Vec::new();
        let mut changes = Vec::new();
        let result = inventory.apply_player_sync(&message, &datamine, &mut events, &mut changes);
        assert!(!result.changed);
        assert_eq!(inventory.discs.len(), 1);
        assert!(events.is_empty());
    }

    #[test]
    fn a_dismantle_removes_a_uid_from_both_lists() {
        // The original writes `removeDisc(uid) | removeEngine(uid)`: a bitwise or,
        // so both are attempted. They cannot both be true, but a uid present as
        // both a disc and a w-engine must still lose both.
        let datamine = datamine();
        let mut inventory = Inventory::new();
        inventory.upsert_disc(DiscInfo {
            uid: 5,
            ..DiscInfo::default()
        });
        inventory.upsert_engine(WeaponInfo {
            uid: 5,
            ..WeaponInfo::default()
        });

        let message = Message {
            fields: vec![Field::new(
                datamine.equip_dismantle.uids,
                Value::LengthDelimited(packed(&[5])),
            )],
        };
        let mut changes = Vec::new();
        let result = inventory.apply_equip_dismantle(&message, &datamine, &mut changes);
        assert!(result.changed);
        assert_eq!(result.removals, 1, "one uid, counted once");
        assert!(inventory.discs.is_empty());
        assert!(inventory.engines.is_empty());
    }

    #[test]
    fn a_dismantle_reads_packed_and_unpacked_uids() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        for uid in 1..=4 {
            inventory.upsert_disc(DiscInfo {
                uid,
                ..DiscInfo::default()
            });
        }

        // A packed list under the repeated field, plus unpacked varint entries.
        let message = Message {
            fields: vec![
                Field::new(
                    datamine.equip_dismantle.uids,
                    Value::LengthDelimited(packed(&[1, 2, 3])),
                ),
                Field::new(datamine.equip_dismantle.uid, Value::Varint(4)),
                // A uid nobody has: not counted.
                Field::new(datamine.equip_dismantle.uid, Value::Varint(99)),
            ],
        };
        let mut changes = Vec::new();
        let result = inventory.apply_equip_dismantle(&message, &datamine, &mut changes);
        assert_eq!(result.removals, 4);
        assert!(inventory.discs.is_empty());
    }

    #[test]
    fn the_load_responses_fill_the_whole_inventory() {
        let datamine = datamine();
        let mut inventory = Inventory::new();

        let equip_data = Message {
            fields: (0..3)
                .map(|index| {
                    Field::new(
                        datamine.equip_data.discs,
                        Value::LengthDelimited(disc(100 + index, 31204, 1)),
                    )
                })
                .collect(),
        };
        let events = inventory.apply(
            datamine.cmd_get_equip_data_sc_rsp as u16,
            &equip_data,
            &datamine,
        );
        assert_eq!(
            events,
            vec![
                ExtractEvent::Discs { upserted: 3 },
                // The load reports its changes too, which is how the GUI can show
                // "the login itself added these".
                ExtractEvent::Changes(vec![
                    ItemChange::DiscAdded {
                        uid: 100,
                        id: 31204,
                        level: 1,
                        rarity: 1
                    },
                    ItemChange::DiscAdded {
                        uid: 101,
                        id: 31204,
                        level: 1,
                        rarity: 1
                    },
                    ItemChange::DiscAdded {
                        uid: 102,
                        id: 31204,
                        level: 1,
                        rarity: 1
                    },
                ])
            ]
        );

        let weapon_data = Message {
            fields: vec![Field::new(
                datamine.weapon_data.weapons,
                Value::LengthDelimited(engine(15031, 15031)),
            )],
        };
        let events = inventory.apply(
            datamine.cmd_get_weapon_data_sc_rsp as u16,
            &weapon_data,
            &datamine,
        );
        assert_eq!(
            events,
            vec![
                ExtractEvent::Weapons { upserted: 1 },
                ExtractEvent::Changes(vec![ItemChange::EngineAdded {
                    uid: 15031,
                    id: 15031,
                    level: 0,
                    phase: 0
                }])
            ]
        );

        let avatar_data = Message {
            fields: vec![Field::new(
                datamine.agent_data.agents,
                Value::LengthDelimited(agent(1581, 60)),
            )],
        };
        let events = inventory.apply(
            datamine.cmd_get_avatar_data_sc_rsp as u16,
            &avatar_data,
            &datamine,
        );
        assert_eq!(
            events,
            vec![
                ExtractEvent::Avatars { upserted: 1 },
                ExtractEvent::Changes(vec![ItemChange::AgentAdded {
                    id: 1581,
                    level: 60,
                    weapon_uid: 0
                }])
            ]
        );

        assert_eq!(inventory.discs.len(), 3);
        assert_eq!(inventory.engines.len(), 1);
        assert_eq!(inventory.agents.len(), 1);

        // A message that extracts nothing still reports an empty change list —
        // every decoded message does — but nothing else.
        let unrelated = inventory.apply(4242, &Message::default(), &datamine);
        assert_eq!(unrelated, vec![ExtractEvent::Changes(Vec::new())]);
        assert_eq!(inventory.discs.len(), 3);
    }

    #[test]
    fn the_summary_folds_the_events_it_is_given() {
        let mut summary = ExtractSummary::default();
        summary.absorb(&[
            ExtractEvent::PlayerSync(SyncResult {
                changed: true,
                upserts: 4,
                removals: 1,
            }),
            ExtractEvent::Dismantle(SyncResult {
                changed: true,
                upserts: 0,
                removals: 2,
            }),
            ExtractEvent::Discs { upserted: 3 },
            ExtractEvent::FallbackRemoval { uid: 77, field: 99 },
        ]);
        assert_eq!(summary.player_syncs, 1);
        assert_eq!(summary.sync_upserts, 4);
        assert_eq!(summary.sync_removals, 1);
        assert_eq!(summary.dismantles, 1);
        assert_eq!(summary.dismantle_removals, 2);
        assert_eq!(summary.disc_loads, 1);
        assert_eq!(summary.weapon_loads, 0);
        assert_eq!(summary.avatar_loads, 0);
        assert_eq!(summary.fallback_removals, vec![(77, 99)]);
    }

    #[test]
    fn a_login_bag_response_fills_every_starting_balance() {
        let datamine = datamine();
        let mut inventory = Inventory::new();
        let entry = |count: u64, id: u64| {
            Field::new(
                datamine.player_bag.materials,
                Value::LengthDelimited(
                    Message {
                        fields: vec![
                            Field::new(9, Value::Varint(count)),
                            Field::new(10, Value::Varint(id)),
                        ],
                    }
                    .encode(),
                ),
            )
        };
        let message = Message {
            fields: vec![
                entry(12_727_276, 10),
                entry(934, 100),
                entry(147, 103040),
                entry(2, 302001),
                entry(5, 302002),
                entry(271, 302003),
            ],
        };
        let events = inventory.apply(
            datamine.cmd_player_bag_sc_rsp as u16,
            &message,
            &datamine,
        );
        assert_eq!(
            events,
            vec![
                ExtractEvent::Bag { materials: 6 },
                ExtractEvent::Changes(vec![
                    ItemChange::MaterialUpdated {
                        item_id: 10,
                        count: 12_727_276,
                    },
                    ItemChange::MaterialUpdated {
                        item_id: 100,
                        count: 934,
                    },
                    ItemChange::MaterialUpdated {
                        item_id: 103040,
                        count: 147,
                    },
                    ItemChange::MaterialUpdated {
                        item_id: 302001,
                        count: 2,
                    },
                    ItemChange::MaterialUpdated {
                        item_id: 302002,
                        count: 5,
                    },
                    ItemChange::MaterialUpdated {
                        item_id: 302003,
                        count: 271,
                    },
                ])
            ]
        );
        assert_eq!(inventory.materials.get(&10), Some(&12_727_276));
        assert_eq!(inventory.materials.get(&103040), Some(&147));
        assert_eq!(inventory.materials.get(&302001), Some(&2));
        assert_eq!(inventory.materials.get(&302002), Some(&5));
        assert_eq!(inventory.materials.get(&302003), Some(&271));
    }

    #[test]
    fn collect_uints_matches_the_cpp_packed_reader() {
        // A single varint field contributes one value.
        assert_eq!(collect_uints(&Value::Varint(300)), vec![300]);
        // Multi-byte varints, packed back to back.
        assert_eq!(
            collect_uints(&Value::LengthDelimited(packed(&[1, 128, 300]))),
            vec![1, 128, 300]
        );
        // The C++ casts to uint32, so a wider value is truncated rather than
        // rejected.
        assert_eq!(
            collect_uints(&Value::LengthDelimited(varint(0x1_0000_0005))),
            vec![5]
        );
        // An unterminated varint stops the walk, keeping what came before it.
        let mut truncated = packed(&[7]);
        truncated.push(0x80);
        assert_eq!(collect_uints(&Value::LengthDelimited(truncated)), vec![7]);
        // Wire types the original does not read contribute nothing.
        assert_eq!(collect_uints(&Value::Fixed32(5)), Vec::<u32>::new());
        assert_eq!(
            collect_uints(&Value::LengthDelimited(vec![])),
            Vec::<u32>::new()
        );
    }
}
