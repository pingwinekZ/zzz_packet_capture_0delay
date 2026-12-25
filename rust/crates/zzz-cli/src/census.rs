//! `zzzcli census`: what a capture actually carries, next to what
//! `datamine.json` claims.
//!
//! A game update moves field numbers, and the failure is silent: the parser keeps
//! producing an export, just with the wrong numbers in it. `probe` prints one
//! message at a time, which is how a field is identified by hand; this answers
//! the questions a version bump actually asks, for the whole capture at once:
//!
//! * which field numbers appeared that `datamine.json` does not name — a moved
//!   field is always an *unknown* one on its new number;
//! * which fields it names that the capture never carried. A field that moved
//!   shows up twice: absent where it used to be, unknown where it went;
//! * which fields changed shape. The important one is a length-delimited value
//!   that parses as a nested message where the parser reads packed uids: that is
//!   issue #5, and it deleted discs from the export;
//! * with `--baseline`, what changed since another capture.
//!
//! Two field numbers with the same value range are the other signature of a move,
//! and the reason this prints ranges: `agentInfo` field 14 (named as the promotion
//! in 3.4) and field 5 (unknown) both carry 1..6, which is how the promotion was
//! found in the wrong one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use zzz_capture::Dump;
use zzz_crypto::xorpad::XorPad;
use zzz_gamedata::{Datamine, GameData};
use zzz_scan::{DecodeEvent, Scanner};
use zzz_wire::proto::{Message, Value};

/// How deep nested messages are followed before a value is reported as nested
/// without being expanded.
const MAX_DEPTH: u32 = 8;

/// What `datamine.json` says a field number is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    Varint,
    Bool,
    Bytes,
    PackedUids,
    Message,
}

/// One field the parser reads, from a datamine entry.
struct FieldSpec {
    number: u32,
    name: &'static str,
    tag: Tag,
    /// The nested shape, for `Tag::Message`.
    child: Option<Box<Node>>,
}

/// One message the parser reads, from a datamine entry.
struct Node {
    name: &'static str,
    fields: Vec<FieldSpec>,
}

fn spec(number: u32, name: &'static str, tag: Tag) -> FieldSpec {
    FieldSpec {
        number,
        name,
        tag,
        child: None,
    }
}

fn message(number: u32, name: &'static str, child: Node) -> FieldSpec {
    FieldSpec {
        number,
        name,
        tag: Tag::Message,
        child: Some(Box::new(child)),
    }
}

/// The shapes `datamine.json` describes, per command, with the field numbers it
/// gives them. Built per call so a datamine change is the only thing to edit.
fn schemes(datamine: &Datamine) -> Vec<(u32, Node)> {
    let disc_stat = || Node {
        name: "discStat",
        fields: vec![
            spec(datamine.disc_stat.key, "key", Tag::Varint),
            spec(datamine.disc_stat.base_value, "base_value", Tag::Varint),
            spec(datamine.disc_stat.add_value, "add_value", Tag::Varint),
        ],
    };
    let disc = || Node {
        name: "discInfo",
        fields: vec![
            spec(datamine.disc_info.uid, "uid", Tag::Varint),
            spec(datamine.disc_info.id, "id", Tag::Varint),
            spec(datamine.disc_info.level, "level", Tag::Varint),
            message(datamine.disc_info.main_stat, "mainStat", disc_stat()),
            message(datamine.disc_info.sub_stats, "subStats", disc_stat()),
            spec(datamine.disc_info.lock, "lock", Tag::Bool),
            spec(datamine.disc_info.trash, "trash", Tag::Bool),
        ],
    };
    let weapon = || Node {
        name: "weaponInfo",
        fields: vec![
            spec(datamine.weapon_info.id, "id", Tag::Varint),
            spec(datamine.weapon_info.uid, "uid", Tag::Varint),
            spec(datamine.weapon_info.level, "level", Tag::Varint),
            spec(datamine.weapon_info.phase, "phase", Tag::Varint),
            spec(
                datamine.weapon_info.modification,
                "modification",
                Tag::Varint,
            ),
        ],
    };
    let agent = || Node {
        name: "agentInfo",
        fields: vec![
            spec(datamine.agent_info.id, "id", Tag::Varint),
            spec(datamine.agent_info.level, "level", Tag::Varint),
            spec(datamine.agent_info.promotion, "promotion", Tag::Varint),
            spec(datamine.agent_info.weapon_uid, "weaponUid", Tag::Varint),
            spec(datamine.agent_info.mindscape, "mindscape", Tag::Varint),
            message(
                datamine.agent_info.skills,
                "skills",
                Node {
                    name: "agentSkill",
                    fields: vec![
                        spec(datamine.agent_skill.skill_type, "skill_type", Tag::Varint),
                        spec(datamine.agent_skill.level, "level", Tag::Varint),
                    ],
                },
            ),
            message(
                datamine.agent_info.dressed_equips,
                "dressed_equips",
                Node {
                    name: "agentEquip",
                    fields: vec![
                        spec(datamine.agent_equip.uid, "uid", Tag::Varint),
                        spec(datamine.agent_equip.slot, "slot", Tag::Varint),
                    ],
                },
            ),
        ],
    };

    vec![
        (
            datamine.cmd_player_get_token_sc_rsp,
            Node {
                name: "PlayerGetTokenScRsp",
                fields: vec![spec(9, "key (base64 RSA block)", Tag::Bytes)],
            },
        ),
        // The message that carries the player's own uid and nothing else. The
        // name is this project's label for it — no datamine table has the real
        // one — and it exists so a game update that moves the uid shows up as an
        // unknown number beside a missing `uid`, instead of the player uid just
        // going quietly missing from the export.
        (
            datamine.player_uid.cmd,
            Node {
                name: "PlayerUidNotify",
                fields: vec![spec(datamine.player_uid.uid, "uid", Tag::Varint)],
            },
        ),
        // The login bag response: the project's label, because command 7812 has
        // no name in any table. It carries every starting material balance in
        // the same `{9: count, 10: item id}` entry shape as the sync.
        (
            datamine.cmd_player_bag_sc_rsp,
            Node {
                name: "PlayerBagScRsp",
                fields: vec![message(
                    datamine.player_bag.materials,
                    "materials",
                    Node {
                        name: "materialBagEntry",
                        fields: vec![
                            spec(
                                datamine.player_bag.material_count,
                                "materialCount",
                                Tag::Varint,
                            ),
                            spec(
                                datamine.player_bag.material_id,
                                "materialId",
                                Tag::Varint,
                            ),
                        ],
                    },
                )],
            },
        ),
        (
            datamine.cmd_get_equip_data_sc_rsp,
            Node {
                name: "GetEquipDataScRsp",
                fields: vec![message(datamine.equip_data.discs, "discs", disc())],
            },
        ),
        (
            datamine.cmd_get_weapon_data_sc_rsp,
            Node {
                name: "GetWeaponDataScRsp",
                fields: vec![message(datamine.weapon_data.weapons, "weapons", weapon())],
            },
        ),
        (
            datamine.cmd_get_avatar_data_sc_rsp,
            Node {
                name: "GetAvatarDataScRsp",
                fields: vec![message(datamine.agent_data.agents, "agents", agent())],
            },
        ),
        (
            datamine.cmd_player_sync_sc_notify,
            Node {
                name: "PlayerSyncScNotify",
                fields: vec![
                    message(
                        datamine.sync_avatar_data.avatar_sync,
                        "syncAvatarData",
                        Node {
                            name: "SyncAvatarData",
                            fields: vec![
                                message(datamine.sync_avatar_data.avatars, "avatars", agent()),
                                spec(datamine.sync_avatar_data.dels, "dels", Tag::PackedUids),
                            ],
                        },
                    ),
                    message(
                        datamine.sync_item_data.item_sync,
                        "syncItemData",
                        Node {
                            name: "SyncItemData",
                            fields: vec![
                                message(datamine.sync_item_data.equips, "equips", disc()),
                                message(datamine.sync_item_data.weapons, "weapons", weapon()),
                                spec(
                                    datamine.sync_item_data.deleted_equips,
                                    "deletedEquips",
                                    Tag::PackedUids,
                                ),
                                message(
                                    datamine.sync_item_data.materials,
                                    "materials",
                                    Node {
                                        name: "materialUpdate",
                                        fields: vec![
                                            spec(
                                                datamine.sync_item_data.material_count,
                                                "materialCount",
                                                Tag::Varint,
                                            ),
                                            spec(
                                                datamine.sync_item_data.material_id,
                                                "materialId",
                                                Tag::Varint,
                                            ),
                                        ],
                                    },
                                ),
                            ],
                        },
                    ),
                ],
            },
        ),
        (
            datamine.cmd_dismantle_equip_cs_req,
            Node {
                name: "DismantleEquipCsReq",
                fields: vec![spec(
                    datamine.equip_dismantle.uid,
                    "uid / uids",
                    Tag::PackedUids,
                )],
            },
        ),
    ]
}

/// One field number's accumulated shape.
#[derive(Default, Clone)]
struct Stat {
    varint: usize,
    fixed: usize,
    group: usize,
    message: usize,
    packed: usize,
    raw: usize,
    min: Option<u64>,
    max: Option<u64>,
    name: Option<&'static str>,
    declared: Option<Tag>,
}

impl Stat {
    fn observe(&mut self, value: u64) {
        self.min = Some(self.min.map_or(value, |min| min.min(value)));
        self.max = Some(self.max.map_or(value, |max| max.max(value)));
    }

    /// Every wire shape seen, in a fixed order: what the value *is*.
    fn shapes(&self) -> String {
        let mut kinds = Vec::new();
        if self.varint > 0 {
            kinds.push(format!("varint x{}", self.varint));
        }
        if self.fixed > 0 {
            kinds.push(format!("fixed x{}", self.fixed));
        }
        if self.group > 0 {
            kinds.push(format!("group x{}", self.group));
        }
        if self.message > 0 {
            kinds.push(format!("message x{}", self.message));
        }
        if self.packed > 0 {
            kinds.push(format!("packed x{}", self.packed));
        }
        if self.raw > 0 {
            kinds.push(format!("bytes x{}", self.raw));
        }
        kinds.join(" + ")
    }

    /// The same, collapsed to one word per shape, for the baseline diff.
    fn signature(&self) -> String {
        let mut kinds = Vec::new();
        if self.varint > 0 {
            kinds.push("varint");
        }
        if self.fixed > 0 {
            kinds.push("fixed");
        }
        if self.group > 0 {
            kinds.push("group");
        }
        if self.message > 0 {
            kinds.push("message");
        }
        if self.packed > 0 {
            kinds.push("packed");
        }
        if self.raw > 0 {
            kinds.push("bytes");
        }
        kinds.join("+")
    }

    fn range(&self) -> String {
        match (self.min, self.max) {
            (Some(min), Some(max)) if min == max => format!("{min}"),
            (Some(min), Some(max)) => format!("{min}..{max}"),
            _ => String::new(),
        }
    }
}

/// One command's fields, over every message that carried it.
#[derive(Default, Clone)]
struct CmdShape {
    name: String,
    count: usize,
    fields: BTreeMap<Vec<u32>, Stat>,
    /// Parent path -> the fields datamine declares under it, with a readable
    /// label. Anything here that is never seen has probably moved.
    expected: BTreeMap<Vec<u32>, Vec<(u32, String)>>,
    /// Parent path -> the field numbers actually seen under it.
    seen: BTreeMap<Vec<u32>, BTreeSet<u32>>,
    /// Paths of field numbers datamine does not name.
    unknown: BTreeSet<Vec<u32>>,
}

fn absorb(
    message: &Message,
    node: Option<&Node>,
    path: &mut Vec<u32>,
    shape: &mut CmdShape,
    depth: u32,
) {
    if let Some(node) = node {
        let expected = shape.expected.entry(path.clone()).or_default();
        for spec in &node.fields {
            if !expected.iter().any(|(number, _)| *number == spec.number) {
                expected.push((
                    spec.number,
                    format!("{}#{} {}", node.name, spec.number, spec.name),
                ));
            }
        }
    }

    for field in &message.fields {
        path.push(field.number);
        let spec =
            node.and_then(|node| node.fields.iter().find(|spec| spec.number == field.number));
        // An empty value is neither a message nor a uid list: proto3 does not put
        // empty repeated fields on the wire at all, and calling it a message here
        // would flag every empty `deletedEquips` as a shape change.
        let nested = match &field.value {
            Value::LengthDelimited(bytes) if !bytes.is_empty() => Message::decode(bytes).ok(),
            _ => None,
        };
        {
            let stat = shape.fields.entry(path.clone()).or_default();
            if stat.name.is_none() {
                stat.name = spec.map(|spec| spec.name);
                stat.declared = spec.map(|spec| spec.tag);
            }
            match &field.value {
                Value::Varint(value) => {
                    stat.varint += 1;
                    stat.observe(*value);
                }
                Value::Fixed32(_) | Value::Fixed64(_) => stat.fixed += 1,
                Value::Group(_) => stat.group += 1,
                Value::LengthDelimited(bytes) => {
                    if nested.is_some() {
                        stat.message += 1;
                    } else if crate::packed_varints(bytes).is_some() {
                        stat.packed += 1;
                    } else {
                        stat.raw += 1;
                    }
                }
            }
        }
        if spec.is_none() {
            shape.unknown.insert(path.clone());
        }
        if node.is_some() {
            shape
                .seen
                .entry(path[..path.len() - 1].to_vec())
                .or_default()
                .insert(field.number);
        }
        if let Some(nested) = nested {
            if depth > 1 {
                let child = spec.and_then(|spec| spec.child.as_deref());
                absorb(&nested, child, path, shape, depth - 1);
            }
        }
        path.pop();
    }
}

/// Replay a dump and census everything it decodes.
fn collect(dump: &Dump, data: &GameData, seed: u64) -> BTreeMap<u16, CmdShape> {
    let schemes: BTreeMap<u32, Node> = schemes(&data.datamine).into_iter().collect();
    let mut scanner = Scanner::new(XorPad::for_region(seed), &data.datamine, &data.nap);
    let mut out: BTreeMap<u16, CmdShape> = BTreeMap::new();
    for packet in &dump.packets {
        for event in scanner.feed(&packet.data, packet.direction(), packet.timestamp) {
            let DecodeEvent::Message {
                command_id,
                message,
                ..
            } = event
            else {
                continue;
            };
            let node = schemes.get(&u32::from(command_id));
            let shape = out.entry(command_id).or_insert_with(|| CmdShape {
                // A command with a shape gets that shape's name, which is
                // readable. The protonap name is the game's obfuscated one.
                name: node
                    .map_or_else(|| crate::command_name(data, command_id), |node| node.name)
                    .to_string(),
                ..CmdShape::default()
            });
            shape.count += 1;
            absorb(&message, node, &mut Vec::new(), shape, MAX_DEPTH);
        }
    }
    out
}

/// One command's census, as lines. `indent` keeps the baseline diff aligned.
fn render_command(command_id: u16, shape: &CmdShape, indent: &str) -> Vec<String> {
    let mut lines = vec![format!(
        "{indent}cmd {command_id} {}  x{}",
        shape.name, shape.count
    )];
    for (path, stat) in &shape.fields {
        let pad = format!("{indent}{}", "  ".repeat(path.len()));
        let name = stat.name.unwrap_or("(unknown)");
        let range = stat.range();
        let range = if range.is_empty() {
            String::new()
        } else {
            format!(" [{range}]")
        };
        let mut line = format!(
            "{pad}#{}  {name}  {}{range}",
            path.last().unwrap_or(&0),
            stat.shapes()
        );
        // The two ways a field's shape can disagree with the datamine, both of
        // which mean "this is probably not the field you think it is".
        if stat.declared == Some(Tag::PackedUids) && stat.message > 0 {
            line.push_str("  ⚠ parses as a message, not packed uids");
        }
        if stat.declared == Some(Tag::Message) && stat.message == 0 {
            line.push_str("  ⚠ never parses as a message");
        }
        lines.push(line);
    }
    for (parent, expected) in &shape.expected {
        let Some(seen) = shape.seen.get(parent) else {
            continue;
        };
        let missing: Vec<&str> = expected
            .iter()
            .filter(|(number, _)| !seen.contains(number))
            .map(|(_, label)| label.as_str())
            .collect();
        if !missing.is_empty() {
            lines.push(format!("{indent}  never seen: {}", missing.join(", ")));
        }
    }
    lines
}

/// The whole census, plus its headline numbers.
fn render(shapes: &BTreeMap<u16, CmdShape>) -> (Vec<String>, usize, usize) {
    let mut lines = Vec::new();
    let mut unknown = 0;
    let mut missing = 0;
    for (command_id, shape) in shapes {
        unknown += shape.unknown.len();
        for (parent, expected) in &shape.expected {
            if let Some(seen) = shape.seen.get(parent) {
                missing += expected
                    .iter()
                    .filter(|(number, _)| !seen.contains(number))
                    .count();
            }
        }
        lines.extend(render_command(*command_id, shape, ""));
    }
    (lines, unknown, missing)
}

/// What changed between two captures: commands, field numbers and shapes. Value
/// ranges are not compared — two captures of different accounts legitimately
/// differ there, and the ranges above are there for the eye, not the diff.
fn diff(before: &BTreeMap<u16, CmdShape>, after: &BTreeMap<u16, CmdShape>) -> Vec<String> {
    let mut lines = Vec::new();
    for (command_id, old) in before {
        if !after.contains_key(command_id) {
            lines.push(format!(
                "  cmd {command_id} {}: gone (was x{})",
                old.name, old.count
            ));
        }
    }
    for (command_id, new) in after {
        let Some(old) = before.get(command_id) else {
            lines.push(format!(
                "  cmd {command_id} {}: new command (x{})",
                new.name, new.count
            ));
            continue;
        };
        let mut changes = Vec::new();
        for (path, stat) in &new.fields {
            match old.fields.get(path) {
                None => changes.push(format!(
                    "{}#{} {}: new field ({})",
                    "  ".repeat(path.len()),
                    path.last().unwrap_or(&0),
                    stat.name.unwrap_or("(unknown)"),
                    stat.signature()
                )),
                Some(previous) if previous.signature() != stat.signature() => {
                    changes.push(format!(
                        "{}#{} {}: shape changed ({} -> {})",
                        "  ".repeat(path.len()),
                        path.last().unwrap_or(&0),
                        stat.name.unwrap_or("(unknown)"),
                        previous.signature(),
                        stat.signature()
                    ))
                }
                Some(_) => {}
            }
        }
        for (path, stat) in &old.fields {
            if !new.fields.contains_key(path) {
                changes.push(format!(
                    "{}#{} {}: gone",
                    "  ".repeat(path.len()),
                    path.last().unwrap_or(&0),
                    stat.name.unwrap_or("(unknown)")
                ));
            }
        }
        if !changes.is_empty() {
            lines.push(format!("  cmd {command_id} {}:", new.name));
            lines.extend(changes);
        }
    }
    lines
}

/// `zzzcli census`.
pub(crate) fn run(
    input: &Path,
    region: Option<&str>,
    seed: Option<&str>,
    baseline: Option<&Path>,
) -> Result<(), String> {
    let dump = Dump::load(input).map_err(|error| error.to_string())?;
    if dump.is_empty() {
        return Err(format!("{}: the dump has no packets", input.display()));
    }
    let data = GameData::load().map_err(|error| error.to_string())?;
    let (label, seed_value) = choose(&dump, &data, region, seed)?;
    println!("# {} packets, {label} ({seed_value:016X})", dump.len());

    let shapes = collect(&dump, &data, seed_value);
    let (lines, unknown, missing) = render(&shapes);
    for line in &lines {
        println!("{line}");
    }
    println!(
        "\n# {} commands, {unknown} unknown field numbers, {missing} datamine fields never seen",
        shapes.len()
    );
    if unknown > 0 || missing > 0 {
        println!(
            "# An unknown number where a known one is missing is a moved field: read it with\n\
             # `zzzcli probe --in {} --cmd <id>` and compare the values, then fix datamine.json.",
            input.display()
        );
    }

    if let Some(path) = baseline {
        let before_dump = Dump::load(path).map_err(|error| error.to_string())?;
        let (before_label, before_seed) = choose(&before_dump, &data, region, seed)?;
        let before = collect(&before_dump, &data, before_seed);
        println!(
            "\n# baseline {} ({before_label}, {} packets)",
            path.display(),
            before_dump.len()
        );
        let lines = diff(&before, &shapes);
        if lines.is_empty() {
            println!("  no command or field-number changes");
        }
        for line in &lines {
            println!("{line}");
        }
    }
    Ok(())
}

/// Pick the region seed for one dump, the way `replay` and `probe` do.
fn choose(
    dump: &Dump,
    data: &GameData,
    region: Option<&str>,
    seed: Option<&str>,
) -> Result<(String, u64), String> {
    let candidates = crate::candidate_seeds(data, region, seed)?;
    let (chosen, detection) = crate::choose_seed(dump, data, &candidates);
    for line in &detection {
        println!("#{}", line.trim_end());
    }
    chosen.ok_or_else(|| {
        "no region seed decrypts this capture: the game may have updated, so the `xorSeeds` in \
         datamine.json could be stale"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zzz_wire::proto::Field;

    fn datamine() -> Datamine {
        Datamine::parse(include_str!("../../../../assets/datamine.json")).expect("assets")
    }

    /// A `PlayerSyncScNotify` with the 3.4 item sync: one disc, one material update
    /// in a field the datamine does not know, one packed `deletedEquips` list.
    fn sync_message(datamine: &Datamine) -> Message {
        let disc = Message {
            fields: vec![
                Field::new(datamine.disc_info.uid, Value::Varint(2373)),
                Field::new(datamine.disc_info.id, Value::Varint(31244)),
            ],
        };
        let item_sync = Message {
            fields: vec![
                Field::new(
                    datamine.sync_item_data.equips,
                    Value::LengthDelimited(disc.encode()),
                ),
                Field::new(
                    15,
                    Value::LengthDelimited(
                        Message {
                            fields: vec![
                                Field::new(9, Value::Varint(2373)),
                                Field::new(10, Value::Varint(302003)),
                            ],
                        }
                        .encode(),
                    ),
                ),
                Field::new(
                    datamine.sync_item_data.deleted_equips,
                    Value::LengthDelimited(vec![0xA1, 0x1F]),
                ),
            ],
        };
        Message {
            fields: vec![Field::new(
                datamine.sync_item_data.item_sync,
                Value::LengthDelimited(item_sync.encode()),
            )],
        }
    }

    /// The command that carries the player uid is in the scheme table, so a game
    /// update that moves the uid is reported as unknown-there, missing-here — not
    /// as a uid that quietly stops arriving.
    #[test]
    fn the_player_uid_command_names_its_field() {
        let datamine = datamine();
        let schemes: BTreeMap<u32, Node> = schemes(&datamine).into_iter().collect();
        let node = &schemes[&datamine.player_uid.cmd];
        assert_eq!(node.name, "PlayerUidNotify");
        assert_eq!(node.fields[0].number, datamine.player_uid.uid);
        assert_eq!(node.fields[0].name, "uid");
    }

    #[test]
    fn the_login_bag_command_names_its_materials_field() {
        let datamine = datamine();
        let schemes: BTreeMap<u32, Node> = schemes(&datamine).into_iter().collect();
        let node = &schemes[&datamine.cmd_player_bag_sc_rsp];
        assert_eq!(node.name, "PlayerBagScRsp");
        assert_eq!(node.fields[0].number, datamine.player_bag.materials);
        assert_eq!(node.fields[0].name, "materials");
    }

    #[test]
    fn names_the_fields_datamine_knows_and_flags_the_rest() {
        let datamine = datamine();
        let schemes: BTreeMap<u32, Node> = schemes(&datamine).into_iter().collect();
        let mut shape = CmdShape {
            name: "PlayerSyncScNotify".to_string(),
            ..CmdShape::default()
        };
        let message = sync_message(&datamine);
        absorb(
            &message,
            schemes.get(&datamine.cmd_player_sync_sc_notify),
            &mut Vec::new(),
            &mut shape,
            MAX_DEPTH,
        );

        let path = vec![datamine.sync_item_data.item_sync];
        assert_eq!(
            shape.fields[&path].name,
            Some("syncItemData"),
            "the item sync is named from datamine"
        );
        let equips = vec![
            datamine.sync_item_data.item_sync,
            datamine.sync_item_data.equips,
        ];
        assert_eq!(shape.fields[&equips].name, Some("equips"));
        assert_eq!(shape.fields[&equips].message, 1);

        // Field 15 is the 3.4 material update: named from datamine now, and it
        // parses as a message, which is the shape that deleted a disc in #5
        // before it was read explicitly.
        let materials = vec![datamine.sync_item_data.item_sync, 15];
        assert_eq!(shape.fields[&materials].name, Some("materials"));
        assert_eq!(shape.fields[&materials].message, 1);
        assert!(!shape.unknown.contains(&materials));
        let ranges = &shape.fields[&vec![datamine.sync_item_data.item_sync, 15, 9]];
        assert_eq!(ranges.range(), "2373");
        let ids = &shape.fields[&vec![datamine.sync_item_data.item_sync, 15, 10]];
        assert_eq!(ids.range(), "302003");

        // A packed uid list keeps reading as packed, so the fallback still finds a
        // deletedEquips field that moved.
        let deleted = vec![
            datamine.sync_item_data.item_sync,
            datamine.sync_item_data.deleted_equips,
        ];
        assert_eq!(shape.fields[&deleted].packed, 1);
        assert_eq!(shape.fields[&deleted].message, 0);

        let (lines, unknown, missing) = render(&BTreeMap::from([(3283u16, shape)]));
        // Every number in this sync is named now, materials included.
        assert_eq!(unknown, 0, "{lines:?}");
        // The message carries no avatar sync and no weapons, so those declared
        // fields are reported as never seen — which is what a moved field looks
        // like from the other side.
        assert!(missing >= 2, "missing was {missing}");
        assert!(
            lines.iter().any(|line| line.contains("#15  materials")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("materialId  varint x1 [302003]")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("never seen")),
            "{lines:?}"
        );
    }

    #[test]
    fn a_field_that_moved_is_both_unknown_and_missing() {
        let datamine = datamine();
        let schemes: BTreeMap<u32, Node> = schemes(&datamine).into_iter().collect();
        let mut shape = CmdShape {
            name: "PlayerSyncScNotify".to_string(),
            ..CmdShape::default()
        };
        // The same sync, but `deletedEquips` has moved from its datamine number to
        // an unknown one: the old number is never seen, the new one is unknown.
        let moved = datamine.sync_item_data.deleted_equips + 1;
        let item_sync = Message {
            fields: vec![Field::new(moved, Value::LengthDelimited(vec![0xA1, 0x1F]))],
        };
        let message = Message {
            fields: vec![Field::new(
                datamine.sync_item_data.item_sync,
                Value::LengthDelimited(item_sync.encode()),
            )],
        };
        absorb(
            &message,
            schemes.get(&datamine.cmd_player_sync_sc_notify),
            &mut Vec::new(),
            &mut shape,
            MAX_DEPTH,
        );

        let (lines, unknown, missing) = render(&BTreeMap::from([(3283u16, shape)]));
        assert_eq!(unknown, 1, "the field on its new number");
        assert!(
            missing >= 1,
            "the field on its old number, missing was {missing}"
        );
        // Reported by name, which is the line a reader of the census looks for.
        assert!(
            lines
                .iter()
                .any(|line| line.contains("SyncItemData#8 deletedEquips")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("(unknown)")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("never seen")),
            "{lines:?}"
        );
    }
}
