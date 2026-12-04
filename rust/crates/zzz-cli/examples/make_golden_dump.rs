//! Writes the committed golden capture: `testdata/golden/3.4-session.json`.
//!
//! ```text
//! cargo run -p zzz-cli --example make_golden_dump -- rust/testdata/golden/3.4-session.json
//! ```
//!
//! The fixture is a **synthetic** session, not a recording: it encodes the shapes
//! a 3.4 capture carries, with the field numbers written as literals below rather
//! than read from `datamine.json`. That is the whole point of the file — it is the
//! frozen "what the game sent" side of the regression test, so a datamine entry
//! that moves has to disagree with it. Reading the numbers from datamine here
//! would make the fixture agree with whatever the parser currently believes, and
//! `cargo test` would never notice a field that moved.
//!
//! What it covers, in the order the packets are replayed:
//!
//! * a login: `PlayerGetTokenScRsp` under the region pad, then a 160-byte sync
//!   that carries the session key and decodes as noise, exactly as the real
//!   capture does;
//! * `PlayerSyncScNotify` with an item sync that upserts a disc, an engine and an
//!   agent, and carries field 15 — unknown to 3.4 datamine — as a nested
//!   `{9: count, 10: item id}` material update whose count happens to equal disc
//!   2373's uid (issue #5: a packed-uid reading of that message deleted the disc);
//! * the three load responses, with a second disc, engine and agent;
//! * a dismantle request that removes a third disc.
//!
//! Agent fields: 3.4 puts the promotion in field 5 and the exported core level in
//! field 14 (issue #4). Both are written here, with the same values the game
//! sends, so reading the wrong one shows up in the expected ZOD JSON.
//!
//! The dump records the seed it was encrypted with in a `seed` key. `Dump`
//! ignores unknown keys, so `zzzcli replay --in <fixture> --seed <seed>` reads it
//! back with no datamine entry involved, and a later `xorSeeds` rotation leaves
//! the frozen bytes decryptable.

use std::path::PathBuf;

use zzz_capture::{Direction, Dump, Packet};
use zzz_crypto::b64::b64_encode;
use zzz_crypto::netrand::{client_rand_key, seed_from_unix_seconds};
use zzz_crypto::rsa;
use zzz_crypto::xorpad::{self, XorPad};
use zzz_gamedata::GameData;
use zzz_wire::kcp::{MessageHeader, SegmentHeader};
use zzz_wire::proto::{Field, Message, Value};
use zzz_wire::xor_fields::xor_proto_fields;

/// The server's half of the session key. Any value works; this is the one
/// `zzz-scan`'s handshake tests use.
const SERVER_RAND_KEY: u64 = 0x0BAD_F00D_DEAD_BEEF;
/// The login second. The client's seed is derived from it, so every packet in the
/// fixture carries this timestamp and the brute force lands on delta 0.
const LOGIN_TIME: i64 = 1_760_000_000;
const CONV: u32 = 0x0142_C90B;
/// The Europe seed at 3.4, recorded in the fixture as `seed`.
const REGION_SEED: u64 = 0x9543_521F_C9C8_CAED;

// The 3.4 wire, as literals. See the module comment for why these are not read
// from `datamine.json`.
const CMD_PLAYER_GET_TOKEN_SC_RSP: u16 = 1290;
const CMD_GET_EQUIP_DATA_SC_RSP: u16 = 1336;
const CMD_GET_WEAPON_DATA_SC_RSP: u16 = 5358;
const CMD_GET_AVATAR_DATA_SC_RSP: u16 = 3943;
const CMD_PLAYER_SYNC_SC_NOTIFY: u16 = 3283;
const CMD_DISMANTLE_EQUIP_CS_REQ: u16 = 5626;

/// Where the base64 RSA block sits in `PlayerGetTokenScRsp`.
const TOKEN_KEY: u32 = 9;

const SYNC_AVATAR_DATA: u32 = 10;
const SYNC_ITEM_DATA: u32 = 2;
const SYNC_AVATARS: u32 = 11;
const ITEM_EQUIPS: u32 = 10;
const ITEM_WEAPONS: u32 = 4;
/// Unknown to 3.4 datamine: spent materials and currency, as nested messages.
const ITEM_MATERIALS: u32 = 15;

const DISC_UID: u32 = 9;
const DISC_ID: u32 = 3;
const DISC_LEVEL: u32 = 4;
const DISC_MAIN_STAT: u32 = 15;
const DISC_SUB_STATS: u32 = 10;
const DISC_LOCK: u32 = 5;
const STAT_KEY: u32 = 14;
const STAT_BASE_VALUE: u32 = 15;
const STAT_ADD_VALUE: u32 = 6;

const WEAPON_ID: u32 = 8;
const WEAPON_UID: u32 = 10;
const WEAPON_LEVEL: u32 = 11;
const WEAPON_PHASE: u32 = 12;
const WEAPON_MODIFICATION: u32 = 14;

const AGENT_ID: u32 = 13;
const AGENT_LEVEL: u32 = 9;
/// The promotion, in 3.4.
const AGENT_PROMOTION: u32 = 5;
/// The field 3.4 datamine *claims* is the promotion: it follows the exported core
/// level instead, which is what issue #4 is about.
const AGENT_DECOY_FIELD_14: u32 = 14;
const AGENT_WEAPON_UID: u32 = 11;
const AGENT_MINDSSCAPE: u32 = 4;
const AGENT_SKILLS: u32 = 7;
const AGENT_DRESSED_EQUIPS: u32 = 10;
const SKILL_TYPE: u32 = 4;
const SKILL_LEVEL: u32 = 13;
const AGENT_EQUIP_UID: u32 = 1;
const AGENT_EQUIP_SLOT: u32 = 8;

const AGENT_DATA_AGENTS: u32 = 15;
const EQUIP_DATA_DISCS: u32 = 8;
const WEAPON_DATA_WEAPONS: u32 = 12;
const DISMANTLE_UID: u32 = 1;

fn varint(number: u32, value: u64) -> Field {
    Field::new(number, Value::Varint(value))
}

fn nested(number: u32, message: &Message) -> Field {
    Field::new(number, Value::LengthDelimited(message.encode()))
}

fn stat(key: u32, base: u64, add: u64) -> Message {
    Message {
        fields: vec![
            varint(STAT_KEY, u64::from(key)),
            varint(STAT_BASE_VALUE, base),
            varint(STAT_ADD_VALUE, add),
        ],
    }
}

fn disc(uid: u32, id: u32, level: u32) -> Message {
    Message {
        fields: vec![
            varint(DISC_UID, u64::from(uid)),
            varint(DISC_ID, u64::from(id)),
            varint(DISC_LEVEL, u64::from(level)),
            nested(DISC_MAIN_STAT, &stat(11103, 550, 0)),
            nested(DISC_SUB_STATS, &stat(20103, 240, 2)),
            nested(DISC_SUB_STATS, &stat(12103, 19, 0)),
            nested(DISC_SUB_STATS, &stat(13103, 15, 0)),
            nested(DISC_SUB_STATS, &stat(11103, 112, 1)),
            varint(DISC_LOCK, 1),
        ],
    }
}

fn weapon(uid: u32, id: u32, level: u32, phase: u32, modification: u32) -> Message {
    Message {
        fields: vec![
            varint(WEAPON_ID, u64::from(id)),
            varint(WEAPON_UID, u64::from(uid)),
            varint(WEAPON_LEVEL, u64::from(level)),
            varint(WEAPON_PHASE, u64::from(phase)),
            varint(WEAPON_MODIFICATION, u64::from(modification)),
        ],
    }
}

/// One agent. `core_level` is the raw core skill level, which is what 3.4 sends
/// in the decoy field (the export writes it as `core - 1`).
fn agent(
    id: u32,
    level: u32,
    promotion: u32,
    mindscape: u32,
    weapon_uid: u32,
    core_level: u32,
    dressed: &[(u32, u32)],
) -> Message {
    let mut fields = vec![
        varint(AGENT_ID, u64::from(id)),
        varint(AGENT_LEVEL, u64::from(level)),
        varint(AGENT_PROMOTION, u64::from(promotion)),
        varint(AGENT_DECOY_FIELD_14, u64::from(core_level.wrapping_sub(1))),
        varint(AGENT_WEAPON_UID, u64::from(weapon_uid)),
        varint(AGENT_MINDSSCAPE, u64::from(mindscape)),
    ];
    for (kind, level) in [12u64, 11, 11, 12, u64::from(core_level), 11]
        .into_iter()
        .enumerate()
    {
        let skill = Message {
            fields: vec![varint(SKILL_TYPE, kind as u64), varint(SKILL_LEVEL, level)],
        };
        fields.push(nested(AGENT_SKILLS, &skill));
    }
    for (uid, slot) in dressed {
        let equip = Message {
            fields: vec![
                varint(AGENT_EQUIP_UID, u64::from(*uid)),
                varint(AGENT_EQUIP_SLOT, u64::from(*slot)),
            ],
        };
        fields.push(nested(AGENT_DRESSED_EQUIPS, &equip));
    }
    Message { fields }
}

fn segment(sn: u32, message: &[u8]) -> Vec<u8> {
    let header = SegmentHeader {
        conv: CONV,
        token: 0,
        cmd: 81, // cmdPush
        frg: 0,
        wnd: 128,
        ts: 0,
        sn,
        una: 0,
        len: message.len() as u32,
    };
    let mut out = header.encode().to_vec();
    out.extend_from_slice(message);
    out
}

fn message(command_id: u16, body: &[u8]) -> Vec<u8> {
    let header = MessageHeader {
        magic: *b"ZZZ0",
        command_id,
        head_length: 0,
        body_length: body.len() as u32,
    };
    let mut out = header.encode().to_vec();
    out.extend_from_slice(body);
    out
}

/// The body as it travels: field values obfuscated by `nap.json`, then encrypted
/// with the session pad.
fn encrypt(data: &GameData, command_id: u16, message_body: &mut Message, pad: &[u8]) -> Vec<u8> {
    xor_proto_fields(message_body, data.nap.entry_by_cmd(command_id), &data.nap);
    xorpad::xor_bytes(&message_body.encode(), pad)
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "rust/testdata/golden/3.4-session.json".to_string());
    let out = PathBuf::from(out);
    let data = GameData::load().expect("the embedded data must load");

    let region_pad = XorPad::for_region(REGION_SEED);
    let session_key = SERVER_RAND_KEY ^ client_rand_key(seed_from_unix_seconds(LOGIN_TIME));
    let session_pad = xorpad::session(session_key);
    let session_pad = session_pad.as_slice();

    let mut packets: Vec<Packet> = Vec::new();
    let mut sn_in = 0u32;
    let sn_out = 0u32;

    // 1. The token response: region pad, read before any session key exists.
    let token = Message {
        fields: vec![Field::new(
            TOKEN_KEY,
            Value::LengthDelimited(
                b64_encode(&rsa::encrypt_block(&SERVER_RAND_KEY.to_le_bytes()).unwrap())
                    .into_bytes(),
            ),
        )],
    };
    let token_wire = xorpad::xor_bytes(&token.encode(), region_pad.bytes());
    packets.push(Packet {
        direction: Direction::Incoming,
        timestamp: LOGIN_TIME,
        data: segment(sn_in, &message(CMD_PLAYER_GET_TOKEN_SC_RSP, &token_wire)),
    });
    sn_in += 1;

    // 2. The message that carries the session key. It is encrypted with the
    //    session pad, but nothing has derived it yet, so its body is read as
    //    noise — as in a real capture. The brute force accepts a candidate seed
    //    when the decrypted body parses as protobuf, so this has to *be* a
    //    message, not filler: a random body would leave the key to be recovered
    //    from the next packet, which is then lost to the region pad.
    let carrier = Message {
        fields: vec![Field::new(4, Value::LengthDelimited(vec![0x33; 160]))],
    };
    let carrier_wire = xorpad::xor_bytes(&carrier.encode(), session_pad);
    packets.push(Packet {
        direction: Direction::Incoming,
        timestamp: LOGIN_TIME,
        data: segment(sn_in, &message(CMD_PLAYER_SYNC_SC_NOTIFY, &carrier_wire)),
    });
    sn_in += 1;

    // 3. The first real sync: disc 2373, an engine, an agent, and the 3.4 material
    //    update in an unknown field whose count collides with that disc's uid.
    let material_update = Message {
        fields: vec![varint(9, 2373), varint(10, 302003)],
    };
    let item_sync = Message {
        fields: vec![
            nested(ITEM_EQUIPS, &disc(2373, 31244, 15)),
            nested(ITEM_WEAPONS, &weapon(15031, 14102, 60, 1, 5)),
            nested(ITEM_MATERIALS, &material_update),
            nested(
                ITEM_MATERIALS,
                &Message {
                    fields: vec![varint(9, 20_872_138), varint(10, 10)],
                },
            ),
        ],
    };
    let avatar_sync = Message {
        fields: vec![nested(
            SYNC_AVATARS,
            &agent(1011, 60, 6, 6, 15031, 6, &[(2373, 4)]),
        )],
    };
    let mut sync = Message {
        fields: vec![
            nested(SYNC_ITEM_DATA, &item_sync),
            nested(SYNC_AVATAR_DATA, &avatar_sync),
        ],
    };
    packets.push(Packet {
        direction: Direction::Incoming,
        timestamp: LOGIN_TIME,
        data: segment(
            sn_in,
            &message(
                CMD_PLAYER_SYNC_SC_NOTIFY,
                &encrypt(&data, CMD_PLAYER_SYNC_SC_NOTIFY, &mut sync, session_pad),
            ),
        ),
    });
    sn_in += 1;

    // 4. The load responses: a second disc, a second engine, a second agent.
    let mut equips = Message {
        fields: vec![
            nested(EQUIP_DATA_DISCS, &disc(15916, 31232, 12)),
            nested(EQUIP_DATA_DISCS, &disc(4001, 33843, 9)),
        ],
    };
    packets.push(Packet {
        direction: Direction::Incoming,
        timestamp: LOGIN_TIME,
        data: segment(
            sn_in,
            &message(
                CMD_GET_EQUIP_DATA_SC_RSP,
                &encrypt(&data, CMD_GET_EQUIP_DATA_SC_RSP, &mut equips, session_pad),
            ),
        ),
    });
    sn_in += 1;

    let mut weapons = Message {
        fields: vec![nested(WEAPON_DATA_WEAPONS, &weapon(15032, 12001, 10, 0, 1))],
    };
    packets.push(Packet {
        direction: Direction::Incoming,
        timestamp: LOGIN_TIME,
        data: segment(
            sn_in,
            &message(
                CMD_GET_WEAPON_DATA_SC_RSP,
                &encrypt(&data, CMD_GET_WEAPON_DATA_SC_RSP, &mut weapons, session_pad),
            ),
        ),
    });
    sn_in += 1;

    let mut avatars = Message {
        fields: vec![nested(
            AGENT_DATA_AGENTS,
            &agent(1101, 40, 4, 0, 0, 4, &[(15916, 2)]),
        )],
    };
    packets.push(Packet {
        direction: Direction::Incoming,
        timestamp: LOGIN_TIME,
        data: segment(
            sn_in,
            &message(
                CMD_GET_AVATAR_DATA_SC_RSP,
                &encrypt(&data, CMD_GET_AVATAR_DATA_SC_RSP, &mut avatars, session_pad),
            ),
        ),
    });

    // 5. Dismantling disc 4001: an outgoing request, removed through the
    //    authoritative field rather than the fallback.
    let mut dismantle = Message {
        fields: vec![Field::new(
            DISMANTLE_UID,
            Value::LengthDelimited(vec![0xA1, 0x1F]), // 4001, packed
        )],
    };
    packets.push(Packet {
        direction: Direction::Outgoing,
        timestamp: LOGIN_TIME,
        data: segment(
            sn_out,
            &message(
                CMD_DISMANTLE_EQUIP_CS_REQ,
                &encrypt(
                    &data,
                    CMD_DISMANTLE_EQUIP_CS_REQ,
                    &mut dismantle,
                    session_pad,
                ),
            ),
        ),
    });

    let mut dump = Dump::new();
    for packet in &packets {
        dump.push(packet);
    }
    let json = serde_json::json!({
        "note": "Synthetic 3.4 session, written by cargo run -p zzz-cli --example make_golden_dump. Not a recording.",
        "seed": format!("{REGION_SEED:016X}"),
        "packets": dump.packets,
    });
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).expect("create the fixture directory");
    }
    std::fs::write(
        &out,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&json).expect("the fixture serialises")
        ),
    )
    .expect("write the fixture");
    println!("{}: {} packets", out.display(), packets.len());
}
