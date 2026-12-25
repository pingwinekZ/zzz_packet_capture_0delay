//! The 3.4 golden session: a committed capture that must keep exporting the same
//! thing.
//!
//! Every other test here checks a layer against a hand-built message or against
//! the C++ reference's output for an inventory that already exists. This one
//! starts from the wire: `testdata/golden/3.4-session.json` is a capture dump, and
//! nothing between the KCP segments in it and the ZOD JSON is stubbed. Change a
//! datamine field number, the session handshake, the sync fallback or the export
//! and this test is what says so.
//!
//! The fixture is **synthetic**, written by
//! `cargo run -p zzz-cli --example make_golden_dump`, and its field numbers are
//! literals rather than datamine lookups — see that file for why. It is not a
//! recording of an account; it is the shapes a 3.4 capture carries, including the
//! two that were being misread:
//!
//! * the item sync's field 15, the 3.4 material update whose count equals disc
//!   2373's uid (issue #5: read as a packed uid list, that deleted the disc);
//! * `agentInfo`, with the promotion in field 5 and the exported core level in
//!   field 14 (issue #4: reading 14 exported `promotion = core - 1`).
//!
//! Regenerating the expectation is deliberate work, not a test update: replay a
//! fresh capture, explain every difference, then record it. See
//! `docs/game-version-bump.md`.

use std::path::{Path, PathBuf};

use zzz_capture::Dump;
use zzz_crypto::xorpad::XorPad;
use zzz_export::{ExportSettings, Izod, NanokaNames};
use zzz_gamedata::GameData;
use zzz_scan::Scanner;

/// Relative to this crate: `rust/crates/zzz-export`.
const FIXTURE: &str = "../../testdata/golden/3.4-session.json";
const EXPECTED: &str = "../../testdata/golden/3.4-session.zod.json";

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

struct Replayed {
    inventory_discs: Vec<u32>,
    inventory_engines: Vec<u32>,
    inventory_agents: Vec<u32>,
    materials: std::collections::BTreeMap<u32, u64>,
    /// Uids removed through the bring-up fallback rather than `deletedEquips`.
    fallback_removals: Vec<(u32, u32)>,
    export: String,
    export_with_materials: String,
}

/// Replay the fixture through the real scanner and export it.
fn replay() -> Replayed {
    let text = std::fs::read_to_string(repo_path(FIXTURE)).expect("the golden dump is committed");
    // The dump records the seed it was encrypted with, so the fixture does not
    // depend on the region seeds in datamine.json staying put.
    let json: serde_json::Value = serde_json::from_str(&text).expect("the golden dump is JSON");
    let seed = u64::from_str_radix(
        json.get("seed")
            .and_then(serde_json::Value::as_str)
            .expect("the golden dump records its seed"),
        16,
    )
    .expect("the seed is hex");
    let dump = Dump::from_json(&text).expect("the golden dump is a capture");

    let data = GameData::load().expect("the embedded data loads");
    let mut scanner = Scanner::new(XorPad::for_region(seed), &data.datamine, &data.nap);
    for packet in &dump.packets {
        scanner.feed(&packet.data, packet.direction(), packet.timestamp);
    }
    assert!(
        scanner.handshake_complete(),
        "the fixture's own login must still derive the session key: its KCP framing, the token \
         response or the client-seed brute force changed"
    );

    let inventory = scanner.inventory();
    // The expected file is the reference's, which never carries uids, so this
    // comparison turns them off even though they are on by default.
    let zod = Izod::from_inventory(
        inventory,
        &NanokaNames(&data.nanoka),
        &ExportSettings {
            export_uids: false,
            export_materials: false,
            ..ExportSettings::default()
        },
    )
    .expect("the golden session exports");
    let with_materials = Izod::from_inventory(
        inventory,
        &NanokaNames(&data.nanoka),
        &ExportSettings {
            export_uids: false,
            ..ExportSettings::default()
        },
    )
    .expect("the golden session exports materials");
    Replayed {
        inventory_discs: inventory.discs.iter().map(|disc| disc.uid).collect(),
        inventory_engines: inventory.engines.iter().map(|engine| engine.uid).collect(),
        inventory_agents: inventory.agents.iter().map(|agent| agent.id).collect(),
        materials: inventory.materials.clone(),
        fallback_removals: scanner.extract().fallback_removals.clone(),
        export: zod.to_json(),
        export_with_materials: with_materials.to_json(),
    }
}

#[test]
fn the_3_4_golden_session_still_exports_the_same_zod() {
    let replayed = replay();

    // Named checks first, so a regression says *what* broke rather than printing
    // two long JSON documents.
    assert!(
        replayed.inventory_discs.contains(&2373),
        "disc 2373 is gone: the 3.4 material update in item field 15 was read as a packed uid \
         list and deleted it (issue #5, PR #8). Inventory discs: {:?}",
        replayed.inventory_discs
    );
    assert!(
        !replayed.inventory_discs.contains(&4001),
        "disc 4001 was dismantled but is still in the inventory: {:?}",
        replayed.inventory_discs
    );
    assert_eq!(
        replayed.inventory_discs.len(),
        2,
        "the fixture carries two discs after the dismantle: {:?}",
        replayed.inventory_discs
    );
    assert_eq!(replayed.inventory_engines.len(), 2);
    assert_eq!(replayed.inventory_agents.len(), 2);
    assert!(
        replayed.fallback_removals.is_empty(),
        "the fixture's removals are all authoritative (the dismantle), so the guess fallback must \
         not have fired: {:?}",
        replayed.fallback_removals
    );

    // The level-60 agent, as a named check before the document comparison: 3.4
    // keeps the promotion in field 5, and reading field 14 exports `core - 1`.
    let zod: serde_json::Value = serde_json::from_str(&replayed.export).expect("valid JSON");
    let anby = zod["characters"]
        .as_array()
        .expect("characters")
        .iter()
        .find(|agent| agent["key"] == "Anby")
        .expect("Anby is in the fixture");
    assert_eq!(
        anby["level"], 60,
        "the fixture agent is level 60, where the promotion is 5"
    );
    assert_eq!(
        anby["promotion"], 5,
        "a level-60 agent exported promotion {}; 3.4 keeps it in agentInfo field 5, not field 14 \
         (issue #4, PR #7)",
        anby["promotion"]
    );

    // The material updates that used to be skipped are captured: 2373 Ether
    // Plating Agents and 20,872,138 Dennies in the fixture.
    assert_eq!(replayed.materials.get(&302003), Some(&2373));
    assert_eq!(replayed.materials.get(&10), Some(&20_872_138));
    let with_materials: serde_json::Value =
        serde_json::from_str(&replayed.export_with_materials).expect("valid JSON");
    assert_eq!(
        with_materials["materials"],
        serde_json::json!({"dennies": 20_872_138u64, "etherPlatingAgent": 2373u64}),
        "only the balances the fixture carries are written"
    );

    // And finally the whole document, which is what catches a change none of the
    // named checks above describe.
    let expected =
        std::fs::read_to_string(repo_path(EXPECTED)).expect("the expectation is committed");
    assert_eq!(
        replayed.export.trim_end(),
        expected.trim_end(),
        "\nthe 3.4 golden session exports differently. If the capture is newer than the \
         expectation, this is the game update to explain — see docs/game-version-bump.md — \
         not a string to update."
    );
}
