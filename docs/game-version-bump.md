# Bumping to a new game version

A game update can move command ids, field numbers, the per-region XOR seeds and
the field obfuscation, and every one of those failures is **silent**: the tool
keeps producing an export, just with the wrong numbers in it. This is the order to
work in so a bump ends with the export *confirmed*, not merely generated.

Run everything from `rust/` unless a path says otherwise.

## TL;DR

```bash
# 1. Record a session that covers every category (see "Record a capture").
zzzcli capture --out 3.5.json --seconds 300

# 2. What the capture carries, against what datamine.json claims.
zzzcli census --in 3.5.json --baseline 3.4.json

# 3. For each unknown/missing field: read the values and identify it.
zzzcli probe --in 3.5.json --cmd 3283 --depth 6

# 4. Edit assets/datamine.json, then repeat 2 until it reports 0 unknown / 0 missing.
zzzcli census --in 3.5.json --baseline 3.4.json

# 5. Does the new capture export what it should?
zzzcli replay --in 3.5.json --discs
zzzcli replay --in 3.5.json --expect testdata/golden/3.4-session.zod.json

# 6. Nothing else changed for the worse.
cargo test --workspace
```

## What a bump can change, and how you notice

| What moves | Where it lives | Symptom if missed |
| --- | --- | --- |
| Command ids | `assets/datamine.json` (`cmd*`) | A category is empty, or never updates |
| Field numbers | `assets/datamine.json` | Wrong values: `promotion = core - 1`, a disc's level read from another field, removals that delete the wrong item |
| Region XOR seeds | `assets/datamine.json` (`xorSeeds`) | Nothing decodes at all: `no region seed decrypts this capture` |
| Field obfuscation | `assets/nap.json` | Values are garbage although the shape parses |
| Names and ids | `assets/nanokaData.json` | A new agent/engine/set exports unnamed, or the export refuses |
| Game version | `assets/manifest.json` (recorded), `README.md` | Users cannot tell which version a build is for |

Only `datamine.json` should need editing for a wiring change. If a field moved,
that is a data edit, not a code edit — the parser reads every number from it.

## 1. Record a capture that covers everything

```bash
zzzcli capture --out 3.5.json --seconds 300
```

Log in and **play enough for every shape to appear**, or the census has nothing to
say about that category:

- the login (which sends the whole inventory: discs, engines, agents);
- one enhancement or a disc level-up — this is what carried the 3.4 material
  update in an unknown field (issue #5);
- one dismantle — the only authoritative removal path;
- equipping/unequipping, so the dressed-equip and weapon-uid links appear.

Keep the previous version's dump (`3.4.json`) — the census compares against it.

## 2. Census first, before changing anything

```bash
zzzcli census --in 3.5.json --baseline 3.4.json
```

Read the four things it reports:

- **unknown field numbers** — a field datamine does not name. A moved field is
  always unknown on its *new* number.
- **never seen** — a field datamine names that the capture never carried. A field
  that moved is both: unknown where it went, never seen where it used to be.
  (Proto3 omits zeros and empty lists, so a single never-seen entry is not proof;
  the pair is.)
- **⚠ parses as a message, not packed uids** — the shape that deleted discs in
  issue #5. Investigate every one of these.
- **value ranges** — two field numbers with the same range are a move waiting to
  be found. This is exactly how the promotion was found in the wrong field: named
  field 14 and unknown field 5 both carried 1..6.

`--baseline` diffs the two captures directly: new/gone commands, new/gone field
numbers, shape changes.

## 3. Identify a field with `probe`

```bash
zzzcli probe --in 3.5.json --cmd 3283 --depth 6 --limit 20
```

Identify a field by its **values**, not by its position:

- uids are large and unique per item; a disc's `uid` is the one that appears in a
  dismantle request;
- `id` encodes the disc's set, rarity and slot (see `DiscInfo::rarity/slot/set_id`);
- agent `level` is 1..=60, `promotion` 1..=6, `mindscape` 0..=6;
- w-engine `phase` 0..=5, `modification` 1..=5;
- a repeated `uint32` list is a removal list; a nested `{9: count, 10: id}`
  message is an item update, **not** a uid list.

## 4. Edit datamine, then census again

Change numbers in `assets/datamine.json` only. Then repeat step 2 until it says
`0 unknown field numbers, 0 datamine fields never seen` for the categories that
should be present.

Cross-check the diff rather than trusting the report: `git diff assets/datamine.json`
should be small and every changed line should be a number you can point at in a
probe output.

## 5. Confirm each mapping by invariant, not by "it parsed"

Parsing proves nothing — the 3.4 promotion bug parsed perfectly. Check each one
against a rule the game itself enforces:

| Mapping | Invariant to check |
| --- | --- |
| `agentInfo.promotion` | A level-60 agent is promotion 5 (export value). If `promotion == core - 1` for every agent, the field is the core level, not the promotion. |
| `agentInfo.level` / `mindscape` | 1..=60 and 0..=6; no agent above 60. |
| `discInfo.id` | The set, rarity (3..=5) and slot (1..=6) derived from the id match the disc seen in game. |
| `discInfo.mainStat` / `subStats` | Stat names resolve (`hp`, `crit_`, …) and percentages line up with the in-game numbers. |
| `weaponInfo` | The engine's level/phase match the game panel; `id` is a real w-engine. |
| `syncItemData.deletedEquips` | Dismantling one disc removes exactly that one uid. |
| `agentInfo.dressed_equips` | The disc an agent wears has `location` = that agent in the export. |
| `cmd*` ids | Every category has a non-zero count in the census, including the dismantle request. |

The cheapest confirmation of all of it: pick one level-60 agent, import the export
into the optimizer, and check HP/ATK/DEF against the in-game panel. Wrong
promotion, core or stat mapping shows up immediately.

## 6. Replay against the committed expectation

```bash
zzzcli replay --in 3.5.json --discs
zzzcli replay --in 3.5.json --expect testdata/golden/3.4-session.zod.json
```

`--expect` prints a field-level diff and exits non-zero. A difference is the
question, not the answer: either the game changed something you have not
explained yet, or the expectation needs updating *after* you explained it. Both
outcomes need words in the commit message.

Also watch the replay report itself:

- `fallback:` lines are guessed removals. On a correct datamine there should be
  none; every one is a field that probably moved (issue #5).
- `not protobuf` counts should be the login carrier only.
- disc/engine/agent counts must match the game.

## 7. Refresh the golden fixture

The committed fixture is versioned: `testdata/golden/<version>-session.json` plus
the expected export beside it. Once the new version is understood:

```bash
cargo run -p zzz-cli --example make_golden_dump -- testdata/golden/3.5-session.json
zzzcli export --in testdata/golden/3.5-session.json \
    --seed <the seed printed in the fixture> --out testdata/golden/3.5-session.zod.json
cargo test -p zzz-export --test golden_session
```

Update the field numbers in `make_golden_dump.rs` to the new version's, and the
paths in `golden_session.rs`. Keep the **old** fixture's expectations in the git
history, not in the tree — the test reads one version.

## 8. Version bookkeeping

- `assets/manifest.json` — the recorded game version. Nothing in the build reads
  it yet, so it is only as useful as it is accurate; it is the obvious place to
  put the version a capture was validated against.
- `README.md` — the "Supports game version" line.
- `assets/nanokaData.json` — its `version` field, plus the new names.
- The app version is separate and lives in `zzz-update`.

## 9. Before tagging

```bash
cargo fmt --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

The release workflow runs the same three on Windows and Linux. If the golden test
fails, the bump is not finished — see the note it prints.

## What this cannot prove

- **Unusual states.** A capture only shows what happened during it; a state the
  session did not reach (a remodelled disc, a locked set, an unclaimed agent) is
  not covered by the census.
- **The delete path**, unless you dismantled something during the capture.
- **Other regions.** The seeds are per region; a capture proves the region it was
  recorded in. Check `xorSeeds` for every region (Europe, America, Asia,
  `TW,HK,MO` and `CN` at 3.4) if a user reports nothing decoding.
- **A wrong-but-parseable field** that has no invariant. That is what the golden
  expectation and the in-game cross-check in step 5 are for.

## Symptom → likely cause

| Symptom | Look at |
| --- | --- |
| `no region seed decrypts this capture` | `xorSeeds` |
| A category is empty in the export | its `cmd*` id, then its container field |
| Values look shuffled inside a category | a field number pair swapped |
| `fallback:` removals in replay | an unknown field read as uids — `census` flags it |
| A disc vanishes after an enhancement | issue #5 again: a nested item update read as packed uids |
| `promotion == core - 1` | the promotion field is the core level (issue #4) |
| The export refuses with an unnamed record | `nanokaData.json` is behind the game |
| Live export serves nothing | unrelated to the game version: see issue #6 |

## Why the census and the golden test exist

Both 3.4 bugs (#4 and #5) shipped because the mapping was checked by reading
values, not by a test. The census makes the check mechanical before the build is
tagged; the golden session makes a regression fail `cargo test` instead of
producing a plausible, wrong export.
