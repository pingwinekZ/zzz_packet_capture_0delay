# zzz_packet_capture (Rust rewrite)

Rust rewrite of the C++ tool. The C++ tree at the repository root stays buildable
and is the reference implementation we diff against: both the crypto primitives
and the ZOD export are checked against it *byte for byte*, by compiling the
original code rather than by re-deriving what it ought to print.

## Layout

| Crate | Replaces | Notes |
| --- | --- | --- |
| `zzz-crypto` | `src/crypto/*` | RSA, EC2B, XOR pads, .NET `Random`. No I/O, no internal deps. |
| `zzz-wire` | `src/kcp/*`, protobuf `UnknownFieldSet` usage, `crypto::xorProtoFields` | KCP reassembly, generic protobuf wire reader/writer, field-number XOR, protonap. |
| `zzz-gamedata` | `datamine.hpp`, `manifest.hpp`, `nanokaData.hpp`, `serialization/proto.hpp` | Where the parser gets its field numbers and display names, compiled in from `assets/` at build time. No network, no filesystem. |
| `zzz-capture` | `src/pcap/*` (capture half) + PcapPlusPlus | WinDivert on Windows and libpcap on Linux, link-layer + IP/UDP parsing, the recorded-dump format. |
| `zzz-scan` | `src/crypto/session.hpp`, `src/data/*`, `src/pcap/sync.hpp` | Session handshake, per-message decrypt, the disc/w-engine/agent model, and the sync applier. |
| `zzz-export` | `src/serialization/zod/*` | The ZOD JSON an optimizer imports, and the only JSON writer in the tree that does not go through `serde_json` (see below). |
| `zzz-live` | `src/websocket/websocketServer.hpp` | The WebSocket server the optimizer pulls the inventory from. No asio, no OpenSSL: `std::net` plus threads, and a hand-rolled SHA-1. |
| `zzz-session` | `src/ui/home.cpp` (the pipeline part) | The GUI's live decode-and-serve pipeline — region detection, scanning, snapshots, the change log. `zzzcli live` has its own; both build their payload with `Izod::for_live`. |
| `zzz-gui` | `src/ui/*` | The window: capture controls, the sync toggles, live export, and a **console** that logs every item-level change (equips, dismantles, new pulls) with real names. |
| `zzz-update` | — | The app's own updater: reads the release manifest, verifies each download, swaps the executables in place, and fetches the capture driver a single-exe install is missing. |
| `zzz-cli` | `main.cpp`, `tools/*` | `zzzcli capture` / `replay` / `probe` / `export` / `live` / `self-update`. |

Planned but not written yet: the `query_dispatch` region lookup
(`src/dispatch/dispatch.hpp`) that would let the seeds refresh themselves.

Rust compiles without CMake, Ninja, vcpkg, Vulkan SDK or OpenSSL. Windows uses
the MSVC toolchain and needs no system library; Linux needs the libpcap headers
(`libpcap-dev`) for live capture. The test suite runs in seconds. (The GUI adds
`eframe`; nothing else pulls new crates.)

`assets/` is still the repository-root one, and it is the only place the data
lives: `zzz-gamedata` embeds `datamine.json`, `nap.json` and `nanokaData.json`
with `include_str!`, so a build carries its data inside the executable and has no
data directory at runtime. Editing a file there and rebuilding is the whole
update procedure; `assets/manifest.json` records which game version the data is
for.

## Exactness notes

The crypto and wire layers must reproduce the C++ output *bit for bit*; see the
per-module comments. Places where the original relies on the host being
little-endian (`util::to<T>` is a raw unaligned read) use explicit
`from_le_bytes`/`to_le_bytes` here, which is equivalent on x86_64 and also
correct on a big-endian host.

## Live capture

### Windows

The Windows backend loads `WinDivert.dll` dynamically, and both it and
`WinDivert64.sys` are compiled into the executable: `zzz-capture/build.rs` stages
them out of `.windivert/` (not committed — fetch it once) and `zzz-capture::driver`
writes them beside the running binary on the first capture. A release therefore has
no companion files, and a copy you place there yourself is left alone:

```bash
cd rust
mkdir -p .windivert && cd .windivert
curl -sSLo WinDivert-2.2.2-A.zip \
  https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
# Must match the hash pinned in vcpkg-overlay-ports/windivert/portfile.cmake:
sha512sum -c <<< "92eb2ef98ced175d44de1cdb7c52f2ebc534b6a997926baeb83bfe94cba9287b438f796aff11f6163918bcdbc25bcd4e3383715f139f690d207ce219f846a345  WinDivert-2.2.2-A.zip"
unzip -q WinDivert-2.2.2-A.zip
```

Set `WINDIVERT_DIR` to point somewhere else if you keep the release elsewhere.

Capturing needs an **elevated console**: the driver only loads with administrator
rights, and without them `WinDivertOpen` fails with Win32 error 5.

```powershell
cd rust
cargo run -p zzz-cli -- capture --seconds 180
```

### Linux

The Linux backend uses libpcap through the `pcap` crate. Install the headers to
build and the runtime to run:

```bash
sudo apt install libpcap-dev libpcap0.8   # Debian/Ubuntu
# Fedora: sudo dnf install libpcap-devel libpcap
# Arch:   sudo pacman -S libpcap
```

Capturing needs raw-socket access. Either run as root, or build and grant the
capability to the binary (it is lost when the binary is rebuilt):

```bash
cargo build --release -p zzz-cli -p zzz-gui
sudo setcap cap_net_raw,cap_net_admin=eip target/release/zzzcli
sudo setcap cap_net_raw,cap_net_admin=eip target/release/zzzgui
target/release/zzzcli capture --seconds 180
```

The default device is libpcap's `any`, which captures every interface. Set
`ZZZ_CAPTURE_DEVICE=eth0` (or another device name) to pin one. libpcap hands
over link-layer frames, so `zzz-capture/src/link.rs` strips Ethernet (including
VLAN tags), Linux SLL/SLL2, BSD loopback and raw-IP headers before the IP/UDP
parser runs.

The release archive bundles `libpcap.so.0.8` and links it with an
`$ORIGIN/lib` rpath: Debian/Ubuntu and Fedora/Arch ship incompatible SONAMEs
(`libpcap.so.0.8` vs `libpcap.so.1`), so a plain system link would only run on
one distribution family. A local build links the system libpcap instead.

## Decoding a capture

```bash
cargo run -p zzz-cli -- replay --in captured_packets.json
```

`replay` reports the dump's structure, then decodes it. It detects which
`xorSeeds` region the capture used by trying each — the right seed decodes
hundreds of messages and completes the handshake, a wrong one decodes nothing —
then reassembles KCP in both directions, recovers `server_rand_key` and
`client_rand_key`, and summarizes the commands it saw. `--region`/`--seed` skip
detection.

Two facts about direction, because getting them wrong costs a debugging session:

* Direction comes from the UDP port — `dst == 20501` means outgoing — exactly as
  `Pcap::processRawPacket` decides it. On Windows WinDivert's address also
  carries it, in the 32-bit bitfield word that starts at byte 8: `Layer:8`,
  `Event:8`, `Sniffed:1`, `Outbound:1`, so `Outbound` is byte 10 mask `0x02`.
  Byte 11 is `Reserved1` and always reads zero, so reading it there labels every
  packet incoming. Linux libpcap reports no per-packet direction, so the port is
  the only signal there.
* That failure is silent — two KCP streams filed under one label just look like a
  noisy capture, so `replay` classifies the backwards steps it sees. Sequence
  numbers climb by one within a direction, and a dip means one of two things:
  a retransmit or reordered datagram (which returns straight to the high-water
  mark, and which KCP exists to absorb), or a second connection restarting from
  its own low counter and *climbing from there*. Only the second is a warning.
  A KCP segment carries the millisecond timestamp of its first send, so a
  retransmit also shows a `ts` far behind the stream; `replay` reports both
  signals.

A real 99-second login capture (5542 packets) shows this working: of 3884
incoming steps, 3307 are forward-by-one and 90 are dips — of which 82 return to
the top, and 64 carry a stale `ts`. Those late duplicates are dropped by the reassembler's
`diff < 0` check — the same policy as the C++ — which is why the capture decodes
cleanly: 561 messages reassembled, 395 decoded, 0 gaps skipped, 0 backlog
overflows.

## Probing the protobuf

```bash
cargo run -p zzz-cli -- probe --in captured_packets.json
```

`probe` is the tool a game update is re-derived with, and it is why the numbers in
`datamine.json` are data rather than code. Without arguments it prints a
catalogue: every command in the capture, how often it appears, its obfuscated
`nap.json` name, and the field numbers under it, tagged by wire shape
(`varint`, `message`, `packed`, `bytes`).

That catalogue is enough to recognise the shapes the datamine keys on. A
dismantle request is a command carrying one `packed` `uint32` list; a sync
notify is a command whose field is a `message` that itself holds a `message`
list and a `packed` list. `--cmd` prints those messages as field trees with
values and the packet timestamp, so a uid that just disappeared from the
inventory can be found in the sync that followed it:

```bash
cargo run -p zzz-cli -- probe --in captured_packets.json --cmd 515 --cmd 1401 --limit 2
```

`--depth` stops runaway nesting and `--limit` caps how many messages per command
are printed; the catalogue is unaffected by both.

The numbers this has produced so far, which is the history a future update
starts from:

| key | 3.1 | 3.2 | 3.3 |
| --- | --- | --- | --- |
| `cmdPlayerSyncScNotify` | 1587 | 1175 | 515 |
| `syncAvatarData.avatarSync` | 9 | 9 | 7 |
| `syncAvatarData.avatars` | 12 | 13 | 14 |
| `syncAvatarData.dels` | 14 | 4 | 2 |
| `syncItemData.itemSync` | 15 | 15 | 3 |
| `syncItemData.equips` | 15 | 12 | 6 |
| `syncItemData.weapons` | 1 | 3 | 4 |
| `syncItemData.deletedEquips` | 10 | 8 | 13 |
| `cmdDismantleEquipCsReq` | 5185 | 4977 | 2334 |
| `equipDismantle.uid`/`uids` | 2 | 15 | 10 |
| `discInfo.lock` | — | — | 12 |
| `discInfo.trash` | — | — | 5 |

Only `deletedEquips` and the dismantle pair need a capture that actually
dismantles a disc: the request carries the uid, and the sync that follows carries
it again in the field that deletes it. Everything else falls out of the login
alone.

The disc flags were found the same way, by toggling rather than by guessing:
marking a disc for discard sends the sync with `#5 varint=1`, unmarking sends it
without, and locking/unlocking does the same through `#12`. Both are proto3
bools, so a missing field is `false`; `nap.json` confirms they are the disc's
only bools with those numbers (plus `#11`, which is a separate marker). They
were not captured or exported before 3.3 — the export wrote `false` for both.

## The inventory

`replay` also reports what it extracted, which is the difference between "395
messages decoded" and "the account owns 1393 discs, 342 w-engines and 48 agents":

```
Inventory
  extracted:  10 syncs (0 upserts, 0 removals), 0 dismantles (0 removals), 3 load responses
  discs:      1393
  engines:    342 (36 worn by an agent)
  agents:     48
```

Extraction runs where the original runs it — in the message handler, as soon as a
body decodes and its obfuscated values have been XORed back — and it is driven by
the same `datamine.json` field numbers. Both halves are covered: the load
responses (`GetEquipDataScRsp`, `GetWeaponDataScRsp`, `GetAvatarDataScRsp`, which
is where this capture's inventory came from) and the incremental syncs
(`PlayerSyncScNotify`, `DismantleEquipCsReq`).

The `ItemSync` fallback is kept from the original: an unknown field is probed for
uids the inventory recognises, because that is how the `deletedEquips` field
number gets rediscovered when it moves, and a hit is reported rather than silently
applied. Discs are summarized per set rather than listed — a login carries the
whole inventory — and `--discs` prints every one.

Two things the report deliberately does **not** claim:

* **Main-stat values.** `DiscStat` carries `base_value` and `add_value`, but the
  reference implementation only ever reads the stat *key*; the ZOD export writes
  `mainStatKey` and nothing else. On the recorded capture both numbers are
  identical for a Lv0 and a Lv15 disc of the same set and slot, so neither is a
  level-scaled value, and `replay --discs` shows them as the raw numbers they are
  instead of inventing a formula. Sub-stat `add_value` is different: the export
  uses it as the upgrade count, so that one is rendered as `crit_ +2`.
* **Names**, which come from the nanoka cache compiled into the build. Set ids
  are checked against that table, and a set it does not know is reported as a
  possible game update rather than silently blanked.

The report cross-checks the two lists against each other, because an agent names
the w-engine it wears by uid: on the recorded capture all 36 engines in use are at
the level cap while the other 306 are unlevelled, and no agent points at an engine
that never arrived. That is what makes the extraction trustworthy rather than
merely plausible.

## The export

```bash
cargo run -p zzz-cli -- export --in captured_packets.json --out zod.json
```

That writes the ZOD JSON the optimizer imports: 48 agents, 1393 discs and 342
w-engines for the recorded login. `--out -` (the default) writes the JSON to
stdout and the report to stderr, so a redirect gives you a clean file — and the
same bytes as `--out`, which is why `print!` is used rather than `println!`.

Each disc's `lock` and `trash` are the game's own padlock and trash-can marks,
read from the disc record (`discInfo.lock` 12, `discInfo.trash` 5) rather than
written as `false`. They are proto3 bools, so an absent field means false, and a
toggle arrives as an ordinary sync — which is also why the live export refreshes
when one is flipped. The numbers were found by marking a disc for discard and
then locking it in a capture, not by guessing between the disc's bool fields.

The export has six filters, all on by default. `--no-agents`, `--no-discs` and
`--no-engines` leave a category *out of the file*. That is not the same as
writing it empty, and it is not a cosmetic choice: an absent list tells the site
to keep what it imported last time, while an empty one clears it.

`--no-disc-equip-status` omits every disc's `location`, and
`--no-engine-equip-status` omits each w-engine's `location` plus each agent's
`wengineKey`/`wenginePhase`. With the key gone the site sees those items as
unequipped; it does not delete the records.

`--no-uids` is the one switch that removes rather than adds. By default the
export writes each disc's and w-engine's `uid`, each agent's avatar id as `uid`,
and `playerUid` — the number the game shows the player, from the login — as the
last key of the file. `--no-uids` takes all of them out, which is what a file has
to look like to match the reference byte for byte; the optimizer ignores them
either way. The player uid arrives with the login, so a capture that started
mid-game has the record uids but no `playerUid`.

This port has no rarity or level floors. The reference has six, but the encoded
disc band and the nanoka star rating were never the thing users wanted to filter
on, so everything captured is written unless one of the switches above says
otherwise. That is a deliberate divergence from the C++ build.

Two refusals rather than bad output. An inventory that decoded nothing is not
exported at all, because every category would arrive empty and the import would
clear the account. And an id with no name in the nanoka cache fails with the id
named — an export key is derived from the name, so there is no honest value to
substitute; a build with a newer name cache is the fix. The reference throws in
both cases.

### Why the JSON writer is hand-written

The reference serializes with glaze, and glaze escapes less than JSON allows. It
escapes `"`, `\`, `\b`, `\t`, `\n`, `\f` and `\r` and writes **every other
control byte raw**, which is invalid JSON for a name containing one;
`serde_json` escapes all of `0x00..0x1F`. Since the goal is the reference's
exactly bytes, `zzz-export/src/json.rs` reproduces glaze's escape set — quirks
included — and `tools/cpp_glaze_probe.cpp` is how that set was established and
how it can be rechecked after a glaze upgrade. glaze also writes a `uint8_t` as a
number rather than a character, which the export's signed-width fields depend on.

Two behaviours of the reference are reproduced even though they look wrong,
because matching it is the point: `equippedEngine` is always the empty string
(`IAgent::fromInstance` never assigns it), and `promotion`/`core` are written as
`value - 1`, so a captured `0` wraps to `255` rather than failing.

## The data files

`datamine.json`, `nap.json` and `nanokaData.json` are compiled into the binary
(`include_str!` in `zzz-gamedata`): there is nothing to download, no `assets/`
folder beside the executable, and no first-run request for data.

A game update is therefore a data change plus a rebuild: `zzzcli probe` derives
the field numbers from a capture, they go into `assets/datamine.json`, and the
next build carries them. `assets/manifest.json` records the game version the
committed data is for; nothing reads it at runtime.

That is the trade: an installed app cannot pick up new field numbers by itself.
The field numbers and the code that reads them are checked against each other,
and `zzz-update` delivers both together.

## Self-update

`zzz-update` replaces the build, and the data files come with it, so there is no
separate data refresh to run. `zzzcli self-update [--check]` is the console path
and the GUI grows an
`Update to …` / `Restart to update to …` pair in its header, checked in the
background on startup.

The release workflow publishes, on every tagged release, one manifest and the
files it describes:

```json
{
  "app_version": "3.5.0",
  "published_at": "2026-12-05T12:00:00Z",
  "windows": { "zzzgui.exe": "<sha256>", "zzzcli.exe": "<sha256>" },
  "linux":   { "zzzgui": "<sha256>", "zzzcli": "<sha256>" }
}
```

It is read from
`https://github.com/pingwinekZ/zzz_packet_capture_0delay/releases/latest/download/latest.json`
and the files from the same `releases/latest/download/` prefix, so there is no
API call, no token and no rate limit. Two consequences worth knowing when
touching the workflow: **a release must be tagged `vX.Y.Z`** (the tag is the
`app_version` the updater compares against), and the raw executables must stay
in the release assets — the Linux archive alone is not enough.

The Windows release is `zzzgui.exe` on its own, with no archive and no companion
files: the data files are compiled in (`zzz-gamedata`) and the WinDivert driver is
embedded too (`zzz-capture` writes it beside the executable on the first capture).
`check` only offers `zzzcli` for installs that already have it, so an update never
plants a console tool next to a `zzzgui.exe`-only install.

The build figures out its own version in `zzz-update/build.rs` with
`git describe --tags --exact-match`. A working copy between tags is a
*development build*: it reports a describe string and the GUI does not check for
updates by itself, because a working tree is not what a release describes.

Installation is two steps on purpose. `stage` downloads and verifies *every*
file before it writes any of them, so a failed download or a wrong SHA-256 leaves
nothing behind and the next start has no half-staged release to finish. `apply`
is the only step that renames files, and it works while the app runs: on Windows
`fs::rename` replaces an existing file, so the atomic path covers every binary
that is not running, and only the running image needs the two-step dance (rename
it to `<name>.old`, then move the new one in). An install interrupted between
those two calls is what `cleanup` recovers from: if the target is missing but
`<name>.old` is there, the old build is put back *before* anything is deleted.
`cleanup` also finishes anything that was still held open (a `zzzcli` running
while the GUI updated, for instance), and removes `<name>.old` itself: the new
build starts before the old window closes, so Windows still refuses to delete the
image the old process runs from — `cleanup` retries that delete for a few seconds
in the background while the old process exits, instead of leaving the file behind.
The GUI installs, starts the new build and
only then closes its window, so a refusal or a build that will not launch is
reported in a window that is still open.

## Reference vectors

These are the assertions that make the port trustworthy without needing the game:

| Module | Pinned against |
| --- | --- |
| `mt19937` | The published `std::mt19937_64` sequence for seed 5489 |
| `netrand` | The documented `System.Random(0)`: first `Next()` is 1559595546 |
| `rsa` | Encrypt with `e`, decrypt with `d`, compare, using the embedded key |
| `ec2b` | Table spot checks, plus a fixture test that derives each region's seed and compares it with `assets/datamine.json` |
| `proto` | protobuf's accept/reject semantics: empty input parses, field number 0 does not, groups must terminate |
| `kcp` | Reassembly, gap-skipping, the 512-segment backlog cap, per-direction conv resets |
| `zzz-scan` | A synthetic login handshake built from the real `assets/`: token response, the key-carrying message, then a message that only decodes with the session pad. Plus a decoded `PlayerSyncScNotify` reaching the inventory |
| `model`/`snapshot` | Every field number from `datamine.json`, the stat table, the applier's upsert/replace/remove semantics, the moved-`deletedEquips` fallback, and packed uid lists |
| the recorded login | A real capture, when present: handshake keys, 1393 discs, 342 engines, 48 agents, and every w-engine in use at the level cap |
| `datamine`/`nanoka` | The committed `assets/*.json`, which is what every build embeds |
| `json` | glaze's escape set, byte by byte, over all 32 control codes |
| `zod` | The shape and field order the reference writes, the zero-based conversions, the four padded substat slots, the owner maps, the filters, and every refusal |
| `zzz-export` | **The C++ implementation itself** — see the export parity section below |
| all of `zzz-crypto` | **The C++ implementation itself** — see below |

## Parity against the C++ build

The strongest check available is not a hand-written expectation but the original
code. `tools/cpp_parity.cpp` compiles against the headers in `src/crypto/` and
prints reference vectors; `rust/testdata/parity/cpp_vectors.txt` is that output,
committed; and `rust/crates/zzz-crypto/tests/cpp_parity.rs` recomputes all 32
vectors and asserts the Rust port matches.

It covers both pad byte orders for seven seeds (including the four region seeds
and the session key from a real capture), the first eight `.NET Random` samples
for six seeds including `Int32.MinValue`, `client_rand_key`,
`seed_from_unix_seconds`, and `ec2b::derive_seed` over synthetic blobs — which
exercises the inverse AES, the G-tables, the shift rows and the 256-word scramble
loop without needing a recorded dispatch blob.

It needs no vcpkg, protobuf or OpenSSL, because every header it touches is
dependency-free. `vcvars64.bat` can be skipped by setting `INCLUDE`/`LIB` by
hand; see the comment at the top of the file.

```bash
# from the repo root, with cl.exe reachable
cl /nologo /std:c++latest /EHsc /W3 /O2 /I src tools\cpp_parity.cpp
```

Regenerate the fixture after changing anything under `src/crypto/` or `src/util/`.
If a vector changes, that is a real behavioural difference and the Rust port has
to follow it.

## The export, against the C++ export

`tools/cpp_export.cpp` does for the exporter what `cpp_parity.cpp` does for the
crypto: it **compiles the reference's own code** — `IZOD::fromPcap`,
`IAgent::fromInstance`, `IDisc::fromInstance`, `IEngine::fromInstance` — together
with the real `data::*` model, `data::ExportSettings`, `util::strings::toZodKey`
and the real nanoka/datamine loaders, reads an inventory, and writes the JSON.
Two of its outputs are committed as fixtures:

| Fixture | What it is |
| --- | --- |
| `testdata/parity/zod_export.json` | The inventory decoded from `login_capture.json`, with the reference's every floor at zero: all 1393 discs, 342 w-engines and 48 agents, 401 KB |
| `testdata/parity/zod_edge_export.json` | A small synthetic inventory at the *default* settings: the padded substat slots, a w-engine that never arrived, and a dressed and a bagged disc |

`rust/crates/zzz-export/tests/cpp_export_parity.rs` asserts the Rust export
reproduces both byte for byte. The inputs (`zod_inventory.json`,
`zod_edge_inventory.json`) are committed too, so the comparison runs on a machine
that has never recorded a session — only the nanoka cache is needed, for names.

The `cl` line is in the harness's header. Two of the three libraries the real
tree links are absent here (no vcpkg, so no protobuf and no pcap++, and no
OpenSSL), and the harness stands in for the parts of them the export touches:
`tools/.shim/pcap/pcap.hpp` supplies the three inventory vectors `IZOD::fromPcap`
reads, and `tools/.shim/google/protobuf/unknown_field_set.h` is a working
wire-format `UnknownFieldSet`. Neither is in the path the export takes — nothing
between the input inventory and the output bytes is reimplemented, and that is
what makes the comparison worth having.

Regenerating the fixtures:

```bash
# 1. write the two intermediates from the recorded capture
cargo test -p zzz-export --test cpp_export_parity -- --ignored write_parity_inputs
# 2. run the reference export over each of them, from the repo root
tools\cpp_export.exe rust\testdata\parity\zod_inventory.json rust\testdata\parity\zod_export.json unfiltered
tools\cpp_export.exe rust\testdata\parity\zod_edge_inventory.json rust\testdata\parity\zod_edge_export.json default
# 3. check the port still agrees
cargo test -p zzz-export --test cpp_export_parity
```

The whole capture-to-JSON path is worth one more check, because it is the one the
user takes: `zzzcli export --in login_capture.json --out zod.json` produces a file
with the same MD5 as the harness reading `zod_inventory.json` in `default` mode.

## The live server

`zzzcli live` serves the inventory to the optimizer over the same WebSocket the
C++ app does, so the site's "Live import" switch works against this build:

```bash
cargo run -p zzz-cli -- live                  # capture and serve on 23313
cargo run -p zzz-cli -- live --in login_capture.json   # serve a recorded dump
cargo run -p zzz-cli -- live --no-engines     # leave w-engines alone
cargo run -p zzz-cli -- live --no-disc-equip-status  # discs arrive unequipped
cargo run -p zzz-cli -- live --out zod.json   # also keep a file up to date
```

It listens on `127.0.0.1:23313` and accepts any path, so the optimizer's
`ws://127.0.0.1:23313/ws` works as it is. A *snapshot* is a ZOD JSON payload sent
whenever the capture changes the inventory, and a client that connects in between
is given the last one.

The optimizer imports with replace semantics, so what the payload says is what
the account becomes, and that shapes how a live payload is built:

* **The filters apply.** The payload is filtered exactly like a file
  export, in `zzzcli live` and in the GUI. `--no-agents` / `--no-discs` /
  `--no-engines` make the whole category absent, which leaves the site's records
  alone. The two equip-status switches instead omit `location` (and, for
  w-engines, the agents' `wengineKey`/`wenginePhase`), so the optimizer sees the
  items as unequipped on the next snapshot that still has records in that
  category.
* **An empty category is absent, never `[]`.** An empty list means "everything was
  deleted"; an absent one means "nothing to say", which the site leaves alone.
  This is the state at the start of a session, before the load responses land.
* **A snapshot that cannot be built stops the session.** An unknown name or stat
  is a refusal here as it is for a file export, rather than something to serve
  half of.

`--out <path>` keeps a ZOD JSON file next to the feed:
the bytes `zzzcli export` would write for what has been captured so far,
filters and `--no-*` flags included,
so a category that is switched on but empty is written as `[]` there.
It is replaced atomically whenever the payload changes
(written to `<path>.tmp` and renamed over `<path>`),
and nothing is written before the first inventory arrives.
A failed write is a warning on stderr, not a stop:
it is retried on the next change,
and once more when the feed ends or `--seconds` runs out,
but not on an interrupt, which ends the process on the spot.
A failed rename may leave `<path>.tmp` behind,
and two sessions must not share one `--out` path.

`rust/crates/zzz-cli/tests/live_cli.rs` runs the built binary against the recorded
login and pulls the payload over a socket, asserting the account arrives whole
(1393 discs, 342 w-engines, 48 agents) and that `--no-engines` produces a payload
with no `wengines` key at all.
It also serves the dump with `--no-disc-equip-status --no-engine-equip-status`
and asserts that the payload has as many records per category
as `zzzcli export` writes with the same flags,
and that no `location` or `wengineKey`/`wenginePhase` key survives.
Finally it runs `zzzcli live --seconds 1 --out` to completion
with no flags, with `--no-engines` and with those two equip-status flags,
and asserts that each file is byte for byte what `zzzcli export` writes
with the same flags.

### Why the reader polls

The reference gets this from asio, which cancels a pending read when the socket is
closed. A blocking `recv` cannot be interrupted that way: on Windows,
`shutdown(Both)`, `shutdown(Read)` and closing a *duplicate* handle all leave a
blocked `recv` blocked — only an incoming close from the peer completes it. That
was measured, not assumed (`tools/` keeps no harness for it; the three cases were
run and are recorded here because the first two are the ones everyone expects to
work).

So a client's socket carries a read timeout, the reader checks whether it has been
asked to stop whenever a read times out, and writes get a timeout of their own so
that a client which stops reading cannot park the sender. That is what bounds
`stop()`. The one behaviour it changes: a peer that stalls *mid-frame* for longer
than the read timeout is dropped, where the reference would wait forever.

## The GUI

```bash
cargo run -p zzz-gui --release
```

Same layout as the reference — start/stop, the live-export toggle, the sync
filters (discs, agents, w-engines, disc equip status, w-engine equip status,
uids) — plus a right-hand **console** panel that the
reference never had: every disc added, w-engine equipped or unequipped (by
agent name), and removal is logged with real names as the capture sees it. The
change log is a ring buffer, so an all-night session cannot grow it without
bound.

`zzz-gui` runs the `zzz-session` pipeline; `zzzcli live` has its own in
`zzz-cli`. Both build their payload with `Izod::for_live`, so they apply the same
payload rules. The GUI passes the same filters to both its live export and
its "Copy ZOD JSON". On Linux it uses X11 or Wayland and
needs the usual GL/desktop runtime; the release workflow installs the build
dependencies (`libxkbcommon-dev`, `libwayland-dev`, `libx11-dev`,
`libgl1-mesa-dev`).

## Commands

```bash
cargo test
cargo clippy --all-targets
cargo fmt --check
```

`zzzcli` itself:

```bash
cargo run -p zzz-cli -- capture --seconds 180
cargo run -p zzz-cli -- replay  --in login_capture.json
cargo run -p zzz-cli -- probe   --in login_capture.json
cargo run -p zzz-cli -- export  --in login_capture.json --out zod.json
cargo run -p zzz-cli -- live    --in login_capture.json
cargo run -p zzz-cli -- self-update --check
```

On Windows the toolchain lives in `%USERPROFILE%\.cargo\bin`, but note that `$USERPROFILE`
is a Windows path with a colon in it, so it cannot be appended to `PATH` directly from
Git Bash:

```bash
export PATH="$(cygpath -u "$USERPROFILE")/.cargo/bin:$PATH"
```
