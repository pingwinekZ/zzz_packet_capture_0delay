//! `zzzcli` — the console front end.
//!
//! Everything the tool does is available from here, so a game update can be
//! investigated without the GUI: capture a session, replay a recorded dump,
//! probe the protobuf structure of that dump field by field, export the decoded
//! data, and serve it to the optimizer live over the same WebSocket the GUI
//! uses. The GUI is a thin shell over the same crates.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use std::collections::BTreeMap;

use clap::{Args, Parser, Subcommand};
use zzz_capture::{Capture, Dump, Packet, GAME_PORT, MAX_PACKET_SIZE};
use zzz_crypto::xorpad::XorPad;
use zzz_export::{ExportSettings, Izod, NanokaNames};
use zzz_gamedata::GameData;
use zzz_scan::{rarity_key, DecodeEvent, DiscStat, Scanner};
use zzz_wire::{Message, Value};

mod census;

/// The biggest packet either backend can hand over (`WINDIVERT_MTU_MAX`).
const BUFFER_SIZE: usize = MAX_PACKET_SIZE;
/// How often the dump is written while capturing, so an interrupt still leaves a
/// usable file.
const CHECKPOINT: Duration = Duration::from_secs(2);

#[derive(Parser)]
#[command(
    name = "zzzcli",
    about = "Zenless Zone Zero packet capture",
    version = zzz_update::VERSION
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Capture live game traffic into a dump file.
    Capture {
        /// UDP port to listen on.
        #[arg(long, default_value_t = GAME_PORT)]
        port: u16,
        /// Where to write the recording.
        #[arg(long, default_value = "captured_packets.json")]
        out: PathBuf,
        /// Stop after this many seconds; 0 runs until interrupted.
        #[arg(long, default_value_t = 180)]
        seconds: u64,
    },
    /// Decode a recorded dump: report its structure, recover the session keys,
    /// summarize the messages in it and extract the inventory.
    Replay {
        /// Dump to read, as written by `capture` or by the C++ build.
        #[arg(long = "in", default_value = "captured_packets.json")]
        input: PathBuf,
        /// Region whose `xorSeeds` entry this capture used. Tried and scored if
        /// omitted, which is almost always what you want.
        #[arg(long)]
        region: Option<String>,
        /// Explicit seed as the hex string `datamine.json` stores (overrides
        /// `--region`, and skips detection).
        #[arg(long)]
        seed: Option<String>,
        /// List every disc instead of summarizing them per set. A login sync
        /// carries the whole inventory, so this is hundreds of lines.
        #[arg(long)]
        discs: bool,
        /// Compare the export this replay produces against a ZOD JSON file and
        /// fail on a difference. This is how a recording becomes a regression
        /// fixture, and how a game update is confirmed: record a session, replay
        /// it against the committed export, and read the diff.
        #[arg(long)]
        expect: Option<PathBuf>,
    },
    /// Dump the decoded protobuf structure of a recorded dump.
    ///
    /// Without `--cmd` this prints a catalogue: every command the capture
    /// carries, how often it appears, and the field numbers under it. With
    /// `--cmd` it prints those messages as field trees, values included.
    ///
    /// This is the tool a game update is re-derived with. A dismantle request is
    /// a command carrying one repeated `uint32` list; the sync that follows
    /// carries the uids that disappeared. Both are visible here, which is how
    /// `cmdDismantleEquipCsReq`, `equipDismantle` and `deletedEquips` are found
    /// again when the numbers move.
    Probe {
        /// Dump to read, as written by `capture` or by the C++ build.
        #[arg(long = "in", default_value = "captured_packets.json")]
        input: PathBuf,
        /// Region whose `xorSeeds` entry this capture used. Tried and scored if
        /// omitted, which is almost always what you want.
        #[arg(long)]
        region: Option<String>,
        /// Explicit seed as the hex string `datamine.json` stores (overrides
        /// `--region`, and skips detection).
        #[arg(long)]
        seed: Option<String>,
        /// Print field trees for these command ids instead of the catalogue.
        /// Repeatable, so a suspected command and the sync can be read side by
        /// side.
        #[arg(long = "cmd")]
        cmds: Vec<u16>,
        /// How many messages per command to print with `--cmd`.
        #[arg(long, default_value_t = 5)]
        limit: usize,
        /// How deep to expand nested messages.
        #[arg(long, default_value_t = 6)]
        depth: u32,
    },
    /// Report what field numbers a capture actually carries, next to what
    /// `datamine.json` claims.
    ///
    /// This is the first command of a game update: it answers, for the whole
    /// capture at once, which fields datamine names that never appeared, which
    /// numbers appeared that it does not name, and which fields changed shape. A
    /// field that moved is both unknown on its new number and missing on its old
    /// one. `--baseline` diffs two captures, which is how two game versions are
    /// compared directly.
    Census {
        /// Dump to read, as written by `capture` or by the C++ build.
        #[arg(long = "in", default_value = "captured_packets.json")]
        input: PathBuf,
        /// Region whose `xorSeeds` entry this capture used. Tried and scored if
        /// omitted.
        #[arg(long)]
        region: Option<String>,
        /// Explicit seed as the hex string `datamine.json` stores.
        #[arg(long)]
        seed: Option<String>,
        /// An earlier capture to compare against: what appeared, what moved, what
        /// went away.
        #[arg(long)]
        baseline: Option<PathBuf>,
    },
    /// Write the decoded inventory as the optimizer's ZOD JSON.
    Export {
        /// Dump to read, as written by `capture` or by the C++ build.
        #[arg(long = "in", default_value = "captured_packets.json")]
        input: PathBuf,
        /// Region whose `xorSeeds` entry this capture used. Tried and scored if
        /// omitted.
        #[arg(long)]
        region: Option<String>,
        /// Explicit seed as the hex string `datamine.json` stores.
        #[arg(long)]
        seed: Option<String>,
        /// Where to write the JSON; `-` writes it to stdout, with the report on
        /// stderr so a redirect gives you a clean file.
        #[arg(long, default_value = "-")]
        out: String,
        #[command(flatten)]
        selection: SelectionArgs,
    },
    /// Serve the decoded inventory to the optimizer over the reference's
    /// WebSocket, so it can be pulled live instead of imported from a file.
    ///
    /// A snapshot is sent whenever the capture changes the inventory, and a
    /// client that connects in between is given the last one. Categories the
    /// capture has nothing for are left out of the payload rather than sent
    /// empty, because the optimizer's import replaces what it has.
    ///
    /// The category and equip-status filters apply as they do for `export`,
    /// with the same flags and defaults.
    Live {
        /// Stream this recorded dump instead of capturing from the game. It is
        /// fed as fast as it reads, so this is how the server is exercised
        /// without the game running — and on a host without live capture, the
        /// only way.
        #[arg(long = "in")]
        input: Option<PathBuf>,
        /// Region whose `xorSeeds` entry the traffic uses. Tried and scored if
        /// omitted, on the packets that arrive before the login.
        #[arg(long)]
        region: Option<String>,
        /// Explicit seed as the hex string `datamine.json` stores (overrides
        /// `--region`, and skips detection).
        #[arg(long)]
        seed: Option<String>,
        /// UDP port the game's traffic uses. Ignored with `--in`.
        #[arg(long, default_value_t = GAME_PORT)]
        port: u16,
        /// Port the optimizer connects to; `23313` is the reference's.
        #[arg(long = "ws-port", default_value_t = zzz_live::DEFAULT_PORT)]
        ws_port: u16,
        /// Also keep this file up to date with the ZOD JSON `export` would write
        /// for what has been captured so far, rewritten atomically on every
        /// change. A file path only: stdout carries the log.
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        selection: SelectionArgs,
        /// Stop after this many seconds; 0 runs until interrupted. A dump that
        /// runs out does not stop the server: it keeps serving what it was fed.
        #[arg(long, default_value_t = 0)]
        seconds: u64,
    },
    /// Replace this build with the newest published release, without unpacking
    /// an archive by hand.
    ///
    /// The GUI offers the same thing as a button; this is the console path for
    /// Linux or a headless machine. The running executable is replaced, so the
    /// new build runs from the next start.
    SelfUpdate {
        /// Only report whether a newer release exists; download nothing.
        #[arg(long)]
        check: bool,
    },
}

// No doc comment: clap would take it as the help text of the subcommands
// that flatten this.
#[derive(Args)]
struct SelectionArgs {
    /// Leave a category out entirely, rather than writing it empty. The site
    /// reads an absent list as "keep what was imported last time".
    #[arg(long)]
    no_agents: bool,
    /// As `--no-agents`, for discs.
    #[arg(long)]
    no_discs: bool,
    /// As `--no-agents`, for w-engines.
    #[arg(long)]
    no_engines: bool,
    /// Omit each disc's `location`, so the site sees every disc as unequipped.
    #[arg(long)]
    no_disc_equip_status: bool,
    /// Omit the w-engine equip link: each engine's `location` and each agent's
    /// `wengineKey`/`wenginePhase`.
    #[arg(long)]
    no_engine_equip_status: bool,
    /// Omit the capture uids, which are written by default: `uid` on every disc,
    /// w-engine and agent, and the player's `playerUid` at the top level. Use
    /// this for a file that must match the reference's bytes.
    #[arg(long)]
    no_uids: bool,
    /// Omit the captured Dennies and Plating Agent balances (`materials`).
    #[arg(long)]
    no_materials: bool,
}

impl From<&SelectionArgs> for ExportSettings {
    fn from(selection: &SelectionArgs) -> Self {
        Self {
            export_agents: !selection.no_agents,
            export_discs: !selection.no_discs,
            export_engines: !selection.no_engines,
            export_disc_equip_status: !selection.no_disc_equip_status,
            export_engine_equip_status: !selection.no_engine_equip_status,
            export_uids: !selection.no_uids,
            export_materials: !selection.no_materials,
        }
    }
}

/// How many packets a region candidate gets to prove itself in.
///
/// The handshake is at the very start of a session, so a few hundred packets is
/// more than enough, and the alternative — decoding a whole capture per region —
/// costs far more for no extra certainty.
const DETECT_PACKETS: usize = 600;

/// How many messages a region candidate must decode to be believed when the
/// handshake is not in the capture. A wrong seed can manage an accidental parse
/// or two; it cannot manage eight.
const MIN_VIABLE_DECODES: u64 = 8;

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Capture { port, out, seconds } => report(capture(port, &out, seconds)),
        Command::Replay {
            input,
            region,
            seed,
            discs,
            expect,
        } => report(replay(
            &input,
            region.as_deref(),
            seed.as_deref(),
            discs,
            expect.as_deref(),
        )),
        Command::Probe {
            input,
            region,
            seed,
            cmds,
            limit,
            depth,
        } => report(probe(
            &input,
            region.as_deref(),
            seed.as_deref(),
            &cmds,
            limit,
            depth,
        )),
        Command::Census {
            input,
            region,
            seed,
            baseline,
        } => report(census::run(
            &input,
            region.as_deref(),
            seed.as_deref(),
            baseline.as_deref(),
        )),
        Command::Export {
            input,
            region,
            seed,
            out,
            selection,
        } => report(export(
            &input,
            region.as_deref(),
            seed.as_deref(),
            &out,
            ExportSettings::from(&selection),
        )),
        Command::Live {
            input,
            region,
            seed,
            port,
            ws_port,
            out,
            selection,
            seconds,
        } => report(live(LiveOptions {
            input: input.as_deref(),
            region: region.as_deref(),
            seed: seed.as_deref(),
            port,
            ws_port,
            out: out.as_deref(),
            settings: ExportSettings::from(&selection),
            seconds,
        })),
        Command::SelfUpdate { check } => report(self_update(check)),
    }
}

/// `zzzcli self-update`: replace this build with the newest release.
///
/// The same crate the GUI uses, so the verification and the Windows rename
/// dance are shared; the difference is that nothing is restarted here. The
/// running `zzzcli` is renamed out of the way and the new one takes its place.
fn self_update(check_only: bool) -> Result<(), String> {
    println!(
        "installed:  {} ({})",
        zzz_update::VERSION,
        if zzz_update::IS_DEV_BUILD {
            "development build"
        } else {
            "release build"
        }
    );

    let downloader = zzz_update::HttpDownloader::new();
    // `None`: this install has both binaries — `zzzcli` is the one running.
    let update = match zzz_update::check(&downloader, None) {
        Ok(update) => match update {
            Some(update) => update,
            None => {
                println!("latest:     no newer release is published");
                return Ok(());
            }
        },
        Err(error) => {
            return Err(format!(
                "could not read {}\n       {error}\n       nothing was changed",
                zzz_update::LATEST_URL
            ))
        }
    };
    println!("latest:     {}", update.version);
    if check_only {
        println!();
        println!("Run `zzzcli self-update` to install it.");
        return Ok(());
    }

    let install_dir = zzz_update::current_exe_dir()
        .ok_or_else(|| "cannot find the directory this executable runs from".to_string())?;
    println!("downloading into {}", install_dir.display());
    let staged = zzz_update::stage(&downloader, &update, &install_dir).map_err(|error| {
        format!("{error}\n       the download was refused; nothing was replaced")
    })?;
    for file in &staged.files {
        println!("  {:<14} verified", file.name);
    }

    let report = zzz_update::apply(&staged);
    for name in &report.replaced {
        println!("  {name:<14} replaced");
    }
    for (name, reason) in &report.deferred {
        println!("  {name:<14} still staged ({reason}); the next start will finish it");
    }
    println!();
    println!(
        "Done. Start `{}` again to run the new build.",
        zzz_update::binary_name(zzz_update::CLI_BASE)
    );
    Ok(())
}

fn report(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Opens the capture backend, first writing the embedded driver beside this
/// executable when it is not there yet.
///
/// WinDivert ships inside both binaries, so a `zzzcli.exe` from the release page
/// supplies its own `WinDivert.dll` and `WinDivert64.sys` the same way the window
/// does. A failed write is only a warning: [`Capture::open`] then reports the real
/// problem along with its hint.
fn open_capture(port: u16) -> Result<Capture, String> {
    match zzz_capture::driver::install_driver() {
        Ok(written) if !written.is_empty() => println!("unpacked {}", written.join(", ")),
        Ok(_) => {}
        Err(error) => eprintln!("warning: could not unpack the capture driver ({error})"),
    }
    Capture::open(port).map_err(describe)
}

fn capture(port: u16, out: &Path, seconds: u64) -> Result<(), String> {
    let capture = open_capture(port)?;

    println!("Listening for UDP port {port}");
    println!("  filter:        {}", Capture::port_filter(port));
    println!("  writing to:    {}", out.display());
    if seconds > 0 {
        println!("  auto-stop:     {seconds}s");
    }
    println!(
        "Start the game and log in. The dump is rewritten every {}s, so an",
        CHECKPOINT.as_secs()
    );
    println!("interrupt still leaves a usable file.");

    let state = Arc::new(Mutex::new(Dump::new()));
    let deadline = (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds));
    let started = Instant::now();

    let writer = {
        let capture = capture.clone();
        let state = Arc::clone(&state);
        let path = out.to_path_buf();
        std::thread::spawn(move || loop {
            std::thread::sleep(CHECKPOINT);
            let snapshot = clone_state(&state);
            if let Err(error) = snapshot.save(&path) {
                eprintln!("warning: could not write {}: {error}", path.display());
            } else {
                println!(
                    "  {} packets, {} KiB, {}s elapsed",
                    snapshot.len(),
                    snapshot.payload_bytes() / 1024,
                    started.elapsed().as_secs()
                );
            }

            if capture.is_stopped() || deadline.is_some_and(|d| Instant::now() >= d) {
                capture.stop();
                break;
            }
        })
    };

    let mut buffer = vec![0u8; BUFFER_SIZE];
    let mut failure = None;
    loop {
        match capture.recv(&mut buffer) {
            Ok(Some(packet)) => {
                let mut guard = lock(&state);
                guard.push(&packet);
            }
            Ok(None) => break,
            Err(error) => {
                failure = Some(describe(error));
                capture.stop();
                break;
            }
        }
    }

    let _ = writer.join();
    let elapsed = started.elapsed();

    // Final, authoritative write: the checkpoint thread may have run before the
    // last packets landed.
    let dump = clone_state(&state);
    if let Err(error) = dump.save(out) {
        return Err(format!("could not write {}: {error}", out.display()));
    }

    println!();
    println!(
        "Captured {} packets ({} KiB) in {:.1}s",
        dump.len(),
        dump.payload_bytes() / 1024,
        elapsed.as_secs_f64()
    );
    println!("  incoming: {}", count_direction(&dump, 0));
    println!("  outgoing: {}", count_direction(&dump, 1));
    if capture.skipped() > 0 {
        println!(
            "  ignored:  {} (not UDP for port {port})",
            capture.skipped()
        );
    }
    if capture.direction_conflicts() > 0 {
        println!(
            "  caution:  {} packets where the port and the capture backend disagreed about direction",
            capture.direction_conflicts()
        );
    }
    println!("Written to {}", out.display());
    if dump.is_empty() {
        println!("Nothing was captured. Check that the game is running and logged in,");
        println!("and that the region's traffic actually uses port {port}.");
    }

    match failure {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

/// A quick "what am I looking at?" pass over a dump.
///
/// Worth keeping around rather than throwing away: when a game update changes the
/// framing, this is what tells you whether what you captured is still KCP at all,
/// or whether the parser is the thing that broke.
fn structure_report(dump: &Dump) {
    use std::collections::BTreeMap;

    let mut sizes: BTreeMap<usize, usize> = BTreeMap::new();
    let mut commands: BTreeMap<u8, usize> = BTreeMap::new();
    let mut convs: BTreeMap<u32, usize> = BTreeMap::new();
    let mut fragments: BTreeMap<u8, usize> = BTreeMap::new();

    for packet in &dump.packets {
        *sizes.entry(packet.data.len() / 128).or_default() += 1;
        // A KCP segment header is 28 bytes: conv, token, cmd, frg, wnd, ts, sn,
        // una, len. If this dump is KCP, `cmd` should be dominated by 81 (PUSH)
        // and 82 (ACK).
        if packet.data.len() >= 28 {
            *commands.entry(packet.data[8]).or_default() += 1;
            *fragments.entry(packet.data[9]).or_default() += 1;
            let conv = u32::from_le_bytes([
                packet.data[0],
                packet.data[1],
                packet.data[2],
                packet.data[3],
            ]);
            *convs.entry(conv).or_default() += 1;
        }
    }

    let top = |map: &BTreeMap<usize, usize>| {
        let mut entries: Vec<(usize, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        entries
    };

    println!("  payload size buckets (128-byte units):");
    for (bucket, count) in top(&sizes).into_iter().take(4) {
        println!("    {}-{} bytes: {count}", bucket * 128, bucket * 128 + 127);
    }

    if commands.is_empty() {
        println!("  no payload long enough to hold a KCP header");
        return;
    }

    println!("  byte at offset 8 (KCP cmd; 81=PUSH, 82=ACK):");
    let mut ordered: Vec<(u8, usize)> = commands.iter().map(|(k, v)| (*k, *v)).collect();
    ordered.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    for (value, count) in ordered.into_iter().take(4) {
        println!("    {value}: {count}");
    }

    println!("  byte at offset 9 (KCP frg):");
    let mut ordered: Vec<(u8, usize)> = fragments.iter().map(|(k, v)| (*k, *v)).collect();
    ordered.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    for (value, count) in ordered.into_iter().take(4) {
        println!("    {value}: {count}");
    }

    println!("  most common conv values:");
    let mut ordered: Vec<(u32, usize)> = convs.iter().map(|(k, v)| (*k, *v)).collect();
    ordered.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    for (value, count) in ordered.into_iter().take(3) {
        println!("    {value:#010X}: {count}");
    }

    // Sequence numbers climb by one within a direction, and they go backwards
    // for two reasons that mean opposite things. An isolated dip that returns
    // straight to the high-water mark is a retransmission or a reordered
    // datagram -- ordinary UDP behaviour, and what KCP exists to absorb. A second
    // connection filed under one direction instead keeps climbing from its own
    // low counter, so every dip is followed by a sustained run of +1 steps.
    //
    // A KCP segment carries the millisecond timestamp of its *first* send, so a
    // retransmit is also identifiable by its ts being far behind the stream. Two
    // independent signals agreeing is what makes this a diagnosis rather than a
    // guess.
    struct Seg {
        at: i64,
        ts: u32,
        sn: u32,
        cmd: u8,
        frg: u8,
        declared: u32,
    }

    for (label, direction) in [("incoming", 0u8), ("outgoing", 1u8)] {
        let mut segments: Vec<Seg> = Vec::new();
        for packet in dump.packets.iter().filter(|p| p.direction == direction) {
            if packet.data.len() < 28 {
                continue;
            }
            let cmd = packet.data[8];
            if !matches!(cmd, 81..=84) {
                continue;
            }
            let word = |offset: usize| {
                u32::from_le_bytes([
                    packet.data[offset],
                    packet.data[offset + 1],
                    packet.data[offset + 2],
                    packet.data[offset + 3],
                ])
            };
            segments.push(Seg {
                at: packet.timestamp,
                ts: word(12),
                sn: word(16),
                cmd,
                frg: packet.data[9],
                declared: word(24),
            });
        }

        if segments.is_empty() {
            continue;
        }

        let start = segments[0].at;
        let (mut step, mut backwards, mut duplicates, mut jumps) = (0usize, 0usize, 0usize, 0usize);
        let (mut resuming, mut isolated, mut stale) = (0usize, 0usize, 0usize);
        let mut dips: Vec<(u32, i64, i64, &Seg)> = Vec::new();
        let mut max_ts = segments[0].ts;
        for (index, pair) in segments.windows(2).enumerate() {
            let diff = pair[1].sn as i64 - pair[0].sn as i64;
            match diff {
                0 => duplicates += 1,
                1 => step += 1,
                d if d < 0 => backwards += 1,
                _ => jumps += 1,
            }
            if diff <= -64 {
                // Does this dip resume its own counter, or return to the top?
                let run = (1..8usize)
                    .take_while(|k| {
                        segments
                            .get(index + 1 + k)
                            .is_some_and(|next| next.sn == pair[1].sn.wrapping_add(*k as u32))
                    })
                    .count();
                if run >= 6 {
                    resuming += 1;
                } else {
                    isolated += 1;
                }
                if max_ts.saturating_sub(pair[1].ts) > 1000 {
                    stale += 1;
                }
                dips.push((pair[1].sn, diff, pair[1].at - start, &pair[1]));
            }
            max_ts = max_ts.max(pair[1].ts);
        }
        dips.sort_by_key(|entry| entry.1);
        println!(
            "  {label}: {} KCP segments; sn steps: {step} forward-by-one, {jumps} gaps/jumps, {backwards} backwards",
            segments.len()
        );
        println!(
            "    retransmits (sn repeated back-to-back): {duplicates}; dips: {isolated} returned to the top, {resuming} resumed a low counter"
        );
        if !dips.is_empty() {
            println!(
                "    {stale} of {} dips arrived over a second after they were first sent",
                dips.len()
            );
            let shown = dips
                .iter()
                .take(3)
                .map(|(sn, diff, at, seg)| {
                    format!(
                        "sn={sn} ({diff}, +{at}s, cmd={} frg={} len={})",
                        seg.cmd, seg.frg, seg.declared
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            println!("    deepest dips: {shown}");
        }
        println!(
            "    first {} (sn, cmd, frg, declared len):",
            segments.len().min(6)
        );
        for segment in segments.iter().take(6) {
            println!(
                "      sn={} cmd={} frg={} len={}",
                segment.sn, segment.cmd, segment.frg, segment.declared
            );
        }

        // Only a sustained climb from a low counter means two streams were filed
        // under one direction; nothing downstream can reassemble that, and it is
        // invisible without this check.
        if resuming >= 3 && resuming * 4 >= resuming + isolated {
            println!(
                "    warning: {resuming} dips resume a low counter and keep climbing, so this"
            );
            println!(
                "             direction holds two interleaved streams. The dump labels are wrong;"
            );
            println!("             re-capture with a build that derives direction from the port.");
        } else if resuming > 0 {
            println!(
                "    note: {resuming} dips resume a low counter, which reads as a second stream,"
            );
            println!("          but they are isolated and the rest of the stream is contiguous.");
        }
    }
}

fn replay(
    input: &Path,
    region: Option<&str>,
    seed: Option<&str>,
    list_discs: bool,
    expect: Option<&Path>,
) -> Result<(), String> {
    let dump = Dump::load(input).map_err(|error| error.to_string())?;
    let mut min_time = i64::MAX;
    let mut max_time = i64::MIN;
    for packet in &dump.packets {
        min_time = min_time.min(packet.timestamp);
        max_time = max_time.max(packet.timestamp);
    }

    println!(
        "{}: {} packets, {} KiB",
        input.display(),
        dump.len(),
        dump.payload_bytes() / 1024
    );
    println!("  incoming: {}", count_direction(&dump, 0));
    println!("  outgoing: {}", count_direction(&dump, 1));
    if dump.is_empty() {
        return Ok(());
    }
    println!(
        "  timespan: {} ({}s)",
        if min_time == max_time {
            "one instant".to_string()
        } else {
            format!("{min_time}..{max_time}")
        },
        max_time.saturating_sub(min_time)
    );
    println!(
        "  largest payload: {} bytes",
        dump.packets.iter().map(|p| p.data.len()).max().unwrap_or(0)
    );
    structure_report(&dump);

    let data = GameData::load().map_err(|error| error.to_string())?;
    let candidates = candidate_seeds(&data, region, seed)?;
    println!(
        "\nDecoding against the embedded data ({} regions)",
        data.datamine.xor_seeds.len()
    );

    let (chosen, detection) = choose_seed(&dump, &data, &candidates, false);
    for line in &detection {
        println!("{line}");
    }
    let Some((label, seed_value)) = chosen else {
        println!("\nNo region seed decrypts this capture.");
        println!("Either the game has updated and `xorSeeds` in datamine.json is stale, or the");
        println!("dump itself is not decodable — see any warning above.");
        return Ok(());
    };

    let scanner = scan(&dump, &data, XorPad::for_region(seed_value), dump.len());
    report_decoding(&data, &label, seed_value, &scanner);
    report_inventory(&data, &scanner, list_discs);
    report_export(&data, &scanner);
    if let Some(path) = expect {
        expect_export(&data, &scanner, path)?;
    }
    Ok(())
}

/// The export a replay produced, against a committed one.
///
/// This is the `replay --expect` half of the regression fixtures: a recording is
/// only useful as a fixture if replaying it is compared with the export it is
/// supposed to produce, and a version bump is only confirmed if a fresh capture
/// produces the same answer as the old one.
fn expect_export(data: &GameData, scanner: &Scanner<'_>, path: &Path) -> Result<(), String> {
    let produced = Izod::from_inventory(
        scanner.inventory(),
        &NanokaNames(&data.nanoka),
        &ExportSettings::default(),
    )
    .map_err(|error| format!("the export this replay produces fails: {error}"))?;
    let actual_text = produced.to_json();
    let expected_text =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let expected: serde_json::Value = serde_json::from_str(&expected_text)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let actual: serde_json::Value = serde_json::from_str(&actual_text)
        .map_err(|error| format!("the produced export is not JSON: {error}"))?;

    if expected == actual {
        println!("\nexport matches {}", path.display());
        return Ok(());
    }
    let mut differences = Vec::new();
    compare_json(&expected, &actual, "", &mut differences);
    println!("\nexport does NOT match {}", path.display());
    for line in differences.iter().take(40) {
        println!("  {line}");
    }
    if differences.len() > 40 {
        println!("  … {} more", differences.len() - 40);
    }
    Err(format!(
        "the export differs from {} ({} difference(s)); if the capture is newer than the \
         expectation, this is the game update to explain, not a test to update",
        path.display(),
        differences.len()
    ))
}

/// Path-level differences between two JSON values, for `--expect`.
fn compare_json(
    expected: &serde_json::Value,
    actual: &serde_json::Value,
    path: &str,
    out: &mut Vec<String>,
) {
    match (expected, actual) {
        (serde_json::Value::Object(left), serde_json::Value::Object(right)) => {
            for (key, value) in left {
                match right.get(key) {
                    Some(other) => compare_json(value, other, &format!("{path}.{key}"), out),
                    None => out.push(format!("{path}.{key}: missing")),
                }
            }
            for key in right.keys() {
                if !left.contains_key(key) {
                    out.push(format!("{path}.{key}: unexpected"));
                }
            }
        }
        (serde_json::Value::Array(left), serde_json::Value::Array(right)) => {
            for (index, value) in left.iter().enumerate() {
                match right.get(index) {
                    Some(other) => compare_json(value, other, &format!("{path}[{index}]"), out),
                    None => out.push(format!("{path}[{index}]: missing")),
                }
            }
            if right.len() > left.len() {
                out.push(format!(
                    "{path}: {} extra entry(ies)",
                    right.len() - left.len()
                ));
            }
        }
        (left, right) if left != right => out.push(format!("{path}: expected {left}, got {right}")),
        _ => {}
    }
}

/// `zzzcli probe`: the protobuf in this dump, as it actually is.
///
/// The catalogue is a map of the capture: one line per command with its
/// obfuscated name and the field numbers it carries. That is enough to spot the
/// shapes `datamine.json` is keyed on — a request with one repeated `uint32`
/// list, a notify whose field is a nested message with an avatar list and a
/// `uint32` list — without decoding anything by hand.
fn probe(
    input: &Path,
    region: Option<&str>,
    seed: Option<&str>,
    only: &[u16],
    limit: usize,
    depth: u32,
) -> Result<(), String> {
    let dump = Dump::load(input).map_err(|error| error.to_string())?;
    if dump.is_empty() {
        return Err(format!("{}: the dump has no packets", input.display()));
    }
    let data = GameData::load().map_err(|error| error.to_string())?;
    let candidates = candidate_seeds(&data, region, seed)?;
    let (chosen, detection) = choose_seed(&dump, &data, &candidates, false);
    for line in &detection {
        println!("#{}", line.trim_end());
    }
    let Some((label, seed_value)) = chosen else {
        return Err(
            "no region seed decrypts this capture: the game may have updated, so the \
             `xorSeeds` in datamine.json could be stale"
                .to_string(),
        );
    };
    println!("# {} packets, {label} ({seed_value:016X})", dump.len());

    let mut scanner = Scanner::new(XorPad::for_region(seed_value), &data.datamine, &data.nap);
    let mut catalogue: BTreeMap<u16, CommandShape> = BTreeMap::new();
    let mut printed: BTreeMap<u16, usize> = BTreeMap::new();
    for packet in &dump.packets {
        for event in scanner.feed(&packet.data, packet.direction(), packet.timestamp) {
            let DecodeEvent::Message {
                command_id,
                message,
                bytes,
            } = event
            else {
                continue;
            };
            catalogue.entry(command_id).or_default().absorb(&message);
            if only.is_empty() || !only.contains(&command_id) {
                continue;
            }
            let seen = printed.entry(command_id).or_default();
            if *seen >= limit {
                continue;
            }
            *seen += 1;
            println!(
                "\ncmd {command_id} {} ({bytes} bytes, t={})",
                command_name(&data, command_id),
                packet.timestamp
            );
            print_fields(&message, 1, depth);
        }
    }

    println!(
        "\n# {} messages decoded, {} commands",
        scanner.stats().decoded,
        catalogue.len()
    );
    if only.is_empty() {
        println!("# {:<5} {:<7} {:<14} fields", "cmd", "count", "name");
        for (command_id, shape) in &catalogue {
            println!(
                "  {command_id:<5} x{:<6} {:<14} {}",
                shape.count,
                command_name(&data, *command_id),
                shape.describe()
            );
        }
    }
    Ok(())
}

fn command_name(data: &GameData, command_id: u16) -> &str {
    data.nap
        .entry_by_cmd(command_id)
        .map_or("?", |entry| entry.name.as_str())
}

/// One command's field numbers, accumulated over every message that carried it.
#[derive(Default)]
struct CommandShape {
    count: usize,
    fields: BTreeMap<u32, FieldShape>,
}

#[derive(Default)]
struct FieldShape {
    varint: usize,
    fixed: usize,
    nested: usize,
    packed: usize,
    raw: usize,
}

impl CommandShape {
    fn absorb(&mut self, message: &Message) {
        self.count += 1;
        for field in &message.fields {
            let shape = self.fields.entry(field.number).or_default();
            match &field.value {
                Value::Varint(_) | Value::Group(_) => shape.varint += 1,
                Value::Fixed32(_) | Value::Fixed64(_) => shape.fixed += 1,
                Value::LengthDelimited(bytes) => {
                    if Message::decode(bytes).is_ok() {
                        shape.nested += 1;
                    } else if packed_varints(bytes).is_some() {
                        shape.packed += 1;
                    } else {
                        shape.raw += 1;
                    }
                }
            }
        }
    }

    /// `#3 message, #8 varint, #15 packed`, one entry per field number.
    fn describe(&self) -> String {
        self.fields
            .iter()
            .map(|(number, shape)| {
                let mut kinds = Vec::new();
                if shape.varint > 0 {
                    kinds.push("varint");
                }
                if shape.fixed > 0 {
                    kinds.push("fixed");
                }
                if shape.nested > 0 {
                    kinds.push("message");
                }
                if shape.packed > 0 {
                    kinds.push("packed");
                }
                if shape.raw > 0 {
                    kinds.push("bytes");
                }
                format!("#{number} {}", kinds.join("/"))
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn print_fields(message: &Message, indent: usize, depth: u32) {
    let pad = "  ".repeat(indent);
    for field in &message.fields {
        match &field.value {
            Value::Varint(value) => println!("{pad}#{} varint={value}", field.number),
            Value::Fixed32(value) => println!("{pad}#{} fixed32={value:#010X}", field.number),
            Value::Fixed64(value) => println!("{pad}#{} fixed64={value:#018X}", field.number),
            Value::Group(fields) => {
                println!("{pad}#{} group", field.number);
                print_fields(
                    &Message {
                        fields: fields.clone(),
                    },
                    indent + 1,
                    depth.saturating_sub(1),
                );
            }
            Value::LengthDelimited(bytes) => {
                if depth == 0 {
                    println!("{pad}#{} len={} (depth limit)", field.number, bytes.len());
                } else if let Ok(nested) = Message::decode(bytes) {
                    println!("{pad}#{} len={} message", field.number, bytes.len());
                    print_fields(&nested, indent + 1, depth - 1);
                } else if let Some(values) = packed_varints(bytes) {
                    println!(
                        "{pad}#{} len={} packed {values:?}",
                        field.number,
                        bytes.len()
                    );
                } else {
                    println!(
                        "{pad}#{} len={} bytes {}",
                        field.number,
                        bytes.len(),
                        hex_preview(bytes)
                    );
                }
            }
        }
    }
}

/// The values of a packed varint list, or `None` when the bytes are not exactly
/// one. `collect_packed_uints` keeps whatever it decoded, which is right for the
/// parser and wrong for a diagnostic: half a field would read as a uid list.
fn packed_varints(bytes: &[u8]) -> Option<Vec<u32>> {
    let mut values = Vec::new();
    let mut position = 0;
    while position < bytes.len() {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = *bytes.get(position)?;
            position += 1;
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
        values.push(value as u32);
    }
    if values.is_empty() {
        None
    } else {
        Some(values)
    }
}

fn hex_preview(bytes: &[u8]) -> String {
    let shown = bytes
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes.len() > 16 {
        format!("{shown} .. ({} bytes)", bytes.len())
    } else {
        shown
    }
}

/// A dry run of `zzzcli export` with its default settings.
///
/// The inventory above already says how much was extracted; what this adds is
/// whether the *export* can be produced from it at all, which fails for a name
/// the nanoka tables do not have — better to find that out here, with the rest
/// of the diagnosis, than at the moment you try to import the file.
fn report_export(data: &GameData, scanner: &Scanner<'_>) {
    println!("\nExport (this is what `zzzcli export` would write with its default filters)");
    match Izod::from_inventory(
        scanner.inventory(),
        &NanokaNames(&data.nanoka),
        &ExportSettings::default(),
    ) {
        Ok(zod) => println!(
            "  {} agents, {} discs, {} w-engines",
            zod.characters.as_ref().map_or(0, Vec::len),
            zod.discs.as_ref().map_or(0, Vec::len),
            zod.wengines.as_ref().map_or(0, Vec::len),
        ),
        Err(error) => println!("  would fail: {error}"),
    }
}

/// `zzzcli export`: decode a dump and write the ZOD JSON directly.
///
/// The report goes to stderr when the JSON goes to stdout, so
/// `zzzcli export --in capture.json > zod.json` leaves a file the optimizer can
/// read with nothing in front of it.
fn export(
    input: &Path,
    region: Option<&str>,
    seed: Option<&str>,
    out: &str,
    settings: ExportSettings,
) -> Result<(), String> {
    let to_stdout = out == "-";
    let say = |line: String| {
        if to_stdout {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    };

    let dump = Dump::load(input).map_err(|error| error.to_string())?;
    let data = GameData::load().map_err(|error| error.to_string())?;
    let candidates = candidate_seeds(&data, region, seed)?;
    let (chosen, detection) = choose_seed(&dump, &data, &candidates, false);
    for line in detection {
        say(line);
    }
    let Some((label, seed_value)) = chosen else {
        return Err(
            "no region seed decrypts this capture: the game may have updated, so the \
             `xorSeeds` in datamine.json could be stale"
                .to_string(),
        );
    };

    let scanner = scan(&dump, &data, XorPad::for_region(seed_value), dump.len());
    let inventory = scanner.inventory();
    // An empty export is never what the user wants: every category would arrive
    // empty, and the site's import would clear what is already there. A capture
    // with no load response in it is a capture that missed the login, not an
    // account with nothing in it.
    if inventory.is_empty() {
        // Two problems produce an empty inventory and the fix differs, so they
        // are told apart by the strongest evidence available. A completed
        // handshake means the pad is right, and the capture simply has no load
        // response in it. Without one, a wrong pad is far more likely than a
        // capture that missed the login — but not certain, and `decoded` is not
        // proof either way: a wrong pad can parse the odd tiny body by chance,
        // which is why the count is shown rather than judged.
        if scanner.handshake_complete() {
            return Err(format!(
                "{label} ({seed_value:016X}) completed the handshake but nothing was extracted: \
                 no GetEquipDataScRsp, GetWeaponDataScRsp or GetAvatarDataScRsp arrived, so the \
                 capture probably started after the login finished"
            ));
        }
        let stats = scanner.stats();
        return Err(format!(
            "{label} ({seed_value:016X}) produced no session key and no inventory \
             ({} messages decoded, {} bodies that did not parse): either this is the wrong \
             region, or the capture has no login in it — `zzzcli replay --in {}` reports which",
            stats.decoded,
            stats.proto_failures,
            input.display(),
        ));
    }

    let zod = Izod::from_inventory(inventory, &NanokaNames(&data.nanoka), &settings)
        .map_err(|error| error.to_string())?;
    let json = zod.to_json();

    match out {
        // `print!`, not `println!`: `--out - > zod.json` and `--out zod.json`
        // then write the same bytes, which is what makes the two interchangeable.
        "-" => print!("{json}"),
        path => {
            std::fs::write(path, &json).map_err(|error| format!("{path}: {error}"))?;
            say(format!("Wrote {path} ({}) bytes", json.len()));
        }
    }
    // "written of captured" per category, or a plain note when the category was
    // switched off: "0 agents" would read as an empty account rather than as
    // `--no-agents`.
    let category = |name: &str, written: Option<usize>, captured: usize| match written {
        Some(count) => format!("{count} of {captured} {name}"),
        None => format!("{name} not exported"),
    };
    say(format!(
        "Exported from {label} ({seed_value:016X}): {}",
        [
            category(
                "discs",
                zod.discs.as_ref().map(Vec::len),
                inventory.discs.len()
            ),
            category(
                "w-engines",
                zod.wengines.as_ref().map(Vec::len),
                inventory.engines.len(),
            ),
            category(
                "agents",
                zod.characters.as_ref().map(Vec::len),
                inventory.agents.len(),
            ),
        ]
        .join(", ")
    ));
    // The uid arrives with the login, so a mid-game capture has none. Saying so
    // beats leaving the key silently absent.
    say(match inventory.player_uid {
        Some(uid) => format!(
            "Player uid: {uid}{}",
            if settings.export_uids {
                ""
            } else {
                " (not written: --no-uids)"
            }
        ),
        None => "Player uid: not in this capture. It arrives with the login, so start the \
                 capture before the game logs in"
            .to_string(),
    });
    Ok(())
}

/// Everything the extraction summary counts, so "did anything change" is one
/// comparison rather than a field list kept in sync by hand.
fn extraction_total(summary: &zzz_scan::ExtractSummary) -> u64 {
    summary.player_syncs
        + summary.sync_upserts
        + summary.sync_removals
        + summary.dismantles
        + summary.dismantle_removals
        + summary.disc_loads
        + summary.weapon_loads
        + summary.avatar_loads
        + summary.bag_loads
        + summary.discs_added
        + summary.discs_updated
        + summary.discs_removed
        + summary.engines_added
        + summary.engines_updated
        + summary.engines_removed
        + summary.agents_added
        + summary.agents_updated
        + summary.agents_removed
}

/// How many packets the live server holds back while it is still trying to place
/// the region.
///
/// The first attempt is the window `replay` scores, but a live capture can start
/// before the login does, so the attempt is repeated on a growing prefix up to
/// this cap. Past it there is nothing to serve and the session stops with an error
/// rather than running dead — which is also what keeps the held-back window's
/// memory bounded.
const LIVE_DETECT_LIMIT: usize = 4000;

/// How often the live server says what it has seen. A run that is waiting for the
/// game to log in should not look hung.
const LIVE_PROGRESS: Duration = Duration::from_secs(5);

/// What `zzzcli live` was asked to do. The fields mirror the flags, which is why
/// this is a struct rather than a long argument list.
struct LiveOptions<'a> {
    input: Option<&'a Path>,
    region: Option<&'a str>,
    seed: Option<&'a str>,
    /// The game's UDP port, used only when capturing.
    port: u16,
    /// The port the optimizer connects to.
    ws_port: u16,
    /// Where to keep the file `export` would write, if anywhere.
    out: Option<&'a Path>,
    settings: ExportSettings,
    seconds: u64,
}

/// `zzzcli live`: serve the inventory to the optimizer as it is captured.
///
/// The port and the payload are the reference's: the server comes from
/// `websocketServer.hpp`, and each snapshot is `makeLiveZodJson` — see
/// [`Izod::for_live`] for the rule that makes a live payload different from a
/// written one. The category and equip-status toggles in `options.settings` are
/// the ones `export` takes, and they apply to the payload the same way.
///
/// With `options.out`, the file `export` would write is kept next to the feed,
/// built from the same settings and rewritten whenever the payload changes.
fn live(options: LiveOptions<'_>) -> Result<(), String> {
    let LiveOptions {
        input,
        region,
        seed,
        port,
        ws_port,
        out,
        settings,
        seconds,
    } = options;

    let data = GameData::load().map_err(|error| error.to_string())?;
    let candidates = candidate_seeds(&data, region, seed)?;

    let server = zzz_live::Server::new();
    server.on_log(|line| println!("  {line}"));
    // A client that connects between two snapshots is given the last one. The
    // reference recomputes the payload in `onSnapshotRequested`; the value is the
    // same, so it is kept rather than built twice.
    let latest: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let snapshot = Arc::clone(&latest);
    server.on_snapshot_requested(move || snapshot.lock().unwrap().clone());
    server
        .start(ws_port)
        .map_err(|error| format!("{error} (is another live session already running?)"))?;

    println!("Serving the inventory on ws://127.0.0.1:{ws_port}/ws");
    println!(
        "  categories:  {}",
        [
            if settings.export_discs { "discs" } else { "-" },
            if settings.export_engines {
                "w-engines"
            } else {
                "-"
            },
            if settings.export_agents {
                "agents"
            } else {
                "-"
            },
        ]
        .join(" ")
    );
    println!(
        "  equip links: {}",
        [
            if settings.export_disc_equip_status {
                "discs"
            } else {
                "-"
            },
            if settings.export_engine_equip_status {
                "w-engines"
            } else {
                "-"
            },
        ]
        .join(" ")
    );
    println!(
        "  uids:        {}",
        if settings.export_uids {
            "included"
        } else {
            "-"
        }
    );
    match input {
        Some(path) => println!(
            "  source:      {} (fed as fast as it reads)",
            path.display()
        ),
        None => println!("  source:      live UDP port {port}"),
    }
    if let Some(path) = out {
        println!(
            "  file:        {} (rewritten on every change)",
            path.display()
        );
    }
    if input.is_none() && region.is_none() && seed.is_none() {
        println!("  region:      detected from the login, like `replay` does");
    }

    let started = Instant::now();
    let mut session = Live::new(&data, &candidates, settings, out, &server, latest);
    let outcome = match input {
        Some(path) => session.stream_dump(path),
        None => stream_device(&mut session, port, seconds),
    };
    // Retried however the feed ended, a capture error included: the file is
    // worth having either way. An interrupt kills the process before this.
    let finished = session.finish_out();
    let outcome = outcome.and(finished);

    // A recorded dump runs out, and that is not a reason to drop the optimizer:
    // the server goes on serving what it was handed until it is interrupted.
    if outcome.is_ok() && input.is_some() {
        println!(
            "  dump fed; serving until interrupted{}",
            match seconds {
                0 => String::new(),
                seconds => format!(" or {seconds}s"),
            }
        );
        while seconds == 0 || started.elapsed() < Duration::from_secs(seconds) {
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    server.stop();
    session.report();
    outcome
}

/// The live pipeline: packets in, snapshots out.
///
/// The region is not known until the login handshake has been seen, so the first
/// packets are held back and scored exactly as `replay` scores a whole dump. Once
/// the region is settled every packet goes straight to the scanner, and anything
/// the extraction applies produces a snapshot.
struct Live<'a> {
    data: &'a GameData,
    candidates: &'a [(String, u64)],
    settings: ExportSettings,
    /// The `--out` file, built from the same settings as the payload.
    out: Option<&'a Path>,
    /// Set when the `--out` file is behind the payload because a write failed.
    /// `latest` cannot tell: it is updated before the write is attempted, so
    /// without this an unchanged payload would never retry it.
    file_pending: bool,
    /// The size of the last `--out` file written, if one was.
    file_bytes: Option<usize>,
    server: &'a zzz_live::Server,
    /// The payload a client that connects between snapshots receives.
    latest: Arc<Mutex<String>>,
    scanner: Option<Scanner<'a>>,
    /// Packets held back while the region is unknown: the window the next
    /// detection attempt is scored on.
    pending: Dump,
    region: Option<String>,
    packets: u64,
    snapshots: u64,
    snapshot_bytes: usize,
    last_progress: Instant,
}

impl<'a> Live<'a> {
    fn new(
        data: &'a GameData,
        candidates: &'a [(String, u64)],
        settings: ExportSettings,
        out: Option<&'a Path>,
        server: &'a zzz_live::Server,
        latest: Arc<Mutex<String>>,
    ) -> Self {
        Self {
            data,
            candidates,
            settings,
            out,
            file_pending: false,
            file_bytes: None,
            server,
            latest,
            scanner: None,
            pending: Dump::new(),
            region: None,
            packets: 0,
            snapshots: 0,
            snapshot_bytes: 0,
            last_progress: Instant::now(),
        }
    }

    /// Feeds one captured packet.
    fn packet(&mut self, packet: &Packet) -> Result<(), String> {
        self.packets += 1;
        self.progress();

        if self.scanner.is_none() {
            self.pending.push(packet);
            // Retried every half-window from the first full one: the handshake is
            // at the start of a session, and a session starts after this does.
            let half_window = (DETECT_PACKETS / 2).max(1);
            if self.pending.len() < DETECT_PACKETS || self.pending.len() % half_window != 0 {
                return Ok(());
            }
            // The login can start long after the capture did: score the newest
            // packets, where a fresh handshake would be.
            let (chosen, detection) = choose_seed(&self.pending, self.data, self.candidates, true);
            let Some((label, value)) = chosen else {
                if self.pending.len() >= LIVE_DETECT_LIMIT {
                    return Err(format!(
                        "no region seed decrypts the first {} packets: either the game has \
                         updated and `xorSeeds` in datamine.json is stale, or this traffic is \
                         not the game's — pass --region or --seed to skip detection",
                        self.pending.len()
                    ));
                }
                return Ok(());
            };
            for line in detection {
                println!("{line}");
            }
            let scanner = scan(
                &self.pending,
                self.data,
                XorPad::for_region(value),
                self.pending.len(),
            );
            self.scanner = Some(scanner);
            self.region = Some(label);
            // The held-back window is only kept until it has been decoded.
            self.pending = Dump::new();
            return self.publish();
        }

        let scanner = self.scanner.as_mut().expect("set just above");
        let before = extractions(scanner);
        scanner.feed(&packet.data, packet.direction, packet.timestamp);
        if extractions(scanner) != before {
            return self.publish();
        }
        Ok(())
    }

    /// Rebuilds the payload from what has been extracted and sends it out.
    fn publish(&mut self) -> Result<(), String> {
        let json = match self.scanner.as_ref() {
            // Nothing extracted yet: every category would be null, which the
            // optimizer ignores. The reference's caller skips an empty payload for
            // the same reason.
            Some(scanner) if !scanner.inventory().is_empty() => {
                let zod = Izod::for_live(
                    scanner.inventory(),
                    &NanokaNames(&self.data.nanoka),
                    &self.settings,
                )
                .map_err(refuse_snapshot)?;
                zod.to_json()
            }
            _ => return Ok(()),
        };

        let changed = {
            let mut latest = self.latest.lock().unwrap();
            let changed = *latest != json;
            if changed {
                *latest = json.clone();
            }
            changed
        };
        // The file follows the payload: with the same settings, an unchanged
        // payload means an unchanged file, unless the last write failed.
        if changed || self.file_pending {
            self.write_out("retrying on the next applied sync")?;
        }
        // An applied sync that changed nothing among the exported categories
        // produces the same bytes; sending them again would only make the
        // optimizer re-import what it already has.
        if !changed {
            return Ok(());
        }
        self.server.broadcast_text(&json);
        self.snapshots += 1;
        self.snapshot_bytes = json.len();

        let inventory = self.scanner.as_ref().map(|scanner| scanner.inventory());
        let (discs, engines, agents) = match inventory {
            Some(inventory) => (
                inventory.discs.len(),
                inventory.engines.len(),
                inventory.agents.len(),
            ),
            None => (0, 0, 0),
        };
        println!(
            "  snapshot {} ({} KiB): {discs} discs, {engines} w-engines, {agents} agents, \
             {} client(s)",
            self.snapshots,
            json.len() / 1024,
            self.server.client_count()
        );
        Ok(())
    }

    /// Writes the `--out` file from what has been extracted, as `export` would.
    ///
    /// A failed write is a warning rather than the end of the session, as a
    /// failed checkpoint is in `capture`: the optimizer is still being served, and
    /// the write is retried on the next change and when the feed ends. `next`
    /// tells the warning what happens after a failure, which depends on the caller.
    fn write_out(&mut self, next: &str) -> Result<(), String> {
        let Some(path) = self.out else {
            return Ok(());
        };
        let Some(inventory) = self
            .scanner
            .as_ref()
            .map(Scanner::inventory)
            .filter(|inventory| !inventory.is_empty())
        else {
            return Ok(());
        };
        let json = Izod::from_inventory(inventory, &NanokaNames(&self.data.nanoka), &self.settings)
            .map_err(refuse_snapshot)?
            .to_json();
        match write_atomically(path, json.as_bytes()) {
            Ok(()) => {
                self.file_pending = false;
                self.file_bytes = Some(json.len());
            }
            Err(error) => {
                self.file_pending = true;
                eprintln!(
                    "  warning: cannot write {}: {error}; {next}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    /// The last chance for a write that failed: the feed has ended, so no change
    /// will come to retry it.
    fn finish_out(&mut self) -> Result<(), String> {
        if !self.file_pending {
            return Ok(());
        }
        self.write_out("the feed has ended, so no retry follows and the file is stale or absent")
    }

    /// Feeds a recorded dump. This is what makes the server exercisable without
    /// the game, and the only source on a host with no capture driver.
    fn stream_dump(&mut self, path: &Path) -> Result<(), String> {
        let dump = Dump::load(path).map_err(|error| error.to_string())?;
        println!("  {} packets in {}", dump.len(), path.display());
        for packet in dump.iter_packets() {
            self.packet(&packet)?;
        }
        Ok(())
    }

    fn progress(&mut self) {
        if self.last_progress.elapsed() < LIVE_PROGRESS {
            return;
        }
        self.last_progress = Instant::now();
        match self.scanner.as_ref().map(Scanner::inventory) {
            Some(inventory) if !inventory.is_empty() => println!(
                "  {} packets, {} snapshots, {} discs, {} w-engines, {} agents",
                self.packets,
                self.snapshots,
                inventory.discs.len(),
                inventory.engines.len(),
                inventory.agents.len()
            ),
            _ => println!("  {} packets, no region yet", self.packets),
        }
    }

    /// What the session did, once the server has stopped.
    fn report(&self) {
        println!();
        match (&self.region, &self.scanner) {
            (Some(region), Some(scanner)) => {
                let inventory = scanner.inventory();
                let stats = scanner.stats();
                println!(
                    "Served {region}: {} discs, {} w-engines, {} agents",
                    inventory.discs.len(),
                    inventory.engines.len(),
                    inventory.agents.len()
                );
                println!("  packets:   {}", self.packets);
                println!(
                    "  snapshots: {} sent, last {} bytes",
                    self.snapshots, self.snapshot_bytes
                );
                println!(
                    "  messages:  {} decoded of {} reassembled",
                    stats.decoded, stats.messages
                );
                if let Some(path) = self.out {
                    match (self.file_pending, self.file_bytes) {
                        (true, _) => {
                            println!("  file:      {} (last write failed)", path.display())
                        }
                        (false, Some(bytes)) => {
                            println!("  file:      {}, {bytes} bytes", path.display())
                        }
                        (false, None) => println!("  file:      {} not written", path.display()),
                    }
                }
            }
            _ => {
                println!(
                    "Served nothing: no region seed was found in {} packets.",
                    self.packets
                );
                println!("  Pass --region or --seed to skip detection.");
            }
        }
    }
}

/// How many extraction events have been applied.
///
/// This is the live equivalent of the reference broadcasting from
/// `pcap.onEventUpdate`: any applied sync counts, whether or not it changed a
/// record, and a payload that turns out identical is deduplicated in [`Live::publish`].
fn extractions(scanner: &Scanner<'_>) -> u64 {
    extraction_total(scanner.extract())
}

fn stream_device(session: &mut Live<'_>, port: u16, seconds: u64) -> Result<(), String> {
    let capture = open_capture(port)?;
    println!("  filter:      {}", Capture::port_filter(port));
    if seconds > 0 {
        println!("  auto-stop:   {seconds}s");
    }

    let deadline = (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds));
    let mut buffer = vec![0u8; BUFFER_SIZE];
    let mut failure = None;
    loop {
        match capture.recv(&mut buffer) {
            Ok(Some(packet)) => {
                // A refusal from the pipeline — no region, or a record the data
                // files cannot name — ends the session: there is nothing useful to
                // serve until it is dealt with, and the capture has to be released
                // so the reason is not buried under packet noise.
                if let Err(error) = session.packet(&packet) {
                    failure = Some(error);
                    capture.stop();
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => {
                failure = Some(describe(error));
                capture.stop();
                break;
            }
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            capture.stop();
            break;
        }
    }

    match failure {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

/// Why a payload or `--out` file could not be built, which ends the session.
fn refuse_snapshot(error: zzz_export::ExportError) -> String {
    format!(
        "cannot build a snapshot: {error} — the session stops rather than sending a \
         payload the optimizer would import"
    )
}

/// Replaces `path` with `bytes` so that a reader sees the old file or the new
/// one, never half of either: the bytes go to `<path>.tmp` beside it, on the
/// same filesystem, and the rename swaps it in.
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // Appended rather than `with_extension`, which would turn `zod.json` into
    // `zod.tmp`.
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// Region name and seed pairs to try, most specific first.
fn candidate_seeds(
    data: &GameData,
    region: Option<&str>,
    seed: Option<&str>,
) -> Result<Vec<(String, u64)>, String> {
    if let Some(text) = seed {
        let value = u64::from_str_radix(text.trim_start_matches("0x"), 16)
            .map_err(|_| format!("--seed {text:?} is not a hex number"))?;
        return Ok(vec![("--seed".to_string(), value)]);
    }
    if let Some(name) = region {
        let value = data.seed_for_region(name).ok_or_else(|| {
            let known: Vec<&str> = data.datamine.xor_seeds.keys().map(String::as_str).collect();
            format!(
                "--region {name:?} is not in datamine.json (known: {})",
                known.join(", ")
            )
        })?;
        return Ok(vec![(name.to_string(), value)]);
    }

    Ok(data
        .datamine
        .xor_seeds
        .iter()
        .filter_map(|(name, text)| {
            u64::from_str_radix(text, 16)
                .ok()
                .map(|value| (name.clone(), value))
        })
        .collect())
}

/// Pick the region seed this capture used by decoding with each in turn.
///
/// The score is how many messages actually parse, which is the only honest test
/// available: `xorSeeds` changes with a game update, and a capture cannot say
/// which region it came from. The right seed decodes hundreds of messages and a
/// wrong one decodes none, so the gap is not close.
/// Returns the chosen seed and the lines describing how it was chosen. The lines
/// are returned rather than printed so that a caller writing JSON to stdout can
/// send them to stderr instead.
/// `tail` picks which packets are scored: `false` is the start of the dump, which
/// is where a recorded capture's login is; `true` is the newest
/// [`DETECT_PACKETS`] packets, which is where a live capture's login appears when
/// it starts while the game is already running.
fn choose_seed(
    dump: &Dump,
    data: &GameData,
    candidates: &[(String, u64)],
    tail: bool,
) -> (Option<(String, u64)>, Vec<String>) {
    let mut report = Vec::new();

    if candidates.len() == 1 {
        let (label, seed) = &candidates[0];
        report.push(format!("  using {label} ({seed:016X})"));
        return (Some((label.clone(), *seed)), report);
    }

    let window = DETECT_PACKETS.min(dump.len());
    let start = if tail { dump.len() - window } else { 0 };
    let mut best: Option<(String, u64, u64)> = None;
    for (label, seed) in candidates {
        let mut scanner = Scanner::new(XorPad::for_region(*seed), &data.datamine, &data.nap);
        for packet in &dump.packets[start..start + window] {
            scanner.feed(&packet.data, packet.direction(), packet.timestamp);
        }
        let score = scanner.stats().decoded;
        let complete = scanner.handshake_complete();
        report.push(format!(
            "  {label:<12} {seed:016X}  {score} messages decoded{}",
            if complete {
                ", session key derived"
            } else {
                ""
            }
        ));

        // One or two parsed messages prove nothing: a wrong pad can produce the
        // odd accidental parse. A real session either completes the handshake or
        // decodes messages in bulk, and a wrong seed does neither.
        if (complete || score >= MIN_VIABLE_DECODES)
            && best.as_ref().map_or(true, |(_, _, seen)| score > *seen)
        {
            best = Some((label.clone(), *seed, score));
        }
    }

    let chosen = best.map(|(label, seed, score)| {
        report.push(format!(
            "  detected region: {label} ({seed:016X}), {score} messages in the {} {window} packets",
            if tail { "last" } else { "first" }
        ));
        (label, seed)
    });
    if chosen.is_none() {
        report.push(format!(
            "  no region produced a session key or {MIN_VIABLE_DECODES}+ decoded messages"
        ));
    }
    (chosen, report)
}

/// Replay a dump through the decoder.
fn scan<'a>(dump: &Dump, data: &'a GameData, pad: XorPad, limit: usize) -> Scanner<'a> {
    let mut scanner = Scanner::new(pad, &data.datamine, &data.nap);
    for packet in dump.packets.iter().take(limit) {
        scanner.feed(&packet.data, packet.direction(), packet.timestamp);
    }
    scanner
}

fn report_decoding(data: &GameData, label: &str, seed: u64, scanner: &Scanner<'_>) {
    let session = scanner.session();
    let stats = scanner.stats();
    let kcp = scanner.kcp_stats();

    println!("\nSession");
    println!("  region:           {label} ({seed:016X})");
    match session.server_rand_key {
        Some(key) => println!("  server_rand_key:  {key:016X}"),
        None => println!("  server_rand_key:  not found (no PlayerGetTokenScRsp in this capture)"),
    }
    match (session.client_rand_key, session.session_key) {
        (Some(client), Some(key)) => {
            println!("  client_rand_key:  {client:016X}");
            println!("  session_key:      {key:016X}");
        }
        _ => println!("  session_key:      not derived"),
    }
    println!(
        "  session pad:      {}",
        if scanner.handshake_complete() {
            "in use"
        } else {
            "still the region pad"
        }
    );

    println!("\nMessages");
    println!("  reassembled:  {}", stats.messages);
    println!("  decoded:      {}", stats.decoded);
    println!("  not protobuf: {}", stats.proto_failures);
    println!("  empty:        {}", stats.empty_bodies);
    println!(
        "  kcp: {} conv resets, {} gaps skipped, {} backlog overflows",
        kcp.conv_resets, kcp.gaps_skipped, kcp.backlog_overflows
    );

    if !scanner.first.is_empty() {
        println!("  first messages:");
        for message in &scanner.first {
            let name = data
                .nap
                .entry_by_cmd(message.command_id)
                .map(|entry| entry.name.as_str())
                .unwrap_or("?");
            println!(
                "    {} ({} bytes, {} fields) {}",
                message.command_id, message.bytes, message.fields, name
            );
        }
    }

    if !scanner.commands.is_empty() {
        let mut ordered: Vec<(&u16, &u64)> = scanner.commands.iter().collect();
        ordered.sort_by_key(|(_, count)| std::cmp::Reverse(**count));
        println!("  most frequent commands:");
        for (command_id, count) in ordered.into_iter().take(10) {
            let name = data
                .nap
                .entry_by_cmd(*command_id)
                .map(|entry| entry.name.as_str())
                .unwrap_or("?");
            println!("    {command_id} x{count} {name}");
        }
    }
}

/// The extracted inventory.
///
/// Discs are summarized per set rather than listed: a login sync carries the
/// whole inventory, so a real capture has hundreds and listing them buries
/// everything else. `--discs` asks for the full list.
fn report_inventory(data: &GameData, scanner: &Scanner<'_>, list_discs: bool) {
    let inventory = scanner.inventory();
    let extract = scanner.extract();

    println!("\nInventory");
    println!(
        "  extracted:  {} syncs ({} upserts, {} removals), {} dismantles ({} removals), {} load responses",
        extract.player_syncs,
        extract.sync_upserts,
        extract.sync_removals,
        extract.dismantles,
        extract.dismantle_removals,
        extract.disc_loads + extract.weapon_loads + extract.avatar_loads,
    );
    for (uid, field) in &extract.fallback_removals {
        println!(
            "  fallback:   disc {uid} was deleted through item field {field}, not `deletedEquips`"
        );
        println!(
            "              ({}), so that field number has probably moved in this game version",
            data.datamine.sync_item_data.deleted_equips
        );
    }

    if inventory.is_empty() {
        println!("  nothing extracted: no sync or load response in this capture carried data");
        return;
    }
    // An agent names the w-engine it wears by uid, which is the only link between
    // the two lists: it is what tells "the account owns 342 engines" apart from
    // "the two extractions agree about which ones are in use".
    let mut worn: BTreeMap<u32, u32> = BTreeMap::new();
    for agent in &inventory.agents {
        if agent.weapon_uid != 0 {
            worn.entry(agent.weapon_uid).or_insert(agent.id);
        }
    }
    let dangling = inventory
        .agents
        .iter()
        .filter(|agent| agent.weapon_uid != 0 && !worn.contains_key(&agent.weapon_uid))
        .count();

    println!("  discs:      {}", inventory.discs.len());
    println!(
        "  engines:    {} ({} worn by an agent)",
        inventory.engines.len(),
        worn.len()
    );
    println!("  agents:     {}", inventory.agents.len());
    if !inventory.materials.is_empty() {
        // The login bag carries every item the account owns, mostly upgrade
        // fodder. Name the five balances the export writes and count the rest.
        let named = |id: u32| -> Option<&'static str> {
            match id {
                zzz_scan::MATERIAL_DENNIES => Some("Dennies"),
                zzz_scan::MATERIAL_MOLDED_PLATING_AGENT => Some("Molded Plating Agent"),
                zzz_scan::MATERIAL_CRYSTALLIZED_PLATING_AGENT => Some("Crystallized Plating Agent"),
                zzz_scan::MATERIAL_ETHER_PLATING_AGENT => Some("Ether Plating Agent"),
                zzz_scan::MATERIAL_HIFI_MASTER_COPY => Some("Hi-Fi Master Copy"),
                _ => None,
            }
        };
        let mut parts: Vec<String> = Vec::new();
        let mut others = 0usize;
        for (id, count) in &inventory.materials {
            match named(*id) {
                Some(name) => parts.push(format!("{name} {count}")),
                None => others += 1,
            }
        }
        if others > 0 {
            parts.push(format!("+{others} other items"));
        }
        println!("  materials:  {}", parts.join(", "));
    }
    let names_available = !data.nanoka.characters.is_empty();
    if !names_available {
        println!("  names:      unavailable (this build carries no name cache), showing ids");
    }
    if dangling > 0 {
        println!(
            "  caution:    {dangling} agents wear a w-engine uid that is not in the engine list"
        );
    }

    let mut agents: Vec<_> = inventory.agents.iter().collect();
    agents.sort_by_key(|agent| agent.id);
    println!("  agents:");
    for agent in agents {
        // The export reads six skills positionally; showing all six here is how
        // you notice an agent that arrived with fewer.
        let skills = (0..6)
            .map(|position| match agent.skill_level(position) {
                Some(level) => level.to_string(),
                None => "-".to_string(),
            })
            .collect::<Vec<_>>()
            .join("/");
        println!(
            "    {:<26} id {:<7} Lv {:<3} P{:<3} M{:<3} wengine {:<7} skills {skills}",
            data.nanoka.character_name(agent.id).unwrap_or("?"),
            agent.id,
            agent.level,
            agent.promotion,
            agent.mindscape,
            if agent.weapon_uid == 0 {
                "-".to_string()
            } else {
                agent.weapon_uid.to_string()
            },
        );
    }

    let mut engines: Vec<_> = inventory.engines.iter().collect();
    engines.sort_by_key(|engine| engine.id);
    println!("  engines:");
    for engine in engines {
        println!(
            "    {:<26} id {:<7} uid {:<7} Lv {:<3} phase {} mod {}{}",
            data.nanoka.weapon_name(engine.id).unwrap_or("?"),
            engine.id,
            engine.uid,
            engine.level,
            engine.phase,
            engine.modification,
            match worn.get(&engine.uid) {
                Some(agent) => format!("  worn by agent {agent}"),
                None => String::new(),
            },
        );
    }

    println!("  discs:");
    // Set id -> rarity -> count, so the table reads like the in-game inventory
    // rather than as 400 lines.
    let mut by_set: BTreeMap<u32, BTreeMap<u32, usize>> = BTreeMap::new();
    let mut unnamed: BTreeMap<u32, usize> = BTreeMap::new();
    for disc in &inventory.discs {
        *by_set
            .entry(disc.set_id())
            .or_default()
            .entry(disc.rarity())
            .or_default() += 1;
        // Only meaningful with names to compare against: without nanoka data
        // every set is "unknown", which would read as a game-update warning.
        if names_available && data.nanoka.equipment_name(disc.set_id()).is_none() {
            *unnamed.entry(disc.set_id()).or_default() += 1;
        }
    }

    let mut sets: Vec<_> = by_set.iter().collect();
    sets.sort_by_key(|(_, rarities)| std::cmp::Reverse(rarities.values().sum::<usize>()));
    for (set, rarities) in sets {
        let total: usize = rarities.values().sum();
        let breakdown = rarities
            .iter()
            .map(|(rarity, count)| format!("{} {count}", rarity_key(*rarity).unwrap_or("?")))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "    {:<26} {total:>4} discs   {breakdown}",
            data.nanoka.equipment_name(*set).unwrap_or("?")
        );
    }
    if !unnamed.is_empty() {
        let ids = unnamed
            .keys()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "    caution: {} of {} discs use a set id nanoka does not know: {ids}",
            unnamed.values().sum::<usize>(),
            inventory.discs.len()
        );
    }

    if list_discs {
        println!("  every disc:");
        let mut discs: Vec<_> = inventory.discs.iter().collect();
        discs.sort_by_key(|disc| (disc.set_id(), disc.slot(), disc.uid));
        for disc in discs {
            let subs = disc
                .sub_stats
                .iter()
                .map(format_substat)
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "    uid {:<7} id {:<7} {:<26} slot{} {} Lv{:<3} {}{}",
                disc.uid,
                disc.id,
                data.nanoka.equipment_name(disc.set_id()).unwrap_or("?"),
                disc.slot(),
                rarity_key(disc.rarity()).unwrap_or("?"),
                disc.level,
                format_stat(&disc.main_stat),
                if subs.is_empty() {
                    String::new()
                } else {
                    format!("  subs: {subs}")
                },
            );
        }
    }
}

/// A stat as the game sends it.
///
/// Only the key is shown, plus `base`/`add` as the raw numbers they are: the
/// reference implementation never reads a main stat's value — the ZOD export
/// writes `mainStatKey` and nothing else — so the meaning of these two numbers is
/// not established, and printing one as "the" value would be a guess.
fn format_stat(stat: &DiscStat) -> String {
    match stat.stat_name() {
        Some(name) => format!("{name} (base {} add {})", stat.base_value, stat.add_value),
        None => format!(
            "stat#{} (base {} add {})",
            stat.key, stat.base_value, stat.add_value
        ),
    }
}

/// A substat and how many times it was upgraded.
fn format_substat(stat: &DiscStat) -> String {
    let name = stat
        .stat_name()
        .map(str::to_string)
        .unwrap_or_else(|| format!("stat#{}", stat.key));
    format!("{name} +{}", stat.add_value)
}

fn count_direction(dump: &Dump, direction: u8) -> usize {
    dump.packets
        .iter()
        .filter(|p| p.direction == direction)
        .count()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn clone_state(state: &Arc<Mutex<Dump>>) -> Dump {
    lock(state).clone()
}

fn describe(error: zzz_capture::CaptureError) -> String {
    match error.hint() {
        Some(hint) => format!("{error}\n       {hint}"),
        None => error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_varints_reads_a_whole_list_and_rejects_a_partial_one() {
        // 1, 300, 70000, all single-byte-continued varints.
        let bytes = [0x01, 0xAC, 0x02, 0xF0, 0xA2, 0x04];
        assert_eq!(packed_varints(&bytes), Some(vec![1, 300, 70_000]));

        // A continuation bit with nothing after it is not a list.
        assert_eq!(packed_varints(&[0xAC]), None);
        assert_eq!(packed_varints(&[]), None);
    }

    #[test]
    fn a_command_shape_names_every_field_number_it_saw() {
        let mut shape = CommandShape::default();
        let message = Message {
            fields: vec![
                zzz_wire::Field::new(15, Value::LengthDelimited(vec![1, 2, 3])),
                zzz_wire::Field::new(7, Value::Varint(9)),
                zzz_wire::Field::new(3, Value::LengthDelimited(vec![0x08, 0x01])),
            ],
        };
        shape.absorb(&message);
        assert_eq!(shape.count, 1);
        assert_eq!(shape.describe(), "#3 message, #7 varint, #15 packed");
    }

    #[test]
    fn write_atomically_replaces_the_file_and_leaves_no_temporary_behind() {
        let dir =
            std::env::temp_dir().join(format!("zzzcli-write-atomically-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        let path = dir.join("zod.json");

        let first = write_atomically(&path, b"first");
        let second = write_atomically(&path, b"second, and longer");
        let content = std::fs::read(&path).ok();
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .expect("list the scratch directory")
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        // Removed before asserting, so a failure leaves nothing behind either.
        std::fs::remove_dir_all(&dir).expect("remove the scratch directory");

        assert!(first.is_ok() && second.is_ok(), "{first:?} {second:?}");
        assert_eq!(content.as_deref(), Some(&b"second, and longer"[..]));
        assert_eq!(names, ["zod.json"]);
    }

    #[test]
    fn hex_preview_stops_at_sixteen_bytes() {
        assert_eq!(hex_preview(&[0x0A, 0xFF]), "0A FF");
        let long: Vec<u8> = (0..20).collect();
        assert_eq!(
            hex_preview(&long),
            "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F .. (20 bytes)"
        );
    }
}
