Sadly ZZZ dev team announced End of Service of Zenless Zone Zero and rebranded to Honkai Impact 4th, therefore maintenance over this is over. Feel free to fork and update it, even if u have 0 knowledge u can do this with free ai from opencode and freebuff.

# About
A packet capture based scanner for Zenless Zone Zero. Used to quickly gather all your discs, engines and agents data from the game in a single click. Supports game version **3.4**, including the CN region that arrived in 3.4.1.

It can be used to quickly import all your data into [Zenless Optimizer](https://pingwinekz.github.io/zenless-optimizer-0delay/) or other tools that accept the same data format.

Features of the fork are:
- Continuous capture - you don't need to relaunch the game to capture again, changes in game like new disc or upgraded disc are captured so the export data is always fresh.
- Live Export - capture result continuously flowing into the optimizer, so what you see on website matches your in-game data.

<img width="982" height="672" alt="zzzgui_72ozTBJKMD" src="https://github.com/user-attachments/assets/d01620eb-4c59-49fb-b211-604919b1dfb0" />

# Usage

## Windows
- Download `zzzgui.exe` from the [releases page](https://github.com/pingwinekZ/zzz_packet_capture_0delay/releases) — it is the whole Windows download, there is no archive to unpack
- Put it in a folder of your choice and start it **as administrator** (capturing needs the WinDivert driver, which only loads elevated)
- Everything it needs is inside the executable: the WinDivert driver is written next to it on the first capture, and `datamine.json`, `nap.json` and the name cache are compiled in
- Press "Start capture", then start the game and log in — the region is detected automatically
- Turn on "Live export" before capturing to serve the inventory to the optimizer at `ws://127.0.0.1:23313/ws` **OR** press "Copy ZOD JSON" to copy the optimizer import to the clipboard

## Linux
- Download the latest `linux-x86_64` archive from the [releases page](https://github.com/pingwinekZ/zzz_packet_capture_0delay/releases)
- Extract the archive and keep the `lib/` folder next to the binaries: it contains libpcap, so there is nothing to install and no dependency on the distribution's libpcap version
- Live capture needs raw-socket access. Run the binaries as root, or grant the capability once:
  `sudo setcap cap_net_raw,cap_net_admin=eip ./zzzcli` and `sudo setcap cap_net_raw,cap_net_admin=eip ./zzzgui`
- Start `./zzzgui`, or use the console: `./zzzcli capture --seconds 180`
- The rest is the same as on Windows: start the game and log in, then use live export, or run `zzzcli live` for the console equivalent (`zzzcli live --out zod.json` also keeps a ZOD JSON file up to date next to the live feed). A game running under Wine/Proton is captured through the host network stack like any other process.
- Capture listens on every interface by default. If your traffic goes through a VPN or a specific adapter, set `ZZZ_CAPTURE_DEVICE=eth0` (or the matching name from `ip link`) before starting.
- The archive is built on Ubuntu 22.04, so it needs glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+, current Fedora/Arch). On an older distribution, build it from source instead (see Building).

# Updating

`datamine.json`, `nap.json` and the name cache are compiled into the executable,
so there is no data folder and nothing to download: a game update (new field
numbers or new names) always arrives as a new build.

The order to work in when the game updates is [`docs/game-version-bump.md`](docs/game-version-bump.md):
record a capture, run `zzzcli census` to see which field numbers moved, probe the
ones that did, then confirm the result by invariant and with the committed golden
session (`cargo test -p zzz-export --test golden_session`).

The app itself updates in place too. When a newer release is published the
window offers `Update to X`, downloads it and verifies every file against the
SHA-256 in that release's `latest.json`; `Restart to update` then swaps the
executables next to the running one and starts the new build. Nothing is
installed while a capture is running, and an install that is only `zzzgui.exe`
stays that way — a `zzzcli.exe` is only replaced where one is already there.
The console equivalent is:

```bash
./zzzcli self-update          # install the newest release
./zzzcli self-update --check  # only report whether there is one
```

# Disclaimer
If you have experience and want to help your best bet is to help with updating [GracefulDumper](https://github.com/AleXu224/GracefulDumper) to the latest version of the game, since that is the main blocker.
If you are eager to help but have no experience then please don't hesitate to reach out [AleXu224](https://github.com/AleXu224) and ask for how things are done.

# Building

The app is written in Rust. On Windows it builds with the MSVC toolchain; on Linux it needs libpcap headers, plus the usual X11/Wayland/GL development packages for the GUI:

```bash
# Debian/Ubuntu
sudo apt install libpcap-dev libxkbcommon-dev libwayland-dev libx11-dev libgl1-mesa-dev

cd rust
cargo build --release -p zzz-cli -p zzz-gui
```

This produces `zzzgui` (the window) and `zzzcli` (the console tool: `capture` / `replay` / `probe` / `export` / `live` / `self-update`) in `rust/target/release/`. On Windows the WinDivert DLL and driver are compiled in from `rust/.windivert/` (see `rust/README.md`) and written next to the binary on the first capture, so nothing has to be copied by hand; live capture needs an elevated console. Developer docs live in `rust/README.md`.

The field numbers live in `assets/datamine.json` and are compiled into the binary, so a game update is a data change plus a rebuild; `zzzcli probe` is the tool that re-derives them from a capture.

# Credits
Massive thanks to the Reversed Rooms Discord for helping [AleXu224](https://github.com/AleXu224) with the reverse engineering. 
