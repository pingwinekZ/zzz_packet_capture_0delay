// A GUI app opens no console window on Windows: without this the linker keeps
// the console subsystem, so launching zzzgui.exe from Explorer parks an empty
// cmd window next to ours. Standard streams then go nowhere, which is fine —
// nothing here prints to them, and everything the user needs is in the
// window's own console panel.
#![windows_subsystem = "windows"]

//! The capture app's window — the port of `src/ui`, rethought around what the
//! tool actually does now.
//!
//! The reference GUI has three tabs (agents, engines, discs), a region picker,
//! the capture controls and the live-export switch. This keeps the inventory and
//! the controls (the region is always detected from the login, so there is no
//! picker) and
//! adds what the rewrite makes possible: a **console** that logs every
//! item-level change as it is captured — who equipped which w-engine, which disc
//! was dismantled, what a pull added — because the extraction now produces those
//! events and the reference GUI never showed them.
//!
//! Threading follows the reference's observer model: the capture thread feeds
//! `zzz_session::Session`, and results reach the UI through channels that
//! [`App::logic`] drains. The UI thread never touches the decoder; the capture
//! thread never touches the UI.
//!
//! Layout note: eframe 0.36 gives `App::ui` a plain `egui::Ui`, so the panels
//! are added *inside* it — `egui::Panel` first, `CentralPanel` last, which is
//! the order the egui docs require.

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui;
use zzz_capture::{Capture, GAME_PORT};
use zzz_export::{ExportSettings, Izod, NanokaNames};
use zzz_gamedata::GameData; // compiled-in data: no download, no reuse path
use zzz_live::Server;
use zzz_scan::Inventory;
use zzz_session::{Callbacks, ChangeLog, LogEntry, Session, Status};
use zzz_update::{Staged, Update}; // the app's own updater: new builds, not new data

/// The reference's live-export port.
const LIVE_PORT: u16 = zzz_live::DEFAULT_PORT;

/// How many console lines the window keeps. Old ones fall off the front.
const CONSOLE_LINES: usize = 400;

fn main() -> eframe::Result {
    // Finish last time's update before anything reads the executables: remove
    // the renamed previous images and apply whatever was left staged.
    if let Some(dir) = zzz_update::current_exe_dir() {
        zzz_update::cleanup(&dir);
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 640.0])
            .with_title("ZZZ Packet Capture"),
        ..Default::default()
    };
    eframe::run_native(
        "zzz-gui",
        options,
        Box::new(|creation| {
            apply_theme(&creation.egui_ctx);
            #[cfg(target_os = "windows")]
            apply_windows_titlebar(&creation);
            Ok(Box::new(App::new()))
        }),
    )
}

#[cfg(target_os = "windows")]
#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: *mut core::ffi::c_void,
        attribute: u32,
        value: *const core::ffi::c_void,
        size: u32,
    ) -> i32;
}

/// Colours the Windows title bar with the same Mocha values as the panels.
///
/// The dark-mode attribute works on Windows 10. The caption, text and border
/// colour attributes need Windows 11; on Windows 10 they fail harmlessly and
/// the title bar keeps the standard dark colour.
#[cfg(target_os = "windows")]
fn apply_windows_titlebar(creation: &eframe::CreationContext<'_>) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let Ok(handle) = creation.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
    let set = |attribute: u32, value: u32| {
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                attribute,
                (&value as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }
    };
    // COLORREF is 0x00BBGGRR.
    let colorref = |r: u32, g: u32, b: u32| r | (g << 8) | (b << 16);
    set(20, 1); // DWMWA_USE_IMMERSIVE_DARK_MODE
    set(35, colorref(0x1E, 0x1E, 0x2E)); // DWMWA_CAPTION_COLOR: base
    set(36, colorref(0xCD, 0xD6, 0xF4)); // DWMWA_TEXT_COLOR: text
    set(34, colorref(0x31, 0x32, 0x44)); // DWMWA_BORDER_COLOR: surface0
}

/// The Catppuccin Mocha palette, shared by the theme and the widgets that
/// need an accent colour.
mod palette {
    use eframe::egui::Color32;

    pub const BASE: Color32 = Color32::from_rgb(0x1E, 0x1E, 0x2E);
    pub const MANTLE: Color32 = Color32::from_rgb(0x18, 0x18, 0x25);
    pub const CRUST: Color32 = Color32::from_rgb(0x11, 0x11, 0x1B);
    pub const SURFACE0: Color32 = Color32::from_rgb(0x31, 0x32, 0x44);
    pub const SURFACE1: Color32 = Color32::from_rgb(0x45, 0x47, 0x5A);
    pub const SURFACE2: Color32 = Color32::from_rgb(0x58, 0x5B, 0x70);
    pub const OVERLAY0: Color32 = Color32::from_rgb(0x6C, 0x70, 0x86);
    pub const SUBTEXT0: Color32 = Color32::from_rgb(0xA6, 0xAD, 0xC8);
    pub const SUBTEXT1: Color32 = Color32::from_rgb(0xBA, 0xC2, 0xDE);
    pub const TEXT: Color32 = Color32::from_rgb(0xCD, 0xD6, 0xF4);
    pub const ROSEWATER: Color32 = Color32::from_rgb(0xF5, 0xE0, 0xDC);
    pub const BLUE: Color32 = Color32::from_rgb(0x89, 0xB4, 0xFA);
    pub const SAPPHIRE: Color32 = Color32::from_rgb(0x74, 0xC7, 0xEC);
    pub const LAVENDER: Color32 = Color32::from_rgb(0xB4, 0xBE, 0xFE);
    pub const MAUVE: Color32 = Color32::from_rgb(0xCB, 0xA6, 0xF7);
    pub const GREEN: Color32 = Color32::from_rgb(0xA6, 0xE3, 0xA1);
    pub const YELLOW: Color32 = Color32::from_rgb(0xF9, 0xE2, 0xAF);
    pub const RED: Color32 = Color32::from_rgb(0xF3, 0x8B, 0xA8);
}

use palette::*;

/// Applies the Catppuccin Mocha palette as a dark theme.
///
/// Colours are the published Mocha hex values; egui's default dark palette is
/// replaced so every panel, button, selection and accent uses the same scheme.
fn apply_theme(ctx: &egui::Context) {
    use egui::Stroke;

    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(TEXT);
    visuals.panel_fill = BASE;
    visuals.window_fill = MANTLE;
    visuals.extreme_bg_color = CRUST;
    visuals.faint_bg_color = SURFACE0;
    visuals.code_bg_color = CRUST;
    visuals.window_stroke = Stroke::new(1.0, SURFACE0);
    visuals.hyperlink_color = SAPPHIRE;
    visuals.warn_fg_color = YELLOW;
    visuals.error_fg_color = RED;
    visuals.text_cursor.stroke = Stroke::new(2.0, ROSEWATER);
    visuals.selection.bg_fill = eframe::egui::Color32::from_rgba_unmultiplied(0x89, 0xB4, 0xFA, 80);
    visuals.selection.stroke = Stroke::new(1.0, BLUE);

    let radius = egui::CornerRadius::same(6);
    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = BASE;
    widgets.noninteractive.weak_bg_fill = BASE;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, SURFACE0);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, SUBTEXT0);
    widgets.noninteractive.corner_radius = radius;

    widgets.inactive.bg_fill = SURFACE0;
    widgets.inactive.weak_bg_fill = SURFACE0;
    widgets.inactive.bg_stroke = Stroke::new(1.0, SURFACE1);
    widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.inactive.corner_radius = radius;

    widgets.hovered.bg_fill = SURFACE1;
    widgets.hovered.weak_bg_fill = SURFACE1;
    widgets.hovered.bg_stroke = Stroke::new(1.0, SURFACE2);
    widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.hovered.corner_radius = radius;

    widgets.active.bg_fill = SURFACE2;
    widgets.active.weak_bg_fill = SURFACE2;
    widgets.active.bg_stroke = Stroke::new(1.0, LAVENDER);
    widgets.active.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.active.corner_radius = radius;

    widgets.open.bg_fill = SURFACE1;
    widgets.open.weak_bg_fill = SURFACE1;
    widgets.open.bg_stroke = Stroke::new(1.0, OVERLAY0);
    widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.open.corner_radius = radius;

    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals(visuals);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 24.0;
    });
}

/// One session's worth of worker state: the capture thread and the server it
/// feeds. Stopped (and joined) when the user presses stop or closes the window.
struct Running {
    capture: Arc<Capture>,
    server: Option<Arc<Server>>,
    worker: Option<JoinHandle<()>>,
}

impl Running {
    /// Stops the driver and the server and joins the worker. Safe twice.
    fn stop(&mut self) {
        self.capture.stop();
        if let Some(server) = &self.server {
            server.stop();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.server = None;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Default)]
struct App {
    /// The data compiled into this build. `Err` only for a build whose committed
    /// files did not parse, which `zzz-gamedata`'s tests rule out.
    data: Option<Result<Arc<GameData>, String>>,

    /// The newer build the check found, if any.
    app_update: Option<Update>,
    /// Set while the build's own check or download runs.
    app_update_rx: Option<Receiver<AppUpdateOutcome>>,
    /// What the last check or download said, shown next to the data note.
    app_note: Option<String>,
    /// Downloaded and verified, waiting for the user to restart into it.
    staged: Option<Staged>,

    capturing: bool,
    live_export: bool,

    settings: ExportSettings,
    port: u16,

    running: Option<Running>,
    /// The settings the capture thread reads each packet. The checkboxes edit
    /// `settings`; while capturing it is mirrored here so the running session
    /// picks toggles up without a restart.
    live_settings: Option<Arc<Mutex<ExportSettings>>>,
    log_tx: Option<Sender<String>>,
    log_rx: Option<Receiver<String>>,
    log_lines: Vec<String>,
    change_log: Option<Arc<ChangeLog>>,

    /// The latest inventory the capture thread published, if any. Kept after
    /// the capture stops so the result can still be copied.
    inventory: Option<Arc<Inventory>>,
    inv_rx: Option<Receiver<Arc<Inventory>>>,

    status: Status,
}

impl App {
    fn new() -> Self {
        let mut app = Self {
            data: Some(GameData::load().map(Arc::new).map_err(|e| e.to_string())),
            settings: ExportSettings::default(),
            port: GAME_PORT,
            ..App::default()
        };
        app.begin_app_check();
        app
    }

    /// Asks GitHub for a newer build of the app itself, once at launch. A
    /// development build (a checkout between tags) is not compared against a
    /// release it is not.
    fn begin_app_check(&mut self) {
        if self.app_update_rx.is_some() {
            return;
        }
        if zzz_update::IS_DEV_BUILD {
            return;
        }
        let (tx, rx) = channel::<AppUpdateOutcome>();
        self.app_update_rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("zzz-app-update".to_string())
            .spawn(move || {
                let downloader = zzz_update::HttpDownloader::new();
                // Only the executables that are here are offered: an install
                // that is `zzzgui.exe` alone has no console tool to update.
                let dir = zzz_update::current_exe_dir();
                let checked = zzz_update::check(&downloader, dir.as_deref())
                    .map_err(|error| error.to_string());
                let _ = tx.send(AppUpdateOutcome::Checked(checked));
            });
    }

    /// Downloads and verifies the newer build next to this one. Nothing in use
    /// is replaced here; the restart button does that.
    fn begin_app_download(&mut self) {
        let Some(update) = self.app_update.clone() else {
            return;
        };
        if self.app_update_rx.is_some() || self.staged.is_some() {
            return;
        }
        let Some(dir) = zzz_update::current_exe_dir() else {
            self.app_note = Some("cannot find the folder this app runs from".to_string());
            return;
        };
        self.app_note = Some(format!("Downloading {}…", update.version));
        let (tx, rx) = channel::<AppUpdateOutcome>();
        self.app_update_rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("zzz-app-download".to_string())
            .spawn(move || {
                let downloader = zzz_update::HttpDownloader::new();
                let staged = zzz_update::stage(&downloader, &update, &dir)
                    .map_err(|error| error.to_string());
                let _ = tx.send(AppUpdateOutcome::Staged(staged));
            });
    }

    /// Picks up the finished build check or download.
    fn poll_app_update(&mut self) {
        let done = match &self.app_update_rx {
            Some(rx) => match rx.try_recv() {
                Ok(outcome) => Some(outcome),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(
                    AppUpdateOutcome::Checked(Err("the update thread stopped unexpectedly".into())),
                ),
            },
            None => None,
        };
        let Some(outcome) = done else {
            return;
        };
        self.app_update_rx = None;
        match outcome {
            AppUpdateOutcome::Checked(Ok(None)) => {
                // Being up to date is the normal state: the version in the
                // status bar already says what is running, so say nothing.
                self.app_update = None;
                self.app_note = None;
            }
            AppUpdateOutcome::Checked(Ok(Some(update))) => {
                // The row grows an `Update to X` button; no separate note.
                self.app_note = None;
                self.app_update = Some(update);
            }
            AppUpdateOutcome::Checked(Err(error)) => {
                self.app_note = Some(format!("update check failed: {error}"));
            }
            AppUpdateOutcome::Staged(Ok(staged)) => {
                // The restart button carries the message.
                self.app_note = None;
                self.staged = Some(staged);
            }
            AppUpdateOutcome::Staged(Err(error)) => {
                self.app_note = Some(format!("update download failed: {error}"));
            }
        }
    }

    /// Installs the verified build, starts it and closes this window.
    ///
    /// Install and start both happen *before* the close, so a refused file or a
    /// build that will not launch leaves a window with an explanation instead of
    /// a window that vanished.
    fn install_and_restart(&mut self, ctx: &egui::Context) {
        let Some(staged) = self.staged.take() else {
            return;
        };
        let gui = zzz_update::binary_name(zzz_update::GUI_BASE);
        let report = zzz_update::apply(&staged);
        if !report.replaced_contains(&gui) {
            let reason = report
                .deferred
                .iter()
                .find(|(name, _)| name == &gui)
                .map(|(_, reason)| reason.clone())
                .unwrap_or_else(|| "the new build could not be moved into place".to_string());
            self.app_note = Some(format!(
                "update not installed ({reason}); this build is unchanged"
            ));
            self.staged = Some(staged);
            return;
        }

        match zzz_update::restart(&staged) {
            Ok(()) => {
                self.app_update = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(error) => {
                // The new build is on disk but nothing started it. This window
                // keeps running (a running image survives the rename), so say
                // what to do rather than closing into nothing.
                self.app_note = Some(format!(
                    "update installed, but {gui} did not start ({error}); close this window and run it again"
                ));
                self.app_update = None;
            }
        }
    }

    /// The data this build carries, when its committed files parsed.
    fn data(&self) -> Option<Arc<GameData>> {
        match self.data.as_ref() {
            Some(Ok(data)) => Some(Arc::clone(data)),
            _ => None,
        }
    }

    fn data_error(&self) -> Option<&str> {
        match self.data.as_ref() {
            Some(Err(error)) => Some(error),
            _ => None,
        }
    }

    /// Builds the ZOD export from the last published inventory and copies it,
    /// like `zzzcli export` with the window's Sync toggles. A refusal (an id
    /// the name cache does not know) lands in the console instead, with the
    /// fix next to it.
    fn copy_zod(&mut self, ctx: &egui::Context) {
        let (Some(inventory), Some(data)) = (self.inventory.clone(), self.data()) else {
            return;
        };
        match Izod::from_inventory(&inventory, &NanokaNames(&data.nanoka), &self.settings) {
            Ok(zod) => {
                let json = zod.to_json();
                ctx.output_mut(|o| o.commands.push(egui::OutputCommand::CopyText(json.clone())));
                self.log_lines.push(format!(
                    "copied ZOD ({} KiB: {} discs, {} w-engines, {} agents)",
                    json.len() / 1024,
                    zod.discs.as_ref().map_or(0, Vec::len),
                    zod.wengines.as_ref().map_or(0, Vec::len),
                    zod.characters.as_ref().map_or(0, Vec::len),
                ));
            }
            Err(error) => self.log_lines.push(format!(
                "copy failed: {error} — restart the app for fresh names"
            )),
        }
    }

    /// Starts capture, and the live server alongside it if the switch is on.
    fn start(&mut self) {
        let (log_tx, log_rx) = channel::<String>();
        self.log_tx = Some(log_tx.clone());
        self.log_rx = Some(log_rx);

        let Some(data) = self.data() else {
            let reason = self
                .data_error()
                .unwrap_or("data files are not loaded")
                .to_string();
            let _ = log_tx.send(format!("cannot start capture: {reason}"));
            return;
        };

        let change_log = Arc::new(ChangeLog::new(CONSOLE_LINES));
        self.change_log = Some(Arc::clone(&change_log));
        self.log_lines.clear();
        self.inventory = None;
        self.status = Status::default();
        let (inv_tx, inv_rx) = channel::<Arc<Inventory>>();
        self.inv_rx = Some(inv_rx);

        // The server starts before the capture, exactly as the reference's
        // toggle does, so a client that connects during the login is served —
        // with the latest snapshot once there is one.
        // The server exists for every capture, even with live export off, so the
        // session below is wired to it (broadcasts and the snapshot hook) and the
        // toggle can start its listener mid-capture. It only listens while live
        // export is on; broadcasting to a stopped server does nothing.
        let server = Arc::new(Server::new());
        {
            let log_tx = log_tx.clone();
            server.on_log(move |line| {
                let _ = log_tx.send(line.to_string());
            });
        }
        if self.live_export {
            if let Err(error) = server.start(LIVE_PORT) {
                let _ = log_tx.send(format!("ws: {error}; continuing without live export"));
                self.live_export = false;
            }
        }
        let server = Some(server);

        // WinDivert is embedded in this build; write it beside the executable
        // when it is not there yet. A failure is not fatal here — the open below
        // reports the real reason, with its hint.
        match zzz_capture::driver::install_driver() {
            Ok(written) if !written.is_empty() => {
                let _ = log_tx.send(format!("unpacked {}", written.join(", ")));
            }
            Ok(_) => {}
            Err(error) => {
                let _ = log_tx.send(format!("could not unpack the capture driver ({error})"));
            }
        }

        let capture = match Capture::open(self.port) {
            Ok(capture) => Arc::new(capture),
            Err(error) => {
                // Keep the log channel so the reason stays visible in the
                // console instead of vanishing with the receiver. Known causes
                // (no admin/raw-socket rights, missing driver or libpcap) get
                // their hint appended, like the CLI does.
                let message = match error.hint() {
                    Some(hint) => format!("capture: {error}\n  {hint}"),
                    None => format!("capture: {error}"),
                };
                let _ = log_tx.send(message);
                if let Some(server) = &server {
                    server.stop();
                }
                return;
            }
        };

        let candidates = zzz_session::candidate_seeds(&data, None, None).unwrap_or_default();

        // Shared with the checkboxes: the worker re-reads it every packet so
        // mid-capture toggles apply without a restart.
        let settings = Arc::new(Mutex::new(self.settings));
        self.live_settings = Some(Arc::clone(&settings));

        let worker = std::thread::Builder::new()
            .name("zzz-capture".to_string())
            .spawn({
                let data = Arc::clone(&data);
                let capture = Arc::clone(&capture);
                let changes = Arc::clone(&change_log);
                let log_tx = log_tx.clone();
                let server_thread = server.clone();
                let settings = Arc::clone(&settings);
                move || {
                    run_session(SessionArgs {
                        data,
                        candidates,
                        capture,
                        server: server_thread,
                        change_log: changes,
                        log_tx,
                        settings,
                        inv_tx,
                    })
                }
            })
            .ok();

        self.running = Some(Running {
            capture,
            server,
            worker,
        });
        self.capturing = true;
        let _ = log_tx.send(format!(
            "listening on UDP {} — start the game and log in",
            self.port
        ));
    }

    fn stop(&mut self) {
        if let Some(mut running) = self.running.take() {
            running.stop();
        }
        self.capturing = false;
        self.live_settings = None;
        if let Some(log_tx) = &self.log_tx {
            let _ = log_tx.send("stopped".to_string());
        }
    }

    /// Drains the channels the capture thread writes. Called from `logic`, so
    /// it also runs while the window is hidden.
    fn drain(&mut self) {
        let mut lines = Vec::new();
        if let Some(receiver) = &self.log_rx {
            while let Ok(line) = receiver.try_recv() {
                lines.push(line);
            }
        }
        for line in lines {
            // The status lines are machine-readable counters, not console
            // text; they update the header instead of scrolling by.
            if let Some(status) = line.strip_prefix("status|") {
                self.apply_status(status);
            } else {
                self.log_lines.push(line);
            }
        }
        if self.log_lines.len() > CONSOLE_LINES {
            let excess = self.log_lines.len() - CONSOLE_LINES;
            self.log_lines.drain(..excess);
        }
        // Only the newest inventory matters for the copy button; older ones
        // are dropped unread.
        if let Some(receiver) = &self.inv_rx {
            while let Ok(inventory) = receiver.try_recv() {
                self.inventory = Some(inventory);
            }
        }
    }

    /// Parses one `packets|snapshots|discs|engines|agents|region` line.
    fn apply_status(&mut self, fields: &str) {
        let mut parts = fields.split('|');
        let number = |index: usize| -> u64 {
            parts
                .clone()
                .nth(index)
                .and_then(|part| part.parse().ok())
                .unwrap_or(0)
        };
        self.status = Status {
            packets: number(0),
            snapshots: number(1),
            discs: number(2) as usize,
            engines: number(3) as usize,
            agents: number(4) as usize,
            region: parts
                .nth(5)
                .and_then(|region| (region != "-").then(|| region.to_string())),
        };
    }
}

/// What the app-update thread hands back.
enum AppUpdateOutcome {
    /// The release check; `Some` means a newer build is published.
    Checked(Result<Option<Update>, String>),
    /// The download and verification of that build.
    Staged(Result<Staged, String>),
}

/// What the capture thread needs. Bundled so [`run_session`] does not grow a
/// parameter per feature.
struct SessionArgs {
    data: Arc<GameData>,
    candidates: Vec<(String, u64)>,
    capture: Arc<Capture>,
    server: Option<Arc<Server>>,
    change_log: Arc<ChangeLog>,
    log_tx: Sender<String>,
    settings: Arc<Mutex<ExportSettings>>,
    inv_tx: Sender<Arc<Inventory>>,
}

/// The capture thread's body: open a session, feed it every packet the driver
/// hands over, and stop on the first hard error or when the driver is stopped.
fn run_session(args: SessionArgs) {
    let SessionArgs {
        data,
        candidates,
        capture,
        server,
        change_log,
        log_tx,
        settings,
        inv_tx,
    } = args;
    let logger = {
        let log_tx = log_tx.clone();
        move |line: String| {
            let _ = log_tx.send(line);
        }
    };

    // The status channel shares the log's sender; the GUI parses the
    // `status|...` lines into counters instead of showing them.
    let status_log = log_tx.clone();

    let callbacks = Callbacks {
        log: Some(Arc::new(logger.clone())),
        snapshot: None,
        changes: {
            let change_log = Arc::clone(&change_log);
            Some(Arc::new(move |entries: Vec<LogEntry>| {
                change_log.push(entries);
            }))
        },
        status: Some(Arc::new(move |status: Status| {
            let _ = status_log.send(format!(
                "status|{}|{}|{}|{}|{}|{}",
                status.packets,
                status.snapshots,
                status.discs,
                status.engines,
                status.agents,
                status.region.as_deref().unwrap_or("-"),
            ));
        })),
        // The copy button reads the latest inventory off the UI thread, so
        // every published one is forwarded; the UI keeps only the newest.
        inventory: Some(Arc::new(move |inventory: Arc<Inventory>| {
            let _ = inv_tx.send(inventory);
        })),
    };

    // The server reads the session's latest snapshot through this hook once the
    // session exists, which is also why the session is created first. The
    // session also gets the server itself so every snapshot is broadcast to
    // already-connected clients — without it they would see "connected" but
    // never receive anything unless they reconnected after a snapshot landed.
    let mut session = Session::new(
        &data,
        candidates,
        *settings.lock().unwrap(),
        server.as_deref(),
        callbacks,
    );
    if let Some(server) = &server {
        let source = session.snapshot_source();
        server.on_snapshot_requested(move || source.lock().unwrap().clone());
    }

    let mut buffer = vec![0u8; 0xFFFF];
    loop {
        // The Sync checkboxes write through here: re-read the shared settings
        // every packet so mid-capture toggles apply to the next snapshot.
        session.set_settings(*settings.lock().unwrap());
        match capture.recv(&mut buffer) {
            Ok(Some(packet)) => {
                if let Err(error) = session.feed(&packet) {
                    logger(format!("error: {error}"));
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => {
                logger(format!("capture: {error}"));
                break;
            }
        }
    }
    capture.stop();
    if let Some(server) = &server {
        server.stop();
    }
}

impl eframe::App for App {
    /// Runs once per frame even when the window is hidden — this is where the
    /// channels are drained.
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_app_update();
        self.drain();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Panels are added inside the root ui in eframe 0.36, order matters,
        // and CentralPanel comes last. The header, console and status bar use
        // mantle so the base-coloured centre reads as the main surface.
        egui::Panel::top("header")
            .frame(
                egui::Frame::new()
                    .fill(MANTLE)
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ui, |ui| {
                self.controls(ui);
                self.update_row(ui);
            });

        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(MANTLE)
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (status, color) = match (&self.status.region, self.capturing) {
                        (Some(region), true) => (format!("capturing — region {region}"), GREEN),
                        (Some(region), false) => (format!("idle — last region {region}"), SUBTEXT0),
                        (None, true) => (
                            "capturing — waiting for the login to detect the region…".to_string(),
                            GREEN,
                        ),
                        (None, false) => ("idle".to_string(), SUBTEXT0),
                    };
                    let text = egui::RichText::new(status).color(color);
                    ui.label(if self.capturing { text.strong() } else { text });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!("v{}", zzz_update::VERSION))
                                .size(11.0)
                                .color(OVERLAY0),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "{} packets · {} snapshots · {} discs · {} w-engines · {} agents",
                                self.status.packets,
                                self.status.snapshots,
                                self.status.discs,
                                self.status.engines,
                                self.status.agents,
                            ))
                            .monospace()
                            .size(12.0)
                            .color(SUBTEXT0),
                        );
                    });
                });
            });

        egui::Panel::right("console")
            .resizable(true)
            .default_size(340.0)
            .min_size(240.0)
            .frame(
                egui::Frame::new()
                    .fill(MANTLE)
                    .inner_margin(egui::Margin::symmetric(14, 12)),
            )
            .show(ui, |ui| {
                section_heading(ui, "Console");
                ui.add_space(4.0);
                ui.separator();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.log_lines.is_empty() {
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new("Capture messages will appear here.")
                                    .color(OVERLAY0)
                                    .italics(),
                            );
                        }
                        for line in &self.log_lines {
                            let color = if line.starts_with("error:") {
                                RED
                            } else {
                                SUBTEXT1
                            };
                            ui.label(egui::RichText::new(line).monospace().color(color));
                        }
                    });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BASE)
                    .inner_margin(egui::Margin::symmetric(16, 14)),
            )
            .show(ui, |ui| {
                self.main_panel(ui);
            });

        // Stream the console while capturing, and keep polling while the
        // background data update runs.
        if self.capturing || self.app_update_rx.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(120));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop();
    }
}

/// The icon and colour for one change: green plus for additions, red minus
/// for removals, blue pencil for updates and gold coins for material balances.
fn change_badge(change: &zzz_scan::ItemChange) -> (&'static str, egui::Color32) {
    use zzz_scan::ItemChange;
    match change {
        ItemChange::DiscAdded { .. }
        | ItemChange::EngineAdded { .. }
        | ItemChange::AgentAdded { .. } => ("✨", GREEN),
        ItemChange::DiscRemoved { .. }
        | ItemChange::EngineRemoved { .. }
        | ItemChange::AgentRemoved { .. } => ("🗑", RED),
        ItemChange::MaterialUpdated { .. } => ("💰", YELLOW),
        ItemChange::DiscUpdated { .. }
        | ItemChange::EngineUpdated { .. }
        | ItemChange::AgentUpdated { .. } => ("✏", BLUE),
    }
}

/// A section title: mauve, semibold and slightly above body size.
fn section_heading(ui: &mut egui::Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .size(17.0)
            .strong()
            .color(MAUVE),
    );
}

impl App {
    /// The header row: everything the reference's "Scanning" expander had.
    fn controls(&mut self, ui: &mut egui::Ui) {
        let data_ready = self.data().is_some();

        ui.horizontal(|ui| {
            // No region picker: the login handshake names the region, and a wrong
            // guess by hand was always the harder way to get it right. The start
            // button is the primary action: blue when idle, green while active.
            let (start_label, start_fill) = if self.capturing {
                ("Capturing… (click to stop)", GREEN)
            } else {
                ("Start capture", BLUE)
            };
            let start_stop = egui::Button::new(
                egui::RichText::new(start_label).strong().color(CRUST),
            )
            .fill(start_fill)
            .corner_radius(6);
            if ui
                .add_enabled(data_ready || self.capturing, start_stop)
                .clicked()
            {
                if self.capturing {
                    self.stop();
                } else {
                    self.start();
                }
            }
            if !data_ready && !self.capturing {
                ui.label(egui::RichText::new("waiting for data files…").color(YELLOW));
            }

            // The live-export toggle. Turning it on mid-capture starts the capture's
            // server, which the session already feeds, so a client is served the
            // latest snapshot at once; turning it off stops the listener. Turning it
            // on while idle arms it: the server starts with the next capture.
            let toggle = if self.live_export {
                egui::Button::new(
                    egui::RichText::new("Live export: On")
                        .strong()
                        .color(CRUST),
                )
                .fill(GREEN)
                .corner_radius(6)
            } else {
                egui::Button::new(egui::RichText::new("Live export: Off").color(SUBTEXT0))
                    .fill(SURFACE0)
                    .corner_radius(6)
            };
            if ui.add(toggle).clicked() {
                self.live_export = !self.live_export;
                match (&mut self.running, self.live_export) {
                    (Some(running), true) => {
                        // A new server here would not be the one the session
                        // broadcasts to, and it would have no snapshot hook: clients
                        // could connect but never receive anything.
                        if let Some(server) = &running.server {
                            match server.start(LIVE_PORT) {
                                Ok(()) => {
                                    let _ = self.log_tx.as_ref().map(|tx| {
                                        tx.send(format!(
                                            "ws: listening on ws://127.0.0.1:{LIVE_PORT}/ws"
                                        ))
                                    });
                                }
                                Err(error) => {
                                    self.live_export = false;
                                    if let Some(log_tx) = &self.log_tx {
                                        let _ = log_tx.send(format!("ws: {error}"));
                                    }
                                }
                            }
                        }
                    }
                    (Some(running), false) => {
                        // Stop listening but keep the server: the session holds it,
                        // and turning live export back on restarts the same one.
                        if let Some(server) = &running.server {
                            server.stop();
                        }
                    }
                    // Idle: there is no server yet, so keep the flag. Start capture
                    // picks it up and starts the server alongside the session.
                    (None, _) => {}
                }
            }
        });

        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Sync:").size(12.0).color(SUBTEXT0));
            ui.checkbox(&mut self.settings.export_discs, "Discs");
            ui.checkbox(&mut self.settings.export_engines, "W-engines");
            ui.checkbox(&mut self.settings.export_agents, "Agents");
            // On by default: a uid is what makes a record identifiable across two
            // captures. Unticking it gives the reference's bytes.
            ui.checkbox(&mut self.settings.export_uids, "UIDs");
            ui.checkbox(&mut self.settings.export_materials, "Materials");
            ui.checkbox(
                &mut self.settings.export_disc_equip_status,
                "Disc equip status",
            );
            ui.checkbox(
                &mut self.settings.export_engine_equip_status,
                "W-engine equip status",
            );
        });
        // While capturing the worker owns a copy; mirror the toggles into it
        // so they apply to the next snapshot without a restart.
        if let Some(live) = &self.live_settings {
            *live.lock().unwrap() = self.settings;
        }
    }

    /// The second header line: what the build check is doing, and the one action
    /// it can lead to. It takes no room when there is nothing to say, so an
    /// up-to-date install shows only the controls above it. The data files are
    /// part of the build, so a newer build is the only thing checked here.
    fn update_row(&mut self, ui: &mut egui::Ui) {
        let busy = self.app_update_rx.is_some();
        if !busy && self.app_update.is_none() && self.staged.is_none() && self.app_note.is_none() {
            return;
        }

        let mut download = false;
        let mut restart = false;
        ui.horizontal(|ui| {
            if busy {
                ui.spinner();
                let label = self
                    .app_note
                    .clone()
                    .unwrap_or_else(|| "checking for a newer build…".to_string());
                ui.weak(label);
            } else if let Some(note) = &self.app_note {
                ui.weak(note.clone());
            }

            if let Some(update) = &self.app_update {
                if self.staged.is_none()
                    && ui.button(format!("Update to {}", update.version)).clicked()
                {
                    download = true;
                }
            }
            if let Some(staged) = &self.staged {
                if ui
                    .add_enabled(
                        !self.capturing,
                        egui::Button::new(format!("Restart to update to {}", staged.version)),
                    )
                    .clicked()
                {
                    restart = true;
                }
                if self.capturing {
                    ui.weak("stop the capture first");
                }
            }
        });

        if download {
            self.begin_app_download();
        }
        if restart {
            self.install_and_restart(ui.ctx());
        }
    }

    /// The centre: the embedded-data error, the idle note, or the inventory.
    fn main_panel(&mut self, ui: &mut egui::Ui) {
        if let Some(error) = self.data_error() {
            ui.add_space(32.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new("The embedded data did not load")
                        .size(22.0)
                        .strong()
                        .color(RED),
                );
                ui.add_space(6.0);
                ui.label(egui::RichText::new(error).color(SUBTEXT0));
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "datamine.json, nap.json and the name cache are compiled into this \
                         build, so there is nothing to download: this is a broken build, \
                         and a newer one is the fix.",
                    )
                    .color(SUBTEXT0),
                );
            });
            return;
        }

        let Some(change_log) = &self.change_log else {
            ui.add_space(56.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new("Not capturing")
                        .size(24.0)
                        .strong()
                        .color(MAUVE),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("Press “Start capture”, then log into the game.")
                        .size(14.0)
                        .color(SUBTEXT0),
                );
                ui.label(
                    egui::RichText::new("The region is detected from the login automatically.")
                        .size(14.0)
                        .color(OVERLAY0),
                );
            });
            return;
        };

        let entries = change_log.entries();
        let mut discs_added = 0usize;
        let mut engines_added = 0usize;
        let mut agents_added = 0usize;
        let mut discs_removed = 0usize;
        let mut engines_removed = 0usize;
        for entry in &entries {
            match &entry.change {
                zzz_scan::ItemChange::DiscAdded { .. } => discs_added += 1,
                zzz_scan::ItemChange::EngineAdded { .. } => engines_added += 1,
                zzz_scan::ItemChange::AgentAdded { .. } => agents_added += 1,
                zzz_scan::ItemChange::DiscRemoved { .. } => discs_removed += 1,
                zzz_scan::ItemChange::EngineRemoved { .. } => engines_removed += 1,
                _ => {}
            }
        }
        section_heading(ui, "This session");
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            let dot = |ui: &mut egui::Ui| {
                ui.label(egui::RichText::new("·").color(OVERLAY0));
            };
            ui.label(
                egui::RichText::new(format!("{discs_added} discs added")).color(GREEN),
            );
            dot(ui);
            ui.label(
                egui::RichText::new(format!("{discs_removed} removed")).color(RED),
            );
            dot(ui);
            ui.label(
                egui::RichText::new(format!("{engines_added} w-engines added")).color(GREEN),
            );
            dot(ui);
            ui.label(
                egui::RichText::new(format!("{engines_removed} removed")).color(RED),
            );
            dot(ui);
            ui.label(
                egui::RichText::new(format!("{agents_added} agents added")).color(GREEN),
            );
        });
        if self.status.packets > 0 {
            ui.label(
                egui::RichText::new(format!(
                    "inventory now: {} discs, {} w-engines, {} agents",
                    self.status.discs, self.status.engines, self.status.agents,
                ))
                .color(SUBTEXT1),
            );
        }
        ui.add_space(4.0);
        // The file-export equivalent of `zzzcli export` with the window's
        // Sync toggles: works with live export off, and after the capture
        // stopped, from the last published inventory.
        let can_copy = self.inventory.is_some() && self.data().is_some();
        if ui
            .add_enabled(
                can_copy,
                egui::Button::new(egui::RichText::new("Copy ZOD JSON").color(TEXT))
                    .fill(SURFACE0)
                    .corner_radius(6),
            )
            .clicked()
        {
            self.copy_zod(ui.ctx());
        }

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);
        section_heading(ui, "Changes");
        ui.add_space(4.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            for entry in entries.iter().rev() {
                // Newest at the top, like a feed. The sequence number keeps the
                // capture order readable even after trimming. The icon and its
                // colour tell added, removed and changed apart at a glance.
                let (icon, color) = change_badge(&entry.change);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("{:>3}", entry.sequence))
                            .monospace()
                            .size(11.0)
                            .color(OVERLAY0),
                    );
                    egui::Frame::new()
                        .fill(color.gamma_multiply(0.22))
                        .corner_radius(4)
                        .inner_margin(egui::Margin::symmetric(5, 1))
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(icon).size(12.0).color(color));
                        });
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&entry.text)
                                .size(13.0)
                                .color(SUBTEXT1),
                        )
                        .wrap(),
                    );
                });
            }
            if entries.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "Nothing yet. Discs, w-engines and agents appear here as \
                         the game sends them.",
                    )
                    .color(OVERLAY0)
                    .italics(),
                );
            }
        });
    }
}
