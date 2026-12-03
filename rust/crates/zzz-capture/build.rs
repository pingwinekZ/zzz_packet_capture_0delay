//! Copies the WinDivert runtime files into `OUT_DIR` so they can be embedded.
//!
//! The Windows backend loads `WinDivert.dll` dynamically, and the DLL loads its
//! `WinDivert64.sys` from the folder it sits in, so neither can be used from
//! memory: `src/driver.rs` writes both next to the running executable on the
//! first capture. They are compiled into the binary, which is why the build
//! needs them here.
//!
//! The files come from the official WinDivert 2.2.2 release; see `rust/README.md`
//! for the download and the SHA-512 it is checked against. `WINDIVERT_DIR` points
//! somewhere else if the release is kept elsewhere.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=WINDIVERT_DIR");

    // Only the Windows backend has an embedded driver; libpcap is a system
    // library and the Linux build embeds nothing.
    if std::env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }

    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = std::env::var("WINDIVERT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| workspace.join(".windivert/WinDivert-2.2.2-A"));
    println!("cargo:rerun-if-changed={}", source.display());

    // The release archive keeps the 64-bit files in `x64/`; a hand-assembled
    // folder may just have them directly.
    let origin = if source.join("x64/WinDivert.dll").exists() {
        source.join("x64")
    } else {
        source.clone()
    };

    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is set for a build script"));
    for name in ["WinDivert.dll", "WinDivert64.sys"] {
        let from = origin.join(name);
        if !from.exists() {
            panic!(
                "{} is missing. Live capture embeds WinDivert, so the build needs the \
                 driver: see rust/README.md for the download, or point WINDIVERT_DIR at \
                 an unpacked WinDivert release.",
                from.display()
            );
        }
        std::fs::copy(&from, out.join(name)).expect("copy the WinDivert file into OUT_DIR");
    }
}
