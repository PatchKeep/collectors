mod discover;
mod extractor;
mod fourbox;
mod gui;
mod host;
mod json;
mod net;
mod parsers;
mod privacy;
mod schedule;
mod sha256;

use std::env;
use std::path::PathBuf;

fn main() {
    let mut scheduled_refresh = false;
    let mut origin = "https://app.patkp.com".to_string();
    let mut root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scheduled-refresh" => {
                scheduled_refresh = true;
                i += 1;
            }
            "--origin" if i + 1 < args.len() => {
                origin = args[i + 1].clone();
                i += 2;
            }
            "--root" if i + 1 < args.len() => {
                root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--help" | "-h" => {
                println!("Usage: PatchKeep [--origin https://app.patkp.com] [--root PATH] [--scheduled-refresh]");
                return;
            }
            "--version" | "-V" => {
                println!("PatchKeep {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            arg if arg.starts_with("-psn_") => {
                // macOS LaunchServices passes -psn_... when launched from Finder/Dock.
                i += 1;
            }
            other => {
                eprintln!("unknown argument: {}", other);
                eprintln!("Usage: PatchKeep [--origin https://app.patkp.com] [--root PATH] [--scheduled-refresh]");
                std::process::exit(2);
            }
        }
    }

    if scheduled_refresh {
        if let Err(e) = schedule::run_scheduled_refresh() {
            eprintln!("error: {}", e);
            std::process::exit(1);
        }
        return;
    }

    if let Err(e) = gui::run_native(root, origin) {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}
