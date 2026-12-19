// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 ZHENG YI HENG

mod fetch;
mod parse;
mod singbox;
mod update;
mod validate;
mod yaml_check;

use std::path::{Path, PathBuf};
use std::process;

fn find_repo_root(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(found) = walk_up_for_manifest(&cwd) {
            return Ok(found);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if let Some(found) = walk_up_for_manifest(parent) {
                return Ok(found);
            }
        }
    }
    let compile_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent);
    if let Some(dir) = compile_root {
        if dir.join(".github/rule-artifacts.json").is_file() {
            return Ok(dir.to_path_buf());
        }
    }
    Err("unable to locate repository root containing .github/rule-artifacts.json".to_string())
}

fn walk_up_for_manifest(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        if dir.join(".github/rule-artifacts.json").is_file() {
            return Some(dir.to_path_buf());
        }
        current = dir.parent();
    }
    None
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut root_override: Option<PathBuf> = None;
    let mut command: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => match args.next() {
                Some(p) => root_override = Some(PathBuf::from(p)),
                None => {
                    eprintln!("Error: --root requires a path");
                    process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("Usage: rules-ctl [--root <dir>] <update|validate>");
                return;
            }
            "--version" | "-V" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                return;
            }
            other if command.is_none() => command = Some(other.to_string()),
            other => {
                eprintln!("Unknown argument: {other}");
                eprintln!("Usage: rules-ctl [--root <dir>] <update|validate>");
                process::exit(2);
            }
        }
    }

    let Some(cmd) = command else {
        eprintln!("Usage: rules-ctl [--root <dir>] <update|validate>");
        process::exit(2);
    };

    let root = match find_repo_root(root_override) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Error: {err}");
            process::exit(1);
        }
    };

    let result = match cmd.as_str() {
        "update" => update::run_update(&root),
        "validate" => validate::run_validate(&root),
        other => {
            eprintln!("Unknown subcommand: {other}");
            eprintln!("Usage: rules-ctl [--root <dir>] <update|validate>");
            process::exit(2);
        }
    };

    if let Err(err) = result {
        if err != "validation failed" {
            eprintln!("Error: {err}");
        }
        process::exit(1);
    }
}
