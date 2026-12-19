// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 ZHENG YI HENG

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::read::GzDecoder;
use indexmap::IndexMap;
use serde_json::{json, Value};

use crate::fetch::fetch;
use crate::parse::{Record, RuleKind, RuleType};

const SINGBOX_RELEASE_API: &str = "https://api.github.com/repos/SagerNet/sing-box/releases/latest";
pub const SRS_MAGIC: &[u8; 3] = b"SRS";
const SRS_MIN_PAYLOAD_VERSION: u8 = 2;

pub type RuleMap = IndexMap<String, Vec<String>>;

pub fn download_singbox_binary(workspace: &Path) -> Result<PathBuf, String> {
    let release_bytes = fetch(SINGBOX_RELEASE_API, "application/vnd.github+json")?;
    let release: Value = serde_json::from_slice(&release_bytes)
        .map_err(|e| format!("invalid sing-box release JSON: {e}"))?;
    let assets = release
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "sing-box release missing assets".to_string())?;

    let is_windows = cfg!(windows);
    let archive_suffix = if is_windows { ".zip" } else { ".tar.gz" };
    let suffixes: &[&str] = if is_windows {
        &["-windows-amd64.zip"]
    } else {
        &[
            "-linux-amd64.tar.gz",
            "-linux-amd64-glibc.tar.gz",
            "-linux-amd64-musl.tar.gz",
        ]
    };

    let mut chosen_url: Option<String> = None;
    for suffix in suffixes {
        if let Some(asset) = assets.iter().find(|a| {
            a.get("name").and_then(Value::as_str).is_some_and(|name| {
                name.starts_with("sing-box-")
                    && name.ends_with(archive_suffix)
                    && name.ends_with(suffix)
            })
        }) {
            if let Some(url) = asset.get("browser_download_url").and_then(Value::as_str) {
                chosen_url = Some(url.to_string());
                break;
            }
        }
    }
    let download_url = chosen_url.ok_or_else(|| {
        format!(
            "no {} amd64 sing-box release asset found",
            std::env::consts::OS
        )
    })?;

    let archive_bytes = fetch(&download_url, "application/octet-stream,*/*")?;
    let extract_dir = workspace.join("sing-box");
    fs::create_dir_all(&extract_dir).map_err(|e| format!("failed to create extract dir: {e}"))?;

    let binary_name = if is_windows {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    let dest_path = extract_dir.join(binary_name);

    if is_windows {
        let mut archive = zip::ZipArchive::new(Cursor::new(archive_bytes))
            .map_err(|e| format!("failed to open sing-box zip: {e}"))?;
        let mut found = false;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| format!("zip entry error: {e}"))?;
            let is_target = entry
                .enclosed_name()
                .and_then(|p| p.file_name().map(|n| n == binary_name))
                .unwrap_or(false);
            if is_target && entry.is_file() {
                let mut out = File::create(&dest_path)
                    .map_err(|e| format!("failed to write sing-box binary: {e}"))?;
                io::copy(&mut entry, &mut out)
                    .map_err(|e| format!("failed to extract sing-box binary: {e}"))?;
                found = true;
                break;
            }
        }
        if !found {
            return Err("sing-box archive did not contain a binary".to_string());
        }
    } else {
        let gz = GzDecoder::new(Cursor::new(archive_bytes));
        let mut archive = tar::Archive::new(gz);
        let mut found = false;
        for entry_res in archive
            .entries()
            .map_err(|e| format!("failed to read tar entries: {e}"))?
        {
            let mut entry = entry_res.map_err(|e| format!("tar entry error: {e}"))?;
            let is_target = entry.header().entry_type().is_file()
                && entry
                    .path()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n == binary_name))
                    .unwrap_or(false);
            if is_target {
                let mut out = File::create(&dest_path)
                    .map_err(|e| format!("failed to write sing-box binary: {e}"))?;
                io::copy(&mut entry, &mut out)
                    .map_err(|e| format!("failed to extract sing-box binary: {e}"))?;
                found = true;
                break;
            }
        }
        if !found {
            return Err("sing-box archive did not contain a binary".to_string());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&dest_path)
                .map_err(|e| e.to_string())?
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&dest_path, perms).map_err(|e| e.to_string())?;
        }
    }

    Ok(dest_path)
}

pub fn singbox_version(binary: &Path) -> Result<String, String> {
    let output = Command::new(binary)
        .arg("version")
        .output()
        .map_err(|e| format!("unable to run sing-box version: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!("unable to query sing-box version: {detail}"));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    combined
        .lines()
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "unable to query sing-box version: empty output".to_string())
}

pub fn current_srs_source_version(binary: &Path) -> Result<u8, String> {
    let mut child = Command::new(binary)
        .args(["rule-set", "upgrade", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("sing-box rule-set version detection failed: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(br#"{"version": 1, "rules": []}"#)
            .map_err(|e| format!("failed to feed sing-box upgrade stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("sing-box rule-set version detection failed: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "sing-box rule-set version detection failed: {detail}"
        ));
    }
    let upgraded: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid sing-box upgrade output: {e}"))?;
    let version = upgraded
        .get("version")
        .and_then(Value::as_u64)
        .filter(|&v| (1..=255).contains(&v))
        .ok_or_else(|| "sing-box returned an invalid upgraded rule-set version".to_string())?;
    if let Some(rules) = upgraded.get("rules") {
        if rules.as_array().is_none_or(|a| !a.is_empty()) {
            return Err("sing-box returned an invalid upgraded rule-set version".to_string());
        }
    }
    Ok(version as u8)
}

pub fn records_to_srs_rules(records: &[Record], kind: RuleKind) -> Result<Vec<RuleMap>, String> {
    let mut domains = Vec::new();
    let mut suffixes = Vec::new();
    let mut keywords = Vec::new();
    let mut cidrs = Vec::new();

    for (rt, val) in records {
        match rt {
            RuleType::Domain => domains.push(val.clone()),
            RuleType::DomainSuffix => suffixes.push(val.clone()),
            RuleType::DomainKeyword => keywords.push(val.clone()),
            RuleType::IpCidr | RuleType::IpCidr6 => cidrs.push(val.clone()),
        }
    }

    if kind == RuleKind::Domain && !cidrs.is_empty() {
        return Err("domain SRS cannot contain IP-CIDR rules".to_string());
    }
    if kind == RuleKind::IpCidr
        && (!domains.is_empty() || !suffixes.is_empty() || !keywords.is_empty())
    {
        return Err("ipcidr SRS cannot contain domain rules".to_string());
    }

    let mut rule = RuleMap::new();
    for (k, v) in [
        ("domain", domains),
        ("domain_suffix", suffixes),
        ("domain_keyword", keywords),
        ("ip_cidr", cidrs),
    ] {
        if !v.is_empty() {
            rule.insert(k.to_string(), v);
        }
    }

    if rule.is_empty() {
        return Err("source contains no rules for a sing-box rule set".to_string());
    }
    Ok(vec![rule])
}

pub fn compile_srs(
    binary: &Path,
    rules: &[RuleMap],
    output_path: &Path,
    source_version: u8,
) -> Result<(), String> {
    let source_path = output_path.with_extension("json");
    let source_json = json!({
        "version": source_version,
        "rules": rules,
    });
    let payload = format!(
        "{}\n",
        serde_json::to_string_pretty(&source_json).map_err(|e| e.to_string())?
    );
    fs::write(&source_path, payload.as_bytes()).map_err(|e| e.to_string())?;

    let output = Command::new(binary)
        .args([
            "rule-set",
            "compile",
            &source_path.to_string_lossy(),
            "-o",
            &output_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("sing-box SRS compilation failed: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!("sing-box SRS compilation failed: {detail}"));
    }

    let mut data = fs::read(output_path).map_err(|_| {
        format!(
            "{}: compiler did not produce a valid SRS file",
            output_path.display()
        )
    })?;
    if data.len() <= 4 || &data[..3] != SRS_MAGIC {
        return Err(format!(
            "{}: compiler did not produce a valid SRS file",
            output_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        ));
    }
    let compiled_version = data[3];
    if !(SRS_MIN_PAYLOAD_VERSION..=source_version).contains(&compiled_version) {
        return Err(format!(
            "{}: compiler produced an invalid SRS version",
            output_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        ));
    }

    // 编译器会自动将头版本降级到规则所需的最低版本；从 v2 起负载结构一致，
    // 按仓库约定将头版本标记为当前 sing-box 支持的最新格式。
    data[3] = source_version;
    fs::write(output_path, &data).map_err(|e| e.to_string())?;
    println!(
        "{}: SRS format v{source_version} (compiler selected v{compiled_version})",
        output_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
    );
    Ok(())
}

fn normalize_value_list(v: &Value) -> Result<Vec<String>, String> {
    match v {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("expected string in decompiled rule, got {item}"))?;
                out.push(s.to_string());
            }
            out.sort();
            Ok(out)
        }
        other => Err(format!(
            "unexpected rule field value in decompiled SRS: {other}"
        )),
    }
}

pub fn decompile_srs(
    binary: &Path,
    input_path: &Path,
    output_path: &Path,
) -> Result<Vec<RuleMap>, String> {
    let output = Command::new(binary)
        .args([
            "rule-set",
            "decompile",
            &input_path.to_string_lossy(),
            "-o",
            &output_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("sing-box SRS decompilation failed: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!("sing-box SRS decompilation failed: {detail}"));
    }

    let raw = fs::read_to_string(output_path).map_err(|e| {
        format!(
            "{}: invalid decompiled rule-set: {e}",
            input_path.file_name().unwrap_or_default().to_string_lossy()
        )
    })?;
    let source: Value = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "{}: invalid decompiled rule-set: {e}",
            input_path.file_name().unwrap_or_default().to_string_lossy()
        )
    })?;
    let arr = source
        .get("rules")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            format!(
                "{}: decompiled rule-set contains no rules",
                input_path.file_name().unwrap_or_default().to_string_lossy()
            )
        })?;

    let mut rules = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or_else(|| {
            format!(
                "{}: decompiled rule-set contains non-object rule",
                input_path.file_name().unwrap_or_default().to_string_lossy()
            )
        })?;
        let mut map = RuleMap::new();
        for (k, v) in obj {
            map.insert(k.clone(), normalize_value_list(v)?);
        }
        rules.push(map);
    }
    Ok(rules)
}

pub fn rule_count(rules: &[RuleMap]) -> usize {
    rules.iter().flat_map(|r| r.values()).map(Vec::len).sum()
}

fn canonicalize_rules(rules: &[RuleMap]) -> Vec<BTreeMap<String, Vec<String>>> {
    rules
        .iter()
        .map(|r| {
            r.iter()
                .map(|(k, vals)| {
                    let mut sorted = vals.clone();
                    sorted.sort();
                    (k.clone(), sorted)
                })
                .collect()
        })
        .collect()
}

pub fn verify_srs(
    binary: &Path,
    input_path: &Path,
    expected_rules: &[RuleMap],
    workspace: &Path,
) -> Result<(), String> {
    let fname = input_path.file_name().unwrap_or_default().to_string_lossy();
    let actual_rules = decompile_srs(
        binary,
        input_path,
        &workspace.join(format!("{fname}.verified.json")),
    )?;
    if canonicalize_rules(&actual_rules) != canonicalize_rules(expected_rules) {
        return Err(format!("{fname}: generated SRS differs from its source"));
    }
    Ok(())
}
