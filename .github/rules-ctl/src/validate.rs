// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 ZHENG YI HENG

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::ZlibDecoder;
use regex_lite::Regex;
use serde_json::Value;
use yaml_rust2::Yaml;

use crate::parse::{net_version, parse_ip_network};
use crate::singbox::SRS_MAGIC;
use crate::update::sha256_hex;
use crate::yaml_check::parse_yaml_unique;

const REPOSITORY: &str = "Ethan2258/rules";

struct ExpectedSet {
    name: &'static str,
    kind: &'static str,
    yaml_file: &'static str,
    srs_file: &'static str,
}

const EXPECTED_SETS: &[ExpectedSet] = &[
    ExpectedSet {
        name: "NodeSeek",
        kind: "domain",
        yaml_file: "Nodeseek.yaml",
        srs_file: "Nodeseek.srs",
    },
    ExpectedSet {
        name: "WebRTC",
        kind: "domain",
        yaml_file: "Webrtc_domain.yaml",
        srs_file: "Webrtc_domain.srs",
    },
    ExpectedSet {
        name: "Speedtest",
        kind: "domain",
        yaml_file: "Speedtest.yaml",
        srs_file: "Speedtest.srs",
    },
    ExpectedSet {
        name: "TelegramSG",
        kind: "ipcidr",
        yaml_file: "TelegramSG.yaml",
        srs_file: "TelegramSG.srs",
    },
    ExpectedSet {
        name: "TelegramNL",
        kind: "ipcidr",
        yaml_file: "TelegramNL.yaml",
        srs_file: "TelegramNL.srs",
    },
];

fn relative_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn sorted_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext))
        .collect();
    out.sort();
    out
}

fn load_yaml(root: &Path, path: &Path, errors: &mut Vec<String>) -> Option<Yaml> {
    let rel = relative_posix(root, path);
    match fs::read_to_string(path) {
        Ok(text) => match parse_yaml_unique(&text) {
            Ok(doc) => Some(doc),
            Err(err) => {
                errors.push(format!("{rel}: {err}"));
                None
            }
        },
        Err(err) => {
            errors.push(format!("{rel}: {err}"));
            None
        }
    }
}

fn validate_egern_rule_set(
    root: &Path,
    path: &Path,
    doc: &Yaml,
    errors: &mut Vec<String>,
) -> usize {
    let rel = relative_posix(root, path);
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let kind = EXPECTED_SETS
        .iter()
        .find(|s| s.yaml_file == file_name)
        .map(|s| s.kind);

    let allowed: BTreeSet<&str> = match kind {
        Some("domain") => [
            "domain_suffix_set",
            "domain_set",
            "domain_keyword_set",
            "domain_regex_set",
        ]
        .into_iter()
        .collect(),
        Some("ipcidr") => ["ip_cidr_set", "ip_cidr6_set"].into_iter().collect(),
        _ => [
            "domain_suffix_set",
            "domain_set",
            "domain_keyword_set",
            "domain_regex_set",
            "ip_cidr_set",
            "ip_cidr6_set",
        ]
        .into_iter()
        .collect(),
    };

    let Some(map) = doc.as_hash() else {
        let allowed_list = allowed.into_iter().collect::<Vec<_>>().join(", ");
        errors.push(format!(
            "{rel}: expected only Egern {} set keys ({allowed_list})",
            kind.unwrap_or("rule")
        ));
        return 0;
    };

    if kind == Some("ipcidr") {
        let no_resolve = map.get(&Yaml::String("no_resolve".to_string()));
        if no_resolve != Some(&Yaml::Boolean(true)) {
            errors.push(format!("{rel}: IP rule sets must set no_resolve: true"));
        }
    }

    let mut rule_entries: Vec<(&str, &Yaml)> = Vec::new();
    let mut keys_valid = true;
    for (k, v) in map {
        let Some(key_str) = k.as_str() else {
            keys_valid = false;
            continue;
        };
        if kind == Some("ipcidr") && key_str == "no_resolve" {
            continue;
        }
        if !allowed.contains(key_str) {
            keys_valid = false;
        }
        rule_entries.push((key_str, v));
    }

    if !keys_valid || rule_entries.is_empty() {
        let allowed_list = allowed.into_iter().collect::<Vec<_>>().join(", ");
        errors.push(format!(
            "{rel}: expected only Egern {} set keys ({allowed_list})",
            kind.unwrap_or("rule")
        ));
        return 0;
    }

    let mut count = 0usize;
    for (key, val) in rule_entries {
        let Some(items) = val.as_vec() else {
            errors.push(format!("{rel}: {key} must be a non-empty list"));
            continue;
        };
        if items.is_empty() {
            errors.push(format!("{rel}: {key} must be a non-empty list"));
            continue;
        }
        let mut strings: Vec<&str> = Vec::with_capacity(items.len());
        let mut all_valid_strings = true;
        for item in items {
            match item.as_str() {
                Some(s) if !s.is_empty() => strings.push(s),
                _ => {
                    all_valid_strings = false;
                    break;
                }
            }
        }
        if !all_valid_strings {
            errors.push(format!("{rel}: {key} entries must be non-empty strings"));
            continue;
        }
        let unique: HashSet<&str> = strings.iter().copied().collect();
        if unique.len() != strings.len() {
            errors.push(format!("{rel}: {key} contains duplicate entries"));
            continue;
        }

        count += strings.len();
        let expected_ip_ver = match key {
            "ip_cidr_set" => Some(4u8),
            "ip_cidr6_set" => Some(6u8),
            _ => None,
        };
        if let Some(ver) = expected_ip_ver {
            for entry in strings {
                let ok = parse_ip_network(entry, true).is_ok_and(|net| net_version(&net) == ver);
                if !ok {
                    errors.push(format!("{rel}: {key} contains invalid network '{entry}'"));
                }
            }
        }
    }

    count
}

fn validate_srs_files(root: &Path, errors: &mut Vec<String>) -> usize {
    let paths = sorted_files_with_ext(root, "srs");
    for path in &paths {
        let rel = relative_posix(root, path);
        let data = match fs::read(path) {
            Ok(d) => d,
            Err(err) => {
                errors.push(format!("{rel}: {err}"));
                continue;
            }
        };
        if data.len() <= SRS_MAGIC.len() + 1 {
            errors.push(format!("{rel}: file is empty or truncated"));
            continue;
        }
        if &data[..3] != SRS_MAGIC {
            errors.push(format!("{rel}: invalid sing-box SRS header"));
            continue;
        }
        if data[3] == 0 {
            errors.push(format!("{rel}: invalid sing-box SRS version"));
            continue;
        }
        let mut decoder = ZlibDecoder::new(&data[4..]);
        let mut payload = Vec::new();
        if let Err(err) = decoder.read_to_end(&mut payload) {
            errors.push(format!("{rel}: invalid sing-box SRS stream: {err}"));
            continue;
        }
        if payload.is_empty() {
            errors.push(format!("{rel}: empty sing-box SRS payload"));
        }
    }
    paths.len()
}

fn validate_artifact_manifest(
    root: &Path,
    egern_counts: &HashMap<String, usize>,
    errors: &mut Vec<String>,
) -> BTreeSet<String> {
    let manifest_path = root.join(".github/rule-artifacts.json");
    let rel = relative_posix(root, &manifest_path);
    let raw = match fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(err) => {
            errors.push(format!("{rel}: {err}"));
            return BTreeSet::new();
        }
    };
    let manifest: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            errors.push(format!("{rel}: {err}"));
            return BTreeSet::new();
        }
    };
    let Some(obj) = manifest.as_object() else {
        errors.push(format!("{rel}: expected manifest schema 1"));
        return BTreeSet::new();
    };
    if obj.get("schema").and_then(Value::as_u64) != Some(1) {
        errors.push(format!("{rel}: expected manifest schema 1"));
        return BTreeSet::new();
    }

    let sing_box_ok = obj
        .get("tools")
        .and_then(Value::as_object)
        .and_then(|t| t.get("sing_box"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    if !sing_box_ok {
        errors.push(format!("{rel}: missing sing-box compiler version"));
    }

    let srs_version = obj
        .get("srs_version")
        .and_then(Value::as_u64)
        .filter(|&v| (2..=255).contains(&v))
        .map(|v| v as u8);
    if srs_version.is_none() {
        errors.push(format!("{rel}: missing SRS format version"));
    }

    let Some(rule_sets) = obj.get("rule_sets").and_then(Value::as_object) else {
        errors.push(format!("{rel}: unexpected rule-set inventory"));
        return BTreeSet::new();
    };
    let expected_names: HashSet<&str> = EXPECTED_SETS.iter().map(|s| s.name).collect();
    let actual_names: HashSet<&str> = rule_sets.keys().map(String::as_str).collect();
    if actual_names != expected_names {
        errors.push(format!("{rel}: unexpected rule-set inventory"));
        return BTreeSet::new();
    }

    let mut manifest_files: BTreeSet<String> = BTreeSet::new();
    for spec in EXPECTED_SETS {
        let Some(entry) = rule_sets.get(spec.name).and_then(Value::as_object) else {
            errors.push(format!("{rel}: invalid rule count for {}", spec.name));
            continue;
        };
        let Some(rule_count) = entry
            .get("rules")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
        else {
            errors.push(format!("{rel}: invalid rule count for {}", spec.name));
            continue;
        };
        if entry.get("kind").and_then(Value::as_str) != Some(spec.kind) {
            errors.push(format!("{rel}: invalid rule kind for {}", spec.name));
        }
        let Some(files) = entry.get("files").and_then(Value::as_object) else {
            errors.push(format!("{rel}: invalid file inventory for {}", spec.name));
            continue;
        };
        let expected_files: HashSet<&str> = [spec.yaml_file, spec.srs_file].into_iter().collect();
        let actual_files: HashSet<&str> = files.keys().map(String::as_str).collect();
        if actual_files != expected_files {
            errors.push(format!("{rel}: invalid file inventory for {}", spec.name));
            continue;
        }
        for f in &expected_files {
            manifest_files.insert((*f).to_string());
        }

        let mut sorted_names: Vec<&String> = files.keys().collect();
        sorted_names.sort();
        for filename in sorted_names {
            if let Some(&actual_count) = egern_counts.get(filename) {
                if actual_count as u64 != rule_count {
                    errors.push(format!(
                        "{filename}: {actual_count} rules, but the artifact manifest lists {rule_count} for {}",
                        spec.name
                    ));
                }
            }
            let metadata = &files[filename];
            let artifact = root.join(filename);
            if !artifact.is_file() {
                errors.push(format!("{filename}: missing artifact"));
                continue;
            }
            let data = match fs::read(&artifact) {
                Ok(d) => d,
                Err(err) => {
                    errors.push(format!("{filename}: {err}"));
                    continue;
                }
            };
            let expected_size = metadata.get("size").and_then(Value::as_u64);
            let expected_hash = metadata.get("sha256").and_then(Value::as_str);
            if expected_size != Some(data.len() as u64) {
                errors.push(format!("{filename}: size does not match artifact manifest"));
            }
            if expected_hash != Some(sha256_hex(&data).as_str()) {
                errors.push(format!(
                    "{filename}: SHA-256 does not match artifact manifest"
                ));
            }
            if let Some(ver) = srs_version {
                if filename.ends_with(".srs") && data.get(3).copied() != Some(ver) {
                    errors.push(format!(
                        "{filename}: SRS format version does not match the manifest's v{ver}"
                    ));
                }
            }
        }
    }

    let mut published: BTreeSet<String> = BTreeSet::new();
    for ext in ["srs", "yaml"] {
        for path in sorted_files_with_ext(root, ext) {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                published.insert(name.to_string());
            }
        }
    }
    let unlisted: Vec<String> = published.difference(&manifest_files).cloned().collect();
    if !unlisted.is_empty() {
        errors.push(format!(
            "{rel}: unlisted rule-set files: {}",
            unlisted.join(", ")
        ));
    }

    manifest_files
}

fn update_schedule_phrase(root: &Path, errors: &mut Vec<String>) -> Option<String> {
    let wf_path = root.join(".github/workflows/update-rules.yml");
    let rel = relative_posix(root, &wf_path);
    let doc = load_yaml(root, &wf_path, errors)?;
    let map = doc.as_hash()?;

    // 兼容 YAML 1.2 字符串键 "on" 与 YAML 1.1 布尔键 true。
    let triggers = map
        .get(&Yaml::String("on".to_string()))
        .or_else(|| map.get(&Yaml::Boolean(true)));
    let schedule = triggers
        .and_then(Yaml::as_hash)
        .and_then(|t| t.get(&Yaml::String("schedule".to_string())))
        .and_then(Yaml::as_vec);

    let crons: Vec<&str> = schedule
        .map(|list| {
            list.iter()
                .filter_map(|entry| {
                    entry
                        .as_hash()
                        .and_then(|m| m.get(&Yaml::String("cron".to_string())))
                        .and_then(Yaml::as_str)
                })
                .collect()
        })
        .unwrap_or_default();

    let hourly_re = Regex::new(r"^\d{1,2} (?P<hours>\*|\*/(?P<step>\d+)) \* \* \*$").unwrap();
    let caps = if crons.len() == 1 {
        hourly_re.captures(crons[0])
    } else {
        None
    };

    let Some(caps) = caps else {
        errors.push(format!(
            "{rel}: expected one hourly or every-N-hours cron so README.md can state the update frequency"
        ));
        return None;
    };
    let step: u32 = caps
        .name("step")
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(1);
    Some(if step == 1 {
        "每小时".to_string()
    } else {
        format!("每 {step} 小时")
    })
}

fn validate_readme(root: &Path, manifest_files: &BTreeSet<String>, errors: &mut Vec<String>) {
    let readme_path = root.join("README.md");
    let text = match fs::read_to_string(&readme_path) {
        Ok(t) => t,
        Err(err) => {
            errors.push(format!("README.md: {err}"));
            return;
        }
    };

    if let Some(schedule) = update_schedule_phrase(root, errors) {
        let expected_phrase = format!("{schedule}自动检查上游");
        if !text.contains(&expected_phrase) {
            errors.push(format!(
                "README.md: update frequency must read “{expected_phrase}” to match the workflow cron"
            ));
        }
    }

    let escaped_repo = REPOSITORY.replace('.', r"\.");
    let repo_file_re = Regex::new(&format!(
        r#"https://(?:raw\.githubusercontent\.com/{escaped_repo}/main|(?:cdn|fastly|gcore)\.jsdelivr\.net/gh/{escaped_repo}@main)/(?P<path>[^\s"'`<>)]+)"#
    ))
    .unwrap();
    let workflow_re = Regex::new(&format!(
        r"https://github\.com/{escaped_repo}/actions/workflows/(?P<file>[\w.-]+)"
    ))
    .unwrap();
    let markdown_link_re = Regex::new(r"\]\((?P<path>[^)\s]+)\)").unwrap();

    let mut linked: BTreeSet<String> = BTreeSet::new();
    for caps in repo_file_re.captures_iter(&text) {
        linked.insert(caps["path"].to_string());
    }
    for path in &linked {
        if !root.join(path).is_file() {
            errors.push(format!("README.md: link points to missing file {path}"));
        }
    }

    let mut workflows: BTreeSet<String> = BTreeSet::new();
    for caps in workflow_re.captures_iter(&text) {
        workflows.insert(caps["file"].to_string());
    }
    for wf in &workflows {
        if !root.join(".github/workflows").join(wf).is_file() {
            errors.push(format!("README.md: link points to missing workflow {wf}"));
        }
    }

    let mut relative_paths: BTreeSet<String> = BTreeSet::new();
    for caps in markdown_link_re.captures_iter(&text) {
        let raw = &caps["path"];
        if raw.starts_with("http://") || raw.starts_with("https://") || raw.starts_with('#') {
            continue;
        }
        let clean = raw.split('#').next().unwrap_or("");
        if !clean.is_empty() {
            relative_paths.insert(clean.to_string());
        }
    }
    for path in &relative_paths {
        if !root.join(path).exists() {
            errors.push(format!(
                "README.md: relative link points to missing path {path}"
            ));
        }
    }

    let unlinked: Vec<String> = manifest_files.difference(&linked).cloned().collect();
    if !unlinked.is_empty() {
        errors.push(format!(
            "README.md: missing download links for {}",
            unlinked.join(", ")
        ));
    }
}

pub fn run_validate(root: &Path) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();
    let rule_set_files = sorted_files_with_ext(root, "yaml");
    let workflow_files = sorted_files_with_ext(&root.join(".github/workflows"), "yml");

    let mut egern_counts: HashMap<String, usize> = HashMap::new();
    for path in &rule_set_files {
        let before = errors.len();
        if let Some(doc) = load_yaml(root, path, &mut errors) {
            if errors.len() == before {
                let count = validate_egern_rule_set(root, path, &doc, &mut errors);
                if errors.len() == before {
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        egern_counts.insert(name.to_string(), count);
                    }
                }
            }
        }
    }

    for path in &workflow_files {
        let _ = load_yaml(root, path, &mut errors);
    }

    let srs_count = validate_srs_files(root, &mut errors);
    let manifest_files = validate_artifact_manifest(root, &egern_counts, &mut errors);
    validate_readme(root, &manifest_files, &mut errors);

    if !errors.is_empty() {
        eprintln!("Repository validation failed:");
        for err in &errors {
            eprintln!("- {err}");
        }
        return Err("validation failed".to_string());
    }

    println!(
        "Validated {} Egern rule sets, {srs_count} SRS files, {} workflows, the artifact manifest and README links.",
        rule_set_files.len(),
        workflow_files.len()
    );
    Ok(())
}
