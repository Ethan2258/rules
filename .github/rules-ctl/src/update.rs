// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 ZHENG YI HENG

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use indexmap::IndexMap;
use ipnet::IpNet;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::fetch::{download_first, download_records};
use crate::parse::{
    check_no_overlap, optimize_speedtest_records, parse_lsr_records,
    parse_telegram_official_cidrs, records_to_egern_yaml, singbox_source_records,
    singbox_source_records_allowing, validate_telegram_records, Record, RuleKind, RuleType,
};
use crate::singbox::{
    compile_srs, current_srs_source_version, decompile_srs, download_singbox_binary,
    records_to_srs_rules, rule_count, singbox_version, verify_srs, SRS_MAGIC,
};

const NODESEEK_SOURCES: &[&str] = &[
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/nodeseek.json",
    "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/nodeseek.json",
];

const WEBRTC_SOURCES: &[&str] = &[
    "https://raw.githubusercontent.com/MeALiYeYe/ProxyConfigFiles/main/Surge/rule/WebRTC/WebRTC.list",
    "https://cdn.jsdelivr.net/gh/MeALiYeYe/ProxyConfigFiles@main/Surge/rule/WebRTC/WebRTC.list",
];

const SPEEDTEST_SUKKA_SOURCES: &[&str] = &[
    "https://ruleset.skk.moe/sing-box/domainset/speedtest.json",
];

const SPEEDTEST_METACUBEX_SOURCES: &[&str] = &[
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-speedtest.json",
    "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/category-speedtest.json",
];

const SPEEDTEST_SUPPLEMENT: &[(RuleType, &str)] = &[
    (RuleType::DomainSuffix, "gfiber.com"),
    (RuleType::DomainSuffix, "googlefiber.net"),
    (RuleType::DomainSuffix, "fiber.google.com"),
    (RuleType::Domain, "aim.cloudflare.com"),
];

const TELEGRAM_OFFICIAL_CIDR_SOURCES: &[&str] = &["https://core.telegram.org/resources/cidr.txt"];

const TELEGRAM_SG_SOURCES: &[&str] = &[
    "https://rule.kelee.one/Loon/TelegramSG.lsr",
    "https://raw.githubusercontent.com/mihoyo-typ/KeleeOne/Loon/Rule/TelegramSG.lsr",
    "https://raw.githubusercontent.com/Qmxn/Tool/X/Loon/Rule/TelegramSG/TelegramSG.lsr",
];

const TELEGRAM_NL_SOURCES: &[&str] = &[
    "https://rule.kelee.one/Loon/TelegramNL.lsr",
    "https://raw.githubusercontent.com/mihoyo-typ/KeleeOne/Loon/Rule/TelegramNL.lsr",
    "https://raw.githubusercontent.com/Qmxn/Tool/X/Loon/Rule/TelegramNL/TelegramNL.lsr",
];

const MIN_NODESEEK_RULES: usize = 3;
const MIN_WEBRTC_RULES: usize = 20;
const MIN_SPEEDTEST_RULES: usize = 2000;

struct ArtifactSpec {
    name: &'static str,
    kind: RuleKind,
    yaml_file: &'static str,
    srs_file: &'static str,
}

const ARTIFACT_SPECS: &[ArtifactSpec] = &[
    ArtifactSpec {
        name: "NodeSeek",
        kind: RuleKind::Domain,
        yaml_file: "Nodeseek.yaml",
        srs_file: "Nodeseek.srs",
    },
    ArtifactSpec {
        name: "WebRTC",
        kind: RuleKind::Domain,
        yaml_file: "Webrtc_domain.yaml",
        srs_file: "Webrtc_domain.srs",
    },
    ArtifactSpec {
        name: "Speedtest",
        kind: RuleKind::Domain,
        yaml_file: "Speedtest.yaml",
        srs_file: "Speedtest.srs",
    },
    ArtifactSpec {
        name: "TelegramSG",
        kind: RuleKind::IpCidr,
        yaml_file: "TelegramSG.yaml",
        srs_file: "TelegramSG.srs",
    },
    ArtifactSpec {
        name: "TelegramNL",
        kind: RuleKind::IpCidr,
        yaml_file: "TelegramNL.yaml",
        srs_file: "TelegramNL.srs",
    },
];

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| format!("failed to create temp dir: {e}"))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Serialize)]
struct FileMeta {
    size: usize,
    sha256: String,
}

#[derive(Serialize)]
struct RuleSetMeta {
    kind: &'static str,
    rules: usize,
    files: IndexMap<&'static str, FileMeta>,
}

#[derive(Serialize)]
struct ToolsMeta {
    sing_box: String,
}

#[derive(Serialize)]
struct Manifest {
    schema: u32,
    tools: ToolsMeta,
    srs_version: u8,
    rule_sets: IndexMap<&'static str, RuleSetMeta>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn build_egern(
    records: &[Record],
    kind: RuleKind,
    output: &str,
    workspace: &Path,
) -> Result<PathBuf, String> {
    let path = workspace.join(output);
    let yaml = records_to_egern_yaml(records, kind)?;
    // 统一按 UTF-8 LF 字节写出，保持跨平台 SHA-256 确定性。
    fs::write(&path, yaml.as_bytes()).map_err(|e| format!("failed to write {output}: {e}"))?;
    Ok(path)
}

fn build_srs(
    singbox: &Path,
    records: &[Record],
    kind: RuleKind,
    output: &str,
    workspace: &Path,
    source_version: u8,
) -> Result<PathBuf, String> {
    let rules = records_to_srs_rules(records, kind)?;
    let compiled = workspace.join(output);
    compile_srs(singbox, &rules, &compiled, source_version)?;
    verify_srs(singbox, &compiled, &rules, workspace)?;
    Ok(compiled)
}

fn build_nodeseek(
    singbox: &Path,
    workspace: &Path,
    source_version: u8,
) -> Result<(usize, Vec<PathBuf>), String> {
    let (records, used_url) = download_records(
        NODESEEK_SOURCES,
        |data| singbox_source_records(data, "NodeSeek"),
        MIN_NODESEEK_RULES,
    )?;
    let srs = build_srs(
        singbox,
        &records,
        RuleKind::Domain,
        "Nodeseek.srs",
        workspace,
        source_version,
    )?;
    let yaml = build_egern(&records, RuleKind::Domain, "Nodeseek.yaml", workspace)?;
    println!("NodeSeek: {} rules from {used_url}", records.len());
    Ok((records.len(), vec![yaml, srs]))
}

fn preserve_existing_srs(
    root: &Path,
    singbox: &Path,
    filename: &str,
    workspace: &Path,
    source_version: u8,
    download_error: &str,
) -> Result<(usize, Vec<PathBuf>), String> {
    let existing = root.join(filename);
    let existing_bytes = fs::read(&existing).map_err(|_| {
        format!("{filename}: sources are unavailable and no valid existing SRS is present: {download_error}")
    })?;
    if existing_bytes.len() <= 4 || &existing_bytes[..3] != SRS_MAGIC {
        return Err(format!(
            "{filename}: sources are unavailable and no valid existing SRS is present: {download_error}"
        ));
    }
    let companion = existing.with_extension("yaml");
    if !companion.is_file() {
        return Err(format!(
            "{}: sources are unavailable and no existing Egern rule set is present: {download_error}",
            companion.file_name().unwrap_or_default().to_string_lossy()
        ));
    }

    let rules = decompile_srs(
        singbox,
        &existing,
        &workspace.join(format!("{filename}.existing.json")),
    )?;
    let count = rule_count(&rules);
    println!(
        "WARNING: {filename}: sources are unavailable; preserving {count} validated existing rules: {download_error}"
    );
    if existing_bytes[3] == source_version {
        return Ok((count, Vec::new()));
    }
    let recompiled = workspace.join(filename);
    compile_srs(singbox, &rules, &recompiled, source_version)?;
    verify_srs(singbox, &recompiled, &rules, workspace)?;
    Ok((count, vec![recompiled]))
}

fn build_webrtc(
    root: &Path,
    singbox: &Path,
    workspace: &Path,
    source_version: u8,
) -> Result<(usize, Vec<PathBuf>), String> {
    match download_records(
        WEBRTC_SOURCES,
        |data| parse_lsr_records(data, RuleKind::Domain),
        MIN_WEBRTC_RULES,
    ) {
        Ok((records, used_url)) => {
            let srs = build_srs(
                singbox,
                &records,
                RuleKind::Domain,
                "Webrtc_domain.srs",
                workspace,
                source_version,
            )?;
            let yaml = build_egern(&records, RuleKind::Domain, "Webrtc_domain.yaml", workspace)?;
            println!("WebRTC: {} rules from {used_url}", records.len());
            Ok((records.len(), vec![yaml, srs]))
        }
        Err(err) => preserve_existing_srs(
            root,
            singbox,
            "Webrtc_domain.srs",
            workspace,
            source_version,
            &err,
        ),
    }
}

fn build_speedtest(
    root: &Path,
    singbox: &Path,
    workspace: &Path,
    source_version: u8,
) -> Result<(usize, Vec<PathBuf>), String> {
    let fetched = (|| -> Result<(Vec<Record>, String, String), String> {
        let (sukka_records, sukka_url) = download_records(
            SPEEDTEST_SUKKA_SOURCES,
            |data| singbox_source_records(data, "Sukka Speedtest"),
            1000,
        )?;
        let (metacubex_records, metacubex_url) = download_records(
            SPEEDTEST_METACUBEX_SOURCES,
            |data| singbox_source_records_allowing(data, "MetaCubeX Speedtest", &["domain_regex"]),
            200,
        )?;
        let mut combined =
            Vec::with_capacity(sukka_records.len() + metacubex_records.len() + SPEEDTEST_SUPPLEMENT.len());
        combined.extend(sukka_records);
        combined.extend(metacubex_records);
        combined.extend(
            SPEEDTEST_SUPPLEMENT
                .iter()
                .map(|&(rt, val)| (rt, val.to_string())),
        );
        let optimized = optimize_speedtest_records(&combined, MIN_SPEEDTEST_RULES)?;
        Ok((optimized, sukka_url, metacubex_url))
    })();

    match fetched {
        Ok((records, sukka_url, metacubex_url)) => {
            let srs = build_srs(
                singbox,
                &records,
                RuleKind::Domain,
                "Speedtest.srs",
                workspace,
                source_version,
            )?;
            let yaml = build_egern(&records, RuleKind::Domain, "Speedtest.yaml", workspace)?;
            let suffix_count = records
                .iter()
                .filter(|(rt, _)| *rt == RuleType::DomainSuffix)
                .count();
            let domain_count = records.len() - suffix_count;
            println!(
                "Speedtest: {} rules ({suffix_count} suffixes, {domain_count} domains) from {sukka_url} + {metacubex_url}",
                records.len()
            );
            Ok((records.len(), vec![yaml, srs]))
        }
        Err(err) => preserve_existing_srs(
            root,
            singbox,
            "Speedtest.srs",
            workspace,
            source_version,
            &err,
        ),
    }
}

fn build_telegram(
    singbox: &Path,
    workspace: &Path,
    source_version: u8,
) -> Result<HashMap<&'static str, (usize, Vec<PathBuf>)>, String> {
    let (official_bytes, official_url) = download_first(TELEGRAM_OFFICIAL_CIDR_SOURCES)?;
    let official = parse_telegram_official_cidrs(&official_bytes)?;
    println!(
        "Telegram official CIDR audit: {} dual-stack ranges; {official_url}",
        official.len()
    );

    let mut networks: HashMap<&'static str, Vec<IpNet>> = HashMap::new();
    let mut results: HashMap<&'static str, (usize, Vec<PathBuf>)> = HashMap::new();

    for (name, urls) in [
        ("TelegramSG", TELEGRAM_SG_SOURCES),
        ("TelegramNL", TELEGRAM_NL_SOURCES),
    ] {
        let (records, used_url) =
            download_records(urls, |data| parse_lsr_records(data, RuleKind::IpCidr), 1)?;
        let validated = validate_telegram_records(name, &records, &official)?;
        let srs = build_srs(
            singbox,
            &records,
            RuleKind::IpCidr,
            &format!("{name}.srs"),
            workspace,
            source_version,
        )?;
        let yaml = build_egern(
            &records,
            RuleKind::IpCidr,
            &format!("{name}.yaml"),
            workspace,
        )?;
        println!("{name}: {} rules from {used_url}", records.len());
        networks.insert(name, validated);
        results.insert(name, (records.len(), vec![yaml, srs]));
    }

    check_no_overlap(&networks["TelegramSG"], &networks["TelegramNL"])?;
    Ok(results)
}

fn atomic_replace(src: &Path, dst: &Path) -> Result<(), String> {
    let fname = dst
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let tmp = dst.with_file_name(format!(".{fname}.{}.tmp", std::process::id()));
    fs::copy(src, &tmp).map_err(|e| format!("failed to copy {fname}: {e}"))?;
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to replace {fname}: {err}"));
    }
    Ok(())
}

fn write_artifact_manifest(
    root: &Path,
    counts: &HashMap<&'static str, usize>,
    singbox: String,
    srs_version: u8,
) -> Result<(), String> {
    let mut rule_sets = IndexMap::new();
    for spec in ARTIFACT_SPECS {
        let &count = counts
            .get(spec.name)
            .ok_or_else(|| format!("missing generated rule count for {}", spec.name))?;
        let mut files = IndexMap::new();
        for filename in [spec.yaml_file, spec.srs_file] {
            let artifact = root.join(filename);
            if !artifact.is_file() {
                return Err(format!("missing generated artifact: {filename}"));
            }
            let data =
                fs::read(&artifact).map_err(|e| format!("failed to read {filename}: {e}"))?;
            files.insert(
                filename,
                FileMeta {
                    size: data.len(),
                    sha256: sha256_hex(&data),
                },
            );
        }
        rule_sets.insert(
            spec.name,
            RuleSetMeta {
                kind: spec.kind.as_str(),
                rules: count,
                files,
            },
        );
    }

    let manifest = Manifest {
        schema: 1,
        tools: ToolsMeta { sing_box: singbox },
        srs_version,
        rule_sets,
    };
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?
    );
    fs::write(root.join(".github/rule-artifacts.json"), text.as_bytes())
        .map_err(|e| format!("failed to write artifact manifest: {e}"))?;
    Ok(())
}

pub fn run_update(root: &Path) -> Result<(), String> {
    let temp = TempDirGuard::new("rule-update-")?;
    let workspace = temp.path();

    let singbox = download_singbox_binary(workspace)?;
    let version = singbox_version(&singbox)?;
    println!("Using {version}");
    let source_version = current_srs_source_version(&singbox)?;

    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    let mut artifacts: Vec<PathBuf> = Vec::new();

    let (ns_count, ns_files) = build_nodeseek(&singbox, workspace, source_version)?;
    counts.insert("NodeSeek", ns_count);
    artifacts.extend(ns_files);

    let (w_count, w_files) = build_webrtc(root, &singbox, workspace, source_version)?;
    counts.insert("WebRTC", w_count);
    artifacts.extend(w_files);

    let (st_count, st_files) = build_speedtest(root, &singbox, workspace, source_version)?;
    counts.insert("Speedtest", st_count);
    artifacts.extend(st_files);

    let tg_results = build_telegram(&singbox, workspace, source_version)?;
    for (name, (c, files)) in tg_results {
        counts.insert(name, c);
        artifacts.extend(files);
    }

    // 全部构建并通过校验后，才原子替换仓库根目录产物。
    for artifact in artifacts {
        let name = artifact
            .file_name()
            .ok_or_else(|| "invalid artifact filename".to_string())?;
        atomic_replace(&artifact, &root.join(name))?;
    }

    write_artifact_manifest(root, &counts, version, source_version)?;
    Ok(())
}
