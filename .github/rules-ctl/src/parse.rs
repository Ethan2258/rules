// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 ZHENG YI HENG

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;

use indexmap::IndexSet;
use ipnet::IpNet;
use regex_lite::Regex;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleKind {
    Domain,
    IpCidr,
}

impl RuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    IpCidr6,
}

pub type Record = (RuleType, String);

fn domain_entry_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:[A-Za-z0-9_*-]+\.)+[A-Za-z0-9_*-]+$").unwrap())
}

pub fn strip_bom(data: &[u8]) -> Result<&str, String> {
    let text = std::str::from_utf8(data).map_err(|e| format!("invalid UTF-8: {e}"))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

pub fn parse_ip_network(raw: &str, strict: bool) -> Result<IpNet, String> {
    let net = if raw.contains('/') {
        raw.parse::<IpNet>()
            .map_err(|_| format!("invalid network '{raw}'"))?
    } else {
        let addr = raw
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid network '{raw}'"))?;
        IpNet::from(addr)
    };
    let truncated = net.trunc();
    if strict && net != truncated {
        return Err(format!("invalid network '{raw}': host bits set"));
    }
    Ok(truncated)
}

pub fn net_version(net: &IpNet) -> u8 {
    match net {
        IpNet::V4(_) => 4,
        IpNet::V6(_) => 6,
    }
}

pub fn is_subnet_of(net: &IpNet, parent: &IpNet) -> bool {
    match (parent, net) {
        (IpNet::V4(p), IpNet::V4(n)) => p.contains(n),
        (IpNet::V6(p), IpNet::V6(n)) => p.contains(n),
        _ => false,
    }
}

pub fn networks_overlap(left: &IpNet, right: &IpNet) -> bool {
    is_subnet_of(left, right) || is_subnet_of(right, left)
}

pub fn parse_lsr_records(data: &[u8], kind: RuleKind) -> Result<Vec<Record>, String> {
    let text = strip_bom(data)?;
    let mut entries: Vec<Record> = Vec::new();
    let mut seen: IndexSet<Record> = IndexSet::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_number = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        if fields.len() < 2 {
            return Err(format!("line {line_number}: expected a rule with a value"));
        }
        let raw_type = fields[0].to_ascii_uppercase();
        let raw_value = fields[1];

        // HOST / HOST-SUFFIX 是 Loon 的别名，统一折叠避免输出重复。
        let canonical = match raw_type.as_str() {
            "HOST" => "DOMAIN",
            "HOST-SUFFIX" => "DOMAIN-SUFFIX",
            other => other,
        };

        let is_domain_type = matches!(canonical, "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD");
        let is_ip_type = matches!(canonical, "IP-CIDR" | "IP-CIDR6" | "IP-ASN");
        if !is_domain_type && !is_ip_type {
            return Err(format!(
                "line {line_number}: unsupported rule type {canonical}"
            ));
        }

        let accepted = match kind {
            RuleKind::Domain => is_domain_type,
            RuleKind::IpCidr => is_ip_type,
        };
        if !accepted {
            continue;
        }
        if raw_value.is_empty() {
            return Err(format!("line {line_number}: empty rule value"));
        }
        if canonical == "IP-ASN" {
            return Err(format!(
                "line {line_number}: IP-ASN cannot be represented losslessly by a sing-box rule set"
            ));
        }

        let stripped = raw_value.strip_prefix("*.").unwrap_or(raw_value);
        let stripped = stripped.strip_prefix('.').unwrap_or(stripped).trim();

        let (rule_type, normalized) = match canonical {
            "DOMAIN" | "DOMAIN-SUFFIX" => {
                let lower = stripped.to_ascii_lowercase();
                let clean = lower.trim_end_matches('.').to_string();
                if !domain_entry_regex().is_match(&clean) {
                    return Err(format!(
                        "line {line_number}: invalid domain value '{clean}'"
                    ));
                }
                let rt = if canonical == "DOMAIN" {
                    RuleType::Domain
                } else {
                    RuleType::DomainSuffix
                };
                (rt, clean)
            }
            "DOMAIN-KEYWORD" => (RuleType::DomainKeyword, stripped.to_ascii_lowercase()),
            "IP-CIDR" | "IP-CIDR6" => {
                let net = parse_ip_network(stripped, false)
                    .map_err(|_| format!("line {line_number}: invalid network '{stripped}'"))?;
                let expected_version = if canonical == "IP-CIDR6" { 6 } else { 4 };
                let actual_version = net_version(&net);
                if actual_version != expected_version {
                    return Err(format!(
                        "line {line_number}: {canonical} contains IPv{actual_version}"
                    ));
                }
                let rt = if canonical == "IP-CIDR6" {
                    RuleType::IpCidr6
                } else {
                    RuleType::IpCidr
                };
                (rt, net.to_string())
            }
            _ => unreachable!(),
        };

        let entry = (rule_type, normalized);
        if seen.insert(entry.clone()) {
            entries.push(entry);
        }
    }

    if entries.is_empty() {
        return Err(format!("source contains no {} rules", kind.as_str()));
    }
    Ok(entries)
}

pub fn singbox_source_records(data: &[u8], source_name: &str) -> Result<Vec<Record>, String> {
    singbox_source_records_allowing(data, source_name, &[])
}

pub fn singbox_source_records_allowing(
    data: &[u8],
    source_name: &str,
    ignored_fields: &[&str],
) -> Result<Vec<Record>, String> {
    let text = strip_bom(data).map_err(|e| format!("{source_name}: invalid rule-set JSON: {e}"))?;
    let source: Value = serde_json::from_str(text)
        .map_err(|e| format!("{source_name}: invalid rule-set JSON: {e}"))?;
    let rules = source
        .as_object()
        .and_then(|o| o.get("rules"))
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| format!("{source_name}: rule-set contains no rules"))?;

    let mut seen: IndexSet<Record> = IndexSet::new();
    let mut records: Vec<Record> = Vec::new();

    for rule in rules {
        let Some(map) = rule.as_object() else {
            return Err(format!("{source_name}: unsupported rule {rule}"));
        };
        if map.is_empty()
            || map
                .keys()
                .any(|k| k != "domain" && k != "domain_suffix" && !ignored_fields.contains(&k.as_str()))
        {
            return Err(format!("{source_name}: unsupported rule {rule}"));
        }
        for (field, rule_type) in [
            ("domain", RuleType::Domain),
            ("domain_suffix", RuleType::DomainSuffix),
        ] {
            let Some(raw_values) = map.get(field) else {
                continue;
            };
            let items: Vec<&Value> = match raw_values {
                Value::String(_) => vec![raw_values],
                Value::Array(arr) => arr.iter().collect(),
                _ => return Err(format!("{source_name}: invalid {field} value {raw_values}")),
            };
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(format!("{source_name}: invalid {field} value {item}"));
                };
                // 不剥离前导点：前导点会改变后缀匹配语义，应由正则拦截。
                let lower = s.to_ascii_lowercase();
                let clean = lower.trim_end_matches('.').to_string();
                if !domain_entry_regex().is_match(&clean) {
                    return Err(format!("{source_name}: invalid {field} value '{clean}'"));
                }
                let entry = (rule_type, clean);
                if seen.insert(entry.clone()) {
                    records.push(entry);
                }
            }
        }
    }

    if records.is_empty() {
        return Err(format!("{source_name}: rule-set contains no domain rules"));
    }
    Ok(records)
}

const SPEEDTEST_EXCLUDED_SUFFIXES: &[&str] = &[
    "skk.moe",
    "ipv6speedtest.eu",
    "pingtest.net",
    "ping-test.net",
    "cellmaps.com",
    "ekahau.cloud",
    "ekahau.com",
    "dns.ink",
];

const SPEEDTEST_EXCLUDED_DOMAINS: &[&str] = &[
    "172673828273027382738738.de",
    "dns.yesindiacommunications.in",
    "open.cachefly.net",
    "wifiman-stability-test.ubncloud.com",
];

const SPEEDTEST_DEDICATED_LABELS: &[&str] = &[
    "speedtest",
    "ookla",
    "ooklaserver",
    "openspeedtest",
    "librespeed",
];

const SPEEDTEST_TWO_PART_TLDS: &[&str] = &[
    "ac.cn", "ac.id", "ac.in", "ac.jp", "ac.kr", "ac.nz", "ac.th", "ac.uk", "ac.za", "ad.jp",
    "co.ao", "co.cr", "co.id", "co.il", "co.in", "co.jp", "co.ke", "co.kr", "co.mz", "co.nz",
    "co.th", "co.tz", "co.ug", "co.uk", "co.uz", "co.ve", "co.za", "co.zm", "co.zw", "com.ac",
    "com.ar", "com.au", "com.bd", "com.bh", "com.bo", "com.br", "com.cn", "com.co", "com.cy",
    "com.do", "com.ec", "com.eg", "com.es", "com.et", "com.gh", "com.gt", "com.hk", "com.hn",
    "com.hr", "com.jm", "com.jo", "com.kh", "com.kw", "com.lb", "com.ly", "com.mm", "com.mt",
    "com.mx", "com.my", "com.ng", "com.ni", "com.np", "com.om", "com.pa", "com.pe", "com.ph",
    "com.pk", "com.pl", "com.pr", "com.py", "com.qa", "com.sa", "com.sb", "com.sg", "com.sv",
    "com.tr", "com.tw", "com.ua", "com.uy", "com.ve", "com.vn", "ed.jp", "edu.au", "edu.br",
    "edu.cn", "edu.co", "edu.hk", "edu.in", "edu.my", "edu.pk", "edu.sg", "edu.tr", "edu.tw",
    "edu.vn", "eng.br", "esp.br", "eti.br", "go.jp", "gob.es", "gov.au", "gov.br", "gov.cn",
    "gov.in", "gov.tw", "gov.uk", "gr.jp", "idv.tw", "ind.br", "inf.br", "lg.jp", "med.br",
    "ne.jp", "net.au", "net.br", "net.cn", "net.co", "net.id", "net.il", "net.in", "net.lb",
    "net.my", "net.nz", "net.pk", "net.pl", "net.sa", "net.sg", "net.th", "net.tr", "net.tw",
    "net.ua", "net.za", "or.jp", "org.au", "org.br", "org.cn", "org.hk", "org.il", "org.in",
    "org.nz", "org.tw", "org.uk", "org.za", "psi.br", "srv.br", "tur.br",
];

fn speedtest_excluded_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:ipv[46]|dnsleak|ipleak|browserleak|webrtc|whatismyip|checkip|ipcheck|ipinfo|ipapi|ip-api|ipify|whois|whoer|scamalytics|pingtest|ping0|(?:^|[.-])(?:ip6|ipv6|test6|speed6|speedtest6\d*)(?:[.-]|$))",
        )
        .unwrap()
    })
}

fn has_ancestor_in_slice(host: &str, pool: &[&str]) -> bool {
    if pool.contains(&host) {
        return true;
    }
    host.char_indices()
        .filter(|&(_, ch)| ch == '.')
        .any(|(idx, _)| pool.contains(&&host[idx + 1..]))
}

fn has_ancestor_in_set(host: &str, pool: &HashSet<String>, proper: bool) -> bool {
    if !proper && pool.contains(host) {
        return true;
    }
    host.char_indices()
        .filter(|&(_, ch)| ch == '.')
        .any(|(idx, _)| pool.contains(&host[idx + 1..]))
}

pub fn optimize_speedtest_records(
    records: &[Record],
    minimum: usize,
) -> Result<Vec<Record>, String> {
    let mut suffixes: HashSet<String> = HashSet::new();
    let mut domains: HashSet<String> = HashSet::new();

    for (rule_type, raw_value) in records {
        let clean = raw_value.trim().trim_matches('.').to_ascii_lowercase();
        if !domain_entry_regex().is_match(&clean) {
            return Err(format!("Speedtest: invalid domain value '{raw_value}'"));
        }
        if SPEEDTEST_EXCLUDED_DOMAINS.contains(&clean.as_str())
            || has_ancestor_in_slice(&clean, SPEEDTEST_EXCLUDED_SUFFIXES)
            || speedtest_excluded_regex().is_match(&clean)
        {
            continue;
        }
        match rule_type {
            RuleType::DomainSuffix => {
                suffixes.insert(clean);
            }
            RuleType::Domain => {
                domains.insert(clean);
            }
            other => {
                return Err(format!("Speedtest: unsupported rule type {other:?}"));
            }
        }
    }

    // 多个精确节点共享专用测速子域时折叠为单条后缀规则，不向运营商主域折叠。
    let mut parent_counts: HashMap<String, usize> = HashMap::new();
    for host in &domains {
        let Some(dot) = host.find('.') else {
            continue;
        };
        let parent = &host[dot + 1..];
        let parts: Vec<&str> = parent.split('.').collect();
        if parts.len() < 3 {
            continue;
        }
        let tld2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        let min_labels = if SPEEDTEST_TWO_PART_TLDS.contains(&tld2.as_str()) {
            4
        } else {
            3
        };
        if parts.len() >= min_labels && SPEEDTEST_DEDICATED_LABELS.contains(&parts[0]) {
            *parent_counts.entry(parent.to_string()).or_insert(0) += 1;
        }
    }
    for (parent, count) in parent_counts {
        if count >= 2 {
            suffixes.insert(parent);
        }
    }

    let min_suffixes: BTreeSet<String> = suffixes
        .iter()
        .filter(|s| !has_ancestor_in_set(s, &suffixes, true))
        .cloned()
        .collect();
    let min_suffix_set: HashSet<String> = min_suffixes.iter().cloned().collect();
    let min_domains: BTreeSet<String> = domains
        .into_iter()
        .filter(|d| !has_ancestor_in_set(d, &min_suffix_set, false))
        .collect();

    let mut optimized: Vec<Record> = Vec::with_capacity(min_suffixes.len() + min_domains.len());
    for suffix in min_suffixes {
        optimized.push((RuleType::DomainSuffix, suffix));
    }
    for host in min_domains {
        optimized.push((RuleType::Domain, host));
    }

    if optimized.len() < minimum {
        return Err(format!(
            "Speedtest: expected at least {minimum} optimized rules, got {}",
            optimized.len()
        ));
    }
    Ok(optimized)
}

pub fn parse_telegram_official_cidrs(data: &[u8]) -> Result<Vec<IpNet>, String> {
    let text =
        strip_bom(data).map_err(|e| format!("Telegram official CIDR list is not UTF-8: {e}"))?;
    let mut networks = Vec::new();
    let mut has_v4 = false;
    let mut has_v6 = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_number = idx + 1;
        let value = raw_line.trim();
        if value.is_empty() {
            continue;
        }
        let net = parse_ip_network(value, true).map_err(|_| {
            format!("Telegram official CIDR line {line_number} is invalid: '{value}'")
        })?;
        match net {
            IpNet::V4(_) => has_v4 = true,
            IpNet::V6(_) => has_v6 = true,
        }
        networks.push(net);
    }

    if networks.len() < 10 || !has_v4 || !has_v6 {
        return Err(
            "Telegram official CIDR list is unexpectedly small or not dual-stack".to_string(),
        );
    }
    Ok(networks)
}

pub fn validate_telegram_records(
    name: &str,
    records: &[Record],
    official_networks: &[IpNet],
) -> Result<Vec<IpNet>, String> {
    let mut networks = Vec::with_capacity(records.len());
    let mut outside = Vec::new();
    for (_, value) in records {
        let net = parse_ip_network(value, true)?;
        if !official_networks.iter().any(|o| is_subnet_of(&net, o)) {
            outside.push(net.to_string());
        }
        networks.push(net);
    }
    if !outside.is_empty() {
        return Err(format!(
            "{name}: CIDRs outside Telegram official ranges: [{}]",
            outside.join(", ")
        ));
    }
    Ok(networks)
}

pub fn check_no_overlap(sg: &[IpNet], nl: &[IpNet]) -> Result<(), String> {
    let mut overlaps = Vec::new();
    for left in sg {
        for right in nl {
            if networks_overlap(left, right) {
                overlaps.push(format!("({left}, {right})"));
            }
        }
    }
    if !overlaps.is_empty() {
        return Err(format!(
            "Telegram SG/NL ranges overlap: [{}]",
            overlaps.join(", ")
        ));
    }
    Ok(())
}

pub fn records_to_egern_yaml(records: &[Record], kind: RuleKind) -> Result<String, String> {
    let mut lines: Vec<String> = Vec::new();
    if kind == RuleKind::IpCidr {
        lines.push("no_resolve: true".to_string());
    }

    let sections: [(&str, RuleType); 5] = [
        ("domain_suffix_set", RuleType::DomainSuffix),
        ("domain_set", RuleType::Domain),
        ("domain_keyword_set", RuleType::DomainKeyword),
        ("ip_cidr_set", RuleType::IpCidr),
        ("ip_cidr6_set", RuleType::IpCidr6),
    ];

    let initial_len = lines.len();
    for (key, target_type) in sections {
        let values: BTreeSet<&str> = records
            .iter()
            .filter(|(rt, _)| *rt == target_type)
            .map(|(_, v)| v.as_str())
            .collect();
        if !values.is_empty() {
            lines.push(format!("{key}:"));
            for v in values {
                lines.push(format!("  - {v}"));
            }
        }
    }

    if lines.len() == initial_len {
        return Err("source contains no rules for an Egern rule set".to_string());
    }
    Ok(format!("{}\n", lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_lsr_folds_host_strips_prefixes_and_skips_other_kind() {
        let raw = "\u{feff}# comment\n\
            HOST, Example.COM. # inline\n\
            DOMAIN, example.com\n\
            HOST-SUFFIX, *.Sub.Example.org.\n\
            DOMAIN-SUFFIX, .sub.example.org\n\
            IP-CIDR, 1.2.3.4/24, no-resolve\n";
        let records = parse_lsr_records(raw.as_bytes(), RuleKind::Domain).unwrap();
        assert_eq!(
            records,
            vec![
                (RuleType::Domain, "example.com".to_string()),
                (RuleType::DomainSuffix, "sub.example.org".to_string()),
            ]
        );
    }

    #[test]
    fn parse_lsr_rejects_ip_asn_and_wrong_ip_version() {
        assert!(parse_lsr_records(b"IP-ASN, 62041\n", RuleKind::IpCidr).is_err());
        assert!(parse_lsr_records(b"IP-CIDR, 2001:db8::/32\n", RuleKind::IpCidr).is_err());
        assert!(parse_lsr_records(b"IP-CIDR6, 91.108.16.0/22\n", RuleKind::IpCidr).is_err());
    }

    #[test]
    fn singbox_source_rejects_unknown_keys_and_leading_dot() {
        let bad_key = br#"{"rules":[{"domain_keyword":["foo"]}]}"#;
        assert!(singbox_source_records(bad_key, "NodeSeek").is_err());
        let leading_dot = br#"{"rules":[{"domain_suffix":[".nodeseek.com"]}]}"#;
        assert!(singbox_source_records(leading_dot, "NodeSeek").is_err());

        let good =
            br#"{"rules":[{"domain_suffix":["nodeseek.org","nodeseek.com","deepflood.com"]}]}"#;
        let records = singbox_source_records(good, "NodeSeek").unwrap();
        let yaml = records_to_egern_yaml(&records, RuleKind::Domain).unwrap();
        assert_eq!(
            yaml,
            "domain_suffix_set:\n  - deepflood.com\n  - nodeseek.com\n  - nodeseek.org\n"
        );
    }

    #[test]
    fn egern_ipcidr_yaml_matches_telegram_sg_format() {
        let raw =
            b"IP-CIDR, 91.108.56.1/22\nIP-CIDR, 91.108.16.0/22\nIP-CIDR6, 2001:b28:f23f::/48\n";
        let records = parse_lsr_records(raw, RuleKind::IpCidr).unwrap();
        let yaml = records_to_egern_yaml(&records, RuleKind::IpCidr).unwrap();
        assert_eq!(
            yaml,
            "no_resolve: true\nip_cidr_set:\n  - 91.108.16.0/22\n  - 91.108.56.0/22\nip_cidr6_set:\n  - 2001:b28:f23f::/48\n"
        );
    }

    #[test]
    fn telegram_cidr_audit_detects_outside_and_overlap() {
        let official: Vec<IpNet> = vec![
            "91.108.16.0/22".parse().unwrap(),
            "91.108.56.0/22".parse().unwrap(),
            "149.154.160.0/20".parse().unwrap(),
            "2001:b28:f23f::/48".parse().unwrap(),
        ];
        let valid_sg = vec![(RuleType::IpCidr, "91.108.16.0/22".to_string())];
        let sg_nets = validate_telegram_records("TelegramSG", &valid_sg, &official).unwrap();

        let outside = vec![(RuleType::IpCidr, "1.1.1.0/24".to_string())];
        assert!(validate_telegram_records("TelegramSG", &outside, &official).is_err());

        let overlap_nl: Vec<IpNet> = vec!["91.108.16.0/23".parse().unwrap()];
        assert!(check_no_overlap(&sg_nets, &overlap_nl).is_err());

        let disjoint_nl: Vec<IpNet> = vec!["149.154.160.0/20".parse().unwrap()];
        assert!(check_no_overlap(&sg_nets, &disjoint_nl).is_ok());
    }

    #[test]
    fn singbox_source_allowing_ignores_domain_regex() {
        let raw = br#"{"rules":[{"domain":["a.example.com"],"domain_suffix":["speedtest.net"],"domain_regex":["^foo$"]}]}"#;
        assert!(singbox_source_records(raw, "Speedtest").is_err());
        let records = singbox_source_records_allowing(raw, "Speedtest", &["domain_regex"]).unwrap();
        assert_eq!(
            records,
            vec![
                (RuleType::Domain, "a.example.com".to_string()),
                (RuleType::DomainSuffix, "speedtest.net".to_string()),
            ]
        );
    }

    #[test]
    fn optimize_speedtest_deduplicates_folds_and_filters() {
        let input = vec![
            (RuleType::DomainSuffix, "gfiber.com".to_string()),
            (RuleType::Domain, "www.gfiber.com".to_string()),
            (RuleType::DomainSuffix, "googlefiber.net".to_string()),
            (RuleType::DomainSuffix, "speed.googlefiber.net".to_string()),
            (RuleType::DomainSuffix, "librespeed.org".to_string()),
            (RuleType::DomainSuffix, "backend.librespeed.org".to_string()),
            (RuleType::Domain, "st01.speedtest.techminds.ca".to_string()),
            (RuleType::Domain, "st02.speedtest.techminds.ca".to_string()),
            (RuleType::Domain, "st01.rogers.com".to_string()),
            (RuleType::Domain, "st02.rogers.com".to_string()),
            (RuleType::Domain, "speed.coe.ad.jp".to_string()),
            (RuleType::DomainSuffix, "wifiman.ubncloud.com".to_string()),
            (RuleType::Domain, "wifiman-stability-test.ubncloud.com".to_string()),
            (RuleType::Domain, "this_ruleset_is_made_by_sukkaw.ruleset.skk.moe".to_string()),
            (RuleType::DomainSuffix, "ipinfo.io".to_string()),
            (RuleType::DomainSuffix, "test-ipv6.com".to_string()),
            (RuleType::Domain, "speedtest6.digimobil.es".to_string()),
            (RuleType::DomainSuffix, "pingtest.net".to_string()),
        ];
        let out = optimize_speedtest_records(&input, 1).unwrap();
        assert_eq!(
            out,
            vec![
                (RuleType::DomainSuffix, "gfiber.com".to_string()),
                (RuleType::DomainSuffix, "googlefiber.net".to_string()),
                (RuleType::DomainSuffix, "librespeed.org".to_string()),
                (RuleType::DomainSuffix, "speedtest.techminds.ca".to_string()),
                (RuleType::DomainSuffix, "wifiman.ubncloud.com".to_string()),
                (RuleType::Domain, "speed.coe.ad.jp".to_string()),
                (RuleType::Domain, "st01.rogers.com".to_string()),
                (RuleType::Domain, "st02.rogers.com".to_string()),
            ]
        );
    }
}
