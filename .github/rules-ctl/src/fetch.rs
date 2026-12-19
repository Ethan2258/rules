// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 ZHENG YI HENG

use std::env;
use std::io::Read;
use std::thread;
use std::time::Duration;

use url::Url;

use crate::parse::Record;

pub const USER_AGENT: &str = "Ethan2258-rules-updater/1.0";
const FETCH_ATTEMPTS: usize = 3;
const MAX_DOWNLOAD_BYTES: u64 = 200 * 1024 * 1024;

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn fetch(url: &str, accept: &str) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(60))
        .build();
    let token = env::var("GITHUB_TOKEN").ok().filter(|v| !v.is_empty());
    let is_github_api = Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h == "api.github.com"))
        .unwrap_or(false);

    let mut last_error = String::new();
    for attempt in 0..FETCH_ATTEMPTS {
        let mut req = agent
            .get(url)
            .set("User-Agent", USER_AGENT)
            .set("Accept", accept);
        if is_github_api {
            if let Some(ref tok) = token {
                req = req.set("Authorization", &format!("Bearer {tok}"));
            }
        }

        let attempt_result = req.call().map_err(|e| e.to_string()).and_then(|resp| {
            let mut data = Vec::new();
            resp.into_reader()
                .take(MAX_DOWNLOAD_BYTES)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            let sample_len = data.len().min(512);
            let sample: Vec<u8> = data[..sample_len]
                .iter()
                .map(u8::to_ascii_lowercase)
                .collect();
            if contains_subslice(&sample, b"attention required")
                || contains_subslice(&sample, b"cf-chl-")
            {
                return Err("Cloudflare challenge page returned".to_string());
            }
            Ok(data)
        });

        match attempt_result {
            Ok(data) => return Ok(data),
            Err(err) => {
                last_error = err;
                if attempt + 1 < FETCH_ATTEMPTS {
                    thread::sleep(Duration::from_secs(1u64 << attempt));
                }
            }
        }
    }
    Err(format!(
        "download failed after {FETCH_ATTEMPTS} attempts: {last_error}"
    ))
}

pub fn download_first(urls: &[&str]) -> Result<(Vec<u8>, String), String> {
    let mut failures = Vec::new();
    for &url in urls {
        match fetch(url, "text/plain,*/*") {
            Ok(data) => return Ok((data, url.to_string())),
            Err(err) => failures.push(format!("{url}: {err}")),
        }
    }
    Err(failures.join("; "))
}

pub fn download_records<F>(
    urls: &[&str],
    parse: F,
    minimum: usize,
) -> Result<(Vec<Record>, String), String>
where
    F: Fn(&[u8]) -> Result<Vec<Record>, String>,
{
    let mut failures = Vec::new();
    for &url in urls {
        let attempt = fetch(url, "text/plain,*/*").and_then(|data| {
            let records = parse(&data)?;
            if records.len() < minimum {
                return Err(format!(
                    "expected at least {minimum} rules, received {}",
                    records.len()
                ));
            }
            Ok(records)
        });
        match attempt {
            Ok(records) => return Ok((records, url.to_string())),
            Err(err) => failures.push(format!("{url}: {err}")),
        }
    }
    Err(failures.join("; "))
}
