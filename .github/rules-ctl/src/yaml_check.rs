// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 ZHENG YI HENG

use std::collections::HashSet;

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;
use yaml_rust2::{Yaml, YamlLoader};

enum Frame {
    Seq,
    Map {
        expect_key: bool,
        keys: HashSet<String>,
        complex_key_depth: usize,
    },
}

struct DuplicateKeyChecker {
    stack: Vec<Frame>,
    error: Option<String>,
}

impl DuplicateKeyChecker {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            error: None,
        }
    }

    fn finish_value_in_parent(&mut self) {
        if let Some(Frame::Map {
            expect_key,
            complex_key_depth,
            ..
        }) = self.stack.last_mut()
        {
            if *complex_key_depth == 0 {
                *expect_key = !*expect_key;
            }
        }
    }

    fn in_complex_key(&self) -> bool {
        matches!(
            self.stack.last(),
            Some(Frame::Map {
                expect_key: true,
                complex_key_depth,
                ..
            }) if *complex_key_depth > 0
        )
    }
}

impl MarkedEventReceiver for DuplicateKeyChecker {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::MappingStart(..) => {
                if let Some(Frame::Map {
                    expect_key: true,
                    complex_key_depth,
                    ..
                }) = self.stack.last_mut()
                {
                    *complex_key_depth += 1;
                    return;
                }
                self.stack.push(Frame::Map {
                    expect_key: true,
                    keys: HashSet::new(),
                    complex_key_depth: 0,
                });
            }
            Event::MappingEnd => {
                if self.in_complex_key() {
                    if let Some(Frame::Map {
                        expect_key,
                        complex_key_depth,
                        ..
                    }) = self.stack.last_mut()
                    {
                        *complex_key_depth -= 1;
                        if *complex_key_depth == 0 {
                            *expect_key = false;
                        }
                    }
                    return;
                }
                self.stack.pop();
                self.finish_value_in_parent();
            }
            Event::SequenceStart(..) => {
                if let Some(Frame::Map {
                    expect_key: true,
                    complex_key_depth,
                    ..
                }) = self.stack.last_mut()
                {
                    *complex_key_depth += 1;
                    return;
                }
                self.stack.push(Frame::Seq);
            }
            Event::SequenceEnd => {
                if self.in_complex_key() {
                    if let Some(Frame::Map {
                        expect_key,
                        complex_key_depth,
                        ..
                    }) = self.stack.last_mut()
                    {
                        *complex_key_depth -= 1;
                        if *complex_key_depth == 0 {
                            *expect_key = false;
                        }
                    }
                    return;
                }
                self.stack.pop();
                self.finish_value_in_parent();
            }
            Event::Scalar(val, _, _, _) => {
                if let Some(Frame::Map {
                    expect_key,
                    keys,
                    complex_key_depth,
                }) = self.stack.last_mut()
                {
                    if *complex_key_depth == 0 {
                        if *expect_key {
                            if val != "<<" && !keys.insert(val.clone()) {
                                self.error = Some(format!(
                                    "found duplicate key '{}' at line {}, column {}",
                                    val,
                                    mark.line(),
                                    mark.col() + 1
                                ));
                                return;
                            }
                            *expect_key = false;
                        } else {
                            *expect_key = true;
                        }
                    }
                }
            }
            Event::Alias(_) => {
                self.finish_value_in_parent();
            }
            _ => {}
        }
    }
}

/// 解析 YAML 文档并严格拒绝任意 Mapping 内的重复键。
pub fn parse_yaml_unique(text: &str) -> Result<Yaml, String> {
    let mut checker = DuplicateKeyChecker::new();
    let mut parser = Parser::new_from_str(text);
    parser
        .load(&mut checker, false)
        .map_err(|e| format!("YAML scan/parse error: {e}"))?;
    if let Some(err) = checker.error {
        return Err(err);
    }
    let mut docs = YamlLoader::load_from_str(text).map_err(|e| format!("YAML load error: {e}"))?;
    Ok(if docs.is_empty() {
        Yaml::Null
    } else {
        docs.remove(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_in_top_level_and_nested_maps() {
        let top_dup = "a: 1\na: 2\n";
        assert!(parse_yaml_unique(top_dup)
            .unwrap_err()
            .contains("duplicate key 'a'"));

        let nested_dup = "outer:\n  x:\n    - 1\n  x:\n    - 2\n";
        assert!(parse_yaml_unique(nested_dup)
            .unwrap_err()
            .contains("duplicate key 'x'"));
    }

    #[test]
    fn accepts_valid_workflow_and_egern_yaml() {
        let egern = "no_resolve: true\nip_cidr_set:\n  - 91.108.16.0/22\n";
        let doc = parse_yaml_unique(egern).unwrap();
        assert_eq!(doc["no_resolve"].as_bool(), Some(true));

        let wf = "name: test\non:\n  schedule:\n    - cron: \"41 * * * *\"\n  workflow_dispatch:\njobs:\n  a:\n    steps:\n      - name: s1\n      - name: s2\n";
        let wf_doc = parse_yaml_unique(wf).unwrap();
        assert_eq!(
            wf_doc["on"]["schedule"][0]["cron"].as_str(),
            Some("41 * * * *")
        );
    }
}
