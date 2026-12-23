use std::collections::HashSet;

use saphyr_parser::{Event, Parser, ScalarStyle};

use crate::error::{Error, Result};

/// Maximum accepted YAML policy file size (256 KiB).
pub const MAX_YAML_BYTES: usize = 256 * 1024;
const MAX_NESTING_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub(crate) enum YamlVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<YamlVal>),
    Map(Vec<(String, YamlVal)>),
}

enum Container {
    Seq(Vec<YamlVal>),
    Map {
        entries: Vec<(String, YamlVal)>,
        seen_keys: HashSet<String>,
        pending_key: Option<String>,
    },
}

/// Parses a single YAML document into `YamlVal`, rejecting multi-doc streams, anchors,
/// aliases, tags, merge keys (`<<`), duplicate keys, non-string keys, and excessive nesting.
pub(crate) fn parse_strict_yaml(source: &str, label: &str) -> Result<YamlVal> {
    if source.len() > MAX_YAML_BYTES {
        return Err(Error::usage(format!(
            "{label}: YAML file exceeds {MAX_YAML_BYTES} byte limit"
        )));
    }
    let mut parser = Parser::new_from_str(source);
    let mut stack = Vec::new();
    let mut doc_count = 0usize;
    let mut root = None;

    for item in &mut parser {
        let (event, span) =
            item.map_err(|e| Error::usage(format!("{label}: YAML parse error: {e}")))?;
        let line = span.start.line();
        match event {
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd | Event::Nothing => {}
            Event::DocumentStart(_) => {
                doc_count += 1;
                if doc_count > 1 {
                    return Err(Error::usage(format!(
                        "{label}:{line}: multiple YAML documents are not allowed"
                    )));
                }
            }
            Event::Alias(_) => {
                return Err(Error::usage(format!(
                    "{label}:{line}: YAML aliases are not allowed"
                )));
            }
            Event::SequenceStart(anchor, tag) => {
                reject_anchor_or_tag(anchor, tag.is_some(), label, line)?;
                if stack.len() >= MAX_NESTING_DEPTH {
                    return Err(Error::usage(format!("{label}:{line}: YAML nesting too deep")));
                }
                stack.push(Container::Seq(Vec::new()));
            }
            Event::MappingStart(anchor, tag) => {
                reject_anchor_or_tag(anchor, tag.is_some(), label, line)?;
                if stack.len() >= MAX_NESTING_DEPTH {
                    return Err(Error::usage(format!("{label}:{line}: YAML nesting too deep")));
                }
                stack.push(Container::Map {
                    entries: Vec::new(),
                    seen_keys: HashSet::new(),
                    pending_key: None,
                });
            }
            Event::SequenceEnd => {
                let val = match stack.pop() {
                    Some(Container::Seq(v)) => YamlVal::Seq(v),
                    _ => {
                        return Err(Error::usage(format!(
                            "{label}:{line}: mismatched sequence end"
                        )));
                    }
                };
                push_value(&mut stack, &mut root, val, label, line)?;
            }
            Event::MappingEnd => {
                let val = match stack.pop() {
                    Some(Container::Map {
                        entries,
                        pending_key: None,
                        ..
                    }) => YamlVal::Map(entries),
                    _ => {
                        return Err(Error::usage(format!(
                            "{label}:{line}: mismatched mapping end"
                        )));
                    }
                };
                push_value(&mut stack, &mut root, val, label, line)?;
            }
            Event::Scalar(raw, style, anchor, tag) => {
                reject_anchor_or_tag(anchor, tag.is_some(), label, line)?;
                let val = parse_scalar(&raw, style);
                push_value(&mut stack, &mut root, val, label, line)?;
            }
        }
    }

    root.ok_or_else(|| Error::usage(format!("{label}: empty YAML document")))
}

fn reject_anchor_or_tag(anchor: usize, has_tag: bool, label: &str, line: usize) -> Result<()> {
    if anchor != 0 {
        return Err(Error::usage(format!(
            "{label}:{line}: YAML anchors are not allowed"
        )));
    }
    if has_tag {
        return Err(Error::usage(format!(
            "{label}:{line}: explicit YAML tags are not allowed"
        )));
    }
    Ok(())
}

fn parse_scalar(raw: &str, style: ScalarStyle) -> YamlVal {
    if style != ScalarStyle::Plain {
        return YamlVal::Str(raw.to_string());
    }
    match raw {
        "" | "null" | "Null" | "NULL" | "~" => YamlVal::Null,
        "true" | "True" | "TRUE" => YamlVal::Bool(true),
        "false" | "False" | "FALSE" => YamlVal::Bool(false),
        _ => match raw.parse::<i64>() {
            Ok(n) => YamlVal::Int(n),
            Err(_) => YamlVal::Str(raw.to_string()),
        },
    }
}

fn push_value(
    stack: &mut [Container],
    root: &mut Option<YamlVal>,
    val: YamlVal,
    label: &str,
    line: usize,
) -> Result<()> {
    let Some(top) = stack.last_mut() else {
        *root = Some(val);
        return Ok(());
    };
    match top {
        Container::Seq(items) => {
            items.push(val);
            Ok(())
        }
        Container::Map {
            entries,
            seen_keys,
            pending_key,
        } => {
            if let Some(key) = pending_key.take() {
                entries.push((key, val));
                return Ok(());
            }
            let YamlVal::Str(key) = val else {
                return Err(Error::usage(format!(
                    "{label}:{line}: YAML mapping keys must be strings"
                )));
            };
            if key == "<<" {
                return Err(Error::usage(format!(
                    "{label}:{line}: YAML merge keys ('<<') are not allowed"
                )));
            }
            if !seen_keys.insert(key.clone()) {
                return Err(Error::usage(format!(
                    "{label}:{line}: duplicate YAML key '{key}'"
                )));
            }
            *pending_key = Some(key);
            Ok(())
        }
    }
}

pub(crate) fn expect_map(val: YamlVal, label: &str, field: &str) -> Result<Vec<(String, YamlVal)>> {
    match val {
        YamlVal::Map(m) => Ok(m),
        _ => Err(Error::usage(format!("{label}: '{field}' must be a mapping"))),
    }
}

pub(crate) fn expect_str(val: YamlVal, label: &str, field: &str) -> Result<String> {
    match val {
        YamlVal::Str(s) => Ok(s),
        _ => Err(Error::usage(format!("{label}: '{field}' must be a string"))),
    }
}

pub(crate) fn expect_opt_str(val: YamlVal, label: &str, field: &str) -> Result<Option<String>> {
    match val {
        YamlVal::Null => Ok(None),
        YamlVal::Str(s) => Ok(Some(s)),
        _ => Err(Error::usage(format!(
            "{label}: '{field}' must be a string or null"
        ))),
    }
}

pub(crate) fn expect_bool(val: YamlVal, label: &str, field: &str) -> Result<bool> {
    match val {
        YamlVal::Bool(b) => Ok(b),
        _ => Err(Error::usage(format!("{label}: '{field}' must be a boolean"))),
    }
}

pub(crate) fn expect_int(val: YamlVal, label: &str, field: &str) -> Result<i64> {
    match val {
        YamlVal::Int(n) => Ok(n),
        _ => Err(Error::usage(format!("{label}: '{field}' must be an integer"))),
    }
}

pub(crate) fn expect_opt_usize(val: YamlVal, label: &str, field: &str) -> Result<Option<usize>> {
    match val {
        YamlVal::Null => Ok(None),
        YamlVal::Int(n) if n >= 0 => Ok(Some(n as usize)),
        _ => Err(Error::usage(format!(
            "{label}: '{field}' must be a non-negative integer or null"
        ))),
    }
}

pub(crate) fn expect_str_list(val: YamlVal, label: &str, field: &str) -> Result<Vec<String>> {
    match val {
        YamlVal::Seq(items) => items
            .into_iter()
            .map(|item| expect_str(item, label, field))
            .collect(),
        _ => Err(Error::usage(format!(
            "{label}: '{field}' must be a list of strings"
        ))),
    }
}
