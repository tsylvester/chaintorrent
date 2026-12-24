//! Single-pass, non-recursive bounded JSON duplicate-key scanner attributing key smuggling to the exact offending [`ConfigurationSectionKind`].

use std::collections::BTreeSet;

use crate::error::ConfigurationSectionKind;

const MAX_JSON_SCAN_NESTING_DEPTH: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjectExpect {
    KeyOrClose,
    Colon,
    Value,
    CommaOrClose,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArrayExpect {
    ValueOrClose,
    CommaOrClose,
}

enum ContainerFrame {
    Object {
        section: ConfigurationSectionKind,
        keys: BTreeSet<String>,
        expect: ObjectExpect,
        last_key: Option<String>,
    },
    Array {
        section: ConfigurationSectionKind,
        expect: ArrayExpect,
    },
}

fn child_section_for_parent(parent: Option<&ContainerFrame>) -> ConfigurationSectionKind {
    let Some(frame) = parent else {
        return ConfigurationSectionKind::RootObject;
    };
    match frame {
        ContainerFrame::Object {
            section, last_key, ..
        } => match (*section, last_key.as_deref()) {
            (ConfigurationSectionKind::RootObject, Some("schema_version")) => {
                ConfigurationSectionKind::SchemaVersion
            }
            (ConfigurationSectionKind::RootObject, Some("stages")) => {
                ConfigurationSectionKind::Stages
            }
            (ConfigurationSectionKind::RootObject, Some("edges")) => {
                ConfigurationSectionKind::Edges
            }
            (ConfigurationSectionKind::RootObject, Some("member_settings")) => {
                ConfigurationSectionKind::MemberSettings
            }
            (ConfigurationSectionKind::StageEntry, Some("parameters")) => {
                ConfigurationSectionKind::StageParameters
            }
            (other, _) => other,
        },
        ContainerFrame::Array { section, .. } => match *section {
            ConfigurationSectionKind::Stages => ConfigurationSectionKind::StageEntry,
            ConfigurationSectionKind::Edges => ConfigurationSectionKind::EdgeEntry,
            ConfigurationSectionKind::RootObject
            | ConfigurationSectionKind::SchemaVersion
            | ConfigurationSectionKind::StageEntry
            | ConfigurationSectionKind::StageParameters
            | ConfigurationSectionKind::EdgeEntry
            | ConfigurationSectionKind::MemberSettings => *section,
        },
    }
}

fn current_section(stack: &[ContainerFrame]) -> ConfigurationSectionKind {
    match stack.last() {
        Some(ContainerFrame::Object { section, .. } | ContainerFrame::Array { section, .. }) => {
            *section
        }
        None => ConfigurationSectionKind::RootObject,
    }
}

fn skip_whitespace(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    while let Some(&byte) = bytes.get(pos) {
        if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
            match pos.checked_add(1) {
                Some(next) => pos = next,
                None => break,
            }
        } else {
            break;
        }
    }
    pos
}

fn scan_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut idx = start.checked_add(1)?;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'\\' {
            idx = idx.checked_add(2)?;
        } else if byte == b'"' {
            return idx.checked_add(1);
        } else {
            idx = idx.checked_add(1)?;
        }
    }
    None
}

fn skip_primitive(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    while let Some(&byte) = bytes.get(pos) {
        if matches!(
            byte,
            b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']' | b':'
        ) {
            break;
        }
        match pos.checked_add(1) {
            Some(next) => pos = next,
            None => break,
        }
    }
    pos
}

fn mark_parent_value_completed(stack: &mut [ContainerFrame]) {
    if let Some(frame) = stack.last_mut() {
        match frame {
            ContainerFrame::Object {
                expect, last_key, ..
            } => {
                *expect = ObjectExpect::CommaOrClose;
                *last_key = None;
            }
            ContainerFrame::Array { expect, .. } => {
                *expect = ArrayExpect::CommaOrClose;
            }
        }
    }
}

/// Scans a syntactically valid UTF-8 JSON buffer in a single non-recursive bounded pass, returning `Err(section)` on any duplicate object key (including Unicode-escaped duplicates).
pub(super) fn scan_for_duplicate_json_keys(
    raw_bytes: &[u8],
) -> Result<(), ConfigurationSectionKind> {
    let Ok(raw_str) = std::str::from_utf8(raw_bytes) else {
        return Err(ConfigurationSectionKind::RootObject);
    };
    let bytes = raw_str.as_bytes();
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut pos = 0_usize;

    loop {
        pos = skip_whitespace(bytes, pos);
        let Some(&byte) = bytes.get(pos) else {
            return Ok(());
        };

        match byte {
            b'{' => {
                let next_section = child_section_for_parent(stack.last());
                let next_depth = stack.len().checked_add(1).ok_or(next_section)?;
                if next_depth > MAX_JSON_SCAN_NESTING_DEPTH {
                    return Err(next_section);
                }
                stack.push(ContainerFrame::Object {
                    section: next_section,
                    keys: BTreeSet::new(),
                    expect: ObjectExpect::KeyOrClose,
                    last_key: None,
                });
                pos = pos.checked_add(1).ok_or(next_section)?;
            }
            b'[' => {
                let next_section = child_section_for_parent(stack.last());
                let next_depth = stack.len().checked_add(1).ok_or(next_section)?;
                if next_depth > MAX_JSON_SCAN_NESTING_DEPTH {
                    return Err(next_section);
                }
                stack.push(ContainerFrame::Array {
                    section: next_section,
                    expect: ArrayExpect::ValueOrClose,
                });
                pos = pos.checked_add(1).ok_or(next_section)?;
            }
            b'}' | b']' => {
                let section = current_section(&stack);
                stack.pop();
                mark_parent_value_completed(&mut stack);
                pos = pos.checked_add(1).ok_or(section)?;
            }
            b':' => {
                let section = current_section(&stack);
                if let Some(ContainerFrame::Object { expect, .. }) = stack.last_mut() {
                    *expect = ObjectExpect::Value;
                }
                pos = pos.checked_add(1).ok_or(section)?;
            }
            b',' => {
                let section = current_section(&stack);
                if let Some(frame) = stack.last_mut() {
                    match frame {
                        ContainerFrame::Object {
                            expect, last_key, ..
                        } => {
                            *expect = ObjectExpect::KeyOrClose;
                            *last_key = None;
                        }
                        ContainerFrame::Array { expect, .. } => {
                            *expect = ArrayExpect::ValueOrClose;
                        }
                    }
                }
                pos = pos.checked_add(1).ok_or(section)?;
            }
            b'"' => {
                let section = current_section(&stack);
                let end = scan_string_end(bytes, pos).ok_or(section)?;
                let is_object_key = matches!(
                    stack.last(),
                    Some(ContainerFrame::Object {
                        expect: ObjectExpect::KeyOrClose,
                        ..
                    })
                );
                if is_object_key {
                    let raw_key_slice = raw_str.get(pos..end).ok_or(section)?;
                    let decoded_key =
                        serde_json::from_str::<String>(raw_key_slice).map_err(|_| section)?;
                    if let Some(ContainerFrame::Object {
                        section: obj_section,
                        keys,
                        expect,
                        last_key,
                    }) = stack.last_mut()
                    {
                        if !keys.insert(decoded_key.clone()) {
                            return Err(*obj_section);
                        }
                        *last_key = Some(decoded_key);
                        *expect = ObjectExpect::Colon;
                    }
                } else {
                    mark_parent_value_completed(&mut stack);
                }
                pos = end;
            }
            _ => {
                let next_pos = skip_primitive(bytes, pos);
                if next_pos == pos {
                    return Err(current_section(&stack));
                }
                mark_parent_value_completed(&mut stack);
                pos = next_pos;
            }
        }
    }
}
