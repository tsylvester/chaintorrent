//! Iterative JSON nesting-depth guard and RFC 8259 duplicate object-key scanner for [`super`].

use std::collections::BTreeSet;

use serde_json::Value;

use super::interface::{AppleNotarizationVerifierSettingsError, MAX_SETTINGS_JSON_DEPTH};

/// Iterative container-nesting depth guard refusing JSON documents deeper than [`MAX_SETTINGS_JSON_DEPTH`].
pub(super) fn check_json_depth(
    payload: &Value,
) -> Result<(), AppleNotarizationVerifierSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(payload, 0)];
    let mut max_depth_seen: usize = 0;

    while let Some((current, depth)) = stack.pop() {
        match current {
            Value::Object(map) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > max_depth_seen {
                    max_depth_seen = next_depth;
                }
                for child in map.values() {
                    stack.push((child, next_depth));
                }
            }
            Value::Array(items) => {
                let next_depth = depth.saturating_add(1);
                if next_depth > max_depth_seen {
                    max_depth_seen = next_depth;
                }
                for child in items {
                    stack.push((child, next_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                if depth > max_depth_seen {
                    max_depth_seen = depth;
                }
            }
        }
    }

    if max_depth_seen > MAX_SETTINGS_JSON_DEPTH {
        return Err(
            AppleNotarizationVerifierSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
                actual_depth: max_depth_seen,
            },
        );
    }

    Ok(())
}

enum JsonContainerFrame {
    Object {
        keys: BTreeSet<String>,
        expecting_key: bool,
    },
    Array,
}

fn scan_json_string_end(bytes: &[u8], start_quote: usize) -> Option<usize> {
    let mut idx = start_quote.saturating_add(1);
    let mut escaped = false;
    while let Some(&byte) = bytes.get(idx) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Some(idx);
        }
        idx = idx.saturating_add(1);
    }
    None
}

/// Iterative RFC 8259 duplicate-key scanner run over syntactically valid JSON text prior to value admission.
pub(super) fn reject_duplicate_json_keys(
    text: &str,
) -> Result<(), AppleNotarizationVerifierSettingsError> {
    let bytes = text.as_bytes();
    let mut frames: Vec<JsonContainerFrame> = Vec::new();
    let mut idx: usize = 0;

    while let Some(&byte) = bytes.get(idx) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {
                idx = idx.saturating_add(1);
            }
            b'{' => {
                frames.push(JsonContainerFrame::Object {
                    keys: BTreeSet::new(),
                    expecting_key: true,
                });
                idx = idx.saturating_add(1);
            }
            b'}' | b']' => {
                let _ = frames.pop();
                idx = idx.saturating_add(1);
            }
            b'[' => {
                frames.push(JsonContainerFrame::Array);
                idx = idx.saturating_add(1);
            }
            b',' => {
                if let Some(JsonContainerFrame::Object { expecting_key, .. }) = frames.last_mut() {
                    *expecting_key = true;
                }
                idx = idx.saturating_add(1);
            }
            b':' => {
                if let Some(JsonContainerFrame::Object { expecting_key, .. }) = frames.last_mut() {
                    *expecting_key = false;
                }
                idx = idx.saturating_add(1);
            }
            b'"' => {
                let Some(end_quote) = scan_json_string_end(bytes, idx) else {
                    return Err(AppleNotarizationVerifierSettingsError::MalformedJsonDocument);
                };
                let next_idx = end_quote.saturating_add(1);
                if let Some(JsonContainerFrame::Object {
                    keys,
                    expecting_key,
                }) = frames.last_mut()
                    && *expecting_key
                {
                    let Some(raw_slice) = text.get(idx..next_idx) else {
                        return Err(AppleNotarizationVerifierSettingsError::MalformedJsonDocument);
                    };
                    let Ok(decoded_key) = serde_json::from_str::<String>(raw_slice) else {
                        return Err(AppleNotarizationVerifierSettingsError::MalformedJsonDocument);
                    };
                    if !keys.insert(decoded_key.clone()) {
                        return Err(AppleNotarizationVerifierSettingsError::DuplicateJsonKey {
                            key: decoded_key,
                        });
                    }
                    *expecting_key = false;
                }
                idx = next_idx;
            }
            _ => {
                idx = idx.saturating_add(1);
            }
        }
    }

    Ok(())
}
