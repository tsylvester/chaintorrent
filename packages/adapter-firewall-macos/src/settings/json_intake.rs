//! Bounded iterative JSON structural walk and strict typed field extractors for [`super::admit_macos_firewall_settings`].

use serde_json::{Map, Value};

use super::interface::{
    MAX_MACOS_SETTINGS_DOCUMENT_BYTES, MAX_MACOS_SETTINGS_JSON_DEPTH, MacosFirewallSettingsError,
    MacosFirewallSettingsField,
};

fn add_checked_bytes(current: usize, delta: usize) -> Result<usize, MacosFirewallSettingsError> {
    let Some(total) = current.checked_add(delta) else {
        return Err(MacosFirewallSettingsError::DocumentExceedsSizeCeiling {
            observed_bytes: usize::MAX,
            max_bytes: MAX_MACOS_SETTINGS_DOCUMENT_BYTES,
        });
    };
    if total > MAX_MACOS_SETTINGS_DOCUMENT_BYTES {
        return Err(MacosFirewallSettingsError::DocumentExceedsSizeCeiling {
            observed_bytes: total,
            max_bytes: MAX_MACOS_SETTINGS_DOCUMENT_BYTES,
        });
    }
    Ok(total)
}

pub(super) fn check_json_structural_bounds(root: &Value) -> Result<(), MacosFirewallSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1_usize)];
    let mut observed_bytes: usize = 0_usize;

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_MACOS_SETTINGS_JSON_DEPTH {
            return Err(MacosFirewallSettingsError::DocumentExceedsDepthCeiling {
                observed_depth: depth,
                max_depth: MAX_MACOS_SETTINGS_JSON_DEPTH,
            });
        }
        let added_bytes = match node {
            Value::Null => 4_usize,
            Value::Bool(true) => 4_usize,
            Value::Bool(false) => 5_usize,
            Value::Number(num) => num.to_string().len(),
            Value::String(text) => add_checked_bytes(text.len(), 2_usize)?,
            Value::Array(items) => {
                let next_depth = depth.checked_add(1_usize).ok_or(
                    MacosFirewallSettingsError::DocumentExceedsDepthCeiling {
                        observed_depth: usize::MAX,
                        max_depth: MAX_MACOS_SETTINGS_JSON_DEPTH,
                    },
                )?;
                for item in items {
                    stack.push((item, next_depth));
                }
                add_checked_bytes(items.len(), 2_usize)?
            }
            Value::Object(entries) => {
                let next_depth = depth.checked_add(1_usize).ok_or(
                    MacosFirewallSettingsError::DocumentExceedsDepthCeiling {
                        observed_depth: usize::MAX,
                        max_depth: MAX_MACOS_SETTINGS_JSON_DEPTH,
                    },
                )?;
                let mut header_bytes: usize = 2_usize;
                for (key, value) in entries {
                    let key_cost = add_checked_bytes(key.len(), 3_usize)?;
                    header_bytes = add_checked_bytes(header_bytes, key_cost)?;
                    stack.push((value, next_depth));
                }
                header_bytes
            }
        };
        observed_bytes = add_checked_bytes(observed_bytes, added_bytes)?;
    }
    Ok(())
}

pub(super) fn extract_optional_str(
    map: &Map<String, Value>,
    field: MacosFirewallSettingsField,
) -> Result<Option<&str>, MacosFirewallSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(MacosFirewallSettingsError::InvalidFieldType { field });
    };
    Ok(Some(text))
}

pub(super) fn extract_u16_value(
    value: &Value,
    field: MacosFirewallSettingsField,
) -> Result<u16, MacosFirewallSettingsError> {
    let Some(raw) = value.as_u64() else {
        return Err(MacosFirewallSettingsError::InvalidFieldType { field });
    };
    u16::try_from(raw).map_err(|_| MacosFirewallSettingsError::InvalidFieldType { field })
}

pub(super) fn extract_optional_u16(
    map: &Map<String, Value>,
    field: MacosFirewallSettingsField,
) -> Result<Option<u16>, MacosFirewallSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    extract_u16_value(value, field).map(Some)
}

pub(super) fn extract_optional_u8(
    map: &Map<String, Value>,
    field: MacosFirewallSettingsField,
) -> Result<Option<u8>, MacosFirewallSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(raw) = value.as_u64() else {
        return Err(MacosFirewallSettingsError::InvalidFieldType { field });
    };
    u8::try_from(raw)
        .map(Some)
        .map_err(|_| MacosFirewallSettingsError::InvalidFieldType { field })
}

pub(super) fn extract_optional_u64(
    map: &Map<String, Value>,
    field: MacosFirewallSettingsField,
) -> Result<Option<u64>, MacosFirewallSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(raw) = value.as_u64() else {
        return Err(MacosFirewallSettingsError::InvalidFieldType { field });
    };
    Ok(Some(raw))
}
