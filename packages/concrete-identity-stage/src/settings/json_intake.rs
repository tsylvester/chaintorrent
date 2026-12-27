//! Bounded pre-parse JSON lexical scanner and `serde_json::Value` narrowing admission for [`super::IdentityStageSettings`] (`XA-01`).

use std::collections::BTreeSet;

use identity_stage_port::declaration::IdentitySubmissionMode;
use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::interface::{
    Argon2idOverrideField, Argon2idParameterSet, Argon2idParameterSetConstructorParams,
    Argon2idParameterSetReturn, Argon2idPresetIdentifier, CustodyUpgradeVersionPolicy,
    DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS, DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS,
    DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS, DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION,
    DEFAULT_MIN_CUSTODY_ADAPTER_VERSION, DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    DEFAULT_QUORUM_AGREEMENT_THRESHOLD, DEFAULT_QUORUM_ENDPOINT_COUNT,
    DEFAULT_TAU_SOFT_FRESHNESS_SECONDS, IdentityStageSettings,
    IdentityStageSettingsConstructorParams, IdentityStageSettingsError, IdentityStageSettingsField,
    IdentityStageSettingsReturn, IdentityStageSettingsSchemaVersion, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_KEY_COUNT,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObjectLexState {
    KeyOrEnd,
    Key,
    Colon,
    Value,
    CommaOrEnd,
}

#[derive(Debug)]
struct ObjectFrame {
    state: ObjectLexState,
    seen_keys: BTreeSet<String>,
}

#[derive(Debug)]
enum ContainerFrame {
    Object(ObjectFrame),
    Array,
}

fn scan_json_string_end(
    bytes: &[u8],
    start_quote_idx: usize,
) -> Result<usize, IdentityStageSettingsError> {
    let mut idx = start_quote_idx.saturating_add(1);
    let mut escaped = false;
    while let Some(&byte) = bytes.get(idx) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Ok(idx);
        }
        idx = idx.saturating_add(1);
    }
    Err(IdentityStageSettingsError::MalformedJsonSyntax)
}

fn mark_parent_value_consumed(stack: &mut [ContainerFrame]) {
    if let Some(ContainerFrame::Object(parent)) = stack.last_mut()
        && parent.state == ObjectLexState::Value
    {
        parent.state = ObjectLexState::CommaOrEnd;
    }
}

fn prescan_json_depth_and_duplicate_keys(
    json_text: &str,
) -> Result<(), IdentityStageSettingsError> {
    let bytes = json_text.as_bytes();
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut idx: usize = 0;

    while let Some(&byte) = bytes.get(idx) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {
                idx = idx.saturating_add(1);
            }
            b'{' => {
                stack.push(ContainerFrame::Object(ObjectFrame {
                    state: ObjectLexState::KeyOrEnd,
                    seen_keys: BTreeSet::new(),
                }));
                if stack.len() > MAX_SETTINGS_JSON_DEPTH {
                    return Err(IdentityStageSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                idx = idx.saturating_add(1);
            }
            b'[' => {
                stack.push(ContainerFrame::Array);
                if stack.len() > MAX_SETTINGS_JSON_DEPTH {
                    return Err(IdentityStageSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                idx = idx.saturating_add(1);
            }
            b'}' | b']' => {
                let _ = stack.pop();
                mark_parent_value_consumed(&mut stack);
                idx = idx.saturating_add(1);
            }
            b':' => {
                if let Some(ContainerFrame::Object(frame)) = stack.last_mut()
                    && frame.state == ObjectLexState::Colon
                {
                    frame.state = ObjectLexState::Value;
                }
                idx = idx.saturating_add(1);
            }
            b',' => {
                if let Some(ContainerFrame::Object(frame)) = stack.last_mut() {
                    frame.state = ObjectLexState::Key;
                }
                idx = idx.saturating_add(1);
            }
            b'"' => {
                let end_quote_idx = scan_json_string_end(bytes, idx)?;
                let next_idx = end_quote_idx.saturating_add(1);
                let is_key = matches!(
                    stack.last(),
                    Some(ContainerFrame::Object(frame))
                        if frame.state == ObjectLexState::KeyOrEnd
                            || frame.state == ObjectLexState::Key
                );
                if is_key {
                    let Some(raw_literal) = json_text.get(idx..next_idx) else {
                        return Err(IdentityStageSettingsError::MalformedJsonSyntax);
                    };
                    let Ok(decoded_key) = serde_json::from_str::<String>(raw_literal) else {
                        return Err(IdentityStageSettingsError::MalformedJsonSyntax);
                    };
                    if let Some(ContainerFrame::Object(frame)) = stack.last_mut() {
                        if !frame.seen_keys.insert(decoded_key.clone()) {
                            return Err(IdentityStageSettingsError::DuplicateJsonKey {
                                key: decoded_key,
                            });
                        }
                        frame.state = ObjectLexState::Colon;
                    }
                } else {
                    mark_parent_value_consumed(&mut stack);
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

fn validate_json_value_structure(
    value: &serde_json::Value,
    current_depth: usize,
    total_keys: &mut usize,
) -> Result<(), IdentityStageSettingsError> {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Array(items) => {
            let next_depth = current_depth.saturating_add(1);
            if next_depth > MAX_SETTINGS_JSON_DEPTH {
                return Err(IdentityStageSettingsError::JsonDepthExceedsMaximum {
                    max_depth: MAX_SETTINGS_JSON_DEPTH,
                });
            }
            for item in items {
                validate_json_value_structure(item, next_depth, total_keys)?;
            }
            Ok(())
        }
        serde_json::Value::Object(entries) => {
            let next_depth = current_depth.saturating_add(1);
            if next_depth > MAX_SETTINGS_JSON_DEPTH {
                return Err(IdentityStageSettingsError::JsonDepthExceedsMaximum {
                    max_depth: MAX_SETTINGS_JSON_DEPTH,
                });
            }
            *total_keys = total_keys.saturating_add(entries.len());
            if *total_keys > MAX_SETTINGS_JSON_KEY_COUNT {
                return Err(IdentityStageSettingsError::JsonKeyCountExceedsMaximum {
                    actual_keys: *total_keys,
                    max_keys: MAX_SETTINGS_JSON_KEY_COUNT,
                });
            }
            for child in entries.values() {
                validate_json_value_structure(child, next_depth, total_keys)?;
            }
            Ok(())
        }
    }
}

fn optional_u16_field(
    map: &serde_json::Map<String, serde_json::Value>,
    field: IdentityStageSettingsField,
    default_value: u16,
) -> Result<u16, IdentityStageSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Ok(default_value);
    };
    let Some(raw_u64) = raw.as_u64() else {
        return Err(IdentityStageSettingsError::InvalidFieldType { field });
    };
    u16::try_from(raw_u64).map_err(|_| IdentityStageSettingsError::IntegerOutOfRange { field })
}

fn optional_u32_field(
    map: &serde_json::Map<String, serde_json::Value>,
    field: IdentityStageSettingsField,
    default_value: u32,
) -> Result<u32, IdentityStageSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Ok(default_value);
    };
    let Some(raw_u64) = raw.as_u64() else {
        return Err(IdentityStageSettingsError::InvalidFieldType { field });
    };
    u32::try_from(raw_u64).map_err(|_| IdentityStageSettingsError::IntegerOutOfRange { field })
}

fn optional_str_field(
    map: &serde_json::Map<String, serde_json::Value>,
    field: IdentityStageSettingsField,
) -> Result<Option<&str>, IdentityStageSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(text) = raw.as_str() else {
        return Err(IdentityStageSettingsError::InvalidFieldType { field });
    };
    Ok(Some(text))
}

fn required_argon2id_u32_field(
    map: &serde_json::Map<String, serde_json::Value>,
    field: Argon2idOverrideField,
) -> Result<u32, IdentityStageSettingsError> {
    let Some(raw) = map.get(field.name()) else {
        return Err(IdentityStageSettingsError::MissingRequiredArgon2idField { field });
    };
    let Some(raw_u64) = raw.as_u64() else {
        return Err(IdentityStageSettingsError::InvalidArgon2idFieldType { field });
    };
    u32::try_from(raw_u64)
        .map_err(|_| IdentityStageSettingsError::Argon2idIntegerOutOfRange { field })
}

fn admit_argon2id_override(raw_override: &serde_json::Value) -> Argon2idParameterSetReturn {
    let serde_json::Value::Object(override_map) = raw_override else {
        return Err(IdentityStageSettingsError::InvalidFieldType {
            field: IdentityStageSettingsField::Argon2idOverride,
        });
    };
    for key in override_map.keys() {
        if Argon2idOverrideField::try_from_name(key).is_err() {
            return Err(IdentityStageSettingsError::UnknownArgon2idField {
                field_name: key.clone(),
            });
        }
    }
    let memory_kib = required_argon2id_u32_field(override_map, Argon2idOverrideField::MemoryKib)?;
    let time_cost = required_argon2id_u32_field(override_map, Argon2idOverrideField::TimeCost)?;
    let lanes = required_argon2id_u32_field(override_map, Argon2idOverrideField::Lanes)?;
    Argon2idParameterSet::try_new(Argon2idParameterSetConstructorParams {
        memory_kib,
        time_cost,
        lanes,
    })
}

pub(super) fn admit_settings_json_bytes(raw_json: &[u8]) -> IdentityStageSettingsReturn {
    if raw_json.len() > MAX_SETTINGS_JSON_BYTES {
        return Err(IdentityStageSettingsError::JsonBytesExceedMaximum {
            actual_bytes: raw_json.len(),
            max_bytes: MAX_SETTINGS_JSON_BYTES,
        });
    }
    let Ok(json_text) = std::str::from_utf8(raw_json) else {
        return Err(IdentityStageSettingsError::InvalidUtf8Json);
    };
    prescan_json_depth_and_duplicate_keys(json_text)?;
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(raw_json) else {
        return Err(IdentityStageSettingsError::MalformedJsonSyntax);
    };
    admit_settings_json_value(&parsed)
}

pub(super) fn admit_settings_json_value(
    document: &serde_json::Value,
) -> IdentityStageSettingsReturn {
    let serde_json::Value::Object(map) = document else {
        return Err(IdentityStageSettingsError::ExpectedJsonObject);
    };
    let mut total_keys: usize = 0;
    validate_json_value_structure(document, 0, &mut total_keys)?;

    for key in map.keys() {
        if IdentityStageSettingsField::try_from_name(key).is_err() {
            return Err(IdentityStageSettingsError::UnknownTopLevelField {
                field_name: key.clone(),
            });
        }
    }

    let Some(raw_schema_version) = map.get(IdentityStageSettingsField::SchemaVersion.name()) else {
        return Err(IdentityStageSettingsError::MissingRequiredField {
            field: IdentityStageSettingsField::SchemaVersion,
        });
    };
    let Some(schema_version_str) = raw_schema_version.as_str() else {
        return Err(IdentityStageSettingsError::InvalidFieldType {
            field: IdentityStageSettingsField::SchemaVersion,
        });
    };
    let schema_version = IdentityStageSettingsSchemaVersion::try_from_name(schema_version_str)?;

    let argon2id_preset = match optional_str_field(map, IdentityStageSettingsField::Argon2idPreset)?
    {
        Some(text) => Argon2idPresetIdentifier::try_from_name(text)?,
        None => Argon2idPresetIdentifier::Standard64MiB,
    };

    let argon2id_params = match map.get(IdentityStageSettingsField::Argon2idOverride.name()) {
        Some(raw_override) => admit_argon2id_override(raw_override)?,
        None => argon2id_preset.parameter_set(),
    };

    let tau_soft_freshness_seconds = optional_u32_field(
        map,
        IdentityStageSettingsField::TauSoftFreshnessSeconds,
        DEFAULT_TAU_SOFT_FRESHNESS_SECONDS,
    )?;
    let quorum_endpoint_count = optional_u16_field(
        map,
        IdentityStageSettingsField::QuorumEndpointCount,
        DEFAULT_QUORUM_ENDPOINT_COUNT,
    )?;
    let quorum_agreement_threshold = optional_u16_field(
        map,
        IdentityStageSettingsField::QuorumAgreementThreshold,
        DEFAULT_QUORUM_AGREEMENT_THRESHOLD,
    )?;
    let overflow_envelope_chunk_size = optional_u16_field(
        map,
        IdentityStageSettingsField::OverflowEnvelopeChunkSize,
        DEFAULT_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    )?;
    let max_overflow_envelope_chunks = optional_u16_field(
        map,
        IdentityStageSettingsField::MaxOverflowEnvelopeChunks,
        DEFAULT_MAX_OVERFLOW_ENVELOPE_CHUNKS,
    )?;
    let max_revocation_view_age_seconds = optional_u32_field(
        map,
        IdentityStageSettingsField::MaxRevocationViewAgeSeconds,
        DEFAULT_MAX_REVOCATION_VIEW_AGE_SECONDS,
    )?;
    let minimum_revocation_tier =
        match optional_str_field(map, IdentityStageSettingsField::MinimumRevocationTier)? {
            Some(text) => SettlementTierIdentifier::try_from_name(text).map_err(|_| {
                IdentityStageSettingsError::InvalidMinimumRevocationTier {
                    unrecognized_name: text.to_owned(),
                }
            })?,
            None => SettlementTierIdentifier::Soft,
        };
    let custody_upgrade_policy =
        match optional_str_field(map, IdentityStageSettingsField::CustodyUpgradePolicy)? {
            Some(text) => CustodyUpgradeVersionPolicy::try_from_name(text)?,
            None => CustodyUpgradeVersionPolicy::StrictNextVersion,
        };
    let min_custody_adapter_version = optional_u32_field(
        map,
        IdentityStageSettingsField::MinCustodyAdapterVersion,
        DEFAULT_MIN_CUSTODY_ADAPTER_VERSION,
    )?;
    let max_target_custody_adapter_version = optional_u32_field(
        map,
        IdentityStageSettingsField::MaxTargetCustodyAdapterVersion,
        DEFAULT_MAX_TARGET_CUSTODY_ADAPTER_VERSION,
    )?;
    let default_checkpoint_lease_ttl_seconds = optional_u32_field(
        map,
        IdentityStageSettingsField::DefaultCheckpointLeaseTtlSeconds,
        DEFAULT_CHECKPOINT_LEASE_TTL_SECONDS,
    )?;
    let default_submission_mode =
        match optional_str_field(map, IdentityStageSettingsField::DefaultSubmissionMode)? {
            Some(text) => IdentitySubmissionMode::try_from_name(text).map_err(|_| {
                IdentityStageSettingsError::InvalidDefaultSubmissionMode {
                    unrecognized_name: text.to_owned(),
                }
            })?,
            None => IdentitySubmissionMode::PaymasterSponsored,
        };

    IdentityStageSettings::try_new(IdentityStageSettingsConstructorParams {
        schema_version,
        argon2id_preset,
        argon2id_params,
        tau_soft_freshness_seconds,
        quorum_endpoint_count,
        quorum_agreement_threshold,
        overflow_envelope_chunk_size,
        max_overflow_envelope_chunks,
        max_revocation_view_age_seconds,
        minimum_revocation_tier,
        custody_upgrade_policy,
        min_custody_adapter_version,
        max_target_custody_adapter_version,
        default_checkpoint_lease_ttl_seconds,
        default_submission_mode,
    })
}
