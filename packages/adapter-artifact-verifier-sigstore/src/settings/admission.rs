//! Internal JSON depth check, duplicate-key scanner, and field extraction helpers for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES,
};
use serde_json::Value;

use super::interface::{
    HistoricalSignerPolicy, MAX_CERTIFICATE_CHAIN_DEPTH, MAX_REKOR_CHECKPOINT_QUORUM,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_JITTER_RATIO_BPS, MAX_TRUSTED_SIGNER_KEYS_LIMIT,
    MIN_CERTIFICATE_CHAIN_DEPTH, MIN_REKOR_CHECKPOINT_QUORUM, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_JITTER_RATIO_BPS, MIN_TRUSTED_SIGNER_KEYS, RekorInclusionPolicy,
    SigstoreSettingsField, SigstoreSettingsSchemaVersion,
    SigstoreVerifierSettingsConstructorParams, SigstoreVerifierSettingsError,
};

enum JsonScanFrame {
    Object {
        keys: BTreeSet<String>,
        expect_key: bool,
    },
    Array,
}

/// Computes maximum JSON nesting depth iteratively without recursion (`XA-01`).
pub(super) fn max_json_depth(root: &Value) -> usize {
    let mut stack = vec![(root, 1_usize)];
    let mut deepest = 1_usize;
    while let Some((value, depth)) = stack.pop() {
        if depth > deepest {
            deepest = depth;
        }
        let next_depth = depth.saturating_add(1);
        match value {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    stack.push((item, next_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    deepest
}

/// Scans a syntactically valid JSON string iteratively and refuses duplicate keys at any object level (`XA-01`).
pub(super) fn reject_duplicate_json_keys(text: &str) -> Result<(), SigstoreVerifierSettingsError> {
    let bytes = text.as_bytes();
    let mut index = 0_usize;
    let mut frames: Vec<JsonScanFrame> = Vec::new();

    while let Some(&byte) = bytes.get(index) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {
                index = index.saturating_add(1);
            }
            b'{' => {
                frames.push(JsonScanFrame::Object {
                    keys: BTreeSet::new(),
                    expect_key: true,
                });
                index = index.saturating_add(1);
            }
            b'}' | b']' => {
                let _ = frames.pop();
                index = index.saturating_add(1);
            }
            b'[' => {
                frames.push(JsonScanFrame::Array);
                index = index.saturating_add(1);
            }
            b',' => {
                if let Some(JsonScanFrame::Object { expect_key, .. }) = frames.last_mut() {
                    *expect_key = true;
                }
                index = index.saturating_add(1);
            }
            b':' => {
                if let Some(JsonScanFrame::Object { expect_key, .. }) = frames.last_mut() {
                    *expect_key = false;
                }
                index = index.saturating_add(1);
            }
            b'"' => {
                let start = index;
                index = index.saturating_add(1);
                while let Some(&inner) = bytes.get(index) {
                    if inner == b'\\' {
                        index = index.saturating_add(2);
                    } else if inner == b'"' {
                        index = index.saturating_add(1);
                        break;
                    } else {
                        index = index.saturating_add(1);
                    }
                }
                if let Some(JsonScanFrame::Object { keys, expect_key }) = frames.last_mut()
                    && *expect_key
                {
                    let Some(raw_token) = text.get(start..index) else {
                        return Err(SigstoreVerifierSettingsError::MalformedJsonDocument);
                    };
                    let Ok(decoded_key) = serde_json::from_str::<String>(raw_token) else {
                        return Err(SigstoreVerifierSettingsError::MalformedJsonDocument);
                    };
                    if !keys.insert(decoded_key.clone()) {
                        return Err(SigstoreVerifierSettingsError::DuplicateJsonKey {
                            key: decoded_key,
                        });
                    }
                    *expect_key = false;
                }
            }
            _ => {
                index = index.saturating_add(1);
            }
        }
    }

    Ok(())
}

fn narrow_u8(
    field: SigstoreSettingsField,
    value: &Value,
    min: u8,
    max: u8,
) -> Result<u8, SigstoreVerifierSettingsError> {
    let Some(raw) = value.as_u64() else {
        return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
    };
    u8::try_from(raw).map_err(
        |_| SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: u64::from(min),
            max_value: u64::from(max),
            actual_value: raw,
        },
    )
}

fn narrow_u16(
    field: SigstoreSettingsField,
    value: &Value,
    min: u16,
    max: u16,
) -> Result<u16, SigstoreVerifierSettingsError> {
    let Some(raw) = value.as_u64() else {
        return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
    };
    u16::try_from(raw).map_err(
        |_| SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: u64::from(min),
            max_value: u64::from(max),
            actual_value: raw,
        },
    )
}

fn narrow_usize(
    field: SigstoreSettingsField,
    value: &Value,
    min: usize,
    max: usize,
) -> Result<usize, SigstoreVerifierSettingsError> {
    let Some(raw) = value.as_u64() else {
        return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
    };
    usize::try_from(raw).map_err(
        |_| SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
            field,
            min_value: u64::try_from(min).unwrap_or(u64::MAX),
            max_value: u64::try_from(max).unwrap_or(u64::MAX),
            actual_value: raw,
        },
    )
}

fn narrow_u64(
    field: SigstoreSettingsField,
    value: &Value,
) -> Result<u64, SigstoreVerifierSettingsError> {
    value
        .as_u64()
        .ok_or(SigstoreVerifierSettingsError::InvalidFieldType { field })
}

/// Applies one typed JSON field onto `params`, refusing type mismatches, unknown identifiers, and duplicate target OS entries.
pub(super) fn apply_setting_field(
    params: &mut SigstoreVerifierSettingsConstructorParams,
    field: SigstoreSettingsField,
    value: &Value,
) -> Result<(), SigstoreVerifierSettingsError> {
    match field {
        SigstoreSettingsField::SchemaVersion => {
            let Value::String(text) = value else {
                return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
            };
            params.schema_version = SigstoreSettingsSchemaVersion::try_from_name(text)?;
        }
        SigstoreSettingsField::TrustedRootId => {
            let Value::String(text) = value else {
                return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
            };
            params.trusted_root_id = text.clone();
        }
        SigstoreSettingsField::RekorPolicy => {
            let Value::String(text) = value else {
                return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
            };
            params.rekor_inclusion_policy = RekorInclusionPolicy::try_from_name(text)?;
        }
        SigstoreSettingsField::CheckpointQuorum => {
            params.min_rekor_checkpoint_quorum = narrow_u8(
                field,
                value,
                MIN_REKOR_CHECKPOINT_QUORUM,
                MAX_REKOR_CHECKPOINT_QUORUM,
            )?;
        }
        SigstoreSettingsField::SignerLifecycle => {
            let Value::String(text) = value else {
                return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
            };
            params.historical_signer_policy = HistoricalSignerPolicy::try_from_name(text)?;
        }
        SigstoreSettingsField::TrustedKeyLimit => {
            params.max_trusted_signer_keys = narrow_usize(
                field,
                value,
                MIN_TRUSTED_SIGNER_KEYS,
                MAX_TRUSTED_SIGNER_KEYS_LIMIT,
            )?;
        }
        SigstoreSettingsField::CertChainDepth => {
            params.max_certificate_chain_depth = narrow_u8(
                field,
                value,
                MIN_CERTIFICATE_CHAIN_DEPTH,
                MAX_CERTIFICATE_CHAIN_DEPTH,
            )?;
        }
        SigstoreSettingsField::ArtifactByteCeiling => {
            params.max_artifact_bytes = narrow_u64(field, value)?;
        }
        SigstoreSettingsField::BundleByteCeiling => {
            params.max_signature_bundle_bytes = narrow_usize(
                field,
                value,
                MIN_SIGNATURE_BUNDLE_BYTES,
                MAX_SIGNATURE_BUNDLE_BYTES,
            )?;
        }
        SigstoreSettingsField::ProvenanceByteCeiling => {
            params.max_provenance_payload_bytes = narrow_usize(
                field,
                value,
                MIN_PROVENANCE_PAYLOAD_BYTES,
                MAX_PROVENANCE_PAYLOAD_BYTES,
            )?;
        }
        SigstoreSettingsField::ClockSkewMillis => {
            params.max_clock_skew_millis = narrow_u64(field, value)?;
        }
        SigstoreSettingsField::AllowedTargetOses => {
            let Value::Array(items) = value else {
                return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
            };
            let mut os_set = BTreeSet::new();
            for item in items {
                let Value::String(os_name) = item else {
                    return Err(SigstoreVerifierSettingsError::InvalidFieldType { field });
                };
                let target_os = ArtifactTargetOs::try_from_name(os_name)
                    .map_err(SigstoreVerifierSettingsError::ArtifactVerifierDeclaration)?;
                if !os_set.insert(target_os) {
                    return Err(SigstoreVerifierSettingsError::DuplicateAllowedTargetOs {
                        target_os,
                    });
                }
            }
            params.allowed_target_oses = os_set;
        }
        SigstoreSettingsField::CallDeadlineMillis => {
            params.call_deadline_millis = narrow_u64(field, value)?;
        }
        SigstoreSettingsField::RetryAttempts => {
            params.max_retry_attempts =
                narrow_u8(field, value, MIN_RETRY_ATTEMPTS, MAX_RETRY_ATTEMPTS)?;
        }
        SigstoreSettingsField::InitialBackoffMillis => {
            params.retry_initial_backoff_millis = narrow_u64(field, value)?;
        }
        SigstoreSettingsField::MaxBackoffMillis => {
            params.retry_max_backoff_millis = narrow_u64(field, value)?;
        }
        SigstoreSettingsField::JitterRatioBps => {
            params.retry_jitter_ratio_bps = narrow_u16(
                field,
                value,
                MIN_RETRY_JITTER_RATIO_BPS,
                MAX_RETRY_JITTER_RATIO_BPS,
            )?;
        }
    }
    Ok(())
}
