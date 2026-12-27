//! Bounded `XA-01` JSON lexical pre-scanner and `.ctrecovery.json` `v1` intake parser for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::error::RecoveryBundleRefusal;
use crate::settings::{
    ARGON2ID_VERSION_TAG, Argon2idParameterSet, Argon2idParameterSetConstructorParams,
};

use super::interface::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleConstructorParams, AdmittedRecoveryBundleReturn,
    MAX_RECOVERY_BUNDLE_JSON_BYTES, MAX_RECOVERY_BUNDLE_JSON_DEPTH,
    MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT, RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES,
    RECOVERY_BUNDLE_MASTER_KEY_BYTES, RECOVERY_BUNDLE_NONCE_BYTES,
    RECOVERY_BUNDLE_PROVENANCE_CONTEXT, RECOVERY_BUNDLE_SALT_BYTES, RecoveryBundleAadHeader,
    RecoveryBundleAadHeaderConstructorParams, RecoveryBundleBindingStatus,
    RecoveryBundleCipherProfile, RecoveryBundleKdfParams, RecoveryBundleKdfParamsField,
    RecoveryBundleKdfProfile, RecoveryBundlePqProvenance,
    RecoveryBundlePqProvenanceConstructorParams, RecoveryBundleProvenanceField,
    RecoveryBundleTopLevelField, RecoveryBundleVersion,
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
) -> Result<usize, RecoveryBundleRefusal> {
    let mut idx = start_quote_idx.saturating_add(1_usize);
    let mut escaped = false;
    while let Some(&byte) = bytes.get(idx) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Ok(idx);
        }
        idx = idx.saturating_add(1_usize);
    }
    Err(RecoveryBundleRefusal::MalformedSyntax)
}

fn mark_parent_value_consumed(stack: &mut [ContainerFrame]) {
    if let Some(ContainerFrame::Object(parent)) = stack.last_mut()
        && parent.state == ObjectLexState::Value
    {
        parent.state = ObjectLexState::CommaOrEnd;
    }
}

fn prescan_json_depth_and_duplicate_keys(json_text: &str) -> Result<(), RecoveryBundleRefusal> {
    let bytes = json_text.as_bytes();
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut idx: usize = 0;

    while let Some(&byte) = bytes.get(idx) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {
                idx = idx.saturating_add(1_usize);
            }
            b'{' => {
                stack.push(ContainerFrame::Object(ObjectFrame {
                    state: ObjectLexState::KeyOrEnd,
                    seen_keys: BTreeSet::new(),
                }));
                if stack.len() > MAX_RECOVERY_BUNDLE_JSON_DEPTH {
                    return Err(RecoveryBundleRefusal::JsonDepthExceedsMaximum {
                        max_depth: MAX_RECOVERY_BUNDLE_JSON_DEPTH,
                    });
                }
                idx = idx.saturating_add(1_usize);
            }
            b'[' => {
                stack.push(ContainerFrame::Array);
                if stack.len() > MAX_RECOVERY_BUNDLE_JSON_DEPTH {
                    return Err(RecoveryBundleRefusal::JsonDepthExceedsMaximum {
                        max_depth: MAX_RECOVERY_BUNDLE_JSON_DEPTH,
                    });
                }
                idx = idx.saturating_add(1_usize);
            }
            b'}' | b']' => {
                let _ = stack.pop();
                mark_parent_value_consumed(&mut stack);
                idx = idx.saturating_add(1_usize);
            }
            b':' => {
                if let Some(ContainerFrame::Object(frame)) = stack.last_mut()
                    && frame.state == ObjectLexState::Colon
                {
                    frame.state = ObjectLexState::Value;
                }
                idx = idx.saturating_add(1_usize);
            }
            b',' => {
                if let Some(ContainerFrame::Object(frame)) = stack.last_mut() {
                    frame.state = ObjectLexState::Key;
                }
                idx = idx.saturating_add(1_usize);
            }
            b'"' => {
                let end_quote_idx = scan_json_string_end(bytes, idx)?;
                let next_idx = end_quote_idx.saturating_add(1_usize);
                let is_key = matches!(
                    stack.last(),
                    Some(ContainerFrame::Object(frame))
                        if frame.state == ObjectLexState::KeyOrEnd
                            || frame.state == ObjectLexState::Key
                );
                if is_key {
                    let Some(raw_literal) = json_text.get(idx..next_idx) else {
                        return Err(RecoveryBundleRefusal::MalformedSyntax);
                    };
                    let Ok(decoded_key) = serde_json::from_str::<String>(raw_literal) else {
                        return Err(RecoveryBundleRefusal::MalformedSyntax);
                    };
                    if let Some(ContainerFrame::Object(frame)) = stack.last_mut() {
                        if !frame.seen_keys.insert(decoded_key.clone()) {
                            return Err(RecoveryBundleRefusal::DuplicateJsonKey {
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
                idx = idx.saturating_add(1_usize);
            }
        }
    }
    Ok(())
}

fn validate_value_depth_and_key_count(
    value: &serde_json::Value,
    current_depth: usize,
    total_keys: &mut usize,
) -> Result<(), RecoveryBundleRefusal> {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Array(items) => {
            let next_depth = current_depth.saturating_add(1_usize);
            if next_depth > MAX_RECOVERY_BUNDLE_JSON_DEPTH {
                return Err(RecoveryBundleRefusal::JsonDepthExceedsMaximum {
                    max_depth: MAX_RECOVERY_BUNDLE_JSON_DEPTH,
                });
            }
            for item in items {
                validate_value_depth_and_key_count(item, next_depth, total_keys)?;
            }
            Ok(())
        }
        serde_json::Value::Object(entries) => {
            let next_depth = current_depth.saturating_add(1_usize);
            if next_depth > MAX_RECOVERY_BUNDLE_JSON_DEPTH {
                return Err(RecoveryBundleRefusal::JsonDepthExceedsMaximum {
                    max_depth: MAX_RECOVERY_BUNDLE_JSON_DEPTH,
                });
            }
            *total_keys = total_keys.saturating_add(entries.len());
            if *total_keys > MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT {
                return Err(RecoveryBundleRefusal::MalformedSyntax);
            }
            for child in entries.values() {
                validate_value_depth_and_key_count(child, next_depth, total_keys)?;
            }
            Ok(())
        }
    }
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10_u8)),
        b'A'..=b'F' => byte.checked_sub(b'A').and_then(|v| v.checked_add(10_u8)),
        _ => None,
    }
}

fn decode_hex_bytes(text: &str) -> Result<Vec<u8>, RecoveryBundleRefusal> {
    let raw = text.as_bytes();
    if raw.len().checked_rem(2_usize) != Some(0_usize) {
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    let out_len = raw
        .len()
        .checked_div(2_usize)
        .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let mut out = Vec::with_capacity(out_len);
    let mut idx = 0_usize;
    while idx < raw.len() {
        let hi_byte = raw
            .get(idx)
            .copied()
            .and_then(decode_hex_nibble)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
        let lo_byte = raw
            .get(idx.saturating_add(1_usize))
            .copied()
            .and_then(decode_hex_nibble)
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
        let combined = hi_byte
            .checked_mul(16_u8)
            .and_then(|h| h.checked_add(lo_byte))
            .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
        out.push(combined);
        idx = idx.saturating_add(2_usize);
    }
    Ok(out)
}

fn decode_fixed_hex<const N: usize>(text: &str) -> Result<[u8; N], RecoveryBundleRefusal> {
    let bytes = decode_hex_bytes(text)?;
    bytes
        .try_into()
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
}

fn require_str<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a str, RecoveryBundleRefusal> {
    map.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or(RecoveryBundleRefusal::MalformedSyntax)
}

fn require_u64(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u64, RecoveryBundleRefusal> {
    map.get(key)
        .and_then(serde_json::Value::as_u64)
        .ok_or(RecoveryBundleRefusal::MalformedSyntax)
}

fn require_u32(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u32, RecoveryBundleRefusal> {
    let raw = require_u64(map, key)?;
    u32::try_from(raw).map_err(|_| RecoveryBundleRefusal::Argon2idBoundsRefused)
}

fn require_bool(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<bool, RecoveryBundleRefusal> {
    map.get(key)
        .and_then(serde_json::Value::as_bool)
        .ok_or(RecoveryBundleRefusal::MalformedSyntax)
}

fn parse_kdf_params(
    profile: RecoveryBundleKdfProfile,
    kdf_obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<RecoveryBundleKdfParams, RecoveryBundleRefusal> {
    for key in kdf_obj.keys() {
        let field = RecoveryBundleKdfParamsField::try_from_name(key)?;
        if profile == RecoveryBundleKdfProfile::RecoveryKeyKmac256
            && matches!(
                field,
                RecoveryBundleKdfParamsField::Version
                    | RecoveryBundleKdfParamsField::MemoryKib
                    | RecoveryBundleKdfParamsField::TimeCost
                    | RecoveryBundleKdfParamsField::Lanes
            )
        {
            return Err(RecoveryBundleRefusal::UnknownJsonField {
                field_name: key.clone(),
            });
        }
    }

    let salt_str = require_str(kdf_obj, RecoveryBundleKdfParamsField::Salt.name())?;
    let salt: [u8; RECOVERY_BUNDLE_SALT_BYTES] = decode_fixed_hex(salt_str)?;
    let output_bytes_u64 = require_u64(kdf_obj, RecoveryBundleKdfParamsField::OutputBytes.name())?;
    let expected_out = u64::try_from(RECOVERY_BUNDLE_MASTER_KEY_BYTES)
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;

    match profile {
        RecoveryBundleKdfProfile::Argon2idV0x13 => {
            let version = require_u32(kdf_obj, RecoveryBundleKdfParamsField::Version.name())?;
            let memory_kib = require_u32(kdf_obj, RecoveryBundleKdfParamsField::MemoryKib.name())?;
            let time_cost = require_u32(kdf_obj, RecoveryBundleKdfParamsField::TimeCost.name())?;
            let lanes = require_u32(kdf_obj, RecoveryBundleKdfParamsField::Lanes.name())?;
            if version != ARGON2ID_VERSION_TAG || output_bytes_u64 != expected_out {
                return Err(RecoveryBundleRefusal::Argon2idBoundsRefused);
            }
            let params = Argon2idParameterSet::try_new(Argon2idParameterSetConstructorParams {
                memory_kib,
                time_cost,
                lanes,
            })
            .map_err(|_| RecoveryBundleRefusal::Argon2idBoundsRefused)?;
            RecoveryBundleKdfParams::try_new_argon2id(params, salt)
        }
        RecoveryBundleKdfProfile::RecoveryKeyKmac256 => {
            if output_bytes_u64 != expected_out {
                return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
            }
            RecoveryBundleKdfParams::try_new_recovery_key(salt)
        }
    }
}

fn parse_optional_provenance(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<RecoveryBundlePqProvenance>, RecoveryBundleRefusal> {
    let Some(prov_val) = root.get(RecoveryBundleTopLevelField::PqProvenance.name()) else {
        return Ok(None);
    };
    if prov_val.is_null() {
        return Ok(None);
    }
    let Some(prov_obj) = prov_val.as_object() else {
        return Err(RecoveryBundleRefusal::MalformedSyntax);
    };
    for key in prov_obj.keys() {
        let _ = RecoveryBundleProvenanceField::try_from_name(key)?;
    }
    let scheme_str = require_str(prov_obj, RecoveryBundleProvenanceField::Scheme.name())?;
    let scheme = SignatureSchemeId::try_from_name(scheme_str)
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    if scheme != SignatureSchemeId::MlDsa87 {
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    let context_str = require_str(prov_obj, RecoveryBundleProvenanceField::Context.name())?;
    if context_str != RECOVERY_BUNDLE_PROVENANCE_CONTEXT {
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    let pk_str = require_str(prov_obj, RecoveryBundleProvenanceField::PublicKey.name())?;
    let sig_str = require_str(prov_obj, RecoveryBundleProvenanceField::Signature.name())?;
    let mldsa87_public_key = decode_hex_bytes(pk_str)?;
    let mldsa87_signature = decode_hex_bytes(sig_str)?;
    let prov = RecoveryBundlePqProvenance::try_new(RecoveryBundlePqProvenanceConstructorParams {
        mldsa87_public_key,
        mldsa87_signature,
    })?;
    Ok(Some(prov))
}

/// Bounded `XA-01` `.ctrecovery.json` `v1` intake parser enforcing byte, UTF-8, depth, duplicate-key, unknown-field, version, KDF-bound, and AAD/ciphertext/provenance invariants.
pub fn parse_and_admit_recovery_bundle_json(raw_json: &[u8]) -> AdmittedRecoveryBundleReturn {
    if raw_json.len() > MAX_RECOVERY_BUNDLE_JSON_BYTES {
        return Err(RecoveryBundleRefusal::BytesExceedMaximum {
            actual_bytes: raw_json.len(),
            max_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES,
        });
    }
    let json_text =
        std::str::from_utf8(raw_json).map_err(|_| RecoveryBundleRefusal::InvalidUtf8)?;
    prescan_json_depth_and_duplicate_keys(json_text)?;

    let document: serde_json::Value =
        serde_json::from_slice(raw_json).map_err(|_| RecoveryBundleRefusal::MalformedSyntax)?;
    let mut total_keys = 0_usize;
    validate_value_depth_and_key_count(&document, 0_usize, &mut total_keys)?;
    let Some(root) = document.as_object() else {
        return Err(RecoveryBundleRefusal::MalformedSyntax);
    };

    for key in root.keys() {
        let _ = RecoveryBundleTopLevelField::try_from_name(key)?;
    }

    let version_str = require_str(root, RecoveryBundleTopLevelField::BundleVersion.name())?;
    let bundle_version = RecoveryBundleVersion::try_from_name(version_str)?;

    let kdf_profile_str = require_str(root, RecoveryBundleTopLevelField::KdfProfile.name())?;
    let kdf_profile = RecoveryBundleKdfProfile::try_from_name(kdf_profile_str)?;

    let kdf_obj = root
        .get(RecoveryBundleTopLevelField::KdfParams.name())
        .and_then(serde_json::Value::as_object)
        .ok_or(RecoveryBundleRefusal::MalformedSyntax)?;
    let kdf_params = parse_kdf_params(kdf_profile, kdf_obj)?;

    let principal_form_str =
        require_str(root, RecoveryBundleTopLevelField::PrincipalIdForm.name())?;
    let principal_id_form = PrincipalIdFormDescriptor::try_from_name(principal_form_str)
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let principal_id = decode_hex_bytes(require_str(
        root,
        RecoveryBundleTopLevelField::PrincipalId.name(),
    )?)?;

    let signing_scheme_str = require_str(root, RecoveryBundleTopLevelField::SigningScheme.name())?;
    let signing_scheme = SignatureSchemeId::try_from_name(signing_scheme_str)
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;

    let hs_form_str = require_str(
        root,
        RecoveryBundleTopLevelField::HandshakeCommitmentForm.name(),
    )?;
    let handshake_commitment_form =
        HandshakeKeyCommitmentFormDescriptor::try_from_name(hs_form_str)
            .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let handshake_commitment: [u8; BYTES64_IDENTIFIER_BYTES] = decode_fixed_hex(require_str(
        root,
        RecoveryBundleTopLevelField::HandshakeCommitment.name(),
    )?)?;

    let pq_form_str = require_str(
        root,
        RecoveryBundleTopLevelField::PqAnchorCommitmentForm.name(),
    )?;
    let pq_anchor_commitment_form = PqKeyCommitmentFormDescriptor::try_from_name(pq_form_str)
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let pq_anchor_commitment: [u8; BYTES64_IDENTIFIER_BYTES] = decode_fixed_hex(require_str(
        root,
        RecoveryBundleTopLevelField::PqAnchorCommitment.name(),
    )?)?;

    let caip2_chain_id =
        require_str(root, RecoveryBundleTopLevelField::Caip2ChainId.name())?.to_owned();
    let binding_status_at_backup = RecoveryBundleBindingStatus::try_from_name(require_str(
        root,
        RecoveryBundleTopLevelField::BindingStatusAtBackup.name(),
    )?)?;
    let has_publisher_derivation_seed = require_bool(
        root,
        RecoveryBundleTopLevelField::HasPublisherDerivationSeed.name(),
    )?;
    let cipher_profile = RecoveryBundleCipherProfile::try_from_name(require_str(
        root,
        RecoveryBundleTopLevelField::CipherProfile.name(),
    )?)?;
    let nonce: [u8; RECOVERY_BUNDLE_NONCE_BYTES] = decode_fixed_hex(require_str(
        root,
        RecoveryBundleTopLevelField::Nonce.name(),
    )?)?;
    let key_commitment: [u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES] = decode_fixed_hex(
        require_str(root, RecoveryBundleTopLevelField::KeyCommitment.name())?,
    )?;
    let ciphertext = decode_hex_bytes(require_str(
        root,
        RecoveryBundleTopLevelField::Ciphertext.name(),
    )?)?;
    let created_at_utc_secs =
        require_u64(root, RecoveryBundleTopLevelField::CreatedAtUtcSecs.name())?;
    let pq_provenance = parse_optional_provenance(root)?;

    let header = RecoveryBundleAadHeader::try_new(RecoveryBundleAadHeaderConstructorParams {
        bundle_version,
        principal_id_form,
        principal_id,
        signing_scheme,
        handshake_commitment_form,
        handshake_commitment,
        pq_anchor_commitment_form,
        pq_anchor_commitment,
        caip2_chain_id,
        binding_status_at_backup,
        has_publisher_derivation_seed,
        kdf_params,
        cipher_profile,
        nonce,
        created_at_utc_secs,
    })?;

    AdmittedRecoveryBundle::try_new(AdmittedRecoveryBundleConstructorParams {
        header,
        key_commitment,
        ciphertext,
        pq_provenance,
    })
}
