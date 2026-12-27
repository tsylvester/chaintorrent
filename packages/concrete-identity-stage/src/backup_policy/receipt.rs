//! Constructor validation, read-only accessors, constant-time principal binding, and bounded canonical JSON codec for [`super::BackupVerificationReceipt`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use crate::error::{BackupPolicyRefusal, BackupVerificationPhase};
use crate::recovery_bundle::RecoveryBundleKdfProfile;

use super::identifiers::{BackupVerificationReceiptField, BackupVerificationReceiptVersion};
use super::interface::{
    BackupPrincipalBindingCheckReturn, BackupReceiptJsonReturn, BackupVerificationReceipt,
    BackupVerificationReceiptConstructorParams, BackupVerificationReceiptReturn,
    MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES, MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH,
    MAX_BACKUP_VERIFICATION_RECEIPT_JSON_KEY_COUNT,
};

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0_u8)
}

const fn expected_principal_byte_length(form: PrincipalIdFormDescriptor) -> usize {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    }
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let hi = usize::from(byte >> 4_u8);
        let lo = usize::from(byte & 0x0f_u8);
        if let Some(&digit) = LOWERCASE_HEX_DIGITS.get(hi) {
            out.push(char::from(digit));
        }
        if let Some(&digit) = LOWERCASE_HEX_DIGITS.get(lo) {
            out.push(char::from(digit));
        }
    }
    out
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => match byte.checked_sub(b'a') {
            Some(v) => v.checked_add(10_u8),
            None => None,
        },
        b'A'..=b'F' => match byte.checked_sub(b'A') {
            Some(v) => v.checked_add(10_u8),
            None => None,
        },
        _ => None,
    }
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, BackupPolicyRefusal> {
    let raw = hex.as_bytes();
    let (chunks, remainder) = raw.as_chunks::<2_usize>();
    if !remainder.is_empty() {
        return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_byte, lo_byte] in chunks {
        let (Some(hi), Some(lo)) = (decode_hex_nibble(hi_byte), decode_hex_nibble(lo_byte)) else {
            return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
        };
        out.push((hi << 4_u8) | lo);
    }
    Ok(out)
}

fn decode_hex_fixed64(hex: &str) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], BackupPolicyRefusal> {
    let decoded = decode_hex_bytes(hex)?;
    let array: [u8; BYTES64_IDENTIFIER_BYTES] = decoded
        .try_into()
        .map_err(|_| BackupPolicyRefusal::ReceiptStaleOrMissing)?;
    Ok(array)
}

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
) -> Result<usize, BackupPolicyRefusal> {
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
    Err(BackupPolicyRefusal::ReceiptStaleOrMissing)
}

fn mark_parent_value_consumed(stack: &mut [ContainerFrame]) {
    if let Some(ContainerFrame::Object(parent)) = stack.last_mut()
        && parent.state == ObjectLexState::Value
    {
        parent.state = ObjectLexState::CommaOrEnd;
    }
}

fn prescan_receipt_json(json_text: &str) -> Result<(), BackupPolicyRefusal> {
    let bytes = json_text.as_bytes();
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut total_keys: usize = 0_usize;
    let mut idx: usize = 0_usize;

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
                if stack.len() > MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH {
                    return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
                }
                idx = idx.saturating_add(1_usize);
            }
            b'[' => {
                stack.push(ContainerFrame::Array);
                if stack.len() > MAX_BACKUP_VERIFICATION_RECEIPT_JSON_DEPTH {
                    return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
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
                    total_keys = total_keys.saturating_add(1_usize);
                    if total_keys > MAX_BACKUP_VERIFICATION_RECEIPT_JSON_KEY_COUNT {
                        return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
                    }
                    let Some(raw_literal) = json_text.get(idx..next_idx) else {
                        return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
                    };
                    let Ok(decoded_key) = serde_json::from_str::<String>(raw_literal) else {
                        return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
                    };
                    if let Some(ContainerFrame::Object(frame)) = stack.last_mut() {
                        if !frame.seen_keys.insert(decoded_key) {
                            return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
                        }
                        frame.state = ObjectLexState::Colon;
                    }
                } else {
                    mark_parent_value_consumed(&mut stack);
                }
                idx = next_idx;
            }
            _ => {
                mark_parent_value_consumed(&mut stack);
                idx = idx.saturating_add(1_usize);
            }
        }
    }
    Ok(())
}

fn require_string_field(
    map: &Map<String, Value>,
    field: BackupVerificationReceiptField,
) -> Result<&str, BackupPolicyRefusal> {
    map.get(field.name())
        .and_then(Value::as_str)
        .ok_or(BackupPolicyRefusal::ReceiptStaleOrMissing)
}

fn require_bool_field(
    map: &Map<String, Value>,
    field: BackupVerificationReceiptField,
) -> Result<bool, BackupPolicyRefusal> {
    map.get(field.name())
        .and_then(Value::as_bool)
        .ok_or(BackupPolicyRefusal::ReceiptStaleOrMissing)
}

fn require_u64_field(
    map: &Map<String, Value>,
    field: BackupVerificationReceiptField,
) -> Result<u64, BackupPolicyRefusal> {
    map.get(field.name())
        .and_then(Value::as_u64)
        .ok_or(BackupPolicyRefusal::ReceiptStaleOrMissing)
}

impl BackupVerificationReceipt {
    /// Validates and constructs a principal-bound secret-free `v1` verification receipt (`ST-04`, `IW-05`).
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptPrincipalMismatch`] when `principal_id_bytes` has the wrong width for `principal_id_form` or is all-zero, and [`BackupPolicyRefusal::RoundTripVerificationFailed`] (`BackupVerificationPhase::ReceiptPersistence`) when `pq_anchor_commitment`, `bundle_fingerprint`, or `verified_at_utc_secs` is zero.
    pub fn try_new(
        params: BackupVerificationReceiptConstructorParams,
    ) -> BackupVerificationReceiptReturn {
        let expected_len = expected_principal_byte_length(params.principal_id_form);
        if params.principal_id_bytes.len() != expected_len
            || is_all_zero(&params.principal_id_bytes)
        {
            return Err(BackupPolicyRefusal::ReceiptPrincipalMismatch);
        }
        if is_all_zero(&params.pq_anchor_commitment)
            || is_all_zero(&params.bundle_fingerprint)
            || params.verified_at_utc_secs == 0_u64
        {
            return Err(BackupPolicyRefusal::RoundTripVerificationFailed {
                phase: BackupVerificationPhase::ReceiptPersistence,
            });
        }
        Ok(Self {
            receipt_version: params.receipt_version,
            principal_id_form: params.principal_id_form,
            principal_id_bytes: params.principal_id_bytes,
            pq_anchor_commitment: params.pq_anchor_commitment,
            bundle_fingerprint: params.bundle_fingerprint,
            kdf_profile: params.kdf_profile,
            includes_publisher_derivation_seed: params.includes_publisher_derivation_seed,
            verified_at_utc_secs: params.verified_at_utc_secs,
        })
    }

    /// Returns the receipt schema version (`V1`).
    #[must_use]
    pub const fn receipt_version(&self) -> BackupVerificationReceiptVersion {
        self.receipt_version
    }

    /// Returns the bound principal identifier form descriptor.
    #[must_use]
    pub const fn principal_id_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_id_form
    }

    /// Returns the bound non-zero principal identifier bytes (`20` B or `64` B).
    #[must_use]
    pub fn principal_id_bytes(&self) -> &[u8] {
        &self.principal_id_bytes
    }

    /// Returns the bound `64`-byte `ML-DSA-87` PQ-anchor key commitment.
    #[must_use]
    pub const fn pq_anchor_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.pq_anchor_commitment
    }

    /// Returns the bound `64`-byte domain-separated `.ctrecovery.json` bundle fingerprint.
    #[must_use]
    pub const fn bundle_fingerprint(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.bundle_fingerprint
    }

    /// Returns the KDF profile recorded on the verified `.ctrecovery.json` bundle.
    #[must_use]
    pub const fn kdf_profile(&self) -> RecoveryBundleKdfProfile {
        self.kdf_profile
    }

    /// Returns whether the verified bundle covers `publisher_derivation_seed`.
    #[must_use]
    pub const fn includes_publisher_derivation_seed(&self) -> bool {
        self.includes_publisher_derivation_seed
    }

    /// Returns the non-zero UTC verification timestamp in Unix seconds.
    #[must_use]
    pub const fn verified_at_utc_secs(&self) -> u64 {
        self.verified_at_utc_secs
    }

    /// Verifies in constant time that this receipt is bound to `(expected_form, expected_principal_bytes)` (`ST-04`, `IW-05`).
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptPrincipalMismatch`] on any form or byte discrepancy.
    pub fn verify_principal_binding(
        &self,
        expected_form: PrincipalIdFormDescriptor,
        expected_principal_bytes: &[u8],
    ) -> BackupPrincipalBindingCheckReturn {
        if self.principal_id_form != expected_form
            || self.principal_id_bytes.len() != expected_principal_bytes.len()
        {
            return Err(BackupPolicyRefusal::ReceiptPrincipalMismatch);
        }
        let eq = bool::from(
            self.principal_id_bytes
                .as_slice()
                .ct_eq(expected_principal_bytes),
        );
        if !eq {
            return Err(BackupPolicyRefusal::ReceiptPrincipalMismatch);
        }
        Ok(())
    }

    /// Serializes this validated receipt to deterministic snake-case UTF-8 JSON (`<= MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES`).
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::RoundTripVerificationFailed`] (`BackupVerificationPhase::ReceiptPersistence`) if serialization fails or exceeds [`MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES`].
    pub fn to_canonical_json_bytes(&self) -> BackupReceiptJsonReturn {
        let mut obj = Map::new();
        let _ = obj.insert(
            BackupVerificationReceiptField::ReceiptVersion
                .name()
                .to_owned(),
            Value::String(self.receipt_version.name().to_owned()),
        );
        let _ = obj.insert(
            BackupVerificationReceiptField::PrincipalIdForm
                .name()
                .to_owned(),
            Value::String(self.principal_id_form.name().to_owned()),
        );
        let _ = obj.insert(
            BackupVerificationReceiptField::PrincipalId
                .name()
                .to_owned(),
            Value::String(encode_lowercase_hex(&self.principal_id_bytes)),
        );
        let _ = obj.insert(
            BackupVerificationReceiptField::PqAnchorCommitment
                .name()
                .to_owned(),
            Value::String(encode_lowercase_hex(&self.pq_anchor_commitment)),
        );
        let _ = obj.insert(
            BackupVerificationReceiptField::BundleFingerprint
                .name()
                .to_owned(),
            Value::String(encode_lowercase_hex(&self.bundle_fingerprint)),
        );
        let _ = obj.insert(
            BackupVerificationReceiptField::KdfProfile.name().to_owned(),
            Value::String(self.kdf_profile.name().to_owned()),
        );
        let _ = obj.insert(
            BackupVerificationReceiptField::IncludesPublisherDerivationSeed
                .name()
                .to_owned(),
            Value::Bool(self.includes_publisher_derivation_seed),
        );
        let _ = obj.insert(
            BackupVerificationReceiptField::VerifiedAtUtcSecs
                .name()
                .to_owned(),
            Value::from(self.verified_at_utc_secs),
        );

        let encoded = serde_json::to_vec(&Value::Object(obj)).map_err(|_| {
            BackupPolicyRefusal::RoundTripVerificationFailed {
                phase: BackupVerificationPhase::ReceiptPersistence,
            }
        })?;
        if encoded.len() > MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES {
            return Err(BackupPolicyRefusal::RoundTripVerificationFailed {
                phase: BackupVerificationPhase::ReceiptPersistence,
            });
        }
        Ok(encoded)
    }

    /// Bounded intake parser admitting untrusted `ST-04` `BackupVerificationReceipt` `v1` JSON bytes (`ST-04`, `IW-05`).
    ///
    /// # Errors
    /// Returns [`BackupPolicyRefusal::ReceiptStaleOrMissing`] on oversized, non-UTF-8, over-depth, over-key, duplicate-key, unknown-field, malformed, or unsupported-version JSON, [`BackupPolicyRefusal::ReceiptPrincipalMismatch`] on invalid principal width or all-zero principal bytes, and [`BackupPolicyRefusal::RoundTripVerificationFailed`] on zero commitment, fingerprint, or timestamp.
    pub fn parse_and_admit_json(raw_json: &[u8]) -> BackupVerificationReceiptReturn {
        if raw_json.len() > MAX_BACKUP_VERIFICATION_RECEIPT_JSON_BYTES {
            return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
        }
        let json_text = std::str::from_utf8(raw_json)
            .map_err(|_| BackupPolicyRefusal::ReceiptStaleOrMissing)?;
        prescan_receipt_json(json_text)?;

        let value: Value = serde_json::from_str(json_text)
            .map_err(|_| BackupPolicyRefusal::ReceiptStaleOrMissing)?;
        let Value::Object(map) = value else {
            return Err(BackupPolicyRefusal::ReceiptStaleOrMissing);
        };
        for key in map.keys() {
            let _ = BackupVerificationReceiptField::try_from_name(key)?;
        }

        let version_str =
            require_string_field(&map, BackupVerificationReceiptField::ReceiptVersion)?;
        let receipt_version = BackupVerificationReceiptVersion::try_from_name(version_str)?;

        let principal_form_str =
            require_string_field(&map, BackupVerificationReceiptField::PrincipalIdForm)?;
        let principal_id_form = PrincipalIdFormDescriptor::try_from_name(principal_form_str)
            .map_err(|_| BackupPolicyRefusal::ReceiptStaleOrMissing)?;

        let principal_hex =
            require_string_field(&map, BackupVerificationReceiptField::PrincipalId)?;
        let principal_id_bytes = decode_hex_bytes(principal_hex)?;

        let pq_hex =
            require_string_field(&map, BackupVerificationReceiptField::PqAnchorCommitment)?;
        let pq_anchor_commitment = decode_hex_fixed64(pq_hex)?;

        let fp_hex = require_string_field(&map, BackupVerificationReceiptField::BundleFingerprint)?;
        let bundle_fingerprint = decode_hex_fixed64(fp_hex)?;

        let kdf_str = require_string_field(&map, BackupVerificationReceiptField::KdfProfile)?;
        let kdf_profile = RecoveryBundleKdfProfile::try_from_name(kdf_str)
            .map_err(|_| BackupPolicyRefusal::ReceiptStaleOrMissing)?;

        let includes_publisher_derivation_seed = require_bool_field(
            &map,
            BackupVerificationReceiptField::IncludesPublisherDerivationSeed,
        )?;
        let verified_at_utc_secs =
            require_u64_field(&map, BackupVerificationReceiptField::VerifiedAtUtcSecs)?;

        Self::try_new(BackupVerificationReceiptConstructorParams {
            receipt_version,
            principal_id_form,
            principal_id_bytes,
            pq_anchor_commitment,
            bundle_fingerprint,
            kdf_profile,
            includes_publisher_derivation_seed,
            verified_at_utc_secs,
        })
    }
}
