//! Deterministic binary encrypted paper QR record encoder and fail-closed decoder for [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::error::OfflineKitRefusal;
use crate::recovery_bundle::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleConstructorParams,
    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES,
    RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES, RECOVERY_BUNDLE_NONCE_BYTES, RECOVERY_BUNDLE_SALT_BYTES,
    RecoveryBundleAadHeader, RecoveryBundleAadHeaderConstructorParams, RecoveryBundleBindingStatus,
    RecoveryBundleCipherProfile, RecoveryBundleKdfParams, RecoveryBundleVersion,
    parse_and_admit_recovery_bundle_json,
};
use crate::settings::{Argon2idParameterSet, Argon2idParameterSetConstructorParams};

use super::identifiers::select_qr_version;
use super::interface::{
    EncodedEncryptedPaperQrRecord, MAX_QR_V16_EC_M_BYTES, MIN_QR_RECORD_BYTES,
    OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG, OFFLINE_KIT_QR_RECORD_VERSION_V1,
    OfflineKitQrRecordDecodeReturn, OfflineKitQrRecordEncodeReturn, QrErrorCorrectionLevel,
};

const FLAG_BOUND_AT_EXPORT: u8 = 0x01_u8;
const FLAG_HAS_PUBLISHER_SEED: u8 = 0x02_u8;
const FLAG_KDF_ARGON2ID: u8 = 0x04_u8;
const FLAG_RESERVED_MASK: u8 = 0xF8_u8;
const ARGON2ID_PARAMS_BYTES: usize = 12;
const FIXED_HEADER_AND_TRAILER_BYTES: usize = 189;

fn read_slice<'a>(
    raw: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], OfflineKitRefusal> {
    let end = cursor
        .checked_add(len)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    let slice = raw
        .get(*cursor..end)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)?;
    *cursor = end;
    Ok(slice)
}

fn read_u8(raw: &[u8], cursor: &mut usize) -> Result<u8, OfflineKitRefusal> {
    let slice = read_slice(raw, cursor, 1)?;
    slice
        .first()
        .copied()
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)
}

fn read_u16_be(raw: &[u8], cursor: &mut usize) -> Result<u16, OfflineKitRefusal> {
    let slice = read_slice(raw, cursor, 2)?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32_be(raw: &[u8], cursor: &mut usize) -> Result<u32, OfflineKitRefusal> {
    let slice = read_slice(raw, cursor, 4)?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    Ok(u32::from_be_bytes(arr))
}

fn read_u64_be(raw: &[u8], cursor: &mut usize) -> Result<u64, OfflineKitRefusal> {
    let slice = read_slice(raw, cursor, 8)?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    Ok(u64::from_be_bytes(arr))
}

fn read_fixed<const N: usize>(
    raw: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], OfflineKitRefusal> {
    let slice = read_slice(raw, cursor, N)?;
    slice
        .try_into()
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)
}

fn admit_cipher_profile_wire_code(
    wire_code: u8,
) -> Result<RecoveryBundleCipherProfile, OfflineKitRefusal> {
    RecoveryBundleCipherProfile::ALL
        .iter()
        .copied()
        .find(|profile| profile.wire_code() == wire_code)
        .ok_or(OfflineKitRefusal::InvalidBech32mEncoding)
}

/// Deterministically serializes an admitted recovery bundle (omitting optional `pq_provenance`) into an ISO/IEC 18004 QR v12–16 binary record (`IW-05`, `XA-01`).
pub fn encode_encrypted_paper_qr_record(
    bundle: &AdmittedRecoveryBundle,
    ec_level: QrErrorCorrectionLevel,
) -> OfflineKitQrRecordEncodeReturn {
    let header = bundle.header();
    let caip2_bytes = header.caip2_chain_id().as_bytes();
    let caip2_len_u8 =
        u8::try_from(caip2_bytes.len()).map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    let kdf_extra_bytes = match header.kdf_params() {
        RecoveryBundleKdfParams::Argon2id { .. } => ARGON2ID_PARAMS_BYTES,
        RecoveryBundleKdfParams::RecoveryKeyKmac256 { .. } => 0_usize,
    };
    let total_bytes = FIXED_HEADER_AND_TRAILER_BYTES
        .checked_add(header.principal_id().len())
        .and_then(|n| n.checked_add(caip2_bytes.len()))
        .and_then(|n| n.checked_add(kdf_extra_bytes))
        .and_then(|n| n.checked_add(RECOVERY_BUNDLE_SALT_BYTES))
        .and_then(|n| n.checked_add(bundle.ciphertext().len()))
        .ok_or(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: usize::MAX,
            max_bytes: ec_level.max_v16_bytes(),
        })?;

    let symbol_version = select_qr_version(total_bytes, ec_level)?;

    let mut flags = 0_u8;
    match header.binding_status_at_backup() {
        RecoveryBundleBindingStatus::UnboundAtExport => {}
        RecoveryBundleBindingStatus::BoundAtExport => flags |= FLAG_BOUND_AT_EXPORT,
    }
    if header.has_publisher_derivation_seed() {
        flags |= FLAG_HAS_PUBLISHER_SEED;
    }
    match header.kdf_params() {
        RecoveryBundleKdfParams::Argon2id { .. } => flags |= FLAG_KDF_ARGON2ID,
        RecoveryBundleKdfParams::RecoveryKeyKmac256 { .. } => {}
    }

    let mut out = Vec::with_capacity(total_bytes);
    out.push(OFFLINE_KIT_QR_RECORD_VERSION_V1);
    out.push(flags);
    out.push(header.principal_id_form().wire_code());
    out.extend_from_slice(header.principal_id());
    out.extend_from_slice(&header.signing_scheme().wire_code().to_be_bytes());
    out.push(header.handshake_commitment_form().wire_code());
    out.extend_from_slice(header.handshake_commitment());
    out.push(header.pq_anchor_commitment_form().wire_code());
    out.extend_from_slice(header.pq_anchor_commitment());
    out.push(caip2_len_u8);
    out.extend_from_slice(caip2_bytes);
    match header.kdf_params() {
        RecoveryBundleKdfParams::Argon2id { params, salt } => {
            out.extend_from_slice(&params.memory_kib().to_be_bytes());
            out.extend_from_slice(&params.time_cost().to_be_bytes());
            out.extend_from_slice(&params.lanes().to_be_bytes());
            out.extend_from_slice(&salt);
        }
        RecoveryBundleKdfParams::RecoveryKeyKmac256 { salt } => {
            out.extend_from_slice(&salt);
        }
    }
    out.push(header.cipher_profile().wire_code());
    out.extend_from_slice(header.nonce());
    out.extend_from_slice(&header.created_at_utc_secs().to_be_bytes());
    out.extend_from_slice(bundle.key_commitment());
    out.extend_from_slice(bundle.ciphertext());

    Ok(EncodedEncryptedPaperQrRecord {
        symbol_version,
        ec_level,
        record_bytes: out,
    })
}

/// Decodes and validates an untrusted encrypted paper QR binary record into an [`AdmittedRecoveryBundle`] (`pq_provenance: None`), enforcing identical `XA-01` invariants to `.ctrecovery.json` (`IW-05`, `CR-07`, `XA-01`).
pub fn decode_encrypted_paper_qr_record(raw_bytes: &[u8]) -> OfflineKitQrRecordDecodeReturn {
    if let Some(&first_byte) = raw_bytes.first()
        && first_byte == OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG
    {
        return Err(OfflineKitRefusal::PlaintextHolderSeedForbidden);
    }
    if raw_bytes.len() > MAX_QR_V16_EC_M_BYTES {
        return Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: raw_bytes.len(),
            max_bytes: MAX_QR_V16_EC_M_BYTES,
        });
    }
    if raw_bytes.len() < MIN_QR_RECORD_BYTES {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }

    let mut cursor = 0_usize;
    let version = read_u8(raw_bytes, &mut cursor)?;
    if version != OFFLINE_KIT_QR_RECORD_VERSION_V1 {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }
    let flags = read_u8(raw_bytes, &mut cursor)?;
    if (flags & FLAG_RESERVED_MASK) != 0_u8 {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }

    let binding_status_at_backup = if (flags & FLAG_BOUND_AT_EXPORT) != 0_u8 {
        RecoveryBundleBindingStatus::BoundAtExport
    } else {
        RecoveryBundleBindingStatus::UnboundAtExport
    };
    let has_publisher_derivation_seed = (flags & FLAG_HAS_PUBLISHER_SEED) != 0_u8;
    let is_argon2id = (flags & FLAG_KDF_ARGON2ID) != 0_u8;

    let principal_form_code = read_u8(raw_bytes, &mut cursor)?;
    let principal_id_form = PrincipalIdFormDescriptor::try_from_wire_code(principal_form_code)
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    let principal_len = match principal_id_form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    };
    let principal_id = read_slice(raw_bytes, &mut cursor, principal_len)?.to_vec();

    let scheme_code = read_u16_be(raw_bytes, &mut cursor)?;
    let signing_scheme = SignatureSchemeId::try_from_wire_code(scheme_code)
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;

    let hs_form_code = read_u8(raw_bytes, &mut cursor)?;
    let handshake_commitment_form =
        HandshakeKeyCommitmentFormDescriptor::try_from_wire_code(hs_form_code)
            .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    let handshake_commitment = read_fixed::<BYTES64_IDENTIFIER_BYTES>(raw_bytes, &mut cursor)?;

    let pq_form_code = read_u8(raw_bytes, &mut cursor)?;
    let pq_anchor_commitment_form = PqKeyCommitmentFormDescriptor::try_from_wire_code(pq_form_code)
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    let pq_anchor_commitment = read_fixed::<BYTES64_IDENTIFIER_BYTES>(raw_bytes, &mut cursor)?;

    let caip2_len = usize::from(read_u8(raw_bytes, &mut cursor)?);
    let caip2_slice = read_slice(raw_bytes, &mut cursor, caip2_len)?;
    let caip2_chain_id = std::str::from_utf8(caip2_slice)
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?
        .to_owned();

    let kdf_params = if is_argon2id {
        let memory_kib = read_u32_be(raw_bytes, &mut cursor)?;
        let time_cost = read_u32_be(raw_bytes, &mut cursor)?;
        let lanes = read_u32_be(raw_bytes, &mut cursor)?;
        let salt = read_fixed::<RECOVERY_BUNDLE_SALT_BYTES>(raw_bytes, &mut cursor)?;
        let params = Argon2idParameterSet::try_new(Argon2idParameterSetConstructorParams {
            memory_kib,
            time_cost,
            lanes,
        })
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
        RecoveryBundleKdfParams::try_new_argon2id(params, salt)
            .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?
    } else {
        let salt = read_fixed::<RECOVERY_BUNDLE_SALT_BYTES>(raw_bytes, &mut cursor)?;
        RecoveryBundleKdfParams::try_new_recovery_key(salt)
            .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?
    };

    let cipher_code = read_u8(raw_bytes, &mut cursor)?;
    let cipher_profile = admit_cipher_profile_wire_code(cipher_code)?;
    let nonce = read_fixed::<RECOVERY_BUNDLE_NONCE_BYTES>(raw_bytes, &mut cursor)?;
    let created_at_utc_secs = read_u64_be(raw_bytes, &mut cursor)?;
    let key_commitment =
        read_fixed::<RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES>(raw_bytes, &mut cursor)?;

    let expected_ct_len = if has_publisher_derivation_seed {
        RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
    } else {
        RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES
    };
    let ciphertext = read_slice(raw_bytes, &mut cursor, expected_ct_len)?.to_vec();

    if cursor != raw_bytes.len() {
        return Err(OfflineKitRefusal::InvalidBech32mEncoding);
    }

    let header = RecoveryBundleAadHeader::try_new(RecoveryBundleAadHeaderConstructorParams {
        bundle_version: RecoveryBundleVersion::V1,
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
    })
    .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;

    let candidate = AdmittedRecoveryBundle::try_new(AdmittedRecoveryBundleConstructorParams {
        header,
        key_commitment,
        ciphertext,
        pq_provenance: None,
    })
    .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;

    let canonical_json = candidate
        .to_canonical_json_bytes()
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)?;
    parse_and_admit_recovery_bundle_json(&canonical_json)
        .map_err(|_| OfflineKitRefusal::InvalidBech32mEncoding)
}
