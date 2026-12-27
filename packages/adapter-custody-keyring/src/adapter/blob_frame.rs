//! Bounded untrusted custody-blob framing codec (`encode_custody_blob_frame` and `decode_custody_blob_frame`) and metadata-only `Debug` implementations for [`super`].

use custody_port::declaration::{
    CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyBlobHeader, CustodyBlobVersion, CustodyRecordKind,
};
use custody_port::error::{
    CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
};

use crate::error::{
    KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyError, KeyringCustodyErrorOutcome,
    KeyringCustodyErrorParams,
};

use super::interface::{
    CUSTODY_BLOB_FRAME_PREFIX_BYTES, CustodyBlobFrame, DecodeCustodyBlobFrameDeps,
    DecodeCustodyBlobFrameParams, DecodeCustodyBlobFrameReturn, EncodeCustodyBlobFrameDeps,
    EncodeCustodyBlobFrameParams, EncodeCustodyBlobFramePayload, EncodeCustodyBlobFrameReturn,
    MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES,
};

fn empty_unconsumed() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

fn framing_error(
    reason: KeyringBlobFramingReason,
    blob_version: Option<CustodyBlobVersion>,
    record_kind: Option<CustodyRecordKind>,
) -> KeyringCustodyError {
    KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: None,
        failed_capability: CustodyFailedCapability::SlotFormAcceptance,
        recovery_action: CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BlobFraming {
            reason,
            blob_version,
            record_kind,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::ValueRefusal,
            unconsumed_inputs: empty_unconsumed(),
        },
    })
}

impl std::fmt::Debug for CustodyBlobFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyBlobFrame")
            .field("header", &self.header)
            .field("ciphertext_byte_length", &self.ciphertext_bytes.len())
            .finish()
    }
}

impl std::fmt::Debug for EncodeCustodyBlobFramePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncodeCustodyBlobFramePayload")
            .field("header", &self.header)
            .field("ciphertext_byte_length", &self.ciphertext_bytes.len())
            .finish()
    }
}

impl CustodyBlobFrame {
    /// Borrows the validated `152`-byte [`CustodyBlobHeader`].
    #[must_use]
    pub const fn header(&self) -> &CustodyBlobHeader {
        &self.header
    }

    /// Borrows the authenticated ciphertext bytes.
    #[must_use]
    pub fn ciphertext_bytes(&self) -> &[u8] {
        &self.ciphertext_bytes
    }
}

/// Encodes a validated [`CustodyBlobHeader`] and authenticated ciphertext into a bounded `[header(152) || be_u32(ciphertext_len) || ciphertext]` wire frame (`IW-02`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v4, CR-07@v4, BRANCH-BLOB-FRAME-ENCODE-VALID-OR-REFUSED, BRANCH-BLOB-FRAME-DECODE-VALID
/// // Contract: encode_custody_blob_frame and decode_custody_blob_frame round-trip a valid V1 custody blob frame without leaking ciphertext bytes in Debug output.
/// // Arrange: a valid Root HolderSeed CustodyBlobHeader and 16-byte ciphertext payload.
/// // Act: encode via encode_custody_blob_frame and decode via decode_custody_blob_frame.
/// // Assert: decoded header and ciphertext match identically and Debug omits raw ciphertext text.
/// use std::collections::BTreeSet;
///
/// use adapter_custody_keyring::adapter::{
///     CUSTODY_BLOB_FRAME_PREFIX_BYTES, DecodeCustodyBlobFrameDeps, DecodeCustodyBlobFrameParams,
///     EncodeCustodyBlobFrameDeps, EncodeCustodyBlobFrameParams, EncodeCustodyBlobFramePayload,
///     decode_custody_blob_frame, encode_custody_blob_frame,
/// };
/// use adapter_custody_keyring::settings::DEFAULT_MAX_CUSTODY_BLOB_BYTES;
/// use custody_port::declaration::{
///     CustodyBlobHeader, CustodyBlobHeaderConstructorParams, CustodyBlobVersion,
///     CustodyDerivationBranch, CustodyIdentifier, CustodyKdfProfile, CustodyRecordKind,
///     DeviceRole, MIN_CUSTODY_KEY_GENERATION, WrappingKeyProtectionKind,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor,
/// };
///
/// // Arrange
/// let header = CustodyBlobHeader::try_new(CustodyBlobHeaderConstructorParams {
///     blob_version: CustodyBlobVersion::V1,
///     adapter_identifier: CustodyIdentifier::Keyring,
///     device_role: DeviceRole::Root,
///     record_kind: CustodyRecordKind::HolderSeed,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     derivation_branch: CustodyDerivationBranch::ControlAuthority,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     wrapping_key_generation: MIN_CUSTODY_KEY_GENERATION,
///     derivation_generation: MIN_CUSTODY_KEY_GENERATION,
///     wrapping_key_reference_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     derivation_salt_digest: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let ct = b"DOCTEST_CT_BYTES".to_vec();
///
/// // Act
/// let wire = encode_custody_blob_frame(
///     &EncodeCustodyBlobFrameDeps {},
///     EncodeCustodyBlobFrameParams {
///         max_custody_blob_bytes: DEFAULT_MAX_CUSTODY_BLOB_BYTES,
///     },
///     EncodeCustodyBlobFramePayload {
///         header,
///         ciphertext_bytes: ct.clone(),
///     },
/// )?;
/// let frame = decode_custody_blob_frame(
///     &DecodeCustodyBlobFrameDeps {},
///     DecodeCustodyBlobFrameParams {
///         max_custody_blob_bytes: DEFAULT_MAX_CUSTODY_BLOB_BYTES,
///         expected_device_role: DeviceRole::Root,
///         readable_blob_versions: BTreeSet::from([CustodyBlobVersion::V1]),
///         expected_record_kind: Some(CustodyRecordKind::HolderSeed),
///     },
///     &wire,
/// )?;
///
/// // Assert
/// assert_eq!(wire.len(), CUSTODY_BLOB_FRAME_PREFIX_BYTES + ct.len());
/// assert_eq!(frame.header(), &header);
/// assert_eq!(frame.ciphertext_bytes(), ct.as_slice());
/// assert!(!format!("{frame:?}").contains("DOCTEST_CT_BYTES"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn encode_custody_blob_frame(
    _deps: &EncodeCustodyBlobFrameDeps,
    params: EncodeCustodyBlobFrameParams,
    payload: EncodeCustodyBlobFramePayload,
) -> EncodeCustodyBlobFrameReturn {
    let ct_len = payload.ciphertext_bytes.len();
    let blob_version = Some(payload.header.blob_version());
    let record_kind = Some(payload.header.record_kind());
    if ct_len < MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES {
        return Err(framing_error(
            KeyringBlobFramingReason::CiphertextLengthInvalid,
            blob_version,
            record_kind,
        ));
    }
    let Some(total_len) = CUSTODY_BLOB_FRAME_PREFIX_BYTES.checked_add(ct_len) else {
        return Err(framing_error(
            KeyringBlobFramingReason::OversizedPayload,
            blob_version,
            record_kind,
        ));
    };
    if total_len > params.max_custody_blob_bytes {
        return Err(framing_error(
            KeyringBlobFramingReason::OversizedPayload,
            blob_version,
            record_kind,
        ));
    }
    let Ok(ct_len_u32) = u32::try_from(ct_len) else {
        return Err(framing_error(
            KeyringBlobFramingReason::OversizedPayload,
            blob_version,
            record_kind,
        ));
    };
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&payload.header.encode_wire());
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(&payload.ciphertext_bytes);
    Ok(out)
}

/// Decodes and validates an untrusted on-disk custody blob wire frame ahead of AEAD decryption (`IW-02`, `IW-04`, `CR-07`).
pub fn decode_custody_blob_frame(
    _deps: &DecodeCustodyBlobFrameDeps,
    params: DecodeCustodyBlobFrameParams,
    payload: &[u8],
) -> DecodeCustodyBlobFrameReturn {
    if payload.len() < CUSTODY_BLOB_FRAME_PREFIX_BYTES {
        return Err(framing_error(
            KeyringBlobFramingReason::TruncatedFrame,
            None,
            None,
        ));
    }
    if payload.len() > params.max_custody_blob_bytes {
        return Err(framing_error(
            KeyringBlobFramingReason::OversizedPayload,
            None,
            None,
        ));
    }
    let Some(header_slice) = payload.get(..CUSTODY_BLOB_HEADER_WIRE_BYTES) else {
        return Err(framing_error(
            KeyringBlobFramingReason::TruncatedFrame,
            None,
            None,
        ));
    };
    let header = CustodyBlobHeader::decode_wire(header_slice).map_err(|decl_err| {
        KeyringCustodyError::new(KeyringCustodyErrorParams {
            operation_kind: None,
            failed_capability: CustodyFailedCapability::SlotFormAcceptance,
            recovery_action: CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
            stage_idempotency_key: None,
            cause: KeyringCustodyCause::Declaration(decl_err),
            outcome: KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: empty_unconsumed(),
            },
        })
    })?;

    let blob_version = Some(header.blob_version());
    let record_kind = Some(header.record_kind());
    if !params
        .readable_blob_versions
        .contains(&header.blob_version())
    {
        return Err(framing_error(
            KeyringBlobFramingReason::VersionHeaderMismatch,
            blob_version,
            record_kind,
        ));
    }
    if header.device_role() != params.expected_device_role {
        return Err(framing_error(
            KeyringBlobFramingReason::AuthenticatedDataConflict,
            blob_version,
            record_kind,
        ));
    }
    if let Some(expected_kind) = params.expected_record_kind
        && header.record_kind() != expected_kind
    {
        return Err(framing_error(
            KeyringBlobFramingReason::AuthenticatedDataConflict,
            blob_version,
            record_kind,
        ));
    }

    let Some(len_slice) =
        payload.get(CUSTODY_BLOB_HEADER_WIRE_BYTES..CUSTODY_BLOB_FRAME_PREFIX_BYTES)
    else {
        return Err(framing_error(
            KeyringBlobFramingReason::TruncatedFrame,
            blob_version,
            record_kind,
        ));
    };
    let Ok(len_bytes) = <[u8; 4]>::try_from(len_slice) else {
        return Err(framing_error(
            KeyringBlobFramingReason::TruncatedFrame,
            blob_version,
            record_kind,
        ));
    };
    let declared_len = usize::try_from(u32::from_be_bytes(len_bytes)).unwrap_or(usize::MAX);
    let Some(remaining_slice) = payload.get(CUSTODY_BLOB_FRAME_PREFIX_BYTES..) else {
        return Err(framing_error(
            KeyringBlobFramingReason::TruncatedFrame,
            blob_version,
            record_kind,
        ));
    };
    if declared_len < MIN_CUSTODY_BLOB_CIPHERTEXT_BYTES || declared_len != remaining_slice.len() {
        return Err(framing_error(
            KeyringBlobFramingReason::CiphertextLengthInvalid,
            blob_version,
            record_kind,
        ));
    }

    Ok(CustodyBlobFrame {
        header,
        ciphertext_bytes: remaining_slice.to_vec(),
    })
}
