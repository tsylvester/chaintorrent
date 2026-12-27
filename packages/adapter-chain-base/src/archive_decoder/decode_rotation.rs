//! Pure deterministic `ML-DSA-87` `pq_key_commitment` rotation calldata decoder and verified rotation record accessors for [`super`] (`LC-01`, `CR-03@v4`, `X33@v2`, `XA-01@v2`).

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};
use signature_port::declaration::SignatureVerificationProduct;

use crate::abi_bindings::{BaseAbiFunctionKind, EVM_FUNCTION_SELECTOR_BYTES};
use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::decode_envelope::decode_evm_fields;
use super::interface::{
    BaseArchiveRawTransactionFrame, DecodedPqRotationCalldata, MAX_ARCHIVE_CALLDATA_BYTES,
    PQ_ROTATION_DOMAIN_CONTEXT, VerifiedPqRotationRecord,
};
use super::interface_async::{DecodePqRotationCalldataParams, DecodePqRotationCalldataReturn};

fn build_canonical_rotation_transcript(
    account_bytes: &[u8; EVM_PRINCIPAL_ID_BYTES],
    previous_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    new_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    explicit_rotation_nonce: u64,
) -> Result<Vec<u8>, Box<BaseChainErrorDetail>> {
    let total_len = PQ_ROTATION_DOMAIN_CONTEXT
        .len()
        .checked_add(EVM_PRINCIPAL_ID_BYTES)
        .and_then(|n| n.checked_add(BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| n.checked_add(BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| {
            Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            })
        })?;
    let mut transcript = Vec::with_capacity(total_len);
    transcript.extend_from_slice(PQ_ROTATION_DOMAIN_CONTEXT);
    transcript.extend_from_slice(account_bytes);
    transcript.extend_from_slice(previous_commitment);
    transcript.extend_from_slice(new_commitment);
    transcript.extend_from_slice(&explicit_rotation_nonce.to_be_bytes());
    Ok(transcript)
}

/// Decodes and validates `ML-DSA-87` `RotatePqKeyCommitment` archive calldata with zero `secp256k1` rotation authority (`LC-01`, `X33@v2`, `XA-01@v2`).
pub fn decode_pq_rotation_calldata(
    params: DecodePqRotationCalldataParams,
    raw_frame: &BaseArchiveRawTransactionFrame,
) -> DecodePqRotationCalldataReturn {
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let sig_rejected = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
        })
    };
    if params.max_calldata_bytes < EVM_FUNCTION_SELECTOR_BYTES
        || params.max_calldata_bytes > MAX_ARCHIVE_CALLDATA_BYTES
        || raw_frame.calldata_bytes.len() > params.max_calldata_bytes
        || raw_frame.to_address == [0_u8; EVM_PRINCIPAL_ID_BYTES]
        || raw_frame.to_address != params.expected_binding_contract_address
        || raw_frame.calldata_bytes.len() < EVM_FUNCTION_SELECTOR_BYTES
        || raw_frame.calldata_bytes[..EVM_FUNCTION_SELECTOR_BYTES]
            != BaseAbiFunctionKind::RotatePqKeyCommitment.selector()
    {
        return Err(corrupted());
    }
    let abi_body = &raw_frame.calldata_bytes[EVM_FUNCTION_SELECTOR_BYTES..];
    let fields = decode_evm_fields(
        vec![
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: MAX_ARCHIVE_CALLDATA_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: MAX_ARCHIVE_CALLDATA_BYTES,
            }),
        ],
        params.max_calldata_bytes,
        abi_body,
    )?;
    let (
        FieldValue::Uint16(scheme_wire_code),
        FieldValue::Bytes20(account_bytes),
        FieldValue::Bytes64(previous_commitment),
        FieldValue::Bytes64(new_commitment),
        FieldValue::Uint64(explicit_rotation_nonce),
        FieldValue::Bytes(authorizing_pk),
        FieldValue::Bytes(self_sig),
    ) = (
        &fields[0], &fields[1], &fields[2], &fields[3], &fields[4], &fields[5], &fields[6],
    )
    else {
        return Err(corrupted());
    };
    let scheme_id =
        SignatureSchemeId::try_from_wire_code(*scheme_wire_code).map_err(|_| sig_rejected())?;
    if scheme_id != SignatureSchemeId::MlDsa87
        || !scheme_id.has_pq_rotation_and_migration_authority()
    {
        return Err(sig_rejected());
    }
    if *previous_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES]
        || *new_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES]
        || previous_commitment == new_commitment
        || *explicit_rotation_nonce == 0_u64
        || authorizing_pk.len() != ML_DSA_87_PUBLIC_KEY_BYTES
        || self_sig.len() != ML_DSA_87_SIGNATURE_BYTES
    {
        return Err(sig_rejected());
    }
    let account_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: *account_bytes,
        }),
    })
    .map_err(|_| corrupted())?;
    let pq_key_commitment = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment: *previous_commitment,
            new_commitment: *new_commitment,
            explicit_rotation_nonce: *explicit_rotation_nonce,
            authorizing_mldsa87_public_key: authorizing_pk.clone(),
            mldsa87_self_signature: self_sig.clone(),
        }),
    })
    .map_err(|_| sig_rejected())?;
    let _validated = pq_key_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
        .map_err(|_| sig_rejected())?;
    let canonical_rotation_transcript = build_canonical_rotation_transcript(
        account_bytes,
        previous_commitment,
        new_commitment,
        *explicit_rotation_nonce,
    )?;
    Ok(DecodedPqRotationCalldata {
        account_principal,
        previous_commitment: *previous_commitment,
        new_commitment: *new_commitment,
        explicit_rotation_nonce: *explicit_rotation_nonce,
        authorizing_mldsa87_public_key: authorizing_pk.clone(),
        mldsa87_self_signature: self_sig.clone(),
        pq_key_commitment,
        canonical_rotation_transcript,
    })
}

impl DecodedPqRotationCalldata {
    /// Validated `EvmBytes20` account principal.
    #[must_use]
    pub const fn account_principal(&self) -> &PrincipalId {
        &self.account_principal
    }

    /// Prior `64`-byte `ML-DSA-87` commitment being rotated away from.
    #[must_use]
    pub const fn previous_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.previous_commitment
    }

    /// Successor `64`-byte `ML-DSA-87` commitment.
    #[must_use]
    pub const fn new_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.new_commitment
    }

    /// Explicit non-zero rotation replay counter (`>= 1`, `X33@v2`).
    #[must_use]
    pub const fn explicit_rotation_nonce(&self) -> u64 {
        self.explicit_rotation_nonce
    }

    /// Authorizing `2,592`-byte `FIPS 204` `ML-DSA-87` public key slice.
    #[must_use]
    pub fn authorizing_mldsa87_public_key(&self) -> &[u8] {
        &self.authorizing_mldsa87_public_key
    }

    /// `4,627`-byte `FIPS 204` `ML-DSA-87` self-signature slice.
    #[must_use]
    pub fn mldsa87_self_signature(&self) -> &[u8] {
        &self.mldsa87_self_signature
    }

    /// Validated `RotationGuardedMlDsa87` [`PqKeyCommitment`] product.
    #[must_use]
    pub const fn pq_key_commitment(&self) -> &PqKeyCommitment {
        &self.pq_key_commitment
    }

    /// Deterministic canonical rotation signing transcript prefixed by [`PQ_ROTATION_DOMAIN_CONTEXT`].
    #[must_use]
    pub fn canonical_rotation_transcript(&self) -> &[u8] {
        &self.canonical_rotation_transcript
    }
}

impl VerifiedPqRotationRecord {
    /// Validated `EvmBytes20` account principal.
    #[must_use]
    pub const fn account_principal(&self) -> &PrincipalId {
        &self.account_principal
    }

    /// Prior `64`-byte `ML-DSA-87` commitment verified against the authorizing public key.
    #[must_use]
    pub const fn previous_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.previous_commitment
    }

    /// Successor `64`-byte `ML-DSA-87` commitment.
    #[must_use]
    pub const fn new_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.new_commitment
    }

    /// Verified explicit non-zero rotation replay counter (`>= 1`, `X33@v2`).
    #[must_use]
    pub const fn explicit_rotation_nonce(&self) -> u64 {
        self.explicit_rotation_nonce
    }

    /// Validated `RotationGuardedMlDsa87` [`PqKeyCommitment`] product.
    #[must_use]
    pub const fn pq_key_commitment(&self) -> &PqKeyCommitment {
        &self.pq_key_commitment
    }

    /// Signature-byte-free [`SignatureVerificationProduct`] returned by `signature-port`.
    #[must_use]
    pub const fn verification_receipt(&self) -> &SignatureVerificationProduct {
        &self.verification_receipt
    }
}
