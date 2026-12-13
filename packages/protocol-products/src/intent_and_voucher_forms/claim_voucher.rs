//! `CT-CLAIM-VOUCHER-V1` unsigned preimage framing, form encoder (`ClaimVoucherProduct::try_new`), and borrow-only receipt-decoder conformance check (`ClaimVoucherProduct::decode_receipt`) (`PC-03`, `X33`, `XA-01`).

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
    FieldValue,
};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use crate::key_commitment::{
    InitialPqKeyCommitmentView, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};

use super::interface::{
    CLAIM_VOUCHER_SCHEMA_TAG, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    InternalUnitReturn, MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES, VoucherNonce,
    VoucherNonceConstructorParams,
};
use super::interface_error::IntentAndVoucherFormsError;
use super::interface_products::{
    BaseDualSignedClaimVoucherView, ClaimVoucherConstructorParams, ClaimVoucherProduct,
    ClaimVoucherProductDecodeReceiptReturn, ClaimVoucherProductTryNewReturn,
    ClaimVoucherReceiptParams, ClaimVoucherView, PqClaimVoucherView, UnsignedFrameEncodeReturn,
};
use super::signed_intent::{
    decode_evm_abi_frame, encode_evm_abi_frame, extract_bytes, extract_bytes20, extract_bytes64,
    extract_u8, extract_u16, extract_u64, validate_evm_principal, validate_protocol_principal,
    validate_signature_for_scheme,
};

struct SharedUnsignedVoucherRefs<'a> {
    verifier_key_id: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    claimant_pq_commitment: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    claimant_param_set_digest: &'a [u8; BYTES64_IDENTIFIER_BYTES],
    claim_set_root: &'a MerkleRoot,
    issued_at_unix_seconds: u64,
    expires_at_unix_seconds: u64,
}

fn validate_shared_unsigned_voucher(refs: &SharedUnsignedVoucherRefs<'_>) -> InternalUnitReturn {
    if *refs.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroVerifierKeyId);
    }
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: *refs.claimant_pq_commitment,
        }),
    })
    .map_err(IntentAndVoucherFormsError::KeyCommitment)?;
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: *refs.claimant_param_set_digest,
        },
    })
    .map_err(IntentAndVoucherFormsError::DeploymentIdentity)?;
    if refs.claim_set_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
        return Err(IntentAndVoucherFormsError::NonCtMerkle512ClaimSetRoot {
            actual_scheme_id: refs.claim_set_root.scheme_id(),
        });
    }
    if refs.issued_at_unix_seconds == 0
        || refs.expires_at_unix_seconds <= refs.issued_at_unix_seconds
    {
        return Err(IntentAndVoucherFormsError::InvalidVoucherValidityWindow {
            issued_at_unix_seconds: refs.issued_at_unix_seconds,
            expires_at_unix_seconds: refs.expires_at_unix_seconds,
        });
    }
    Ok(())
}

fn validate_base_dual_unsigned(view: &BaseDualSignedClaimVoucherView) -> InternalUnitReturn {
    if view.chain_id == 0 {
        return Err(IntentAndVoucherFormsError::ZeroChainId);
    }
    validate_evm_principal(view.registry_contract)?;
    validate_evm_principal(view.claimant_identity)?;
    if view.claimant_identity == view.registry_contract {
        return Err(IntentAndVoucherFormsError::ClaimantMatchesRegistryContract);
    }
    validate_shared_unsigned_voucher(&SharedUnsignedVoucherRefs {
        verifier_key_id: &view.verifier_key_id,
        claimant_pq_commitment: &view.claimant_pq_commitment,
        claimant_param_set_digest: &view.claimant_param_set_digest,
        claim_set_root: &view.claim_set_root,
        issued_at_unix_seconds: view.issued_at_unix_seconds,
        expires_at_unix_seconds: view.expires_at_unix_seconds,
    })
}

fn validate_pq_voucher_unsigned(view: &PqClaimVoucherView) -> InternalUnitReturn {
    if view.chain_id == 0 {
        return Err(IntentAndVoucherFormsError::ZeroChainId);
    }
    validate_protocol_principal(view.registry_contract)?;
    validate_protocol_principal(view.claimant_identity)?;
    if view.claimant_identity == view.registry_contract {
        return Err(IntentAndVoucherFormsError::ClaimantMatchesRegistryContract);
    }
    validate_shared_unsigned_voucher(&SharedUnsignedVoucherRefs {
        verifier_key_id: &view.verifier_key_id,
        claimant_pq_commitment: &view.claimant_pq_commitment,
        claimant_param_set_digest: &view.claimant_param_set_digest,
        claim_set_root: &view.claim_set_root,
        issued_at_unix_seconds: view.issued_at_unix_seconds,
        expires_at_unix_seconds: view.expires_at_unix_seconds,
    })
}

fn validate_pq_attestor(
    pq_verifier_scheme: SignatureSchemeId,
    pq_verifier_key_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    mldsa87_signature: &[u8],
) -> InternalUnitReturn {
    if !pq_verifier_scheme.has_pq_rotation_and_migration_authority() {
        return Err(IntentAndVoucherFormsError::NonMlDsa87VoucherAttestor {
            actual_scheme: pq_verifier_scheme,
        });
    }
    if *pq_verifier_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroVoucherVerifierKeyCommitment);
    }
    if mldsa87_signature.len() != ML_DSA_87_SIGNATURE_BYTES {
        return Err(IntentAndVoucherFormsError::SignatureLengthOutOfBounds {
            scheme_id: SignatureSchemeId::MlDsa87,
            min_bytes: ML_DSA_87_SIGNATURE_BYTES,
            max_bytes: ML_DSA_87_SIGNATURE_BYTES,
            actual_bytes: mldsa87_signature.len(),
        });
    }
    if mldsa87_signature.iter().all(|byte| *byte == 0) {
        return Err(IntentAndVoucherFormsError::ZeroSignatureBytes {
            scheme_id: SignatureSchemeId::MlDsa87,
        });
    }
    Ok(())
}

fn validate_classical_dual_attestor(view: &BaseDualSignedClaimVoucherView) -> InternalUnitReturn {
    if view.classical_verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroClassicalVerifierKeyId);
    }
    if view.classical_verifier_scheme.is_post_quantum_or_hybrid() {
        return Err(IntentAndVoucherFormsError::NonClassicalDualVoucherScheme {
            actual_scheme: view.classical_verifier_scheme,
        });
    }
    if view.classical_verifier_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(IntentAndVoucherFormsError::ZeroVoucherVerifierKeyCommitment);
    }
    if view.classical_verifier_key_commitment == view.pq_verifier_key_commitment {
        return Err(IntentAndVoucherFormsError::DuplicateDualVoucherKeyCommitment);
    }
    validate_signature_for_scheme(view.classical_verifier_scheme, &view.classical_signature)
}

fn claim_voucher_view_to_fields(view: &ClaimVoucherView) -> Vec<FieldValue> {
    match view {
        ClaimVoucherView::BaseDualSigned(dual) => vec![
            FieldValue::Uint64(dual.chain_id),
            FieldValue::Bytes20(dual.registry_contract),
            FieldValue::Uint64(dual.voucher_nonce.nonce()),
            FieldValue::Bytes64(dual.verifier_key_id),
            FieldValue::Bytes20(dual.claimant_identity),
            FieldValue::Bytes64(dual.claimant_pq_commitment),
            FieldValue::Bytes64(dual.claimant_param_set_digest),
            FieldValue::Uint8(dual.proof_class.wire_code()),
            FieldValue::Bytes64(dual.claim_set_root.to_bytes()),
            FieldValue::Uint64(dual.issued_at_unix_seconds),
            FieldValue::Uint64(dual.expires_at_unix_seconds),
            FieldValue::Uint16(dual.pq_verifier_scheme.wire_code()),
            FieldValue::Bytes64(dual.pq_verifier_key_commitment),
            FieldValue::Bytes(dual.mldsa87_signature.clone()),
            FieldValue::Bytes64(dual.classical_verifier_key_id),
            FieldValue::Uint16(dual.classical_verifier_scheme.wire_code()),
            FieldValue::Bytes64(dual.classical_verifier_key_commitment),
            FieldValue::Bytes(dual.classical_signature.clone()),
        ],
        ClaimVoucherView::PqPureMlDsa87(pq) => vec![
            FieldValue::Uint64(pq.chain_id),
            FieldValue::Bytes64(pq.registry_contract),
            FieldValue::Uint64(pq.voucher_nonce.nonce()),
            FieldValue::Bytes64(pq.verifier_key_id),
            FieldValue::Bytes64(pq.claimant_identity),
            FieldValue::Bytes64(pq.claimant_pq_commitment),
            FieldValue::Bytes64(pq.claimant_param_set_digest),
            FieldValue::Uint8(pq.proof_class.wire_code()),
            FieldValue::Bytes64(pq.claim_set_root.to_bytes()),
            FieldValue::Uint64(pq.issued_at_unix_seconds),
            FieldValue::Uint64(pq.expires_at_unix_seconds),
            FieldValue::Uint16(pq.pq_verifier_scheme.wire_code()),
            FieldValue::Bytes64(pq.pq_verifier_key_commitment),
            FieldValue::Bytes(pq.mldsa87_signature.clone()),
        ],
    }
}

impl ClaimVoucherView {
    /// Projects the closed [`ClaimVoucherFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> ClaimVoucherFormDescriptor {
        match self {
            Self::BaseDualSigned(_) => ClaimVoucherFormDescriptor::BaseDualSigned,
            Self::PqPureMlDsa87(_) => ClaimVoucherFormDescriptor::PqPureMlDsa87,
        }
    }

    /// Projects the explicit non-zero [`VoucherNonce`] carried by this view (`PC-03`, `X33`).
    #[must_use]
    pub const fn voucher_nonce(&self) -> VoucherNonce {
        match self {
            Self::BaseDualSigned(v) => v.voucher_nonce,
            Self::PqPureMlDsa87(v) => v.voucher_nonce,
        }
    }

    /// Projects the `64`-byte logical `verifier_key_id` paired with `voucher_nonce` (`PC-03`, `X33`).
    #[must_use]
    pub const fn verifier_key_id(&self) -> [u8; BYTES64_IDENTIFIER_BYTES] {
        match self {
            Self::BaseDualSigned(v) => v.verifier_key_id,
            Self::PqPureMlDsa87(v) => v.verifier_key_id,
        }
    }

    /// Validates unsigned `CT-CLAIM-VOUCHER-V1` fields and serializes the unsigned signing preimage excluding verifier attestation and signature fields (`PC-03`, `X33`).
    pub fn encode_unsigned_voucher_preimage(&self) -> UnsignedFrameEncodeReturn {
        let tag_bounds = ByteLengthBounds {
            min_bytes: CLAIM_VOUCHER_SCHEMA_TAG.len(),
            max_bytes: CLAIM_VOUCHER_SCHEMA_TAG.len(),
        };
        match self {
            Self::BaseDualSigned(dual) => {
                validate_base_dual_unsigned(dual)?;
                let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
                    descriptors: vec![
                        FieldDescriptor::Bytes(tag_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes20,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes20,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Uint64,
                    ],
                    max_encoded_bytes: MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES,
                })
                .map_err(IntentAndVoucherFormsError::CanonicalCodec)?;
                encode_evm_abi_frame(
                    schema,
                    vec![
                        FieldValue::Bytes(CLAIM_VOUCHER_SCHEMA_TAG.to_vec()),
                        FieldValue::Uint8(self.form_descriptor().wire_code()),
                        FieldValue::Uint64(dual.chain_id),
                        FieldValue::Bytes20(dual.registry_contract),
                        FieldValue::Uint64(dual.voucher_nonce.nonce()),
                        FieldValue::Bytes64(dual.verifier_key_id),
                        FieldValue::Bytes20(dual.claimant_identity),
                        FieldValue::Bytes64(dual.claimant_pq_commitment),
                        FieldValue::Bytes64(dual.claimant_param_set_digest),
                        FieldValue::Uint8(dual.proof_class.wire_code()),
                        FieldValue::Bytes64(dual.claim_set_root.to_bytes()),
                        FieldValue::Uint64(dual.issued_at_unix_seconds),
                        FieldValue::Uint64(dual.expires_at_unix_seconds),
                    ],
                )
            }
            Self::PqPureMlDsa87(pq) => {
                validate_pq_voucher_unsigned(pq)?;
                let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
                    descriptors: vec![
                        FieldDescriptor::Bytes(tag_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Uint64,
                    ],
                    max_encoded_bytes: MAX_UNSIGNED_CLAIM_VOUCHER_PREIMAGE_ENCODED_BYTES,
                })
                .map_err(IntentAndVoucherFormsError::CanonicalCodec)?;
                encode_evm_abi_frame(
                    schema,
                    vec![
                        FieldValue::Bytes(CLAIM_VOUCHER_SCHEMA_TAG.to_vec()),
                        FieldValue::Uint8(self.form_descriptor().wire_code()),
                        FieldValue::Uint64(pq.chain_id),
                        FieldValue::Bytes64(pq.registry_contract),
                        FieldValue::Uint64(pq.voucher_nonce.nonce()),
                        FieldValue::Bytes64(pq.verifier_key_id),
                        FieldValue::Bytes64(pq.claimant_identity),
                        FieldValue::Bytes64(pq.claimant_pq_commitment),
                        FieldValue::Bytes64(pq.claimant_param_set_digest),
                        FieldValue::Uint8(pq.proof_class.wire_code()),
                        FieldValue::Bytes64(pq.claim_set_root.to_bytes()),
                        FieldValue::Uint64(pq.issued_at_unix_seconds),
                        FieldValue::Uint64(pq.expires_at_unix_seconds),
                    ],
                )
            }
        }
    }
}

impl ClaimVoucherProduct {
    /// Form encoder validating `params.form_descriptor` and `params.view` and wrapping canonical `EvmAbiCodec` bytes into custody-protected `!Clone` [`SingleUseWrapper`] custody.
    pub fn try_new(params: ClaimVoucherConstructorParams) -> ClaimVoucherProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(IntentAndVoucherFormsError::ClaimVoucherFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        match &params.view {
            ClaimVoucherView::BaseDualSigned(dual) => {
                validate_base_dual_unsigned(dual)?;
                validate_pq_attestor(
                    dual.pq_verifier_scheme,
                    &dual.pq_verifier_key_commitment,
                    &dual.mldsa87_signature,
                )?;
                validate_classical_dual_attestor(dual)?;
            }
            ClaimVoucherView::PqPureMlDsa87(pq) => {
                validate_pq_voucher_unsigned(pq)?;
                validate_pq_attestor(
                    pq.pq_verifier_scheme,
                    &pq.pq_verifier_key_commitment,
                    &pq.mldsa87_signature,
                )?;
            }
        }
        let schema = params.form_descriptor.schema()?;
        let canonical_bytes =
            encode_evm_abi_frame(schema, claim_voucher_view_to_fields(&params.view))?;
        let secret_form = SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: canonical_bytes.len(),
        };
        let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: secret_form,
            secret_bytes: canonical_bytes,
        })
        .map_err(IntentAndVoucherFormsError::SecretWrapper)?;
        let custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
            secret,
        })
        .map_err(IntentAndVoucherFormsError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            custody,
        })
    }

    /// Non-consuming borrow-only receipt-decoder conformance check validating `params.accepted_form`, canonical `EvmAbiCodec` framing, closed wire codes, `CT-CLAIM-VOUCHER-V1` domain invariants, and deterministic re-encoding.
    pub fn decode_receipt(
        &self,
        params: ClaimVoucherReceiptParams,
    ) -> ClaimVoucherProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IntentAndVoucherFormsError::ClaimVoucherFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_single_use = SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: self.custody.form_descriptor().declared_byte_length(),
            },
        };
        let borrowed_bytes = self
            .custody
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: expected_single_use,
            })
            .map_err(IntentAndVoucherFormsError::SingleUseWrapper)?;
        let schema = params.accepted_form.schema()?;
        let frame = decode_evm_abi_frame(schema.clone(), borrowed_bytes)?;
        let fields = frame.fields();

        let view = match params.accepted_form {
            ClaimVoucherFormDescriptor::BaseDualSigned => {
                let proof_class =
                    ClaimProofClassIdentifier::try_from_wire_code(extract_u8(fields, 7)?)?;
                let pq_verifier_scheme =
                    SignatureSchemeId::try_from_wire_code(extract_u16(fields, 11)?)
                        .map_err(IntentAndVoucherFormsError::KeyCommitment)?;
                let classical_verifier_scheme =
                    SignatureSchemeId::try_from_wire_code(extract_u16(fields, 15)?)
                        .map_err(IntentAndVoucherFormsError::KeyCommitment)?;
                let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                    nonce: extract_u64(fields, 2)?,
                })?;
                let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    bytes: extract_bytes64(fields, 8)?,
                })
                .map_err(IntentAndVoucherFormsError::MerkleCommitment)?;
                let dual = BaseDualSignedClaimVoucherView {
                    chain_id: extract_u64(fields, 0)?,
                    registry_contract: extract_bytes20(fields, 1)?,
                    voucher_nonce,
                    verifier_key_id: extract_bytes64(fields, 3)?,
                    claimant_identity: extract_bytes20(fields, 4)?,
                    claimant_pq_commitment: extract_bytes64(fields, 5)?,
                    claimant_param_set_digest: extract_bytes64(fields, 6)?,
                    proof_class,
                    claim_set_root,
                    issued_at_unix_seconds: extract_u64(fields, 9)?,
                    expires_at_unix_seconds: extract_u64(fields, 10)?,
                    pq_verifier_scheme,
                    pq_verifier_key_commitment: extract_bytes64(fields, 12)?,
                    mldsa87_signature: extract_bytes(fields, 13)?,
                    classical_verifier_key_id: extract_bytes64(fields, 14)?,
                    classical_verifier_scheme,
                    classical_verifier_key_commitment: extract_bytes64(fields, 16)?,
                    classical_signature: extract_bytes(fields, 17)?,
                };
                validate_base_dual_unsigned(&dual)?;
                validate_pq_attestor(
                    dual.pq_verifier_scheme,
                    &dual.pq_verifier_key_commitment,
                    &dual.mldsa87_signature,
                )?;
                validate_classical_dual_attestor(&dual)?;
                ClaimVoucherView::BaseDualSigned(dual)
            }
            ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
                let proof_class =
                    ClaimProofClassIdentifier::try_from_wire_code(extract_u8(fields, 7)?)?;
                let pq_verifier_scheme =
                    SignatureSchemeId::try_from_wire_code(extract_u16(fields, 11)?)
                        .map_err(IntentAndVoucherFormsError::KeyCommitment)?;
                let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                    nonce: extract_u64(fields, 2)?,
                })?;
                let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    bytes: extract_bytes64(fields, 8)?,
                })
                .map_err(IntentAndVoucherFormsError::MerkleCommitment)?;
                let pq = PqClaimVoucherView {
                    chain_id: extract_u64(fields, 0)?,
                    registry_contract: extract_bytes64(fields, 1)?,
                    voucher_nonce,
                    verifier_key_id: extract_bytes64(fields, 3)?,
                    claimant_identity: extract_bytes64(fields, 4)?,
                    claimant_pq_commitment: extract_bytes64(fields, 5)?,
                    claimant_param_set_digest: extract_bytes64(fields, 6)?,
                    proof_class,
                    claim_set_root,
                    issued_at_unix_seconds: extract_u64(fields, 9)?,
                    expires_at_unix_seconds: extract_u64(fields, 10)?,
                    pq_verifier_scheme,
                    pq_verifier_key_commitment: extract_bytes64(fields, 12)?,
                    mldsa87_signature: extract_bytes(fields, 13)?,
                };
                validate_pq_voucher_unsigned(&pq)?;
                validate_pq_attestor(
                    pq.pq_verifier_scheme,
                    &pq.pq_verifier_key_commitment,
                    &pq.mldsa87_signature,
                )?;
                ClaimVoucherView::PqPureMlDsa87(pq)
            }
        };

        let reencoded = encode_evm_abi_frame(schema, claim_voucher_view_to_fields(&view))?;
        if reencoded.as_slice() != borrowed_bytes {
            return Err(IntentAndVoucherFormsError::NonCanonicalReencoding);
        }
        Ok(view)
    }
}
