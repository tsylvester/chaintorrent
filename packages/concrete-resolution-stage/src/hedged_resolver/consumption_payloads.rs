//! Production payload builders for `consumption-stage-port` `AuthorizeAttempt` and `UnwrapCredentialAndDecryptGroup` calls inside [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use consumption_stage_port::declaration::{
    AttemptContext, AttemptContextConstructorParams, AuthorizeAttemptInput,
    ConsumptionStageExecutionContext, ConsumptionStageExecutionContextParams,
    ConsumptionStageInput, ConsumptionStagePayload, SettlementReference,
    SettlementReferenceConstructorParams, UnwrapAndDecryptGroupInput,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, C12MpCapsuleMaterialView, CapsuleView,
    MIN_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_U_BYTES, SidecarEntryFormDescriptor,
    SidecarEntryProduct, SidecarEntryProductConstructorParams, SidecarEntryView,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, ReleaseCompatibilitySetConstructorParams,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
    ReleaseCompatibilitySetView,
};
use protocol_products::credential_forms::{
    C12MpParameterSetMaterialView, MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    MIN_C12_MP_SYNDROME_U_BYTES, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParams, ParameterSetView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, DeploymentId,
    DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdView,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexView,
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView, EnvelopeView,
    MIN_MLWE_ENVELOPE_CT_KEM_BYTES, MIN_MLWE_ENVELOPE_CT_PAY_BYTES, MIN_MLWE_SECRET_KEY_BYTES,
    MlweCredentialEnvelopeView, MlweEnvelopeSecretKeyView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    MerkleVerifiedSliceView,
};
use protocol_products::piece_geometry::{
    CounterLayout, EncodeGroupIndexParams, GroupIndex, GroupIndexConstructorParams, GroupIndexForm,
    GroupIndexProduct, GroupIndexView,
};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError,
};

use crate::error::HedgedResolutionError;

use super::consumption_defaults::{
    build_default_geometry, build_default_hash_card, build_default_statement,
    build_deployment_locator,
};

fn build_err() -> HedgedResolutionError {
    HedgedResolutionError::StageDeclaration(Box::new(
        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        },
    ))
}

fn build_execution_context(
    run_key: ExecutionStageIdempotencyKey,
    input_fingerprint: InputFingerprint,
) -> ConsumptionStageExecutionContext {
    ConsumptionStageExecutionContext::new(ConsumptionStageExecutionContextParams {
        run_key,
        input_fingerprint,
    })
}

fn build_attempt_context(
    target_root: CtMerkle512Root,
    deployment_id: DeploymentId,
    parameter_set_digest: ParameterSetDigest,
    group_index: GroupIndex,
) -> Result<AttemptContext, HedgedResolutionError> {
    let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .map_err(|_| build_err())?;
    let holder = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .map_err(|_| build_err())?;
    let entitlement_id = EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
            bytes: [0x33_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
        }),
    })
    .map_err(|_| build_err())?;
    let handshake_key = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        view: HandshakeKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .map_err(|_| build_err())?;
    let interval_index = IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: IntervalIndexFormDescriptor::PostGenesisPositive,
        view: IntervalIndexView { interval: 1_u64 },
    })
    .map_err(|_| build_err())?;
    let settlement_reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
        ordinal: 1_u64,
        opaque_digest: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
    })
    .map_err(|_| build_err())?;
    AttemptContext::try_new(AttemptContextConstructorParams {
        asset_root: target_root.into_merkle_root(),
        deployment_id,
        parameter_set_digest,
        group_index,
        entitlement_contract: contract,
        entitlement_id,
        holder_identity: holder,
        bound_handshake_key: handshake_key.clone(),
        device_key_commitment: handshake_key,
        interval_index,
        declared_tier: SettlementTierIdentifier::Soft,
        settlement_reference,
    })
    .map_err(|_| build_err())
}

/// Builds a fresh `AuthorizeAttempt` payload for `call_consumption_stage`.
pub(super) fn build_consumption_authorize_payload(
    target_root: CtMerkle512Root,
    deployment_id: Option<DeploymentId>,
    idempotency_key: ExecutionStageIdempotencyKey,
    input_fingerprint: InputFingerprint,
) -> Result<ConsumptionStagePayload, HedgedResolutionError> {
    let dep_id = match deployment_id {
        Some(id) => id,
        None => DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView {
                bytes: target_root.to_bytes(),
            },
        })
        .map_err(|_| build_err())?,
    };
    let param_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0x19_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .map_err(|_| build_err())?;
    let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index: 0_u64 })
        .map_err(|_| build_err())?;
    let attempt_context = build_attempt_context(target_root, dep_id, param_digest, group_index)?;
    let execution_context = build_execution_context(idempotency_key, input_fingerprint);
    Ok(ConsumptionStagePayload {
        execution_context,
        input: ConsumptionStageInput::AuthorizeAttempt(AuthorizeAttemptInput {
            attempt_contexts: vec![attempt_context],
            page_offset: 0_u32,
            page_limit: 1_u16,
        }),
    })
}

/// Builds a fresh `UnwrapCredentialAndDecryptGroup` payload for `call_consumption_stage`.
pub(super) fn build_consumption_decrypt_payload(
    target_root: CtMerkle512Root,
    deployment_id: Option<DeploymentId>,
    supplied_hash_card: Option<DeploymentHashCardProduct>,
    supplied_release_set: Option<ReleaseCompatibilitySetProduct>,
    idempotency_key: ExecutionStageIdempotencyKey,
    input_fingerprint: InputFingerprint,
) -> Result<ConsumptionStagePayload, HedgedResolutionError> {
    let dep_id = match deployment_id {
        Some(id) => id,
        None => DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView {
                bytes: target_root.to_bytes(),
            },
        })
        .map_err(|_| build_err())?,
    };
    let param_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0x19_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .map_err(|_| build_err())?;
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: [0x2a_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .map_err(|_| build_err())?;
    let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index: 0_u64 })
        .map_err(|_| build_err())?;
    let attempt_context = build_attempt_context(
        target_root,
        dep_id.clone(),
        param_digest.clone(),
        group_index,
    )?;
    let execution_context = build_execution_context(idempotency_key, input_fingerprint);

    let statement = build_default_statement(suite_id.clone())?;
    let release_compatibility_set = match supplied_release_set {
        Some(set) => set,
        None => ReleaseCompatibilitySetProduct::try_new(ReleaseCompatibilitySetConstructorParams {
            form_descriptor: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            view: ReleaseCompatibilitySetView {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                release_set_digest: [0x2b_u8; BYTES64_IDENTIFIER_BYTES],
                admitted_statements: vec![statement.clone()],
            },
        })
        .map_err(|_| build_err())?,
    };

    let piece_geometry = build_default_geometry()?;
    let ciphertext_locator = build_deployment_locator(target_root, dep_id.clone(), None)?;
    let sidecar_locator =
        build_deployment_locator(target_root, dep_id.clone(), Some(param_digest.clone()))?;

    let hash_card = match supplied_hash_card {
        Some(card) => card,
        None => build_default_hash_card(
            target_root,
            dep_id.clone(),
            param_digest.clone(),
            statement.clone(),
            piece_geometry.clone(),
            ciphertext_locator.clone(),
            sidecar_locator.clone(),
        )?,
    };

    let group_index_product = GroupIndexProduct::encode(EncodeGroupIndexParams {
        form: GroupIndexForm::EvmAbi,
        view: GroupIndexView { group_index },
    })
    .map_err(|_| build_err())?;
    let ciphertext_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            view: MerkleVerifiedSliceView {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                disclosure_mode: None,
                root: target_root.into_merkle_root(),
                total_byte_length: 16_u64,
                slice_start: 0_u64,
                first_leaf_index: 0_u64,
                spanned_leaf_count: 1_u32,
                final_leaf_byte_length: 16_u32,
                proof_bytes: 16_u64.to_le_bytes().to_vec(),
                slice_bytes: vec![0x61_u8; 16],
                leading_leaf_prefix_bytes: Vec::new(),
                trailing_leaf_suffix_bytes: Vec::new(),
            },
        })
        .map_err(|_| build_err())?;
    let sidecar_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: MerkleVerifiedSliceForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            view: MerkleVerifiedSliceView {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                disclosure_mode: None,
                root: target_root.into_merkle_root(),
                total_byte_length: 16_u64,
                slice_start: 0_u64,
                first_leaf_index: 0_u64,
                spanned_leaf_count: 1_u32,
                final_leaf_byte_length: 16_u32,
                proof_bytes: 16_u64.to_le_bytes().to_vec(),
                slice_bytes: vec![0x62_u8; 16],
                leading_leaf_prefix_bytes: Vec::new(),
                trailing_leaf_suffix_bytes: Vec::new(),
            },
        })
        .map_err(|_| build_err())?;
    let plaintext_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic {
            root: target_root.into_merkle_root(),
        },
    })
    .map_err(|_| build_err())?;
    let parameter_set = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor: ParameterSetFormDescriptor::C12MpCat5Asset,
        view: ParameterSetView::C12MpCat5Asset(C12MpParameterSetMaterialView {
            parameter_set_digest: param_digest.clone(),
            matrix_a_bytes: vec![0x31_u8; MIN_C12_MP_MATRIX_A_BYTES],
            target_syndrome_u_bytes: vec![0x32_u8; MIN_C12_MP_SYNDROME_U_BYTES],
            public_hint_z_pub_bytes: vec![0x33_u8; MIN_C12_MP_HINT_Z_PUB_BYTES],
        }),
    })
    .map_err(|_| build_err())?;
    let envelope = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        view: EnvelopeView::C12MpCat5AssetMlwe(MlweCredentialEnvelopeView {
            parameter_set_digest: param_digest.clone(),
            recipient_public_key_digest: [0x3c_u8; BYTES64_IDENTIFIER_BYTES],
            kem_ciphertext_ct_kem: vec![0x4d_u8; MIN_MLWE_ENVELOPE_CT_KEM_BYTES],
            payload_stream_ct_pay: vec![0x5e_u8; MIN_MLWE_ENVELOPE_CT_PAY_BYTES],
        }),
    })
    .map_err(|_| build_err())?;
    let secret_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: MIN_MLWE_SECRET_KEY_BYTES,
        },
        secret_bytes: vec![0x31_u8; MIN_MLWE_SECRET_KEY_BYTES],
    })
    .map_err(|_| build_err())?;
    let envelope_secret_key =
        EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
            form_descriptor: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            view: EnvelopeSecretKeyView::ModuleLweCat5Recipient(MlweEnvelopeSecretKeyView {
                suite_id,
                short_secret_s_b: secret_wrapper,
            }),
        })
        .map_err(|_| build_err())?;
    let sidecar_entry = SidecarEntryProduct::try_new(SidecarEntryProductConstructorParams {
        form_descriptor: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        view: SidecarEntryView {
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            deployment_id: dep_id,
            group_index,
            capsule: CapsuleView::C12MpCat5Asset(C12MpCapsuleMaterialView {
                parameter_set_digest: param_digest,
                c_a_bytes: vec![0x71_u8; MIN_C12_MP_CAPSULE_C_A_BYTES],
                c_u_bytes: vec![0x72_u8; MIN_C12_MP_CAPSULE_C_U_BYTES],
            }),
            wrapped_key_bytes: [0x73_u8; AES_256_PIECE_GROUP_KEY_BYTES],
        },
    })
    .map_err(|_| build_err())?;

    Ok(ConsumptionStagePayload {
        execution_context,
        input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
            UnwrapAndDecryptGroupInput {
                attempt_context,
                hash_card,
                compatibility_statement: statement,
                release_compatibility_set,
                piece_geometry,
                group_index: group_index_product,
                ciphertext_slice,
                sidecar_slice,
                plaintext_root,
                plaintext_outboard: None,
                verification_secret: None,
                ciphertext_locator,
                sidecar_locator,
                parameter_set,
                envelope,
                envelope_secret_key,
                sidecar_entry,
                single_use_decrypt_inputs: Vec::new(),
                piece_range_count: 1_u32,
            },
        )),
    })
}
