//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for move-only single-use decrypt carriers, fresh-only family inputs, outputs, and payloads in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    SidecarEntryProduct, SidecarEntryProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_sidecar_entry_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementProduct,
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardProduct,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetProduct,
    build_compatibility_statement_product, build_deployment_hash_card_product,
    build_release_compatibility_set_product,
};
use protocol_products::credential_forms::{
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides, build_parameter_set_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, SettlementTierIdentifier,
    build_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_secret_key_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MerkleCodecKind,
    MerkleOutboardForm, MerkleOutboardProduct, MerkleOutboardProductConstructorParamsOverrides,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParamsOverrides,
    MerkleVerificationSecretProduct, MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_ct_merkle_512_root,
    build_merkle_outboard_product, build_merkle_root_product, build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    GroupIndex, GroupIndexConstructorParamsOverrides, GroupIndexProduct,
    GroupIndexProductOverrides, PieceGeometryProduct, PieceGeometryProductOverrides,
    build_group_index, build_group_index_product, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use super::interface::{
    AttemptAuthorizationOutput, AttemptAuthorizationResult, AttemptContext,
    AuthorizationDecisionKind, AuthorizeAttemptInput, ConsumptionDecryptSingleUseInputs,
    ConsumptionStageExecutionContext, ConsumptionStageInput, ConsumptionStagePayload,
    DecryptedPieceGroupOutput, DecryptedPlaintextOutput, DeviceAuthorizationStatus,
    EvaluateIntervalZeroizationInput, MIN_ATTEMPT_BATCH_SIZE, MIN_DECRYPT_PIECE_RANGE_COUNT,
    MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretError,
    MemoryOnlySingleUseDecryptSecretParams, QuorumAgreementOutcome, UnwrapAndDecryptGroupInput,
};
use super::mock::{
    AttemptContextConstructorParamsOverrides, ConsumptionStageExecutionContextParamsOverrides,
    DEFAULT_PIECE_GROUP_SINGLE_USE_FORM, build_attempt_context,
    build_consumption_stage_execution_context,
};

/// Optional field overrides for [`build_memory_only_single_use_decrypt_secret_params`] and [`build_memory_only_single_use_decrypt_secret`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MemoryOnlySingleUseDecryptSecretParamsOverrides {
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds valid [`MemoryOnlySingleUseDecryptSecretParams`].
#[must_use]
pub fn build_memory_only_single_use_decrypt_secret_params(
    overrides: MemoryOnlySingleUseDecryptSecretParamsOverrides,
) -> MemoryOnlySingleUseDecryptSecretParams {
    MemoryOnlySingleUseDecryptSecretParams {
        wrapper: overrides.wrapper.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(DEFAULT_PIECE_GROUP_SINGLE_USE_FORM),
                material: None,
            })
        }),
    }
}

/// Builds a real validated move-only [`MemoryOnlySingleUseDecryptSecret`] via [`MemoryOnlySingleUseDecryptSecret::try_new`].
#[must_use]
pub fn build_memory_only_single_use_decrypt_secret(
    overrides: MemoryOnlySingleUseDecryptSecretParamsOverrides,
) -> MemoryOnlySingleUseDecryptSecret {
    MemoryOnlySingleUseDecryptSecret::try_new(build_memory_only_single_use_decrypt_secret_params(
        overrides,
    ))
    .expect("built MemoryOnlySingleUseDecryptSecretParams hold MemoryOnly PieceGroupKey")
}

/// Optional field overrides for [`build_memory_only_single_use_decrypt_secret_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MemoryOnlySingleUseDecryptSecretErrorOverrides {
    /// Optional replacement rejected non-memory-only [`SingleUseWrapper`].
    pub rejected_wrapper: Option<SingleUseWrapper>,
}

/// Builds a real move-only [`MemoryOnlySingleUseDecryptSecretError`] by passing a non-memory-only wrapper through [`MemoryOnlySingleUseDecryptSecret::try_new`].
#[must_use]
pub fn build_memory_only_single_use_decrypt_secret_error(
    overrides: MemoryOnlySingleUseDecryptSecretErrorOverrides,
) -> MemoryOnlySingleUseDecryptSecretError {
    let wrapper = overrides.rejected_wrapper.unwrap_or_else(|| {
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default())
    });
    MemoryOnlySingleUseDecryptSecret::try_new(MemoryOnlySingleUseDecryptSecretParams { wrapper })
        .expect_err("built non-memory-only wrapper is refused by MemoryOnlySingleUseDecryptSecret")
}

/// Optional field overrides for [`build_authorize_attempt_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizeAttemptInputOverrides {
    /// Optional replacement ordered attempt-context vector.
    pub attempt_contexts: Option<Vec<AttemptContext>>,
    /// Optional replacement zero-based pagination offset.
    pub page_offset: Option<u32>,
    /// Optional replacement per-page context limit.
    pub page_limit: Option<u16>,
}

/// Builds valid [`AuthorizeAttemptInput`].
#[must_use]
pub fn build_authorize_attempt_input(
    overrides: AuthorizeAttemptInputOverrides,
) -> AuthorizeAttemptInput {
    AuthorizeAttemptInput {
        attempt_contexts: overrides.attempt_contexts.unwrap_or_else(|| {
            vec![build_attempt_context(
                AttemptContextConstructorParamsOverrides::default(),
            )]
        }),
        page_offset: overrides.page_offset.unwrap_or(0_u32),
        page_limit: overrides.page_limit.unwrap_or(MIN_ATTEMPT_BATCH_SIZE),
    }
}

/// Optional field overrides for [`build_unwrap_and_decrypt_group_input`].
#[derive(Default, PartialEq, Eq)]
pub struct UnwrapAndDecryptGroupInputOverrides {
    /// Optional replacement attempt context.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement deployment hash card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility set product.
    pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement piece geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement group index product.
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement ciphertext Merkle verified slice product.
    pub ciphertext_slice: Option<MerkleVerifiedSliceProduct>,
    /// Optional replacement sidecar Merkle verified slice product.
    pub sidecar_slice: Option<MerkleVerifiedSliceProduct>,
    /// Optional replacement plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement `Option<MerkleOutboardProduct>`.
    pub plaintext_outboard: Option<Option<MerkleOutboardProduct>>,
    /// Optional replacement `Option<MerkleVerificationSecretProduct>`.
    pub verification_secret: Option<Option<MerkleVerificationSecretProduct>>,
    /// Optional replacement ciphertext swarm locator product.
    pub ciphertext_locator: Option<SwarmLocatorProduct>,
    /// Optional replacement sidecar swarm locator product.
    pub sidecar_locator: Option<SwarmLocatorProduct>,
    /// Optional replacement credential-KEM parameter set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement recipient envelope product.
    pub envelope: Option<EnvelopeProduct>,
    /// Optional replacement recipient envelope secret key product.
    pub envelope_secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement sidecar entry product.
    pub sidecar_entry: Option<SidecarEntryProduct>,
    /// Optional replacement move-only single-use decrypt inputs vector.
    pub single_use_decrypt_inputs: Option<Vec<ConsumptionDecryptSingleUseInputs>>,
    /// Optional replacement seekable piece-range count.
    pub piece_range_count: Option<u32>,
}

/// Builds valid move-only [`UnwrapAndDecryptGroupInput`].
#[must_use]
pub fn build_unwrap_and_decrypt_group_input(
    overrides: UnwrapAndDecryptGroupInputOverrides,
) -> UnwrapAndDecryptGroupInput {
    UnwrapAndDecryptGroupInput {
        attempt_context: overrides.attempt_context.unwrap_or_else(|| {
            build_attempt_context(AttemptContextConstructorParamsOverrides::default())
        }),
        hash_card: overrides.hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(
                DeploymentHashCardConstructorParamsOverrides::default(),
            )
        }),
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides::default(),
            )
        }),
        release_compatibility_set: overrides.release_compatibility_set.unwrap_or_else(|| {
            build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides::default(),
            )
        }),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index_product(GroupIndexProductOverrides::default())),
        ciphertext_slice: overrides.ciphertext_slice.unwrap_or_else(|| {
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )
        }),
        sidecar_slice: overrides.sidecar_slice.unwrap_or_else(|| {
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )
        }),
        plaintext_root: overrides.plaintext_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        plaintext_outboard: overrides.plaintext_outboard.unwrap_or_else(|| {
            Some(build_merkle_outboard_product(
                MerkleOutboardProductConstructorParamsOverrides {
                    form: Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            ))
        }),
        verification_secret: overrides.verification_secret.unwrap_or(None),
        ciphertext_locator: overrides.ciphertext_locator.unwrap_or_else(|| {
            build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        sidecar_locator: overrides.sidecar_locator.unwrap_or_else(|| {
            build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides::default())
        }),
        envelope_secret_key: overrides.envelope_secret_key.unwrap_or_else(|| {
            build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
            )
        }),
        sidecar_entry: overrides.sidecar_entry.unwrap_or_else(|| {
            build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides::default())
        }),
        single_use_decrypt_inputs: overrides.single_use_decrypt_inputs.unwrap_or_else(|| {
            vec![ConsumptionDecryptSingleUseInputs::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
                ),
            )]
        }),
        piece_range_count: overrides
            .piece_range_count
            .unwrap_or(MIN_DECRYPT_PIECE_RANGE_COUNT),
    }
}

/// Optional field overrides for [`build_evaluate_interval_zeroization_input`].
#[derive(Default, PartialEq, Eq)]
pub struct EvaluateIntervalZeroizationInputOverrides {
    /// Optional replacement attempt context.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `Option<SettlementTierIdentifier>`.
    pub observed_transfer_out_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement device authorization status.
    pub device_status: Option<DeviceAuthorizationStatus>,
    /// Optional replacement live single-use decrypt inputs vector.
    pub live_single_use_inputs: Option<Vec<ConsumptionDecryptSingleUseInputs>>,
}

/// Builds valid move-only [`EvaluateIntervalZeroizationInput`].
#[must_use]
pub fn build_evaluate_interval_zeroization_input(
    overrides: EvaluateIntervalZeroizationInputOverrides,
) -> EvaluateIntervalZeroizationInput {
    EvaluateIntervalZeroizationInput {
        attempt_context: overrides.attempt_context.unwrap_or_else(|| {
            build_attempt_context(AttemptContextConstructorParamsOverrides::default())
        }),
        observed_transfer_out_tier: overrides.observed_transfer_out_tier.unwrap_or(None),
        device_status: overrides
            .device_status
            .unwrap_or(DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow),
        live_single_use_inputs: overrides.live_single_use_inputs.unwrap_or_else(|| {
            vec![ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                ),
            )]
        }),
    }
}

/// Optional field overrides for [`build_consumption_stage_payload`].
#[derive(Default, PartialEq, Eq)]
pub struct ConsumptionStagePayloadOverrides {
    /// Optional replacement execution context.
    pub execution_context: Option<ConsumptionStageExecutionContext>,
    /// Optional replacement move-only operation input.
    pub input: Option<ConsumptionStageInput>,
}

/// Builds valid move-only [`ConsumptionStagePayload`].
#[must_use]
pub fn build_consumption_stage_payload(
    overrides: ConsumptionStagePayloadOverrides,
) -> ConsumptionStagePayload {
    ConsumptionStagePayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_consumption_stage_execution_context(
                ConsumptionStageExecutionContextParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            ConsumptionStageInput::AuthorizeAttempt(build_authorize_attempt_input(
                AuthorizeAttemptInputOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_attempt_authorization_result`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttemptAuthorizationResultOverrides {
    /// Optional replacement attempt context.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement authorization decision.
    pub decision: Option<AuthorizationDecisionKind>,
    /// Optional replacement quorum agreement outcome.
    pub quorum_outcome: Option<QuorumAgreementOutcome>,
    /// Optional replacement device authorization status.
    pub device_status: Option<DeviceAuthorizationStatus>,
    /// Optional replacement `Option<SettlementTierIdentifier>`.
    pub observed_tier: Option<Option<SettlementTierIdentifier>>,
}

/// Builds valid [`AttemptAuthorizationResult`].
#[must_use]
pub fn build_attempt_authorization_result(
    overrides: AttemptAuthorizationResultOverrides,
) -> AttemptAuthorizationResult {
    AttemptAuthorizationResult {
        attempt_context: overrides.attempt_context.unwrap_or_else(|| {
            build_attempt_context(AttemptContextConstructorParamsOverrides::default())
        }),
        decision: overrides
            .decision
            .unwrap_or(AuthorizationDecisionKind::Authorized),
        quorum_outcome: overrides
            .quorum_outcome
            .unwrap_or(QuorumAgreementOutcome::QuorumAgreed),
        device_status: overrides
            .device_status
            .unwrap_or(DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(Some(SettlementTierIdentifier::Soft)),
    }
}

/// Optional field overrides for [`build_attempt_authorization_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttemptAuthorizationOutputOverrides {
    /// Optional replacement per-attempt results vector.
    pub results: Option<Vec<AttemptAuthorizationResult>>,
    /// Optional replacement zero-based pagination offset.
    pub page_offset: Option<u32>,
    /// Optional replacement pagination continuation flag.
    pub has_more: Option<bool>,
}

/// Builds valid [`AttemptAuthorizationOutput`].
#[must_use]
pub fn build_attempt_authorization_output(
    overrides: AttemptAuthorizationOutputOverrides,
) -> AttemptAuthorizationOutput {
    AttemptAuthorizationOutput {
        results: overrides.results.unwrap_or_else(|| {
            vec![build_attempt_authorization_result(
                AttemptAuthorizationResultOverrides::default(),
            )]
        }),
        page_offset: overrides.page_offset.unwrap_or(0_u32),
        has_more: overrides.has_more.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_decrypted_piece_group_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecryptedPieceGroupOutputOverrides {
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement group index.
    pub group_index: Option<GroupIndex>,
    /// Optional replacement closed Option C1 decrypted plaintext output.
    pub plaintext: Option<DecryptedPlaintextOutput>,
    /// Optional replacement decrypted piece-range count.
    pub decrypted_piece_range_count: Option<u32>,
}

/// Builds valid [`DecryptedPieceGroupOutput`].
#[must_use]
pub fn build_decrypted_piece_group_output(
    overrides: DecryptedPieceGroupOutputOverrides,
) -> DecryptedPieceGroupOutput {
    DecryptedPieceGroupOutput {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        plaintext: overrides.plaintext.unwrap_or_else(|| {
            DecryptedPlaintextOutput::VerifiedPublic {
                plaintext_root: build_ct_merkle_512_root(
                    CtMerkle512RootConstructorParamsOverrides::default(),
                ),
                plaintext_slice: build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        }),
                        view: None,
                    },
                ),
            }
        }),
        decrypted_piece_range_count: overrides
            .decrypted_piece_range_count
            .unwrap_or(MIN_DECRYPT_PIECE_RANGE_COUNT),
    }
}
