//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for port values, params, observation payload, and execution payload in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    build_execution_stage_idempotency_key,
};
use protocol_products::capsule_and_key_forms::{SidecarEntryProduct, build_sidecar_entry_product};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardProduct, SuiteChainFormsIdentifier,
    build_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_parameter_set_digest,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentNonce,
    VoucherNonce, build_caip2_chain_id, build_intent_nonce, build_voucher_nonce,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, SignatureSchemeId, build_handshake_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root_product,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::declaration::{
    ClaimStageOperation, ClaimStagePlanParameters, SidecarMutationPolicy, VerifierKeyStatusPolicy,
    build_claim_stage_plan_parameters,
};

use super::interface::{
    ClaimStageDeduplicationIdentity, ClaimStageDeduplicationIdentityConstructorParams,
    ClaimStageEscrowHashCardSlot, ClaimStageEscrowHashCardSlotConstructorParams, ClaimStageInput,
    ClaimStageInvocationEnvelope, ClaimStageObservationParams, ClaimStageObservationPayload,
    ClaimStagePayload, ClaimStagePayloadConstructorParams, ClaimStagePayloadParts,
    ClaimStagePortParams, ClaimStageSidecarBundle, ClaimStageSidecarBundleConstructorParams,
    ClaimVerifierKeyRecord, ClaimVerifierKeyRecordConstructorParams, ClaimVoucherSpendKey,
    ClaimVoucherSpendKeyConstructorParams,
};
use super::mock_inputs::build_claim_escrow_input;

const DEFAULT_VERIFIER_KEY_ID_BYTE: u8 = 0x11;
const DEFAULT_VALID_FROM_UNIX_SECONDS: u64 = 1_900_000_000;
const DEFAULT_VALID_UNTIL_UNIX_SECONDS: u64 = 1_900_086_400;
const DEFAULT_CHAIN_PQ_ID: u64 = 512_001;

/// Optional field overrides for [`build_claim_verifier_key_record_constructor_params`] and [`build_claim_verifier_key_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierKeyRecordConstructorParamsOverrides {
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`SignatureSchemeId`].
    pub verifier_scheme: Option<SignatureSchemeId>,
    /// Optional replacement [`VerifierKeyStatusPolicy`].
    pub status_policy: Option<VerifierKeyStatusPolicy>,
    /// Optional replacement `valid_from_unix_seconds`.
    pub valid_from_unix_seconds: Option<u64>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<u64>,
}

/// Builds valid [`ClaimVerifierKeyRecordConstructorParams`] defaulting to `MlDsa87` under `ActiveWithinWindow`.
#[must_use]
pub fn build_claim_verifier_key_record_constructor_params(
    overrides: ClaimVerifierKeyRecordConstructorParamsOverrides,
) -> ClaimVerifierKeyRecordConstructorParams {
    ClaimVerifierKeyRecordConstructorParams {
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([DEFAULT_VERIFIER_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        commitment: overrides
            .commitment
            .unwrap_or_else(|| build_handshake_key_commitment(Default::default())),
        verifier_scheme: overrides
            .verifier_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        status_policy: overrides
            .status_policy
            .unwrap_or(VerifierKeyStatusPolicy::ActiveWithinWindow),
        valid_from_unix_seconds: overrides
            .valid_from_unix_seconds
            .unwrap_or(DEFAULT_VALID_FROM_UNIX_SECONDS),
        valid_until_unix_seconds: overrides
            .valid_until_unix_seconds
            .unwrap_or(DEFAULT_VALID_UNTIL_UNIX_SECONDS),
    }
}

/// Builds a real validated [`ClaimVerifierKeyRecord`] via [`ClaimVerifierKeyRecord::try_new`].
#[must_use]
pub fn build_claim_verifier_key_record(
    overrides: ClaimVerifierKeyRecordConstructorParamsOverrides,
) -> ClaimVerifierKeyRecord {
    ClaimVerifierKeyRecord::try_new(build_claim_verifier_key_record_constructor_params(
        overrides,
    ))
    .expect("built ClaimVerifierKeyRecordConstructorParams satisfy ClaimVerifierKeyRecord::try_new")
}

/// Optional field overrides for [`build_claim_voucher_spend_key_constructor_params`] and [`build_claim_voucher_spend_key`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVoucherSpendKeyConstructorParamsOverrides {
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`VoucherNonce`].
    pub voucher_nonce: Option<VoucherNonce>,
}

/// Builds valid [`ClaimVoucherSpendKeyConstructorParams`].
#[must_use]
pub fn build_claim_voucher_spend_key_constructor_params(
    overrides: ClaimVoucherSpendKeyConstructorParamsOverrides,
) -> ClaimVoucherSpendKeyConstructorParams {
    ClaimVoucherSpendKeyConstructorParams {
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([DEFAULT_VERIFIER_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        voucher_nonce: overrides
            .voucher_nonce
            .unwrap_or_else(|| build_voucher_nonce(Default::default())),
    }
}

/// Builds a real validated [`ClaimVoucherSpendKey`] via [`ClaimVoucherSpendKey::try_new`].
#[must_use]
pub fn build_claim_voucher_spend_key(
    overrides: ClaimVoucherSpendKeyConstructorParamsOverrides,
) -> ClaimVoucherSpendKey {
    ClaimVoucherSpendKey::try_new(build_claim_voucher_spend_key_constructor_params(overrides))
        .expect("built ClaimVoucherSpendKeyConstructorParams satisfy ClaimVoucherSpendKey::try_new")
}

/// Optional field overrides for [`build_claim_stage_deduplication_identity_constructor_params`] and [`build_claim_stage_deduplication_identity`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStageDeduplicationIdentityConstructorParamsOverrides {
    /// Optional replacement [`ClaimStageOperation`].
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement [`Caip2ChainId`].
    pub caip2_chain_id: Option<Caip2ChainId>,
    /// Optional replacement [`PrincipalId`].
    pub acting_identity: Option<PrincipalId>,
    /// Optional replacement [`IntentNonce`].
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement `Option<ClaimVoucherSpendKey>`.
    pub voucher_spend: Option<Option<ClaimVoucherSpendKey>>,
}

/// Builds valid [`ClaimStageDeduplicationIdentityConstructorParams`], aligning unspecified `acting_identity` with `caip2_chain_id` and `voucher_spend` with `operation`.
#[must_use]
pub fn build_claim_stage_deduplication_identity_constructor_params(
    overrides: ClaimStageDeduplicationIdentityConstructorParamsOverrides,
) -> ClaimStageDeduplicationIdentityConstructorParams {
    let operation = overrides
        .operation
        .unwrap_or(ClaimStageOperation::ClaimEscrow);
    let caip2_chain_id = overrides.caip2_chain_id.unwrap_or_else(|| {
        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(DEFAULT_CHAIN_PQ_ID),
        })
    });
    let principal_form = match caip2_chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
        Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let acting_identity = overrides.acting_identity.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(principal_form),
            view: None,
        })
    });
    let voucher_spend = overrides.voucher_spend.unwrap_or_else(|| {
        if operation.requires_claim_voucher() {
            Some(build_claim_voucher_spend_key(Default::default()))
        } else {
            None
        }
    });
    ClaimStageDeduplicationIdentityConstructorParams {
        operation,
        caip2_chain_id,
        acting_identity,
        intent_nonce: overrides
            .intent_nonce
            .unwrap_or_else(|| build_intent_nonce(Default::default())),
        voucher_spend,
    }
}

/// Builds a real validated [`ClaimStageDeduplicationIdentity`] via [`ClaimStageDeduplicationIdentity::try_new`].
#[must_use]
pub fn build_claim_stage_deduplication_identity(
    overrides: ClaimStageDeduplicationIdentityConstructorParamsOverrides,
) -> ClaimStageDeduplicationIdentity {
    ClaimStageDeduplicationIdentity::try_new(
        build_claim_stage_deduplication_identity_constructor_params(overrides),
    )
    .expect("built ClaimStageDeduplicationIdentityConstructorParams satisfy ClaimStageDeduplicationIdentity::try_new")
}

/// Optional field overrides for [`build_claim_stage_escrow_hash_card_slot_constructor_params`] and [`build_claim_stage_escrow_hash_card_slot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageEscrowHashCardSlotConstructorParamsOverrides {
    /// Optional replacement [`DeploymentHashCardProduct`].
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`PieceGeometryForm`].
    pub geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement [`PlaintextRootDisclosureMode`].
    pub plaintext_disclosure: Option<PlaintextRootDisclosureMode>,
}

/// Builds valid [`ClaimStageEscrowHashCardSlotConstructorParams`] defaulting to `ChainPq` with `Public` Option C1 disclosure.
#[must_use]
pub fn build_claim_stage_escrow_hash_card_slot_constructor_params(
    overrides: ClaimStageEscrowHashCardSlotConstructorParamsOverrides,
) -> ClaimStageEscrowHashCardSlotConstructorParams {
    ClaimStageEscrowHashCardSlotConstructorParams {
        hash_card: overrides
            .hash_card
            .unwrap_or_else(|| build_deployment_hash_card_product(Default::default())),
        statement_form: overrides
            .statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        geometry_form: overrides
            .geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            }),
        plaintext_disclosure: overrides
            .plaintext_disclosure
            .unwrap_or(PlaintextRootDisclosureMode::Public),
    }
}

/// Builds a real validated [`ClaimStageEscrowHashCardSlot`] via [`ClaimStageEscrowHashCardSlot::try_new`].
#[must_use]
pub fn build_claim_stage_escrow_hash_card_slot(
    overrides: ClaimStageEscrowHashCardSlotConstructorParamsOverrides,
) -> ClaimStageEscrowHashCardSlot {
    ClaimStageEscrowHashCardSlot::try_new(
        build_claim_stage_escrow_hash_card_slot_constructor_params(overrides),
    )
    .expect("built ClaimStageEscrowHashCardSlotConstructorParams satisfy ClaimStageEscrowHashCardSlot::try_new")
}

/// Optional field overrides for [`build_claim_stage_sidecar_bundle_constructor_params`] and [`build_claim_stage_sidecar_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageSidecarBundleConstructorParamsOverrides {
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement sidecar [`MerkleRootProduct`].
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement `DeploymentSidecar` [`SwarmLocatorProduct`] list.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement [`SidecarEntryProduct`] list.
    pub sidecar_entries: Option<Vec<SidecarEntryProduct>>,
    /// Optional replacement [`SidecarMutationPolicy`].
    pub mutation_policy: Option<SidecarMutationPolicy>,
}

/// Builds valid [`ClaimStageSidecarBundleConstructorParams`] defaulting to `AppendForNewlyLiveSet` with one sidecar locator and one sidecar entry.
#[must_use]
pub fn build_claim_stage_sidecar_bundle_constructor_params(
    overrides: ClaimStageSidecarBundleConstructorParamsOverrides,
) -> ClaimStageSidecarBundleConstructorParams {
    ClaimStageSidecarBundleConstructorParams {
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        sidecar_root: overrides.sidecar_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        sidecar_locators: overrides.sidecar_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]
        }),
        sidecar_entries: overrides
            .sidecar_entries
            .unwrap_or_else(|| vec![build_sidecar_entry_product(Default::default())]),
        mutation_policy: overrides
            .mutation_policy
            .unwrap_or(SidecarMutationPolicy::AppendForNewlyLiveSet),
    }
}

/// Builds a real validated [`ClaimStageSidecarBundle`] via [`ClaimStageSidecarBundle::try_new`].
#[must_use]
pub fn build_claim_stage_sidecar_bundle(
    overrides: ClaimStageSidecarBundleConstructorParamsOverrides,
) -> ClaimStageSidecarBundle {
    ClaimStageSidecarBundle::try_new(build_claim_stage_sidecar_bundle_constructor_params(
        overrides,
    ))
    .expect(
        "built ClaimStageSidecarBundleConstructorParams satisfy ClaimStageSidecarBundle::try_new",
    )
}

/// Optional field overrides for [`build_claim_stage_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStagePortParamsOverrides {
    /// Optional replacement [`ClaimStagePlanParameters`].
    pub plan_params: Option<ClaimStagePlanParameters>,
}

/// Builds valid [`ClaimStagePortParams`].
#[must_use]
pub fn build_claim_stage_port_params(
    overrides: ClaimStagePortParamsOverrides,
) -> ClaimStagePortParams {
    ClaimStagePortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_claim_stage_plan_parameters(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_stage_observation_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStageObservationParamsOverrides {
    /// Optional replacement [`ClaimStagePlanParameters`].
    pub plan_params: Option<ClaimStagePlanParameters>,
}

/// Builds valid [`ClaimStageObservationParams`].
#[must_use]
pub fn build_claim_stage_observation_params(
    overrides: ClaimStageObservationParamsOverrides,
) -> ClaimStageObservationParams {
    ClaimStageObservationParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_claim_stage_plan_parameters(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_stage_observation_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimStageObservationPayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`ClaimStageDeduplicationIdentity`].
    pub deduplication_identity: Option<ClaimStageDeduplicationIdentity>,
}

/// Builds valid [`ClaimStageObservationPayload`].
#[must_use]
pub fn build_claim_stage_observation_payload(
    overrides: ClaimStageObservationPayloadOverrides,
) -> ClaimStageObservationPayload {
    ClaimStageObservationPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        deduplication_identity: overrides
            .deduplication_identity
            .unwrap_or_else(|| build_claim_stage_deduplication_identity(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_stage_payload_constructor_params`] and [`build_claim_stage_payload`].
#[derive(Default)]
pub struct ClaimStagePayloadConstructorParamsOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only [`ClaimStageInvocationEnvelope`].
    pub envelope: Option<ClaimStageInvocationEnvelope>,
}

/// Builds valid [`ClaimStagePayloadConstructorParams`], defaulting `envelope` to `ResumeByKey` when `idempotency_key` carries a saga finalizer or compensation scope.
#[must_use]
pub fn build_claim_stage_payload_constructor_params(
    overrides: ClaimStagePayloadConstructorParamsOverrides,
) -> ClaimStagePayloadConstructorParams {
    let idempotency_key = overrides
        .idempotency_key
        .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default()));
    let envelope =
        overrides
            .envelope
            .unwrap_or_else(|| match idempotency_key.execution_scope_kind() {
                ExecutionIdempotencyScopeKind::SagaFinalizer
                | ExecutionIdempotencyScopeKind::SagaCompensation => {
                    ClaimStageInvocationEnvelope::ResumeByKey
                }
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall => {
                    ClaimStageInvocationEnvelope::Fresh(Box::new(ClaimStageInput::ClaimEscrow(
                        Box::new(build_claim_escrow_input(Default::default())),
                    )))
                }
            });
    ClaimStagePayloadConstructorParams {
        idempotency_key,
        envelope,
    }
}

/// Builds a real validated [`ClaimStagePayload`] via [`ClaimStagePayload::try_new`].
#[must_use]
pub fn build_claim_stage_payload(
    overrides: ClaimStagePayloadConstructorParamsOverrides,
) -> ClaimStagePayload {
    ClaimStagePayload::try_new(build_claim_stage_payload_constructor_params(overrides))
        .expect("built ClaimStagePayloadConstructorParams satisfy ClaimStagePayload::try_new")
}

/// Optional field overrides for [`build_claim_stage_payload_parts`].
#[derive(Default)]
pub struct ClaimStagePayloadPartsOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only [`ClaimStageInvocationEnvelope`].
    pub envelope: Option<ClaimStageInvocationEnvelope>,
}

/// Builds valid [`ClaimStagePayloadParts`].
#[must_use]
pub fn build_claim_stage_payload_parts(
    overrides: ClaimStagePayloadPartsOverrides,
) -> ClaimStagePayloadParts {
    let params =
        build_claim_stage_payload_constructor_params(ClaimStagePayloadConstructorParamsOverrides {
            idempotency_key: overrides.idempotency_key,
            envelope: overrides.envelope,
        });
    ClaimStagePayloadParts {
        idempotency_key: params.idempotency_key,
        envelope: params.envelope,
    }
}
