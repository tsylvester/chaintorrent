//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`ConsumptionStagePlanParams`] and [`ConsumptionStageMemberDeclaration`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    AttemptAuthorizationFormDescriptor, ConsumptionCrashRepetition, ConsumptionCrossSlotRelation,
    ConsumptionEffectClassification, ConsumptionInnerFamilyKind, ConsumptionOperationKind,
    ConsumptionPostAdmissionRefusal, ConsumptionStageIdentifier, ConsumptionStageMemberDeclaration,
    ConsumptionStageMemberDeclarationConstructorParams, ConsumptionStagePlanParams,
    ConsumptionStagePlanParamsConstructorParams, DecryptAndZeroizationFormDescriptor,
    HardZeroizationPolicy, MAX_ATTEMPT_BATCH_SIZE, MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
    MIN_QUORUM_CONFIGURED_NODES, MIN_QUORUM_REQUIRED_AGREEMENTS, PendingSettlementBackoffBounds,
    PieceAcquisitionReceiptFormDescriptor, PreDecapsulationReceiptFormDescriptor, QuorumViewPolicy,
};
use super::mock::{
    AttemptAuthorizationFormParamsOverrides, DEFAULT_ENCAPSULATED_KEY_SINGLE_USE_FORM,
    DEFAULT_PIECE_GROUP_SINGLE_USE_FORM, DecryptAndZeroizationFormParamsOverrides,
    PieceAcquisitionReceiptFormParamsOverrides, PreDecapsulationReceiptFormParamsOverrides,
    build_attempt_authorization_form_descriptor, build_decrypt_and_zeroization_form_descriptor,
    build_piece_acquisition_receipt_form_descriptor,
    build_pre_decapsulation_receipt_form_descriptor,
};
use super::mock_context_and_policies::{
    HardZeroizationPolicyConstructorParamsOverrides, PendingSettlementBackoffParamsOverrides,
    QuorumViewPolicyConstructorParamsOverrides, build_hard_zeroization_policy,
    build_pending_settlement_backoff_bounds, build_quorum_view_policy,
};

const DEFAULT_PLAN_MAX_BATCH_SIZE: u16 = 32_u16;

/// Optional field overrides for [`build_consumption_stage_plan_params_constructor_params`] and [`build_consumption_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement operation kind.
    pub operation: Option<ConsumptionOperationKind>,
    /// Optional replacement pre-decapsulation receipt form descriptor.
    pub pre_decapsulation_form: Option<PreDecapsulationReceiptFormDescriptor>,
    /// Optional replacement piece acquisition receipt form descriptor.
    pub acquisition_form: Option<PieceAcquisitionReceiptFormDescriptor>,
    /// Optional replacement attempt authorization form descriptor.
    pub authorization_form: Option<AttemptAuthorizationFormDescriptor>,
    /// Optional replacement decrypt and zeroization form descriptor.
    pub decrypt_form: Option<DecryptAndZeroizationFormDescriptor>,
    /// Optional replacement quorum view policy.
    pub quorum_policy: Option<QuorumViewPolicy>,
    /// Optional replacement pending-settlement backoff bounds.
    pub pending_settlement_backoff: Option<PendingSettlementBackoffBounds>,
    /// Optional replacement `HARD`-tier zeroization policy.
    pub zeroization_policy: Option<HardZeroizationPolicy>,
    /// Optional replacement maximum attempt batch size.
    pub max_batch_size: Option<u16>,
}

/// Builds valid [`ConsumptionStagePlanParamsConstructorParams`].
#[must_use]
pub fn build_consumption_stage_plan_params_constructor_params(
    overrides: ConsumptionStagePlanParamsConstructorParamsOverrides,
) -> ConsumptionStagePlanParamsConstructorParams {
    ConsumptionStagePlanParamsConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
        pre_decapsulation_form: overrides.pre_decapsulation_form.unwrap_or_else(|| {
            build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides::default(),
            )
        }),
        acquisition_form: overrides.acquisition_form.unwrap_or_else(|| {
            build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides::default(),
            )
        }),
        authorization_form: overrides.authorization_form.unwrap_or_else(|| {
            build_attempt_authorization_form_descriptor(
                AttemptAuthorizationFormParamsOverrides::default(),
            )
        }),
        decrypt_form: overrides.decrypt_form.unwrap_or_else(|| {
            build_decrypt_and_zeroization_form_descriptor(
                DecryptAndZeroizationFormParamsOverrides::default(),
            )
        }),
        quorum_policy: overrides.quorum_policy.unwrap_or_else(|| {
            build_quorum_view_policy(QuorumViewPolicyConstructorParamsOverrides::default())
        }),
        pending_settlement_backoff: overrides.pending_settlement_backoff.unwrap_or_else(|| {
            build_pending_settlement_backoff_bounds(
                PendingSettlementBackoffParamsOverrides::default(),
            )
        }),
        zeroization_policy:
            overrides.zeroization_policy.unwrap_or_else(|| {
                build_hard_zeroization_policy(
                    HardZeroizationPolicyConstructorParamsOverrides::default(),
                )
            }),
        max_batch_size: overrides
            .max_batch_size
            .unwrap_or(DEFAULT_PLAN_MAX_BATCH_SIZE),
    }
}

/// Builds a real validated [`ConsumptionStagePlanParams`] via [`ConsumptionStagePlanParams::try_new`].
#[must_use]
pub fn build_consumption_stage_plan_params(
    overrides: ConsumptionStagePlanParamsConstructorParamsOverrides,
) -> ConsumptionStagePlanParams {
    ConsumptionStagePlanParams::try_new(build_consumption_stage_plan_params_constructor_params(
        overrides,
    ))
    .expect("built ConsumptionStagePlanParamsConstructorParams satisfy cross-form coherence")
}

/// Optional field overrides for [`build_consumption_stage_member_declaration_constructor_params`] and [`build_consumption_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsumptionStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<ConsumptionStageIdentifier>,
    /// Optional replacement admitted operations set.
    pub accepted_operations: Option<BTreeSet<ConsumptionOperationKind>>,
    /// Optional replacement admitted hash-card forms set.
    pub accepted_hash_card_forms: Option<BTreeSet<DeploymentHashCardFormDescriptor>>,
    /// Optional replacement admitted compatibility-statement forms set.
    pub accepted_statement_forms: Option<BTreeSet<CompatibilityStatementFormDescriptor>>,
    /// Optional replacement admitted release compatibility-set forms set.
    pub accepted_release_set_forms: Option<BTreeSet<ReleaseCompatibilitySetFormDescriptor>>,
    /// Optional replacement admitted piece-geometry forms set.
    pub accepted_piece_geometry_forms: Option<BTreeSet<PieceGeometryForm>>,
    /// Optional replacement admitted group-index forms set.
    pub accepted_group_index_forms: Option<BTreeSet<GroupIndexForm>>,
    /// Optional replacement admitted commitment schemes set.
    pub accepted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement admitted Option C1 disclosure modes set.
    pub accepted_disclosure_modes: Option<BTreeSet<PlaintextRootDisclosureMode>>,
    /// Optional replacement admitted Option C1 plaintext outboard forms set.
    pub accepted_plaintext_outboard_forms: Option<BTreeSet<MerkleOutboardForm>>,
    /// Optional replacement admitted swarm-locator forms set.
    pub accepted_swarm_locator_forms: Option<BTreeSet<SwarmLocatorForm>>,
    /// Optional replacement admitted credential forms set.
    pub accepted_credential_forms: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement admitted recipient-only envelope algebras set.
    pub accepted_envelope_algebras: Option<BTreeSet<EnvelopeAlgebraIdentifier>>,
    /// Optional replacement admitted sidecar wrap suites set.
    pub accepted_wrap_suites: Option<BTreeSet<SidecarWrapSuiteIdentifier>>,
    /// Optional replacement admitted chain-forms set.
    pub accepted_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement admitted handshake-key forms set.
    pub accepted_handshake_key_forms: Option<BTreeSet<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement admitted `MemoryOnly` single-use decrypt forms set.
    pub accepted_single_use_decrypt_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
    /// Optional replacement required cross-slot relations set.
    pub required_cross_slot_relations: Option<BTreeSet<ConsumptionCrossSlotRelation>>,
    /// Optional replacement fixed inner family collaborators set.
    pub fixed_inner_families: Option<BTreeSet<ConsumptionInnerFamilyKind>>,
    /// Optional replacement side-effect classification.
    pub effect_classification: Option<ConsumptionEffectClassification>,
    /// Optional replacement crash-repetition classification.
    pub crash_repetition: Option<ConsumptionCrashRepetition>,
    /// Optional replacement post-admission refusal classification.
    pub post_admission_refusal: Option<ConsumptionPostAdmissionRefusal>,
    /// Optional replacement minimum configured quorum nodes.
    pub min_quorum_configured_nodes: Option<u8>,
    /// Optional replacement minimum required quorum agreements.
    pub min_quorum_required_agreements: Option<u8>,
    /// Optional replacement maximum freshness window in seconds.
    pub max_freshness_window_seconds: Option<u32>,
    /// Optional replacement maximum pending-settlement retry attempts.
    pub max_pending_settlement_attempts: Option<u16>,
    /// Optional replacement maximum batch size.
    pub max_batch_size: Option<u16>,
}

/// Builds valid [`ConsumptionStageMemberDeclarationConstructorParams`].
#[must_use]
pub fn build_consumption_stage_member_declaration_constructor_params(
    overrides: ConsumptionStageMemberDeclarationConstructorParamsOverrides,
) -> ConsumptionStageMemberDeclarationConstructorParams {
    ConsumptionStageMemberDeclarationConstructorParams {
        identifier: overrides
            .identifier
            .unwrap_or(ConsumptionStageIdentifier::ReadPath),
        accepted_operations: overrides
            .accepted_operations
            .unwrap_or_else(|| ConsumptionOperationKind::ALL.into_iter().collect()),
        accepted_hash_card_forms: overrides.accepted_hash_card_forms.unwrap_or_else(|| {
            BTreeSet::from([
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            ])
        }),
        accepted_statement_forms: overrides.accepted_statement_forms.unwrap_or_else(|| {
            BTreeSet::from([
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ])
        }),
        accepted_release_set_forms: overrides.accepted_release_set_forms.unwrap_or_else(|| {
            BTreeSet::from([
                ReleaseCompatibilitySetFormDescriptor::DualStage,
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ])
        }),
        accepted_piece_geometry_forms: overrides
            .accepted_piece_geometry_forms
            .unwrap_or_else(|| PieceGeometryForm::ALL.into_iter().collect()),
        accepted_group_index_forms: overrides
            .accepted_group_index_forms
            .unwrap_or_else(|| GroupIndexForm::ALL.into_iter().collect()),
        accepted_commitment_schemes: overrides.accepted_commitment_schemes.unwrap_or_else(|| {
            BTreeSet::from([
                CommitmentSchemeId::CtMerkle512_4kV1,
                CommitmentSchemeId::Blake3Bao1k,
            ])
        }),
        accepted_disclosure_modes: overrides.accepted_disclosure_modes.unwrap_or_else(|| {
            BTreeSet::from([
                PlaintextRootDisclosureMode::Public,
                PlaintextRootDisclosureMode::Keyed,
                PlaintextRootDisclosureMode::Absent,
            ])
        }),
        accepted_plaintext_outboard_forms: overrides
            .accepted_plaintext_outboard_forms
            .unwrap_or_else(|| {
                BTreeSet::from([
                    MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                    MerkleOutboardForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                ])
            }),
        accepted_swarm_locator_forms: overrides.accepted_swarm_locator_forms.unwrap_or_else(|| {
            BTreeSet::from([
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            ])
        }),
        accepted_credential_forms: overrides
            .accepted_credential_forms
            .unwrap_or_else(|| CredentialForm::ALL.into_iter().collect()),
        accepted_envelope_algebras: overrides.accepted_envelope_algebras.unwrap_or_else(|| {
            BTreeSet::from([
                EnvelopeAlgebraIdentifier::ModuleLweCat5,
                EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                EnvelopeAlgebraIdentifier::ElGamalBn254,
                EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
                EnvelopeAlgebraIdentifier::ModuleLweCat3,
            ])
        }),
        accepted_wrap_suites: overrides
            .accepted_wrap_suites
            .unwrap_or_else(|| SidecarWrapSuiteIdentifier::ALL.into_iter().collect()),
        accepted_chain_forms: overrides.accepted_chain_forms.unwrap_or_else(|| {
            BTreeSet::from([
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ])
        }),
        accepted_handshake_key_forms: overrides.accepted_handshake_key_forms.unwrap_or_else(|| {
            BTreeSet::from([
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ])
        }),
        accepted_single_use_decrypt_forms: overrides
            .accepted_single_use_decrypt_forms
            .unwrap_or_else(|| {
                BTreeSet::from([
                    DEFAULT_PIECE_GROUP_SINGLE_USE_FORM,
                    DEFAULT_ENCAPSULATED_KEY_SINGLE_USE_FORM,
                ])
            }),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or_else(|| ConsumptionCrossSlotRelation::ALL.into_iter().collect()),
        fixed_inner_families: overrides
            .fixed_inner_families
            .unwrap_or_else(|| ConsumptionInnerFamilyKind::ALL.into_iter().collect()),
        effect_classification: overrides
            .effect_classification
            .unwrap_or(ConsumptionEffectClassification::NonIrreversibleReadOnly),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(ConsumptionCrashRepetition::ReexecuteFromFreshStateView),
        post_admission_refusal: overrides
            .post_admission_refusal
            .unwrap_or(ConsumptionPostAdmissionRefusal::CanRefuseWithoutIrreversibleEffect),
        min_quorum_configured_nodes: overrides
            .min_quorum_configured_nodes
            .unwrap_or(MIN_QUORUM_CONFIGURED_NODES),
        min_quorum_required_agreements: overrides
            .min_quorum_required_agreements
            .unwrap_or(MIN_QUORUM_REQUIRED_AGREEMENTS),
        max_freshness_window_seconds: overrides
            .max_freshness_window_seconds
            .unwrap_or(MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS),
        max_pending_settlement_attempts: overrides
            .max_pending_settlement_attempts
            .unwrap_or(MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS),
        max_batch_size: overrides.max_batch_size.unwrap_or(MAX_ATTEMPT_BATCH_SIZE),
    }
}

/// Builds a real validated [`ConsumptionStageMemberDeclaration`] via [`ConsumptionStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_consumption_stage_member_declaration(
    overrides: ConsumptionStageMemberDeclarationConstructorParamsOverrides,
) -> ConsumptionStageMemberDeclaration {
    ConsumptionStageMemberDeclaration::try_new(
        build_consumption_stage_member_declaration_constructor_params(overrides),
    )
    .expect("built ConsumptionStageMemberDeclarationConstructorParams satisfy declaration rules")
}
