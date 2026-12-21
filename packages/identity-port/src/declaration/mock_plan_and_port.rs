//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`IdentityMemberDeclaration`], plan/port/call parameter structs, and [`IdentityOutputFormInheritance`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::interface::{
    EscrowIdentityCommitmentFormDescriptor, IdentityFinalityMode, IdentityIdentifier,
    IdentityOperationKind, IdentityOutputProperty, IdentitySlotIdentifier, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor,
};
use super::interface_plan_and_port::{
    IdentityCallParams, IdentityMemberDeclaration, IdentityMemberDeclarationConstructorParams,
    IdentityOutputFormInheritance, IdentityPlanParams, IdentityPortParams,
};

/// Optional field overrides for [`build_identity_member_declaration_constructor_params`] and [`build_identity_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`IdentityIdentifier`].
    pub identifier: Option<IdentityIdentifier>,
    /// Optional replacement [`DeploymentAuthorityPosture`].
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement supported operations set.
    pub supported_operations: Option<BTreeSet<IdentityOperationKind>>,
    /// Optional replacement accepted chain-forms set.
    pub accepted_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement accepted principal-forms set.
    pub accepted_principal_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement accepted publisher binding forms set.
    pub accepted_publisher_binding_forms: Option<BTreeSet<PublisherAuthorityBindingFormDescriptor>>,
    /// Optional replacement accepted handshake forms set.
    pub accepted_handshake_forms: Option<BTreeSet<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted PQ anchor forms set.
    pub accepted_pq_anchor_forms: Option<BTreeSet<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted DID anchor forms set.
    pub accepted_did_anchor_forms: Option<BTreeSet<DidDocumentAnchorFormDescriptor>>,
    /// Optional replacement accepted envelope public-key forms set.
    pub accepted_envelope_public_key_forms: Option<BTreeSet<EnvelopePublicKeyFormDescriptor>>,
    /// Optional replacement accepted PoP statement forms set.
    pub accepted_pop_statement_forms: Option<BTreeSet<PopStatementFormDescriptor>>,
    /// Optional replacement accepted escrow forms set.
    pub accepted_escrow_forms: Option<BTreeSet<EscrowIdentityCommitmentFormDescriptor>>,
    /// Optional replacement accepted upstream attestation presences set.
    pub accepted_upstream_attestation_presences: Option<BTreeSet<UpstreamAttestationPresence>>,
    /// Optional replacement accepted replay-keying modes set.
    pub accepted_replay_keying_modes: Option<BTreeSet<ReplayKeyingModeIdentifier>>,
    /// Optional replacement required slot-relations set.
    pub required_slot_relations: Option<BTreeSet<IdentitySlotRelation>>,
    /// Optional replacement consumed single-use forms set (empty by default).
    pub consumed_single_use_forms: Option<BTreeSet<SingleUseFormDescriptor>>,
    /// Optional replacement [`IdentityFinalityMode`].
    pub finality_mode: Option<IdentityFinalityMode>,
    /// Optional replacement `can_raise_post_admission_refusal` flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect` flag (`false` by default).
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`IdentityMemberDeclarationConstructorParams`] matching the selected `authority_posture`.
pub fn build_identity_member_declaration_constructor_params(
    overrides: IdentityMemberDeclarationConstructorParamsOverrides,
) -> IdentityMemberDeclarationConstructorParams {
    let authority_posture = overrides
        .authority_posture
        .unwrap_or(DeploymentAuthorityPosture::ExplicitPublisher);
    let identifier = overrides.identifier.unwrap_or(match authority_posture {
        DeploymentAuthorityPosture::ExplicitPublisher => IdentityIdentifier::PublisherAuthority,
        DeploymentAuthorityPosture::FirstFinderEscrow => IdentityIdentifier::Escrow,
    });
    let is_escrow = matches!(
        authority_posture,
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
    IdentityMemberDeclarationConstructorParams {
        identifier,
        authority_posture,
        supported_operations: overrides.supported_operations.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::from([IdentityOperationKind::CommitZeroMaintainerEscrow])
            } else {
                BTreeSet::from([
                    IdentityOperationKind::BindPublisherAuthority,
                    IdentityOperationKind::ConstructDidAnchor,
                    IdentityOperationKind::VerifyDidAnchor,
                ])
            }
        }),
        accepted_chain_forms: overrides.accepted_chain_forms.unwrap_or_else(|| {
            BTreeSet::from([
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ])
        }),
        accepted_principal_forms: overrides.accepted_principal_forms.unwrap_or_else(|| {
            BTreeSet::from([
                PrincipalIdFormDescriptor::EvmBytes20,
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])
        }),
        accepted_publisher_binding_forms: overrides
            .accepted_publisher_binding_forms
            .unwrap_or_else(|| {
                if is_escrow {
                    BTreeSet::new()
                } else {
                    BTreeSet::from(PublisherAuthorityBindingFormDescriptor::ALL)
                }
            }),
        accepted_handshake_forms: overrides.accepted_handshake_forms.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::new()
            } else {
                BTreeSet::from([
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                ])
            }
        }),
        accepted_pq_anchor_forms: overrides.accepted_pq_anchor_forms.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::new()
            } else {
                BTreeSet::from([
                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                ])
            }
        }),
        accepted_did_anchor_forms: overrides.accepted_did_anchor_forms.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::new()
            } else {
                BTreeSet::from([
                    DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                    DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                    DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                ])
            }
        }),
        accepted_envelope_public_key_forms: overrides
            .accepted_envelope_public_key_forms
            .unwrap_or_else(|| {
                if is_escrow {
                    BTreeSet::new()
                } else {
                    BTreeSet::from([
                        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                    ])
                }
            }),
        accepted_pop_statement_forms: overrides.accepted_pop_statement_forms.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::new()
            } else {
                BTreeSet::from([
                    PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                    PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
                    PopStatementFormDescriptor::SchnorrBls12_381Pop,
                    PopStatementFormDescriptor::SchnorrBn254Pop,
                    PopStatementFormDescriptor::AlternativeDDualPop,
                ])
            }
        }),
        accepted_escrow_forms: overrides.accepted_escrow_forms.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::from(EscrowIdentityCommitmentFormDescriptor::ALL)
            } else {
                BTreeSet::new()
            }
        }),
        accepted_upstream_attestation_presences: overrides
            .accepted_upstream_attestation_presences
            .unwrap_or_else(|| {
                if is_escrow {
                    BTreeSet::from([
                        UpstreamAttestationPresence::RecordedAbsence,
                        UpstreamAttestationPresence::SignedSourceStatement,
                    ])
                } else {
                    BTreeSet::new()
                }
            }),
        accepted_replay_keying_modes: overrides.accepted_replay_keying_modes.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::new()
            } else {
                BTreeSet::from([
                    ReplayKeyingModeIdentifier::IntentCounter,
                    ReplayKeyingModeIdentifier::VoucherIdentifier,
                    ReplayKeyingModeIdentifier::RotationCounter,
                ])
            }
        }),
        required_slot_relations: overrides.required_slot_relations.unwrap_or_else(|| {
            if is_escrow {
                BTreeSet::from([
                    IdentitySlotRelation::EscrowForbidsMaintainerCommitmentAndFinderRights,
                ])
            } else {
                BTreeSet::from([
                    IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
                    IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
                    IdentitySlotRelation::DistinctCapabilityLayersBound,
                    IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
                ])
            }
        }),
        consumed_single_use_forms: overrides.consumed_single_use_forms.unwrap_or_default(),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(IdentityFinalityMode::NonIrreversible),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
    }
}

/// Builds a real [`IdentityMemberDeclaration`] via [`IdentityMemberDeclaration::try_new`].
pub fn build_identity_member_declaration(
    overrides: IdentityMemberDeclarationConstructorParamsOverrides,
) -> IdentityMemberDeclaration {
    IdentityMemberDeclaration::try_new(build_identity_member_declaration_constructor_params(
        overrides,
    ))
    .expect("built IdentityMemberDeclarationConstructorParams satisfy declaration invariants")
}

/// Optional field overrides for [`build_identity_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityPlanParamsOverrides {
    /// Optional replacement [`IdentityOperationKind`].
    pub operation: Option<IdentityOperationKind>,
    /// Optional replacement [`DeploymentAuthorityPosture`].
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement [`SuiteChainFormsIdentifier`].
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement `require_distinct_layer_keys` flag.
    pub require_distinct_layer_keys: Option<bool>,
    /// Optional replacement `allow_launch_stage_ed25519_handshake` flag.
    pub allow_launch_stage_ed25519_handshake: Option<bool>,
}

/// Builds valid [`IdentityPlanParams`].
pub fn build_identity_plan_params(overrides: IdentityPlanParamsOverrides) -> IdentityPlanParams {
    IdentityPlanParams {
        operation: overrides
            .operation
            .unwrap_or(IdentityOperationKind::BindPublisherAuthority),
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::ExplicitPublisher),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
        require_distinct_layer_keys: overrides.require_distinct_layer_keys.unwrap_or(true),
        allow_launch_stage_ed25519_handshake: overrides
            .allow_launch_stage_ed25519_handshake
            .unwrap_or(false),
    }
}

/// Optional field overrides for [`build_identity_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityPortParamsOverrides {
    /// Optional replacement [`IdentityPlanParams`].
    pub plan_params: Option<IdentityPlanParams>,
}

/// Builds valid [`IdentityPortParams`].
pub fn build_identity_port_params(overrides: IdentityPortParamsOverrides) -> IdentityPortParams {
    IdentityPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_identity_plan_params(IdentityPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_identity_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityCallParamsOverrides {
    /// Optional replacement [`IdentityIdentifier`].
    pub identifier: Option<IdentityIdentifier>,
    /// Optional replacement [`IdentityPlanParams`].
    pub plan_params: Option<IdentityPlanParams>,
}

/// Builds valid [`IdentityCallParams`].
pub fn build_identity_call_params(overrides: IdentityCallParamsOverrides) -> IdentityCallParams {
    IdentityCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(IdentityIdentifier::PublisherAuthority),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_identity_plan_params(IdentityPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_identity_output_form_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityOutputFormInheritanceOverrides {
    /// Optional replacement [`IdentityOutputProperty`].
    pub output_property: Option<IdentityOutputProperty>,
    /// Optional replacement [`IdentitySlotIdentifier`].
    pub inherited_from_slot: Option<IdentitySlotIdentifier>,
}

/// Builds valid [`IdentityOutputFormInheritance`].
pub fn build_identity_output_form_inheritance(
    overrides: IdentityOutputFormInheritanceOverrides,
) -> IdentityOutputFormInheritance {
    IdentityOutputFormInheritance {
        output_property: overrides
            .output_property
            .unwrap_or(IdentityOutputProperty::BoundPrincipal),
        inherited_from_slot: overrides
            .inherited_from_slot
            .unwrap_or(IdentitySlotIdentifier::Principal),
    }
}
