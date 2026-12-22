//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for member declarations and call/port params in [`super`], re-exporting plan-param, form-bundle, runtime, and output builders.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    CompensableRefusalProfile, IdentityCustodyCapability, IdentityDeviceRole,
    IdentitySigningOrigin, IdentityStageCallParams, IdentityStageCrashRepetitionBehavior,
    IdentityStageCrossSlotRelation, IdentityStageFieldInheritance,
    IdentityStageFinalityDeclaration, IdentityStageIdentifier, IdentityStageInnerFamilySelection,
    IdentityStageInputSlot, IdentityStageIrreversibleEffectDeclaration,
    IdentityStageMemberDeclaration, IdentityStageMemberDeclarationConstructorParams,
    IdentityStageOperationKind, IdentityStageOutputField, IdentityStagePlanParameters,
    IdentityStagePortParams, IdentityStageSideEffectDeclaration, IdentitySubmissionMode,
};

pub use super::mock_forms::{
    BindIdentityInputFormsOverrides, CoordinateQ17gPairingInputFormsOverrides,
    DeviceMutationInputFormsOverrides, IdentityStageOutputFormBundleConstructorParamsOverrides,
    PurgeRevokedDeviceInputFormsOverrides, RecoverIdentityInputFormsOverrides,
    RegisterEnvelopeKeysInputFormsOverrides, RotateAuthorityInputFormsOverrides,
    RotatePqKeyCommitmentInputFormsOverrides, UpgradeCustodyInPlaceInputFormsOverrides,
    build_bind_identity_input_forms, build_coordinate_q17g_pairing_input_forms,
    build_device_mutation_input_forms, build_identity_stage_output_form_bundle,
    build_identity_stage_output_form_bundle_constructor_params,
    build_purge_revoked_device_input_forms, build_recover_identity_input_forms,
    build_register_envelope_keys_input_forms, build_rotate_authority_input_forms,
    build_rotate_pq_key_commitment_input_forms, build_upgrade_custody_in_place_input_forms,
};
pub use super::mock_outputs::{
    BoundIdentityOutputOverrides, DeviceRegistryMutationOutputOverrides,
    PairedReaderEnvelopeSyncOutputConstructorParamsOverrides,
    PurgedRevokedDeviceOutputConstructorParamsOverrides, RecoveredIdentityOutputOverrides,
    RegisteredEnvelopeKeysOutputOverrides, RevokedDeviceOutputOverrides,
    RotatedAuthorityOutputConstructorParamsOverrides, RotatedPqKeyCommitmentOutputOverrides,
    UpgradedCustodyOutputConstructorParamsOverrides, build_bound_identity_output,
    build_device_registry_mutation_output, build_paired_reader_envelope_sync_output,
    build_paired_reader_envelope_sync_output_constructor_params,
    build_purged_revoked_device_output, build_purged_revoked_device_output_constructor_params,
    build_recovered_identity_output, build_registered_envelope_keys_output,
    build_revoked_device_output, build_rotated_authority_output,
    build_rotated_authority_output_constructor_params, build_rotated_pq_key_commitment_output,
    build_upgraded_custody_output, build_upgraded_custody_output_constructor_params,
};
pub use super::mock_plan_params::{
    AdmitDevicePlanParamsOverrides, BindIdentityPlanParamsOverrides,
    CoordinateQ17gPairingPlanParamsOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysPlanParamsOverrides,
    RescopeDevicePlanParamsOverrides, RevokeDevicePlanParamsOverrides,
    RotateAuthorityPlanParamsOverrides, RotatePqKeyCommitmentPlanParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_admit_device_plan_params,
    build_bind_identity_plan_params, build_coordinate_q17g_pairing_plan_params,
    build_identity_stage_plan_parameters, build_identity_stage_plan_parameters_constructor_params,
    build_purge_revoked_device_plan_params, build_recover_identity_plan_params,
    build_register_envelope_keys_plan_params, build_rescope_device_plan_params,
    build_revoke_device_plan_params, build_rotate_authority_plan_params,
    build_rotate_pq_key_commitment_plan_params, build_upgrade_custody_in_place_plan_params,
};
pub use super::mock_runtime::{
    BindIdentityFreshInputOverrides, CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    DeviceMutationFreshInputOverrides, IdentityStagePayloadOverrides,
    PurgeRevokedDeviceFreshInputConstructorParamsOverrides, RecoverIdentityFreshInputOverrides,
    RegisterEnvelopeKeysFreshInputOverrides, RotateAuthorityFreshInputConstructorParamsOverrides,
    RotatePqKeyCommitmentFreshInputOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides, build_bind_identity_fresh_input,
    build_coordinate_q17g_pairing_fresh_input,
    build_coordinate_q17g_pairing_fresh_input_constructor_params,
    build_device_mutation_fresh_input, build_identity_stage_payload,
    build_purge_revoked_device_fresh_input,
    build_purge_revoked_device_fresh_input_constructor_params, build_recover_identity_fresh_input,
    build_register_envelope_keys_fresh_input, build_rotate_authority_fresh_input,
    build_rotate_authority_fresh_input_constructor_params,
    build_rotate_pq_key_commitment_fresh_input, build_upgrade_custody_in_place_fresh_input,
    build_upgrade_custody_in_place_fresh_input_constructor_params,
};

/// Optional field overrides for [`build_identity_stage_irreversible_effect_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageIrreversibleEffectDeclarationOverrides {
    /// Optional replacement [`IdentityStageFinalityDeclaration`].
    pub finality: Option<IdentityStageFinalityDeclaration>,
    /// Optional replacement [`IdentityStageCrashRepetitionBehavior`].
    pub crash_repetition: Option<IdentityStageCrashRepetitionBehavior>,
}

/// Builds a valid [`IdentityStageIrreversibleEffectDeclaration`].
pub fn build_identity_stage_irreversible_effect_declaration(
    overrides: IdentityStageIrreversibleEffectDeclarationOverrides,
) -> IdentityStageIrreversibleEffectDeclaration {
    IdentityStageIrreversibleEffectDeclaration {
        finality: overrides
            .finality
            .unwrap_or(IdentityStageFinalityDeclaration::Resumable {
                can_refuse_after_admission: true,
            }),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity),
    }
}

/// Optional field overrides for [`build_identity_stage_field_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageFieldInheritanceOverrides {
    /// Optional replacement [`IdentityStageOutputField`].
    pub output_field: Option<IdentityStageOutputField>,
    /// Optional replacement [`IdentityStageInputSlot`].
    pub inherited_from_slot: Option<IdentityStageInputSlot>,
}

/// Builds a valid [`IdentityStageFieldInheritance`].
pub fn build_identity_stage_field_inheritance(
    overrides: IdentityStageFieldInheritanceOverrides,
) -> IdentityStageFieldInheritance {
    IdentityStageFieldInheritance {
        output_field: overrides
            .output_field
            .unwrap_or(IdentityStageOutputField::PrincipalForm),
        inherited_from_slot: overrides
            .inherited_from_slot
            .unwrap_or(IdentityStageInputSlot::Principal),
    }
}

fn default_operation_side_effects_for(
    accepted_operations: &BTreeSet<IdentityStageOperationKind>,
) -> BTreeMap<IdentityStageOperationKind, IdentityStageSideEffectDeclaration> {
    let mut map = BTreeMap::new();
    for operation in accepted_operations {
        let decl = match operation {
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::RotatePqKeyCommitment
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::RotateAuthority => {
                IdentityStageSideEffectDeclaration::Irreversible(
                    build_identity_stage_irreversible_effect_declaration(
                        IdentityStageIrreversibleEffectDeclarationOverrides::default(),
                    ),
                )
            }
            IdentityStageOperationKind::UpgradeCustodyInPlace => {
                IdentityStageSideEffectDeclaration::Irreversible(
                    build_identity_stage_irreversible_effect_declaration(
                        IdentityStageIrreversibleEffectDeclarationOverrides {
                            finality: Some(IdentityStageFinalityDeclaration::Compensable(
                                CompensableRefusalProfile::RefusesAfterOwnEffect,
                            )),
                            crash_repetition: Some(
                                IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
                            ),
                        },
                    ),
                )
            }
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
                IdentityStageSideEffectDeclaration::Irreversible(
                    build_identity_stage_irreversible_effect_declaration(
                        IdentityStageIrreversibleEffectDeclarationOverrides {
                            finality: Some(IdentityStageFinalityDeclaration::Terminal {
                                can_refuse_after_admission: false,
                            }),
                            crash_repetition: Some(
                                IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
                            ),
                        },
                    ),
                )
            }
            IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::RecoverIdentity => {
                IdentityStageSideEffectDeclaration::NonIrreversible {
                    can_refuse_after_admission: true,
                }
            }
        };
        map.insert(*operation, decl);
    }
    map
}

/// Optional field overrides for [`build_identity_stage_member_declaration_constructor_params`] and [`build_identity_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`IdentityStageIdentifier`].
    pub identifier: Option<IdentityStageIdentifier>,
    /// Optional replacement accepted operations set.
    pub accepted_operations: Option<BTreeSet<IdentityStageOperationKind>>,
    /// Optional replacement accepted chain-forms set.
    pub accepted_chain_forms: Option<BTreeSet<SuiteChainFormsIdentifier>>,
    /// Optional replacement accepted signed-intent forms set.
    pub accepted_intent_forms: Option<BTreeSet<SignedIntentFormDescriptor>>,
    /// Optional replacement accepted handshake forms set.
    pub accepted_handshake_forms: Option<BTreeSet<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted post-quantum anchor forms set.
    pub accepted_pq_commitment_forms: Option<BTreeSet<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted DID anchor forms set.
    pub accepted_did_anchor_forms: Option<BTreeSet<DidDocumentAnchorFormDescriptor>>,
    /// Optional replacement accepted recipient envelope public-key forms set.
    pub accepted_recipient_envelope_public_key_forms:
        Option<BTreeSet<EnvelopePublicKeyFormDescriptor>>,
    /// Optional replacement accepted recipient PoP forms set.
    pub accepted_recipient_pop_forms: Option<BTreeSet<PopStatementFormDescriptor>>,
    /// Optional replacement accepted pairwise envelope public-key forms set.
    pub accepted_pairwise_public_key_forms: Option<BTreeSet<EnvelopePublicKeyFormDescriptor>>,
    /// Optional replacement accepted pairwise PoP forms set.
    pub accepted_pairwise_pop_forms: Option<BTreeSet<PopStatementFormDescriptor>>,
    /// Optional replacement accepted pairwise wrap-coins forms set.
    pub accepted_pairwise_wrap_coins_forms: Option<BTreeSet<WrapCoinsFormDescriptor>>,
    /// Optional replacement accepted signing-origins set.
    pub accepted_signing_origins: Option<BTreeSet<IdentitySigningOrigin>>,
    /// Optional replacement accepted device-roles set.
    pub accepted_device_roles: Option<BTreeSet<IdentityDeviceRole>>,
    /// Optional replacement accepted custody-capabilities set.
    pub accepted_custody_capabilities: Option<BTreeSet<IdentityCustodyCapability>>,
    /// Optional replacement accepted submission-modes set.
    pub accepted_submission_modes: Option<BTreeSet<IdentitySubmissionMode>>,
    /// Optional replacement inner family selections set.
    pub inner_family_selections: Option<BTreeSet<IdentityStageInnerFamilySelection>>,
    /// Optional replacement required cross-slot relations set.
    pub required_cross_slot_relations: Option<BTreeSet<IdentityStageCrossSlotRelation>>,
    /// Optional replacement per-operation side-effect map.
    pub operation_side_effects:
        Option<BTreeMap<IdentityStageOperationKind, IdentityStageSideEffectDeclaration>>,
}

/// Builds a valid [`IdentityStageMemberDeclarationConstructorParams`] covering all 11 operations and segregated recipient/pairwise envelope slots.
pub fn build_identity_stage_member_declaration_constructor_params(
    overrides: IdentityStageMemberDeclarationConstructorParamsOverrides,
) -> IdentityStageMemberDeclarationConstructorParams {
    let accepted_operations = overrides
        .accepted_operations
        .unwrap_or_else(|| IdentityStageOperationKind::ALL.into_iter().collect());
    let operation_side_effects = overrides
        .operation_side_effects
        .unwrap_or_else(|| default_operation_side_effects_for(&accepted_operations));
    IdentityStageMemberDeclarationConstructorParams {
        identifier: overrides
            .identifier
            .unwrap_or(IdentityStageIdentifier::AccountLifecycle),
        accepted_operations,
        accepted_chain_forms: overrides
            .accepted_chain_forms
            .unwrap_or_else(|| SuiteChainFormsIdentifier::ALL.into_iter().collect()),
        accepted_intent_forms: overrides
            .accepted_intent_forms
            .unwrap_or_else(|| SignedIntentFormDescriptor::ALL.into_iter().collect()),
        accepted_handshake_forms: overrides.accepted_handshake_forms.unwrap_or_else(|| {
            BTreeSet::from([
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ])
        }),
        accepted_pq_commitment_forms: overrides
            .accepted_pq_commitment_forms
            .unwrap_or_else(|| PqKeyCommitmentFormDescriptor::ALL.into_iter().collect()),
        accepted_did_anchor_forms: overrides
            .accepted_did_anchor_forms
            .unwrap_or_else(|| DidDocumentAnchorFormDescriptor::ALL.into_iter().collect()),
        accepted_recipient_envelope_public_key_forms: overrides
            .accepted_recipient_envelope_public_key_forms
            .unwrap_or_else(|| {
                BTreeSet::from([
                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                    EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                    EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                    EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                    EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                ])
            }),
        accepted_recipient_pop_forms: overrides.accepted_recipient_pop_forms.unwrap_or_else(|| {
            BTreeSet::from([
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                PopStatementFormDescriptor::SchnorrBls12_381Pop,
                PopStatementFormDescriptor::SchnorrBn254Pop,
                PopStatementFormDescriptor::AlternativeDDualPop,
                PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            ])
        }),
        accepted_pairwise_public_key_forms: overrides
            .accepted_pairwise_public_key_forms
            .unwrap_or_else(|| {
                BTreeSet::from([
                    EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                    EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                ])
            }),
        accepted_pairwise_pop_forms: overrides.accepted_pairwise_pop_forms.unwrap_or_else(|| {
            BTreeSet::from([
                PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            ])
        }),
        accepted_pairwise_wrap_coins_forms: overrides
            .accepted_pairwise_wrap_coins_forms
            .unwrap_or_else(|| {
                BTreeSet::from([
                    WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                    WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
                ])
            }),
        accepted_signing_origins: overrides
            .accepted_signing_origins
            .unwrap_or_else(|| IdentitySigningOrigin::ALL.into_iter().collect()),
        accepted_device_roles: overrides
            .accepted_device_roles
            .unwrap_or_else(|| IdentityDeviceRole::ALL.into_iter().collect()),
        accepted_custody_capabilities: overrides
            .accepted_custody_capabilities
            .unwrap_or_else(|| IdentityCustodyCapability::ALL.into_iter().collect()),
        accepted_submission_modes: overrides
            .accepted_submission_modes
            .unwrap_or_else(|| IdentitySubmissionMode::ALL.into_iter().collect()),
        inner_family_selections: overrides
            .inner_family_selections
            .unwrap_or_else(|| IdentityStageInnerFamilySelection::ALL.into_iter().collect()),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or_else(|| IdentityStageCrossSlotRelation::ALL.into_iter().collect()),
        operation_side_effects,
    }
}

/// Builds a valid real [`IdentityStageMemberDeclaration`] via [`IdentityStageMemberDeclaration::try_new`].
pub fn build_identity_stage_member_declaration(
    overrides: IdentityStageMemberDeclarationConstructorParamsOverrides,
) -> IdentityStageMemberDeclaration {
    IdentityStageMemberDeclaration::try_new(
        build_identity_stage_member_declaration_constructor_params(overrides),
    )
    .expect("built IdentityStageMemberDeclarationConstructorParams satisfy declaration invariants")
}

/// Optional field overrides for [`build_identity_stage_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageCallParamsOverrides {
    /// Optional replacement [`IdentityStageIdentifier`].
    pub identifier: Option<IdentityStageIdentifier>,
    /// Optional replacement [`IdentityStagePlanParameters`].
    pub plan_params: Option<IdentityStagePlanParameters>,
}

/// Builds a valid [`IdentityStageCallParams`].
pub fn build_identity_stage_call_params(
    overrides: IdentityStageCallParamsOverrides,
) -> IdentityStageCallParams {
    IdentityStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(IdentityStageIdentifier::AccountLifecycle),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStagePortParamsOverrides {
    /// Optional replacement [`IdentityStagePlanParameters`].
    pub plan_params: Option<IdentityStagePlanParameters>,
}

/// Builds a valid [`IdentityStagePortParams`].
pub fn build_identity_stage_port_params(
    overrides: IdentityStagePortParamsOverrides,
) -> IdentityStagePortParams {
    IdentityStagePortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides::default(),
            )
        }),
    }
}
