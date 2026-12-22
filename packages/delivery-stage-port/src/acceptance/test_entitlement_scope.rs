//! Unit tests for `CD-08` entitlement-scope refusals on holder-assisted grants in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    AssetScopeGrantFormConstructorParamsOverrides, DeliveryStageFormDescriptor,
    DeliveryStageInputSlot, DeliveryStageMemberDeclarationConstructorParamsOverrides,
    DeliveryStageOperationKind, DeliveryStageOutputSlot, DeliveryStageSlotRelation,
    build_asset_scope_grant_form, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration,
};

use super::admit_delivery_stage_composition;
use super::interface::DeliveryStageInputSlotForm;
use super::interface_error::DeliveryStageCompositionRefusal;
use super::mock::{
    DeliveryStageInputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: CD-08, CD-05, BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED
/// Contract: admit_delivery_stage_composition refuses AssetScopeGrant when ParameterSet, HolderCredential, ReissueWitness, PreviousEnvelope, WrapCoins, or DeliveryStatement carries IdentityScope::Entitlement or SingleUseScope::EntitlementScope ahead of custody/form checks.
/// Arrange: chained Evm AssetScopeGrant declaration and a 6-row table calling build_delivery_stage_plan_params and build_delivery_stage_input_forms directly for each scope-bearing slot carrying Entitlement or EntitlementScope.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: every row returns Err(HolderAssistedGrantRefusedForEntitlementScope { slot, actual_scope: Entitlement }).
#[test]
fn admit_refuses_entitlement_scope_on_all_six_grant_input_slots() {
    // Arrange
    let grant = build_asset_scope_grant_form(AssetScopeGrantFormConstructorParamsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        ..Default::default()
    });
    let declaration = build_delivery_stage_member_declaration(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            accepted_forms: Some(BTreeSet::from([
                DeliveryStageFormDescriptor::AssetScopeGrant(grant),
            ])),
            accepted_input_slots: Some(BTreeMap::from([(
                DeliveryStageOperationKind::AssetScopeGrant,
                BTreeSet::from([
                    DeliveryStageInputSlot::DeploymentHashCard,
                    DeliveryStageInputSlot::ParameterSet,
                    DeliveryStageInputSlot::HolderCredential,
                    DeliveryStageInputSlot::ReissueWitness,
                    DeliveryStageInputSlot::RecipientEnvelopeKey,
                    DeliveryStageInputSlot::AuthorEnvelopeKey,
                    DeliveryStageInputSlot::PreviousEnvelope,
                    DeliveryStageInputSlot::WrapCoins,
                    DeliveryStageInputSlot::DeliveryStatement,
                    DeliveryStageInputSlot::SignedIntent,
                ]),
            )])),
            emitted_output_slots: Some(BTreeMap::from([(
                DeliveryStageOperationKind::AssetScopeGrant,
                BTreeSet::from([
                    DeliveryStageOutputSlot::DeliveredEnvelope,
                    DeliveryStageOutputSlot::DeliveryStatement,
                    DeliveryStageOutputSlot::DeliveryProof,
                    DeliveryStageOutputSlot::SettledInterval,
                ]),
            )])),
            slot_relations: Some(BTreeSet::from(DeliveryStageSlotRelation::ALL)),
            finality_by_operation: Some(BTreeMap::from([(
                DeliveryStageOperationKind::AssetScopeGrant,
                build_delivery_stage_finality_declaration(Default::default()),
            )])),
            ..Default::default()
        },
    );
    let hash_card_slot = (
        DeliveryStageInputSlot::DeploymentHashCard,
        DeliveryStageInputSlotForm::DeploymentHashCard(grant.hash_card_form()),
    );
    let param_slot = (
        DeliveryStageInputSlot::ParameterSet,
        DeliveryStageInputSlotForm::ParameterSet(grant.parameter_set_form()),
    );
    let holder_slot = (
        DeliveryStageInputSlot::HolderCredential,
        DeliveryStageInputSlotForm::HolderCredential {
            form: grant.credential_product_form(),
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::DecryptedCredential,
        },
    );
    let witness_slot = (
        DeliveryStageInputSlot::ReissueWitness,
        DeliveryStageInputSlotForm::ReissueWitness {
            form: grant.reissue_witness_form(),
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
    );
    let recipient_slot = (
        DeliveryStageInputSlot::RecipientEnvelopeKey,
        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
            grant.statement_form().recipient_public_key_form(),
        ),
    );
    let author_slot = (
        DeliveryStageInputSlot::AuthorEnvelopeKey,
        DeliveryStageInputSlotForm::AuthorEnvelopeKey(
            grant.statement_form().recipient_public_key_form(),
        ),
    );
    let prev_env_slot = (
        DeliveryStageInputSlot::PreviousEnvelope,
        DeliveryStageInputSlotForm::PreviousEnvelope(grant.envelope_form()),
    );
    let wrap_slot = (
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlotForm::WrapCoins {
            form: grant.wrap_coins_form(),
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
    );
    let stmt_slot = (
        DeliveryStageInputSlot::DeliveryStatement,
        DeliveryStageInputSlotForm::DeliveryStatement(grant.statement_form()),
    );
    let intent_slot = (
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlotForm::SignedIntent {
            form: grant.signed_intent_form(),
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
    );
    let cases = [
        (
            "grant_parameter_set_entitlement",
            "BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(grant.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
                        ),
                    ),
                    holder_slot,
                    witness_slot,
                    recipient_slot,
                    author_slot,
                    prev_env_slot,
                    wrap_slot,
                    stmt_slot,
                    intent_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                slot: DeliveryStageInputSlot::ParameterSet,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "grant_holder_credential_entitlement",
            "BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(grant.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    param_slot,
                    (
                        DeliveryStageInputSlot::HolderCredential,
                        DeliveryStageInputSlotForm::HolderCredential {
                            form: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::DecryptedCredential,
                        },
                    ),
                    witness_slot,
                    recipient_slot,
                    author_slot,
                    prev_env_slot,
                    wrap_slot,
                    stmt_slot,
                    intent_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                slot: DeliveryStageInputSlot::HolderCredential,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "grant_reissue_witness_entitlement_scope",
            "BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(grant.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    param_slot,
                    holder_slot,
                    (
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlotForm::ReissueWitness {
                            form: grant.reissue_witness_form(),
                            single_use_scope: SingleUseScope::EntitlementScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    recipient_slot,
                    author_slot,
                    prev_env_slot,
                    wrap_slot,
                    stmt_slot,
                    intent_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                slot: DeliveryStageInputSlot::ReissueWitness,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "grant_previous_envelope_entitlement",
            "BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(grant.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    param_slot,
                    holder_slot,
                    witness_slot,
                    recipient_slot,
                    author_slot,
                    (
                        DeliveryStageInputSlot::PreviousEnvelope,
                        DeliveryStageInputSlotForm::PreviousEnvelope(
                            EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                    ),
                    wrap_slot,
                    stmt_slot,
                    intent_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                slot: DeliveryStageInputSlot::PreviousEnvelope,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "grant_wrap_coins_entitlement_scope",
            "BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(grant.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    param_slot,
                    holder_slot,
                    witness_slot,
                    recipient_slot,
                    author_slot,
                    prev_env_slot,
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: grant.wrap_coins_form(),
                            single_use_scope: SingleUseScope::EntitlementScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    stmt_slot,
                    intent_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                slot: DeliveryStageInputSlot::WrapCoins,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "grant_delivery_statement_entitlement",
            "BRANCH-ADMIT-GRANT-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(grant.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    param_slot,
                    holder_slot,
                    witness_slot,
                    recipient_slot,
                    author_slot,
                    prev_env_slot,
                    wrap_slot,
                    (
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlotForm::DeliveryStatement(
                            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
                        ),
                    ),
                    intent_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                slot: DeliveryStageInputSlot::DeliveryStatement,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, inputs, expected)| {
            (
                case_name,
                branch_tag,
                admit_delivery_stage_composition(&declaration, params, inputs),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, Err(expected), "{case_name} ({branch_tag})");
    }
} // admit_refuses_entitlement_scope_on_all_six_grant_input_slots
