//! Unit tests for admitted output-form emission on `Mint` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityDeclarationConstructorParamsOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageInputSlot,
    DeliveryStageMemberDeclarationConstructorParamsOverrides, DeliveryStageOperationKind,
    DeliveryStageOutputSlot, DeliveryStageRefusalCapability,
    MintDeliveryFormConstructorParamsOverrides, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration, build_mint_delivery_form,
};

use super::admit_delivery_stage_composition;
use super::interface::{DeliveryStageInputSlotForm, DeliveryStageOutputSlotForm};
use super::mock::{
    DeliveryStageFinalityOrderingContextOverrides, DeliveryStageInputFormsOverrides,
    DeliveryStagePlanParamsOverrides, build_delivery_stage_finality_ordering_context,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, CD-01, CD-03, LC-11, BRANCH-ADMIT-MINT-SUCCESS
/// Contract: admit_delivery_stage_composition admits priced ChainPq Mint (with Caip19ContractAsset) and free Compensable Evm Mint, emitting exact output slots, custody modes, single-use commit mode, pq anchor, and filtered inheritances.
/// Arrange: 2-row table built directly via build_* builders for priced ChainPq Mint with Caip19ContractAsset and free Compensable Evm Mint with wired saga hooks.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row succeeds with exact output_slots (SettledPaymentAsset present solely when priced), PublicMultiUse output_custody_modes, DurableStoreCustody, InitialMlDsa87Anchor, principal_form, entitlement_form, verified_verifier_form, and non-empty output_inheritances.
#[test]
fn admit_mint_emits_expected_outputs_for_priced_chain_pq_and_free_compensable_evm() {
    // Arrange
    let pq_mint = build_mint_delivery_form(Default::default());
    let mut pq_inputs = build_delivery_stage_input_forms(Default::default());
    pq_inputs.slots.insert(
        DeliveryStageInputSlot::PaymentAsset,
        DeliveryStageInputSlotForm::PaymentAsset(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
    );
    let free_evm_mint = build_mint_delivery_form(MintDeliveryFormConstructorParamsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        is_priced: Some(false),
        ..Default::default()
    });
    let evm_scope = free_evm_mint.identity_scope().to_single_use_scope();
    let cases = [
        (
            "mint_priced_chain_pq_contract_asset",
            "BRANCH-ADMIT-MINT-SUCCESS",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(Default::default()),
            pq_inputs,
            pq_mint,
            Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            VerifierForm::Lnp22VeCat5RegimeB,
        ),
        (
            "mint_free_compensable_evm",
            "BRANCH-ADMIT-MINT-SUCCESS",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([DeliveryStageFormDescriptor::Mint(
                        free_evm_mint,
                    )])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        BTreeSet::from([
                            DeliveryStageInputSlot::DeploymentHashCard,
                            DeliveryStageInputSlot::ParameterSet,
                            DeliveryStageInputSlot::IssuanceSecret,
                            DeliveryStageInputSlot::ReissueWitness,
                            DeliveryStageInputSlot::RecipientEnvelopeKey,
                            DeliveryStageInputSlot::WrapCoins,
                            DeliveryStageInputSlot::DeliveryStatement,
                            DeliveryStageInputSlot::SignedIntent,
                        ]),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        BTreeSet::from([
                            DeliveryStageOutputSlot::DeliveredEnvelope,
                            DeliveryStageOutputSlot::DeliveryStatement,
                            DeliveryStageOutputSlot::DeliveryProof,
                            DeliveryStageOutputSlot::SettledInterval,
                        ]),
                    )])),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::Mint,
                        build_delivery_stage_finality_declaration(
                            DeliveryStageFinalityDeclarationConstructorParamsOverrides {
                                finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                                crash_repetition: Some(
                                    DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                                ),
                                refusal_capability: Some(
                                    DeliveryStageRefusalCapability::MayFollowOwnEffect,
                                ),
                                declares_idempotent_finalizer: Some(true),
                                declares_idempotent_compensation: Some(true),
                                ..Default::default()
                            },
                        ),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::Mint(free_evm_mint)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(free_evm_mint.verifier_form())),
                finality_ordering: Some(build_delivery_stage_finality_ordering_context(
                    DeliveryStageFinalityOrderingContextOverrides {
                        finalizer_wired_in_plan: Some(true),
                        compensation_wired_in_plan: Some(true),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::DeploymentHashCard,
                        DeliveryStageInputSlotForm::DeploymentHashCard(
                            free_evm_mint.hash_card_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            free_evm_mint.parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::IssuanceSecret,
                        DeliveryStageInputSlotForm::IssuanceSecret {
                            form: free_evm_mint.issuance_secret_form(),
                            single_use_scope: evm_scope,
                            custody_class: SecretCustodyClass::CustodyProtected,
                            material_kind: SecretMaterialKind::IssuanceSecret,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlotForm::ReissueWitness {
                            form: free_evm_mint.reissue_witness_form(),
                            single_use_scope: evm_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            free_evm_mint.statement_form().recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: free_evm_mint.wrap_coins_form(),
                            single_use_scope: evm_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlotForm::DeliveryStatement(
                            free_evm_mint.statement_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: free_evm_mint.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                ])),
            }),
            free_evm_mint,
            None,
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
            VerifierForm::SchnorrG2Direct,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(
                case_name,
                branch_tag,
                declaration,
                params,
                inputs,
                mint,
                expected_payment,
                principal,
                entitlement,
                verifier,
            )| {
                (
                    case_name,
                    branch_tag,
                    admit_delivery_stage_composition(&declaration, params, inputs)
                        .expect("mint case must succeed"),
                    mint,
                    expected_payment,
                    principal,
                    entitlement,
                    verifier,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, out, mint, expected_payment, principal, entitlement, verifier) in
        outcomes
    {
        let mut expected_slots = BTreeMap::from([
            (
                DeliveryStageOutputSlot::DeliveredEnvelope,
                DeliveryStageOutputSlotForm::DeliveredEnvelope(mint.envelope_form()),
            ),
            (
                DeliveryStageOutputSlot::DeliveryStatement,
                DeliveryStageOutputSlotForm::DeliveryStatement(mint.statement_form()),
            ),
            (
                DeliveryStageOutputSlot::DeliveryProof,
                DeliveryStageOutputSlotForm::DeliveryProof(mint.proof_form()),
            ),
            (
                DeliveryStageOutputSlot::SettledInterval,
                DeliveryStageOutputSlotForm::SettledInterval(
                    IntervalIndexFormDescriptor::GenesisZero,
                ),
            ),
        ]);
        if let Some(asset) = expected_payment {
            expected_slots.insert(
                DeliveryStageOutputSlot::SettledPaymentAsset,
                DeliveryStageOutputSlotForm::SettledPaymentAsset(asset),
            );
        }
        assert_eq!(
            out.output_slots, expected_slots,
            "{case_name} ({branch_tag}) output_slots"
        );
        assert!(
            out.output_custody_modes
                .values()
                .all(|&mode| mode == OutputSlotCustodyMode::PublicMultiUse)
                && out.output_custody_modes.len() == out.output_slots.len(),
            "{case_name} ({branch_tag}) output_custody_modes"
        );
        assert_eq!(
            out.principal_form, principal,
            "{case_name} ({branch_tag}) principal_form"
        );
        assert_eq!(
            out.entitlement_form, entitlement,
            "{case_name} ({branch_tag}) entitlement_form"
        );
        assert_eq!(
            out.verified_verifier_form,
            Some(verifier),
            "{case_name} ({branch_tag}) verified_verifier_form"
        );
        assert_eq!(
            out.single_use_commit_mode,
            Some(SingleUseCommitMode::DurableStoreCustody),
            "{case_name} ({branch_tag}) single_use_commit_mode"
        );
        assert_eq!(
            out.pq_anchor_form,
            Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            "{case_name} ({branch_tag}) pq_anchor_form"
        );
        assert!(
            !out.output_inheritances.is_empty(),
            "{case_name} ({branch_tag}) output_inheritances"
        );
    }
} // admit_mint_emits_expected_outputs_for_priced_chain_pq_and_free_compensable_evm
