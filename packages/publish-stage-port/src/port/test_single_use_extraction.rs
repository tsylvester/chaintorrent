//! Unit tests for single-use input form borrowing, move-only single-use extraction ordering, envelope/payload delegation, and [`crate::error::PublishStageError`] recovery round-trips in [`super`].

use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, build_claim_voucher_product,
};

use crate::declaration::PublishStageOperationKind;
use crate::error::{
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction, PublishStageSingleUseInput, PublishStageSingleUseInputForm,
    PublishStageSingleUseInputKind,
};

use super::interface_inputs::{
    DependencyClosureBootstrapTarget, PublishInvocationEnvelope, PublishStageInput,
    PublishStagePayload,
};
use super::mock::{
    AbsentEscrowDependencyTargetOverrides, BootstrapDependencyClosureInputOverrides,
    DerivePublisherKeysInputOverrides, PresentDependencyTargetOverrides,
    PublishDeploymentInputOverrides, PublishStagePayloadOverrides,
    SetDynamicPricingAndMintInputOverrides, build_absent_escrow_dependency_target,
    build_bootstrap_dependency_closure_input, build_derive_publisher_keys_input,
    build_present_dependency_target, build_publish_deployment_input, build_publish_stage_payload,
    build_set_dynamic_pricing_and_mint_input,
};

fn forms_of(items: &[PublishStageSingleUseInput]) -> Vec<PublishStageSingleUseInputForm> {
    items
        .iter()
        .map(PublishStageSingleUseInput::input_form)
        .collect()
}

fn kinds_of(forms: &[PublishStageSingleUseInputForm]) -> Vec<PublishStageSingleUseInputKind> {
    forms
        .iter()
        .copied()
        .map(PublishStageSingleUseInputForm::kind)
        .collect()
}

/// Covers: CR-05, PC-01, BRANCH-SINGLE-USE-EXTRACT-DERIVE-KEYS
/// Contract: DerivePublisherKeys extracts deployment_allocation first and optional supplementary_single_use_entropy second when Some, preserving exact order across borrowed forms and moved wrappers.
/// Arrange: build one DerivePublisherKeys input without supplementary entropy and one with Some(SingleUseWrapper).
/// Act: borrow unconsumed_single_use_input_forms() then consume via into_unconsumed_single_use_inputs() on both inputs.
/// Assert: absent entropy yields [DeploymentAllocation] and present entropy yields [DeploymentAllocation, RawSingleUse], with moved wrapper forms matching borrowed forms identically.
#[test]
fn derive_publisher_keys_extracts_single_use_inputs_in_fixed_slot_order() {
    // Arrange
    let without_entropy = PublishStageInput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
            supplementary_single_use_entropy: Some(None),
            ..Default::default()
        }),
    ));
    let with_entropy = PublishStageInput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
            supplementary_single_use_entropy: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        }),
    ));

    // Act
    let without_forms = without_entropy.unconsumed_single_use_input_forms();
    let without_moved = without_entropy.into_unconsumed_single_use_inputs();
    let with_forms = with_entropy.unconsumed_single_use_input_forms();
    let with_moved = with_entropy.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(
        kinds_of(&without_forms),
        vec![PublishStageSingleUseInputKind::DeploymentAllocation]
    );
    assert_eq!(forms_of(&without_moved), without_forms);
    assert_eq!(
        kinds_of(&with_forms),
        vec![
            PublishStageSingleUseInputKind::DeploymentAllocation,
            PublishStageSingleUseInputKind::RawSingleUse,
        ]
    );
    assert_eq!(forms_of(&with_moved), with_forms);
} // derive_publisher_keys_extracts_single_use_inputs_in_fixed_slot_order

/// Covers: PC-01, PC-03, CR-05, LC-03, LI-01, FF-09, BRANCH-SINGLE-USE-EXTRACT-PUBLISH-DEPLOYMENT
/// Contract: PublishDeployment extracts deployment_allocation, optional authority_claim_voucher, issuance_secret, encapsulated_keys in vector order, piece_group_keys in vector order, and signed_intent, and round-trips cleanly through PublishStageError pre-effect recovery.
/// Arrange: build one PublishDeployment input without a claim voucher and one with Some(ClaimVoucherProduct), two distinct encapsulated keys, and two distinct piece-group keys.
/// Act: borrow forms, extract moved single-use inputs, embed them in PublishStageError::pre_effect_refusal, and recover them by move.
/// Assert: exact slot ordering matches both with and without voucher, borrowed forms equal moved wrapper forms, and recovered wrappers retain exact count and forms.
#[test]
fn publish_deployment_extracts_all_single_use_inputs_in_deterministic_order_and_recovers() {
    // Arrange
    let without_voucher = PublishStageInput::PublishDeployment(Box::new(
        build_publish_deployment_input(PublishDeploymentInputOverrides {
            authority_claim_voucher: Some(None),
            ..Default::default()
        }),
    ));
    let with_voucher = PublishStageInput::PublishDeployment(Box::new(
        build_publish_deployment_input(PublishDeploymentInputOverrides {
            authority_claim_voucher: Some(Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    view: None,
                },
            ))),
            encapsulated_keys: Some(vec![
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                        view: None,
                    },
                ),
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                        view: None,
                    },
                ),
            ]),
            piece_group_keys: Some(vec![
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                        view: None,
                    },
                ),
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        view: None,
                    },
                ),
            ]),
            ..Default::default()
        }),
    ));

    // Act
    let without_forms = without_voucher.unconsumed_single_use_input_forms();
    let without_moved = without_voucher.into_unconsumed_single_use_inputs();
    let with_forms = with_voucher.unconsumed_single_use_input_forms();
    let with_moved = with_voucher.into_unconsumed_single_use_inputs();
    let refusal = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PublishStagePreEffectDisposition::PreEffectFailure,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::MetadataAndSidecarRegistration,
        recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
        unconsumed_single_use_inputs: with_moved,
    });
    let recovered = refusal.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(
        kinds_of(&without_forms),
        vec![
            PublishStageSingleUseInputKind::DeploymentAllocation,
            PublishStageSingleUseInputKind::IssuanceSecret,
            PublishStageSingleUseInputKind::EncapsulatedKey,
            PublishStageSingleUseInputKind::PieceGroupKey,
            PublishStageSingleUseInputKind::SignedIntent,
        ]
    );
    assert_eq!(forms_of(&without_moved), without_forms);
    assert_eq!(
        kinds_of(&with_forms),
        vec![
            PublishStageSingleUseInputKind::DeploymentAllocation,
            PublishStageSingleUseInputKind::ClaimVoucher,
            PublishStageSingleUseInputKind::IssuanceSecret,
            PublishStageSingleUseInputKind::EncapsulatedKey,
            PublishStageSingleUseInputKind::EncapsulatedKey,
            PublishStageSingleUseInputKind::PieceGroupKey,
            PublishStageSingleUseInputKind::PieceGroupKey,
            PublishStageSingleUseInputKind::SignedIntent,
        ]
    );
    assert_eq!(
        with_forms[3],
        PublishStageSingleUseInputForm::EncapsulatedKey(
            EncapsulatedKeyFormDescriptor::C12MpCat5Asset
        )
    );
    assert_eq!(
        with_forms[4],
        PublishStageSingleUseInputForm::EncapsulatedKey(
            EncapsulatedKeyFormDescriptor::C12MpCat3Asset
        )
    );
    assert_eq!(
        with_forms[5],
        PublishStageSingleUseInputForm::PieceGroupKey(
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
        )
    );
    assert_eq!(
        with_forms[6],
        PublishStageSingleUseInputForm::PieceGroupKey(
            PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
        )
    );
    assert_eq!(forms_of(&recovered), with_forms);
} // publish_deployment_extracts_all_single_use_inputs_in_deterministic_order_and_recovers

/// Covers: FF-09, PC-02, CR-05, BRANCH-SINGLE-USE-EXTRACT-BOOTSTRAP-CLOSURE
/// Contract: BootstrapDependencyClosure traverses dependency_targets in topological order, skipping Present targets and emitting (escrow_allocation, signed_intent) for each AbsentEscrow target.
/// Arrange: build a BootstrapDependencyClosure input containing [Present, AbsentEscrow, Present, AbsentEscrow] and a second input containing only Present targets.
/// Act: borrow forms and consume via into_unconsumed_single_use_inputs() on both inputs.
/// Assert: mixed targets yield [DeploymentAllocation, SignedIntent, DeploymentAllocation, SignedIntent], Present-only yields empty vectors, and moved wrapper forms match borrowed forms.
#[test]
fn bootstrap_dependency_closure_skips_present_and_emits_escrow_pairs_in_topological_order() {
    // Arrange
    let mixed = PublishStageInput::BootstrapDependencyClosure(Box::new(
        build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
            dependency_targets: Some(vec![
                DependencyClosureBootstrapTarget::Present(build_present_dependency_target(
                    PresentDependencyTargetOverrides::default(),
                )),
                DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                    build_absent_escrow_dependency_target(
                        AbsentEscrowDependencyTargetOverrides::default(),
                    ),
                )),
                DependencyClosureBootstrapTarget::Present(build_present_dependency_target(
                    PresentDependencyTargetOverrides::default(),
                )),
                DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                    build_absent_escrow_dependency_target(
                        AbsentEscrowDependencyTargetOverrides::default(),
                    ),
                )),
            ]),
            ..Default::default()
        }),
    ));
    let present_only = PublishStageInput::BootstrapDependencyClosure(Box::new(
        build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
            dependency_targets: Some(vec![DependencyClosureBootstrapTarget::Present(
                build_present_dependency_target(PresentDependencyTargetOverrides::default()),
            )]),
            ..Default::default()
        }),
    ));

    // Act
    let mixed_forms = mixed.unconsumed_single_use_input_forms();
    let mixed_moved = mixed.into_unconsumed_single_use_inputs();
    let empty_forms = present_only.unconsumed_single_use_input_forms();
    let empty_moved = present_only.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(
        kinds_of(&mixed_forms),
        vec![
            PublishStageSingleUseInputKind::DeploymentAllocation,
            PublishStageSingleUseInputKind::SignedIntent,
            PublishStageSingleUseInputKind::DeploymentAllocation,
            PublishStageSingleUseInputKind::SignedIntent,
        ]
    );
    assert_eq!(forms_of(&mixed_moved), mixed_forms);
    assert!(empty_forms.is_empty());
    assert!(empty_moved.is_empty());
} // bootstrap_dependency_closure_skips_present_and_emits_escrow_pairs_in_topological_order

/// Covers: R10, LC-03, LI-01, PC-01, BRANCH-SINGLE-USE-EXTRACT-SET-PRICING-AND-MINT
/// Contract: SetDynamicPricingAndMint extracts issuance_secret, wrap_coins, and signed_intent in fixed slot order.
/// Arrange: build a SetDynamicPricingAndMint input.
/// Act: borrow unconsumed_single_use_input_forms() and consume via into_unconsumed_single_use_inputs().
/// Assert: exact slot order is [IssuanceSecret, WrapCoins, SignedIntent] and moved wrapper forms match borrowed forms.
#[test]
fn set_dynamic_pricing_and_mint_extracts_three_single_use_inputs_in_fixed_order() {
    // Arrange
    let input = PublishStageInput::SetDynamicPricingAndMint(Box::new(
        build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides::default()),
    ));

    // Act
    let forms = input.unconsumed_single_use_input_forms();
    let moved = input.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(
        kinds_of(&forms),
        vec![
            PublishStageSingleUseInputKind::IssuanceSecret,
            PublishStageSingleUseInputKind::WrapCoins,
            PublishStageSingleUseInputKind::SignedIntent,
        ]
    );
    assert_eq!(forms_of(&moved), forms);
} // set_dynamic_pricing_and_mint_extracts_three_single_use_inputs_in_fixed_order

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, R10, BRANCH-ENVELOPE-FRESH-DELEGATION
/// Contract: PublishInvocationEnvelope::Fresh and PublishStagePayload wrapping Fresh delegate operation, unconsumed_single_use_input_forms, and into_unconsumed_single_use_inputs directly to the inner PublishStageInput.
/// Arrange: construct one Fresh envelope directly and one PublishStagePayload wrapping a Fresh SetDynamicPricingAndMint input.
/// Act: query operation(), unconsumed_single_use_input_forms(), and into_unconsumed_single_use_inputs() on both.
/// Assert: both return Some(SetDynamicPricingAndMint) and [IssuanceSecret, WrapCoins, SignedIntent] across borrowed forms and moved wrappers.
#[test]
fn fresh_envelope_and_payload_delegate_operation_and_single_use_extraction() {
    // Arrange
    let envelope = PublishInvocationEnvelope::Fresh(PublishStageInput::SetDynamicPricingAndMint(
        Box::new(build_set_dynamic_pricing_and_mint_input(
            SetDynamicPricingAndMintInputOverrides::default(),
        )),
    ));
    let payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::SetDynamicPricingAndMint(Box::new(
                build_set_dynamic_pricing_and_mint_input(
                    SetDynamicPricingAndMintInputOverrides::default(),
                ),
            )),
        )),
        ..Default::default()
    });

    // Act
    let env_op = envelope.operation();
    let env_forms = envelope.unconsumed_single_use_input_forms();
    let env_moved = envelope.into_unconsumed_single_use_inputs();
    let payload_op = payload.operation();
    let payload_forms = payload.unconsumed_single_use_input_forms();
    let payload_moved = payload.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(
        env_op,
        Some(PublishStageOperationKind::SetDynamicPricingAndMint)
    );
    assert_eq!(
        payload_op,
        Some(PublishStageOperationKind::SetDynamicPricingAndMint)
    );
    assert_eq!(env_forms, payload_forms);
    assert_eq!(
        kinds_of(&payload_forms),
        vec![
            PublishStageSingleUseInputKind::IssuanceSecret,
            PublishStageSingleUseInputKind::WrapCoins,
            PublishStageSingleUseInputKind::SignedIntent,
        ]
    );
    assert_eq!(forms_of(&env_moved), env_forms);
    assert_eq!(forms_of(&payload_moved), payload_forms);
} // fresh_envelope_and_payload_delegate_operation_and_single_use_extraction

/// Covers: PC-01, FF-09, BRANCH-ENVELOPE-RESUME-BY-KEY-EMPTY
/// Contract: PublishInvocationEnvelope::ResumeByKey and PublishStagePayload wrapping ResumeByKey report operation() == None and empty single-use form and carrier vectors.
/// Arrange: construct PublishInvocationEnvelope::ResumeByKey directly and inside a PublishStagePayload.
/// Act: query operation(), unconsumed_single_use_input_forms(), and into_unconsumed_single_use_inputs() on both.
/// Assert: both return None for operation and empty vectors for borrowed forms and moved carriers.
#[test]
fn resume_by_key_envelope_and_payload_report_absent_operation_and_empty_single_use_inputs() {
    // Arrange
    let envelope = PublishInvocationEnvelope::ResumeByKey;
    let payload: PublishStagePayload = build_publish_stage_payload(PublishStagePayloadOverrides {
        fencing_token: Some(None),
        envelope: Some(PublishInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let env_op = envelope.operation();
    let env_forms = envelope.unconsumed_single_use_input_forms();
    let env_moved = envelope.into_unconsumed_single_use_inputs();
    let payload_op = payload.operation();
    let payload_forms = payload.unconsumed_single_use_input_forms();
    let payload_moved = payload.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(env_op, None);
    assert!(env_forms.is_empty());
    assert!(env_moved.is_empty());
    assert_eq!(payload_op, None);
    assert!(payload_forms.is_empty());
    assert!(payload_moved.is_empty());
} // resume_by_key_envelope_and_payload_report_absent_operation_and_empty_single_use_inputs
