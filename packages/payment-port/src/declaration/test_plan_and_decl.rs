//! Unit tests for `PaymentPlanParams::validate` and `PaymentMemberDeclaration::validate` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PaymentAssetId,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    PaymentAssetIdReceiptParams, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    arb_malformed_payment_asset_id, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::{
    MAX_CALL_DEADLINE_MILLIS, MAX_LOCK_EXPIRY_WINDOW_SECONDS, MIN_CALL_DEADLINE_MILLIS,
    MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentDeclarationDomain, PaymentDeclarationError,
    PaymentFinalityMode, PaymentFundingMode, PaymentIdentifier, PaymentLockLifecycleState,
    PaymentMemberDeclarationOverrides, PaymentOutputFormDescriptor, PaymentPlanParamsOverrides,
    build_payment_member_declaration, build_payment_plan_params,
};

fn deterministic_malformed_caip19_native_asset() -> (PaymentAssetId, DeploymentIdentityError) {
    let mut runner = TestRunner::deterministic();
    let strategy = arb_malformed_payment_asset_id(PaymentAssetIdFormDescriptor::Caip19Native);
    let malformed = strategy
        .new_tree(&mut runner)
        .expect("malformed payment asset strategy generates a deterministic sample")
        .current();
    let expected_err = malformed
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: PaymentAssetIdFormDescriptor::Caip19Native,
        })
        .expect_err("malformed sample fails decode_receipt");
    (malformed, expected_err)
}

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-PLAN-PARAMS-VALID, BRANCH-PLAN-PARAMS-SPONSORED-REFUSED, BRANCH-PLAN-PARAMS-ASSET-FORM-MISMATCH, BRANCH-PLAN-PARAMS-ASSET-DECODE-FAILED, BRANCH-PLAN-PARAMS-TIER-BELOW-SOFT, BRANCH-PLAN-PARAMS-EXPIRY-WINDOW-OUT-OF-BOUNDS, BRANCH-PLAN-PARAMS-DEADLINE-OUT-OF-BOUNDS
/// Contract: PaymentPlanParams::validate admits valid BuyerSelfFunded plans and refuses sponsored funding, mismatched payment-asset form, malformed payment-asset receipt, Included tier, out-of-bounds expiry window, and out-of-bounds call deadline.
/// Arrange: valid Native and ContractAsset plan params plus one failing fixture for each refusal branch.
/// Act: invoke validate() on every plan params fixture.
/// Assert: valid plans return Ok(()) and each invalid plan returns its exact expected PaymentDeclarationError.
#[test]
fn payment_plan_params_validate_admits_valid_and_refuses_each_violation() {
    // Arrange
    let valid_native = build_payment_plan_params(PaymentPlanParamsOverrides::default());
    let valid_contract = build_payment_plan_params(PaymentPlanParamsOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        ..PaymentPlanParamsOverrides::default()
    });
    let sponsored = build_payment_plan_params(PaymentPlanParamsOverrides {
        funding_mode: Some(PaymentFundingMode::SponsoredSubsidy),
        ..PaymentPlanParamsOverrides::default()
    });
    let wrong_asset_form = build_payment_plan_params(PaymentPlanParamsOverrides {
        payment_asset_id: Some(build_payment_asset_id(
            PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
                view: None,
            },
        )),
        ..PaymentPlanParamsOverrides::default()
    });
    let (malformed_asset, expected_decode_err) = deterministic_malformed_caip19_native_asset();
    let decode_failed = build_payment_plan_params(PaymentPlanParamsOverrides {
        payment_asset_id: Some(malformed_asset),
        ..PaymentPlanParamsOverrides::default()
    });
    let included_tier = build_payment_plan_params(PaymentPlanParamsOverrides {
        minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
        ..PaymentPlanParamsOverrides::default()
    });
    let expiry_low = build_payment_plan_params(PaymentPlanParamsOverrides {
        max_lock_expiry_window_seconds: Some(
            MIN_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_sub(1)
                .expect("min > 1"),
        ),
        ..PaymentPlanParamsOverrides::default()
    });
    let expiry_high = build_payment_plan_params(PaymentPlanParamsOverrides {
        max_lock_expiry_window_seconds: Some(
            MAX_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_add(1)
                .expect("max + 1 fits"),
        ),
        ..PaymentPlanParamsOverrides::default()
    });
    let deadline_low = build_payment_plan_params(PaymentPlanParamsOverrides {
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS.checked_sub(1).expect("min > 1")),
        ..PaymentPlanParamsOverrides::default()
    });
    let deadline_high = build_payment_plan_params(PaymentPlanParamsOverrides {
        call_deadline_millis: Some(
            MAX_CALL_DEADLINE_MILLIS
                .checked_add(1)
                .expect("max + 1 fits"),
        ),
        ..PaymentPlanParamsOverrides::default()
    });

    // Act
    let valid_native_res = valid_native.validate();
    let valid_contract_res = valid_contract.validate();
    let sponsored_res = sponsored.validate();
    let wrong_asset_res = wrong_asset_form.validate();
    let decode_failed_res = decode_failed.validate();
    let included_tier_res = included_tier.validate();
    let expiry_low_res = expiry_low.validate();
    let expiry_high_res = expiry_high.validate();
    let deadline_low_res = deadline_low.validate();
    let deadline_high_res = deadline_high.validate();

    // Assert
    assert_eq!(valid_native_res, Ok(()));
    assert_eq!(valid_contract_res, Ok(()));
    assert_eq!(
        sponsored_res,
        Err(PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
            funding_mode: PaymentFundingMode::SponsoredSubsidy,
        })
    );
    assert_eq!(
        wrong_asset_res,
        Err(PaymentDeclarationError::PaymentAssetFormMismatch {
            payment_identifier: PaymentIdentifier::Native,
            expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
            actual_form: PaymentAssetIdFormDescriptor::Digest,
        })
    );
    assert_eq!(
        decode_failed_res,
        Err(PaymentDeclarationError::DeploymentIdentity(
            expected_decode_err
        ))
    );
    assert_eq!(
        included_tier_res,
        Err(PaymentDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            },
        ))
    );
    assert_eq!(
        expiry_low_res,
        Err(PaymentDeclarationError::ExpiryWindowBelowMinimum {
            duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_sub(1)
                .expect("min > 1"),
            min_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        expiry_high_res,
        Err(PaymentDeclarationError::ExpiryWindowExceedsMaximum {
            duration_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_add(1)
                .expect("max + 1 fits"),
            max_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        deadline_low_res,
        Err(PaymentDeclarationError::CallDeadlineOutOfBounds {
            deadline_millis: MIN_CALL_DEADLINE_MILLIS.checked_sub(1).expect("min > 1"),
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        deadline_high_res,
        Err(PaymentDeclarationError::CallDeadlineOutOfBounds {
            deadline_millis: MAX_CALL_DEADLINE_MILLIS
                .checked_add(1)
                .expect("max + 1 fits"),
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
} // payment_plan_params_validate_admits_valid_and_refuses_each_violation

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-MEMBER-DECL-VALID, BRANCH-MEMBER-DECL-IRREVERSIBLE-POSTURE-INVALID, BRANCH-MEMBER-DECL-EMPTY-SETS, BRANCH-MEMBER-DECL-BOUNDS-OUT-OF-RANGE
/// Contract: PaymentMemberDeclaration::validate admits valid Native and ContractAsset declarations and refuses invalid irreversible posture flags, any empty declaration set, and out-of-range expiry or call-deadline caps.
/// Arrange: valid Native/ContractAsset declarations plus fixtures toggling posture flags, emptying each of the five sets, and pushing expiry/deadline out of bounds.
/// Act: invoke validate() across all fixtures.
/// Assert: valid declarations return Ok(()) and every invalid fixture returns its exact PaymentDeclarationError.
#[test]
fn member_declaration_validate_checks_posture_empty_sets_and_bounds() {
    // Arrange
    let valid_native =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let valid_contract = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let non_irreversible = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        performs_irreversible_effect: Some(false),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let no_post_admission_refusal =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides {
            can_raise_post_admission_refusal: Some(false),
            ..PaymentMemberDeclarationOverrides::default()
        });
    let post_effect_refusal = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        refusal_can_follow_own_effect: Some(true),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let empty_ns = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        supported_chain_namespaces: Some(BTreeSet::new()),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let empty_inputs = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        accepted_input_forms: Some(BTreeSet::new()),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let empty_outputs = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        emitted_output_forms: Some(BTreeSet::new()),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let empty_assets = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        admitted_payment_assets: Some(BTreeMap::new()),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let empty_versions = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        emitted_output_forms: Some(BTreeSet::from([PaymentOutputFormDescriptor::LockedFunds {
            payment_identifier: PaymentIdentifier::Native,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
            resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
            finality_mode: PaymentFinalityMode::Compensable,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
        }])),
        supported_outcome_record_versions: Some(BTreeSet::new()),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let low_expiry = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        max_lock_expiry_window_seconds: Some(10),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let high_expiry = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        max_lock_expiry_window_seconds: Some(
            MAX_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_add(1)
                .expect("max + 1 fits"),
        ),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let low_deadline = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        max_call_deadline_millis: Some(50),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let high_deadline = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        max_call_deadline_millis: Some(
            MAX_CALL_DEADLINE_MILLIS
                .checked_add(1)
                .expect("max + 1 fits"),
        ),
        ..PaymentMemberDeclarationOverrides::default()
    });

    // Act
    let valid_native_res = valid_native.validate();
    let valid_contract_res = valid_contract.validate();
    let non_irreversible_res = non_irreversible.validate();
    let no_post_admission_res = no_post_admission_refusal.validate();
    let post_effect_res = post_effect_refusal.validate();
    let empty_ns_res = empty_ns.validate();
    let empty_inputs_res = empty_inputs.validate();
    let empty_outputs_res = empty_outputs.validate();
    let empty_assets_res = empty_assets.validate();
    let empty_versions_res = empty_versions.validate();
    let low_expiry_res = low_expiry.validate();
    let high_expiry_res = high_expiry.validate();
    let low_deadline_res = low_deadline.validate();
    let high_deadline_res = high_deadline.validate();

    // Assert
    assert_eq!(valid_native_res, Ok(()));
    assert_eq!(valid_contract_res, Ok(()));
    assert_eq!(
        non_irreversible_res,
        Err(PaymentDeclarationError::NonIrreversiblePaymentMemberRefused)
    );
    assert_eq!(
        no_post_admission_res,
        Err(PaymentDeclarationError::MissingPostAdmissionRefusalDeclaration)
    );
    assert_eq!(
        post_effect_res,
        Err(PaymentDeclarationError::PostEffectRefusalDisallowed)
    );
    assert_eq!(
        empty_ns_res,
        Err(PaymentDeclarationError::EmptyDeclarationSet {
            domain: PaymentDeclarationDomain::ChainNamespace,
        })
    );
    assert_eq!(
        empty_inputs_res,
        Err(PaymentDeclarationError::EmptyDeclarationSet {
            domain: PaymentDeclarationDomain::InputForm,
        })
    );
    assert_eq!(
        empty_outputs_res,
        Err(PaymentDeclarationError::EmptyDeclarationSet {
            domain: PaymentDeclarationDomain::OutputForm,
        })
    );
    assert_eq!(
        empty_assets_res,
        Err(PaymentDeclarationError::EmptyDeclarationSet {
            domain: PaymentDeclarationDomain::PaymentIdentifier,
        })
    );
    assert_eq!(
        empty_versions_res,
        Err(PaymentDeclarationError::EmptyDeclarationSet {
            domain: PaymentDeclarationDomain::OutcomeRecordVersion,
        })
    );
    assert_eq!(
        low_expiry_res,
        Err(PaymentDeclarationError::ExpiryWindowBelowMinimum {
            duration_seconds: 10,
            min_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        high_expiry_res,
        Err(PaymentDeclarationError::ExpiryWindowExceedsMaximum {
            duration_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS
                .checked_add(1)
                .expect("max + 1 fits"),
            max_seconds: MAX_LOCK_EXPIRY_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        low_deadline_res,
        Err(PaymentDeclarationError::CallDeadlineOutOfBounds {
            deadline_millis: 50,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        high_deadline_res,
        Err(PaymentDeclarationError::CallDeadlineOutOfBounds {
            deadline_millis: MAX_CALL_DEADLINE_MILLIS
                .checked_add(1)
                .expect("max + 1 fits"),
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
} // member_declaration_validate_checks_posture_empty_sets_and_bounds
