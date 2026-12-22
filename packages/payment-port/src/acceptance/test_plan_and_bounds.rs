//! Unit tests for declaration, plan-parameter, asset-admission, cap, and checked-amount bound refusals in [`super::admit_payment_composition`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, DeploymentIdentityError,
    EntitlementIdFormDescriptor, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdView, PaymentAssetKindIdentifier,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_caip19_payment_asset_view,
    build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_chain_pq_caip2_chain_id,
};

use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, PaymentDeclarationError, PaymentFundingMode,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentMemberDeclarationOverrides,
    PaymentPlanParamsOverrides, build_checked_payment_amount, build_payment_member_declaration,
    build_payment_plan_params,
};

use super::{
    PaymentAcceptanceDepsOverrides, PaymentAcceptanceParamsOverrides,
    PaymentAcceptancePayloadOverrides, PaymentCompositionRefusal, admit_payment_composition,
    build_payment_acceptance_deps, build_payment_acceptance_params,
    build_payment_acceptance_payload,
};

/// Covers: IC-05, LC-05, LC-10, BS28, BRANCH-ACCEPT-INVALID-MEMBER-DECLARATION
/// Contract: admit_payment_composition refuses a malformed PaymentMemberDeclaration prior to evaluating plan parameters or input forms and preserves PaymentDeclarationError as Error::source.
/// Arrange: a member declaration with performs_irreversible_effect == false paired with refusable plan params (SponsoredSubsidy) and a refusable input form (mismatched member).
/// Act: invoke admit_payment_composition and inspect Error::source downcasting on the returned refusal.
/// Assert: returns Err(Declaration(NonIrreversiblePaymentMemberRefused)) and Error::source downcasts to that exact PaymentDeclarationError.
#[test]
fn admit_refuses_invalid_member_declaration_with_downcastable_source() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let invalid_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        performs_irreversible_effect: Some(false),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        declaration: Some(invalid_decl),
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            funding_mode: Some(PaymentFundingMode::SponsoredSubsidy),
            ..PaymentPlanParamsOverrides::default()
        })),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        input_form: Some(PaymentInputFormDescriptor::LockCreation {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        }),
        ..PaymentAcceptancePayloadOverrides::default()
    });
    let expected_inner = PaymentDeclarationError::NonIrreversiblePaymentMemberRefused;

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);
    let err = outcome.expect_err("invalid member declaration must be refused");
    let source_inner = err
        .source()
        .and_then(|src| src.downcast_ref::<PaymentDeclarationError>());

    // Assert
    assert_eq!(
        err,
        PaymentCompositionRefusal::Declaration(expected_inner.clone())
    );
    assert_eq!(source_inner, Some(&expected_inner));
} // admit_refuses_invalid_member_declaration_with_downcastable_source

/// Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-ACCEPT-INVALID-PLAN-PARAMS
/// Contract: admit_payment_composition refuses invalid PaymentPlanParams (such as SponsoredSubsidy under RO-02 or Included settlement tier under LC-05) and propagates PaymentDeclarationError unchanged.
/// Arrange: one stage plan using SponsoredSubsidy and one using SettlementTierIdentifier::Included against valid member declarations.
/// Act: invoke admit_payment_composition on both invalid plan fixtures and downcast Error::source.
/// Assert: each call returns Err(Declaration(expected_error)) whose Error::source downcasts to the exact expected PaymentDeclarationError.
#[test]
fn admit_refuses_invalid_plan_params_and_propagates_declaration_error() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let sponsored_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        funding_mode: Some(PaymentFundingMode::SponsoredSubsidy),
        ..PaymentPlanParamsOverrides::default()
    });
    let included_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
        ..PaymentPlanParamsOverrides::default()
    });
    let expected_sponsored = PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
        funding_mode: PaymentFundingMode::SponsoredSubsidy,
    };
    let expected_included = PaymentDeclarationError::DeploymentIdentity(
        DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
            attempted_tier: SettlementTierIdentifier::Included,
        },
    );
    let cases = [
        ("sponsored funding", sponsored_plan, expected_sponsored),
        ("included tier", included_plan, expected_included),
    ];
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|(_, plan, _)| {
            let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
                plan_params: Some(plan.clone()),
                ..PaymentAcceptanceParamsOverrides::default()
            });
            admit_payment_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    for ((case, _, expected_inner), outcome) in cases.iter().zip(outcomes.iter()) {
        let err = outcome.as_ref().expect_err(case);
        assert_eq!(
            err,
            &PaymentCompositionRefusal::Declaration(expected_inner.clone()),
            "{case}"
        );
        let downcast = err
            .source()
            .and_then(|src| src.downcast_ref::<PaymentDeclarationError>());
        assert_eq!(downcast, Some(expected_inner), "{case}");
    }
} // admit_refuses_invalid_plan_params_and_propagates_declaration_error

/// Covers: IC-05, BS28, BRANCH-ACCEPT-PLAN-MEMBER-MISMATCH
/// Contract: admit_payment_composition refuses a stage plan targeting a different PaymentIdentifier than the member declaration.
/// Arrange: Native member declaration paired with a ContractAsset stage plan.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(PlanMemberMismatch { declaration_member: Native, plan_member: ContractAsset }).
#[test]
fn admit_refuses_plan_member_mismatch() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let contract_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        ..PaymentPlanParamsOverrides::default()
    });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        plan_params: Some(contract_plan),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::PlanMemberMismatch {
            declaration_member: PaymentIdentifier::Native,
            plan_member: PaymentIdentifier::ContractAsset,
        })
    );
} // admit_refuses_plan_member_mismatch

/// Covers: IC-05, BS28, BRANCH-ACCEPT-UNSUPPORTED-CHAIN-NAMESPACE
/// Contract: admit_payment_composition refuses a stage plan whose Caip2ChainId namespace is absent from declaration.supported_chain_namespaces.
/// Arrange: Eip155-only member declaration paired with a ChainPq stage plan.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(UnsupportedChainNamespace { member_id: Native, chain_namespace: ChainPq }).
#[test]
fn admit_refuses_unsupported_chain_namespace() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let eip155_only_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        supported_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let pq_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        chain_id: Some(
            build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
                .into_caip2_chain_id(),
        ),
        ..PaymentPlanParamsOverrides::default()
    });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        declaration: Some(eip155_only_decl),
        plan_params: Some(pq_plan),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::UnsupportedChainNamespace {
            member_id: PaymentIdentifier::Native,
            chain_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
} // admit_refuses_unsupported_chain_namespace

/// Covers: IC-05, LC-10, BS28, BRANCH-ACCEPT-UNADMITTED-PAYMENT-ASSET
/// Contract: admit_payment_composition refuses a plan payment_asset_id whose decoded asset_id key is absent from declaration.admitted_payment_assets or whose admitted entry disagrees with the plan's payment_asset_id.
/// Arrange: one valid Caip19Native asset with an absent asset_id key ([0x99; 64]) and one valid Caip19Native asset sharing the admitted key ([0x71; 64]) with a disagreeing CAIP-19 asset type string.
/// Act: invoke admit_payment_composition on both unadmitted-asset plans.
/// Assert: both return Err(UnadmittedPaymentAsset) naming Native and the exact rejected PaymentAssetId.
#[test]
fn admit_refuses_absent_or_disagreeing_payment_asset() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let absent_key_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: Some(PaymentAssetIdView::Caip19Native(
            build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                asset_kind: Some(PaymentAssetKindIdentifier::Native),
                asset_id: Some([0x99; BYTES64_IDENTIFIER_BYTES]),
                caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
            }),
        )),
    });
    let default_decl =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let existing_key = *default_decl
        .admitted_payment_assets
        .keys()
        .next()
        .expect("default member declaration admits one payment asset");
    let disagreeing_entry_asset =
        build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
            view: Some(PaymentAssetIdView::Caip19Native(
                build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                    asset_kind: Some(PaymentAssetKindIdentifier::Native),
                    asset_id: Some(existing_key),
                    caip19_asset_type: Some("eip155:1/slip44:60".to_owned()),
                }),
            )),
        });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());
    let cases = [
        ("absent asset key", absent_key_asset),
        ("disagreeing admitted entry", disagreeing_entry_asset),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|(_, asset)| {
            let plan = build_payment_plan_params(PaymentPlanParamsOverrides {
                payment_asset_id: Some(asset.clone()),
                ..PaymentPlanParamsOverrides::default()
            });
            let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
                declaration: Some(default_decl.clone()),
                plan_params: Some(plan),
                ..PaymentAcceptanceParamsOverrides::default()
            });
            admit_payment_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    for ((case, asset), outcome) in cases.iter().zip(outcomes.iter()) {
        assert_eq!(
            outcome,
            &Err(PaymentCompositionRefusal::UnadmittedPaymentAsset {
                member_id: PaymentIdentifier::Native,
                payment_asset_id: asset.clone(),
            }),
            "{case}"
        );
    }
} // admit_refuses_absent_or_disagreeing_payment_asset

/// Covers: IC-05, LC-10, BRANCH-ACCEPT-EXPIRY-WINDOW-EXCEEDS-DECLARATION
/// Contract: admit_payment_composition refuses a stage plan whose max_lock_expiry_window_seconds exceeds declaration.max_lock_expiry_window_seconds.
/// Arrange: member declaration capped at 1_800 seconds paired with a stage plan requesting 3_600 seconds.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(ExpiryWindowExceedsDeclarationCap { plan_max_seconds: 3_600, declaration_max_seconds: 1_800 }).
#[test]
fn admit_refuses_expiry_window_exceeding_declaration_cap() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        max_lock_expiry_window_seconds: Some(1_800),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        max_lock_expiry_window_seconds: Some(3_600),
        ..PaymentPlanParamsOverrides::default()
    });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        declaration: Some(decl),
        plan_params: Some(plan),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            PaymentCompositionRefusal::ExpiryWindowExceedsDeclarationCap {
                plan_max_seconds: 3_600,
                declaration_max_seconds: 1_800,
            }
        )
    );
} // admit_refuses_expiry_window_exceeding_declaration_cap

/// Covers: IC-05, BRANCH-ACCEPT-DEADLINE-EXCEEDS-DECLARATION
/// Contract: admit_payment_composition refuses a stage plan whose call_deadline_millis exceeds declaration.max_call_deadline_millis.
/// Arrange: member declaration capped at 2_500 ms paired with a stage plan requesting 5_000 ms.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(CallDeadlineExceedsDeclarationCap { plan_deadline_millis: 5_000, declaration_max_millis: 2_500 }).
#[test]
fn admit_refuses_call_deadline_exceeding_declaration_cap() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        max_call_deadline_millis: Some(2_500),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        call_deadline_millis: Some(5_000),
        ..PaymentPlanParamsOverrides::default()
    });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        declaration: Some(decl),
        plan_params: Some(plan),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            PaymentCompositionRefusal::CallDeadlineExceedsDeclarationCap {
                plan_deadline_millis: 5_000,
                declaration_max_millis: 2_500,
            }
        )
    );
} // admit_refuses_call_deadline_exceeding_declaration_cap

/// Covers: IC-05, LC-10, RO-02, BRANCH-ACCEPT-INVERTED-AMOUNT-BOUNDS
/// Contract: admit_payment_composition refuses inverted checked amount bounds where min_payment_amount exceeds max_payment_amount.
/// Arrange: acceptance params with min_payment_amount = 5_000 and max_payment_amount = 4_999.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(InvertedAmountBounds { min_payment_amount: 5_000, max_payment_amount: 4_999 }).
#[test]
fn admit_refuses_inverted_amount_bounds() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(5_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(4_999),
    });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        min_payment_amount: Some(min_amount),
        max_payment_amount: Some(max_amount),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::InvertedAmountBounds {
            min_payment_amount: min_amount,
            max_payment_amount: max_amount,
        })
    );
} // admit_refuses_inverted_amount_bounds

/// Covers: IC-05, LC-10, RO-02, BRANCH-ACCEPT-DECLARED-AMOUNT-BELOW-MINIMUM
/// Contract: admit_payment_composition refuses payload.declared_amount strictly below params.min_payment_amount.
/// Arrange: acceptance params with bounds [1_000, 10_000] and payload carrying Some(999).
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(DeclaredAmountBelowMinimum { declared_amount: 999, min_payment_amount: 1_000 }).
#[test]
fn admit_refuses_declared_amount_below_minimum() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000),
    });
    let below_amount =
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(999),
        });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        min_payment_amount: Some(min_amount),
        max_payment_amount: Some(max_amount),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        declared_amount: Some(Some(below_amount)),
        ..PaymentAcceptancePayloadOverrides::default()
    });

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::DeclaredAmountBelowMinimum {
            declared_amount: below_amount,
            min_payment_amount: min_amount,
        })
    );
} // admit_refuses_declared_amount_below_minimum

/// Covers: IC-05, LC-10, RO-02, BRANCH-ACCEPT-DECLARED-AMOUNT-EXCEEDS-MAXIMUM
/// Contract: admit_payment_composition refuses payload.declared_amount strictly above params.max_payment_amount.
/// Arrange: acceptance params with bounds [1_000, 10_000] and payload carrying Some(10_001).
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(DeclaredAmountExceedsMaximum { declared_amount: 10_001, max_payment_amount: 10_000 }).
#[test]
fn admit_refuses_declared_amount_exceeding_maximum() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000),
    });
    let above_amount =
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(10_001),
        });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        min_payment_amount: Some(min_amount),
        max_payment_amount: Some(max_amount),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        declared_amount: Some(Some(above_amount)),
        ..PaymentAcceptancePayloadOverrides::default()
    });

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::DeclaredAmountExceedsMaximum {
            declared_amount: above_amount,
            max_payment_amount: max_amount,
        })
    );
} // admit_refuses_declared_amount_exceeding_maximum
