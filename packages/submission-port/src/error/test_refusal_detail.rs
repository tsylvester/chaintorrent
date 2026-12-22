//! Unit tests proving disposition predicates, recovery-action matrices, boundary identifier name admission, and [`SubmissionRefusalDetail`] methods for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionPaymentClassForm, SubmissionSlotIdentifier,
};

use super::interface::{
    SubmissionDisposition, SubmissionErrorCauseKind, SubmissionErrorConstructionReason,
    SubmissionErrorDomain, SubmissionRecoveryAction, SubmissionRefusalDetail,
};

/// Covers: XA-04, X33, BRANCH-DISPOSITION-RECOVERY-AND-RECONCILIATION, BRANCH-RECOVERY-ACTION-DISPOSITION-POLICY
/// Contract: `SubmissionDisposition` permits single-use recovery solely on pre-effect dispositions and requires reconciliation solely on `AmbiguousInFlightFailure`; `SubmissionRecoveryAction::admits_disposition` enforces the exact 8x4 policy matrix.
/// Arrange: all 4 `SubmissionDisposition` variants and all 8 `SubmissionRecoveryAction` variants.
/// Act: evaluate `permits_single_use_recovery`, `requires_reconciliation`, and the full 8x4 `admits_disposition` matrix.
/// Assert: every predicate matches the exact specified truth table.
#[test]
fn disposition_predicates_and_recovery_action_matrix_hold() {
    // Arrange
    let dispositions = SubmissionDisposition::ALL;
    let actions = SubmissionRecoveryAction::ALL;

    // Act
    let single_use: Vec<bool> = dispositions
        .iter()
        .map(|d| d.permits_single_use_recovery())
        .collect();
    let reconcile: Vec<bool> = dispositions
        .iter()
        .map(|d| d.requires_reconciliation())
        .collect();
    let matrix: Vec<[bool; 4]> = actions
        .iter()
        .map(|a| dispositions.map(|d| a.admits_disposition(d)))
        .collect();

    // Assert
    assert_eq!(single_use, vec![true, true, false, false]);
    assert_eq!(reconcile, vec![false, false, false, true]);
    assert_eq!(
        matrix,
        vec![
            [true, true, false, false],
            [true, true, false, false],
            [true, true, false, false],
            [false, false, false, true],
            [true, true, true, false],
            [false, true, false, true],
            [false, false, true, false],
            [true, true, true, true],
        ]
    );
} // disposition_predicates_and_recovery_action_matrix_hold

/// Covers: XA-04, BRANCH-IDENTIFIER-FROM-NAME-VALID, BRANCH-IDENTIFIER-FROM-NAME-UNKNOWN
/// Contract: `try_from_name` and `TryFrom<&str>` admit every canonical spelling across the 4 boundary identifier enums and fail closed with `UnknownIdentifierName` on non-canonical or unknown text.
/// Arrange: every declared canonical spelling plus empty, uppercase, whitespace-padded, and unrecognized text across all 4 boundary identifier domains.
/// Act: round-trip `try_from_name` and `TryFrom::try_from` on valid names and probe invalid inputs on all 4 domains.
/// Assert: every valid name round-trips to its exact variant and every invalid text returns the exact `UnknownIdentifierName` carrying its domain and unrecognized text.
#[test]
fn identifier_boundary_name_admission_accepts_canonical_and_refuses_non_canonical() {
    // Arrange
    let invalid_inputs = ["", "VALUE_REFUSAL", " value_refusal ", "bundler"];

    // Act
    let domain_valid: Vec<_> = SubmissionErrorDomain::ALL
        .iter()
        .map(|&v| {
            (
                v,
                SubmissionErrorDomain::try_from_name(v.name()),
                SubmissionErrorDomain::try_from(v.name()),
            )
        })
        .collect();
    let disp_valid: Vec<_> = SubmissionDisposition::ALL
        .iter()
        .map(|&v| {
            (
                v,
                SubmissionDisposition::try_from_name(v.name()),
                SubmissionDisposition::try_from(v.name()),
            )
        })
        .collect();
    let cause_valid: Vec<_> = SubmissionErrorCauseKind::ALL
        .iter()
        .map(|&v| {
            (
                v,
                SubmissionErrorCauseKind::try_from_name(v.name()),
                SubmissionErrorCauseKind::try_from(v.name()),
            )
        })
        .collect();
    let recovery_valid: Vec<_> = SubmissionRecoveryAction::ALL
        .iter()
        .map(|&v| {
            (
                v,
                SubmissionRecoveryAction::try_from_name(v.name()),
                SubmissionRecoveryAction::try_from(v.name()),
            )
        })
        .collect();
    let invalid_results: Vec<_> = invalid_inputs
        .iter()
        .map(|&bad| {
            (
                bad,
                SubmissionErrorDomain::try_from_name(bad),
                SubmissionDisposition::try_from(bad),
                SubmissionErrorCauseKind::try_from_name(bad),
                SubmissionRecoveryAction::try_from(bad),
            )
        })
        .collect();

    // Assert
    for (v, by_fn, by_trait) in domain_valid {
        assert_eq!(by_fn, Ok(v));
        assert_eq!(by_trait, Ok(v));
    }
    for (v, by_fn, by_trait) in disp_valid {
        assert_eq!(by_fn, Ok(v));
        assert_eq!(by_trait, Ok(v));
    }
    for (v, by_fn, by_trait) in cause_valid {
        assert_eq!(by_fn, Ok(v));
        assert_eq!(by_trait, Ok(v));
    }
    for (v, by_fn, by_trait) in recovery_valid {
        assert_eq!(by_fn, Ok(v));
        assert_eq!(by_trait, Ok(v));
    }
    for (bad, dom, disp, cause, rec) in invalid_results {
        assert_eq!(
            dom,
            Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: SubmissionErrorDomain::Domain,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            disp,
            Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: SubmissionErrorDomain::Disposition,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            cause,
            Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: SubmissionErrorDomain::CauseKind,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            rec,
            Err(SubmissionErrorConstructionReason::UnknownIdentifierName {
                domain: SubmissionErrorDomain::RecoveryAction,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
} // identifier_boundary_name_admission_accepts_canonical_and_refuses_non_canonical

/// Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-REFUSAL-DETAIL-NAME-AND-DISPLAY, BRANCH-REFUSAL-DETAIL-DISPOSITION-MATRIX, BRANCH-REFUSAL-DETAIL-RECOVERY-ACTION, BRANCH-REFUSAL-DETAIL-PAYMENT-ASSET-FORM
/// Contract: every `SubmissionRefusalDetail` variant exposes its distinct snake-case `name()`, secret-free `Display`, exact disposition admission matrix, compatible `recovery_action()`, and `required_payment_asset_form()`.
/// Arrange: all 12 `SubmissionRefusalDetail` variants plus all 4 `SubmissionPaymentClassForm` values for `NonzeroPaidSponsorshipRefused`.
/// Act: evaluate `name()`, `Display`, `admits_disposition`, `recovery_action`, and `required_payment_asset_form` across all variants.
/// Assert: all 12 names are distinct and exact, `Display` contains metadata identifiers and zero empty output, the 12x4 disposition matrix matches specification, every derived `recovery_action` is admitted by every disposition the detail admits, and `required_payment_asset_form` projects solely nonzero paid sponsorship refusals.
#[test]
fn refusal_detail_name_display_matrix_recovery_and_payment_asset_form_hold() {
    // Arrange
    let details = [
        SubmissionRefusalDetail::ReceiptFormRefusal {
            slot: SubmissionSlotIdentifier::SignedIntent,
        },
        SubmissionRefusalDetail::UnselectedIdentifier {
            identifier: SubmissionIdentifier::Paymaster,
        },
        SubmissionRefusalDetail::ReplayedFailure {
            outcome: Box::new(build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )),
        },
        SubmissionRefusalDetail::LiveLeaseConflict,
        SubmissionRefusalDetail::KeyPayloadMismatch,
        SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput,
        SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
            funding_mode: SubmissionFundingMode::Sponsored,
            payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
        },
        SubmissionRefusalDetail::UnsponsorableActionRefused {
            action_kind: IntentActionKind::Lock,
        },
        SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
            funding_mode: SubmissionFundingMode::Sponsored,
        },
        SubmissionRefusalDetail::ReplayPolicyRefused {
            replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
        SubmissionRefusalDetail::TlsProfileRefused {
            form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        },
        SubmissionRefusalDetail::DeclarationValidation(Box::new(
            SubmissionDeclarationError::ZeroExpiryTimestamp,
        )),
    ];
    let expected_names = [
        "receipt_form_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
        "nonzero_paid_sponsorship_refused",
        "unsponsorable_action_refused",
        "sponsorship_budget_or_quota_refused",
        "replay_policy_refused",
        "tls_profile_refused",
        "declaration_validation",
    ];
    let expected_matrix = [
        [true, true, false, false],
        [true, true, false, false],
        [false, false, true, false],
        [false, true, false, true],
        [true, true, false, false],
        [false, false, true, false],
        [true, true, false, false],
        [true, true, false, false],
        [true, true, false, false],
        [true, true, false, false],
        [true, true, false, false],
        [true, true, false, false],
    ];
    let expected_actions = [
        SubmissionRecoveryAction::CorrectInputAndRetry,
        SubmissionRecoveryAction::CorrectInputAndRetry,
        SubmissionRecoveryAction::InspectObservedSettlement,
        SubmissionRecoveryAction::AwaitActiveLeaseResolution,
        SubmissionRecoveryAction::UseFreshIdempotencyKey,
        SubmissionRecoveryAction::UseFreshIdempotencyKey,
        SubmissionRecoveryAction::FundSelfFundedRoute,
        SubmissionRecoveryAction::FundSelfFundedRoute,
        SubmissionRecoveryAction::QueueUntilSponsorshipReturns,
        SubmissionRecoveryAction::CorrectInputAndRetry,
        SubmissionRecoveryAction::CorrectInputAndRetry,
        SubmissionRecoveryAction::CorrectInputAndRetry,
    ];

    // Act
    let names: Vec<&str> = details.iter().map(SubmissionRefusalDetail::name).collect();
    let unique_names: BTreeSet<&str> = names.iter().copied().collect();
    let rendered: Vec<String> = details.iter().map(ToString::to_string).collect();
    let matrix: Vec<[bool; 4]> = details
        .iter()
        .map(|detail| SubmissionDisposition::ALL.map(|disp| detail.admits_disposition(disp)))
        .collect();
    let actions: Vec<SubmissionRecoveryAction> = details
        .iter()
        .map(SubmissionRefusalDetail::recovery_action)
        .collect();
    let asset_forms: Vec<Option<PaymentAssetIdFormDescriptor>> = details
        .iter()
        .map(SubmissionRefusalDetail::required_payment_asset_form)
        .collect();

    // Assert
    assert_eq!(names.as_slice(), &expected_names);
    assert_eq!(unique_names.len(), details.len());
    assert_eq!(matrix.as_slice(), &expected_matrix);
    assert_eq!(actions.as_slice(), &expected_actions);
    for (detail, text) in details.iter().zip(rendered.iter()) {
        assert!(!text.is_empty());
        let action = detail.recovery_action();
        for disp in SubmissionDisposition::ALL {
            if detail.admits_disposition(disp) {
                assert!(action.admits_disposition(disp));
            }
        }
    }
    assert!(rendered[0].contains("signed_intent"));
    assert!(rendered[1].contains("paymaster"));
    assert!(rendered[2].contains("v1"));
    assert!(rendered[2].contains("FencingToken(1)"));
    assert!(rendered[2].contains("no_effect_observed"));
    assert!(rendered[6].contains("sponsored"));
    assert!(rendered[6].contains("nonzero_paid_native"));
    assert!(rendered[7].contains("lock"));
    assert!(rendered[9].contains("voucher_identifier"));
    assert!(rendered[10].contains("tls_profile_pinned_ml_dsa_87_channel"));
    assert_eq!(
        asset_forms,
        vec![
            None,
            None,
            None,
            None,
            None,
            None,
            Some(PaymentAssetIdFormDescriptor::Caip19Native),
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_eq!(
        SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
            funding_mode: SubmissionFundingMode::Sponsored,
            payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
        }
        .required_payment_asset_form(),
        None
    );
    assert_eq!(
        SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
            funding_mode: SubmissionFundingMode::Sponsored,
            payment_class: SubmissionPaymentClassForm::NonzeroPaidContractAsset,
        }
        .required_payment_asset_form(),
        Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset)
    );
    assert_eq!(
        SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
            funding_mode: SubmissionFundingMode::Sponsored,
            payment_class: SubmissionPaymentClassForm::NonzeroPaidDigest,
        }
        .required_payment_asset_form(),
        Some(PaymentAssetIdFormDescriptor::Digest)
    );
} // refusal_detail_name_display_matrix_recovery_and_payment_asset_form_hold
