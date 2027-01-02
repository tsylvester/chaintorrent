//! Unit tests for closed identifiers, constructors, projections, and by-move recovery in [`super`].

use std::collections::{BTreeSet, HashSet};
use std::error::Error;
use std::fmt;
use std::mem::size_of;

use boundary_wrappers::single_use_wrapper::build_single_use_wrapper;
use protocol_products::intent_and_voucher_forms::{
    IntentAndVoucherFormsError, build_claim_voucher_product,
};

use crate::declaration::{
    ClaimVerifierDeclarationError, ClaimVerifierDeclarationSetSlot, ClaimVerifierIdentifier,
    ClaimVerifierOperationKind, ClaimVerifierSlotRelation,
};

use super::interface::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierMemberRefusalCategory, ClaimVerifierMemberValueRefusalConstructorParams,
    ClaimVerifierRecoveryAction, ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};
use super::mock::{
    ClaimVerifierErrorOverrides, ClaimVerifierMemberErrorConstructorParamsOverrides,
    ClaimVerifierMemberValueRefusalConstructorParamsOverrides, build_claim_verifier_error,
    build_claim_verifier_member_error_constructor_params,
    build_claim_verifier_member_value_refusal_constructor_params,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StubMemberError {
    pub(super) code: u16,
    pub(super) detail: &'static str,
}

impl fmt::Display for StubMemberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stub_member_error({}): {}", self.code, self.detail)
    }
}

impl Error for StubMemberError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: ClaimVerifierDisposition::ALL, ClaimVerifierMemberRefusalCategory::ALL, and ClaimVerifierRecoveryAction::ALL are strictly ascending under derived Ord and match BTreeSet iteration order.
/// Arrange: ALL slices of ClaimVerifierDisposition, ClaimVerifierMemberRefusalCategory, and ClaimVerifierRecoveryAction inserted into BTreeSets in reverse order.
/// Act: compare adjacent pairs via Ord::cmp and collect BTreeSet iteration orders.
/// Assert: every adjacent pair is strictly less and each BTreeSet matches its ALL slice.
#[test]
fn closed_identifiers_have_strictly_ascending_all_and_btreeset_order() {
    // Arrange
    let disp_set: BTreeSet<ClaimVerifierDisposition> =
        ClaimVerifierDisposition::ALL.into_iter().rev().collect();
    let cat_set: BTreeSet<ClaimVerifierMemberRefusalCategory> =
        ClaimVerifierMemberRefusalCategory::ALL
            .into_iter()
            .rev()
            .collect();
    let action_set: BTreeSet<ClaimVerifierRecoveryAction> =
        ClaimVerifierRecoveryAction::ALL.into_iter().rev().collect();

    // Act
    let disp_ascending = ClaimVerifierDisposition::ALL
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let cat_ascending = ClaimVerifierMemberRefusalCategory::ALL
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let action_ascending = ClaimVerifierRecoveryAction::ALL
        .windows(2)
        .all(|pair| pair[0] < pair[1]);
    let disp_ordered: Vec<ClaimVerifierDisposition> = disp_set.into_iter().collect();
    let cat_ordered: Vec<ClaimVerifierMemberRefusalCategory> = cat_set.into_iter().collect();
    let action_ordered: Vec<ClaimVerifierRecoveryAction> = action_set.into_iter().collect();

    // Assert
    assert!(disp_ascending);
    assert!(cat_ascending);
    assert!(action_ascending);
    assert_eq!(disp_ordered.as_slice(), &ClaimVerifierDisposition::ALL);
    assert_eq!(
        cat_ordered.as_slice(),
        &ClaimVerifierMemberRefusalCategory::ALL
    );
    assert_eq!(action_ordered.as_slice(), &ClaimVerifierRecoveryAction::ALL);
} // closed_identifiers_have_strictly_ascending_all_and_btreeset_order

/// Covers: PC-04@v2, PC-06@v2, PC-07, XA-04@v2, XA-11@v2, BRANCH-IDENTIFIER-SPELLING@v2
/// Contract: ClaimVerifierDisposition::name, ClaimVerifierMemberRefusalCategory::name, and ClaimVerifierRecoveryAction::name map every variant to its distinct declared snake-case spelling.
/// Arrange: all variants of ClaimVerifierDisposition, ClaimVerifierMemberRefusalCategory, and ClaimVerifierRecoveryAction.
/// Act: collect name() across every variant in ALL.
/// Assert: exact spellings match declarations and every spelling in each enum is distinct.
#[test]
fn closed_identifiers_report_exact_distinct_spellings() {
    // Arrange
    let expected_dispositions = [
        (ClaimVerifierDisposition::ValueRefusal, "value_refusal"),
        (
            ClaimVerifierDisposition::PreEffectFailure,
            "pre_effect_failure",
        ),
        (
            ClaimVerifierDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
        ),
        (
            ClaimVerifierDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
        ),
    ];
    let expected_categories = [
        (
            ClaimVerifierMemberRefusalCategory::RequestRefused,
            "request_refused",
        ),
        (
            ClaimVerifierMemberRefusalCategory::ProofRefused,
            "proof_refused",
        ),
        (
            ClaimVerifierMemberRefusalCategory::VoucherRefused,
            "voucher_refused",
        ),
        (
            ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable,
            "verifier_issuance_unavailable",
        ),
    ];
    let expected_actions = [
        (
            ClaimVerifierRecoveryAction::SelectConfiguredMember,
            "select_configured_member",
        ),
        (
            ClaimVerifierRecoveryAction::CorrectRequest,
            "correct_request",
        ),
        (
            ClaimVerifierRecoveryAction::SupplyNewProof,
            "supply_new_proof",
        ),
        (
            ClaimVerifierRecoveryAction::RequestNewVoucher,
            "request_new_voucher",
        ),
        (
            ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit,
            "restore_verifier_and_resubmit",
        ),
    ];

    // Act
    let disp_names: Vec<&'static str> = ClaimVerifierDisposition::ALL
        .into_iter()
        .map(ClaimVerifierDisposition::name)
        .collect();
    let cat_names: Vec<&'static str> = ClaimVerifierMemberRefusalCategory::ALL
        .into_iter()
        .map(ClaimVerifierMemberRefusalCategory::name)
        .collect();
    let action_names: Vec<&'static str> = ClaimVerifierRecoveryAction::ALL
        .into_iter()
        .map(ClaimVerifierRecoveryAction::name)
        .collect();
    let unique_disp: HashSet<&'static str> = disp_names.iter().copied().collect();
    let unique_cat: HashSet<&'static str> = cat_names.iter().copied().collect();
    let unique_action: HashSet<&'static str> = action_names.iter().copied().collect();

    // Assert
    for (variant, expected) in expected_dispositions {
        assert_eq!(variant.name(), expected);
    }
    for (variant, expected) in expected_categories {
        assert_eq!(variant.name(), expected);
    }
    for (variant, expected) in expected_actions {
        assert_eq!(variant.name(), expected);
    }
    assert_eq!(unique_disp.len(), ClaimVerifierDisposition::ALL.len());
    assert_eq!(
        unique_cat.len(),
        ClaimVerifierMemberRefusalCategory::ALL.len()
    );
    assert_eq!(unique_action.len(), ClaimVerifierRecoveryAction::ALL.len());
} // closed_identifiers_report_exact_distinct_spellings

/// Covers: PC-04@v2, PC-06@v2, XA-04@v2, XA-11@v2, BRANCH-MEMBER-VALUE-REFUSAL@v2, BRANCH-DISPOSITION-PROJECTION, BRANCH-MEMBER-ID-PROJECTION, BRANCH-MEMBER-REFUSAL-CATEGORY, BRANCH-CAUSE-MEMBER, BRANCH-INTO-UNCONSUMED
/// Contract: value_refusal yields ValueRefusal, preserves member_id, category, unconsumed, and opaque member source, and keeps ClaimVerifierError pointer-sized and Send + Sync + 'static.
/// Arrange: member value-refusal constructor params with StubMemberError, ProofRefused category, and VoucherRequest(Some(proof)).
/// Act: construct ClaimVerifierError::value_refusal, read disposition, member_id, member_refusal_category, refusal_detail, member_source, size_of, and consume via into_unconsumed.
/// Assert: whole error equals expected value_refusal error, disposition is ValueRefusal, member_id is Attestor, member_refusal_category is Some(ProofRefused), refusal_detail is None, downcast member_source matches StubMemberError, into_unconsumed equals expected proof, size_of equals pointer width, and all error/param types satisfy Send + Sync + 'static.
#[test]
fn value_refusal_preserves_member_source_and_pointer_sized_send_sync_layout() {
    // Arrange
    let member_error = StubMemberError {
        code: 422,
        detail: "rejected proof signature",
    };
    let params = build_claim_verifier_member_value_refusal_constructor_params(
        Box::new(member_error.clone()),
        ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
            unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                build_single_use_wrapper(Default::default()),
            ))),
            category: Some(ClaimVerifierMemberRefusalCategory::ProofRefused),
            ..Default::default()
        },
    );
    let expected = ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(StubMemberError {
                code: 999,
                detail: "comparison ignores opaque source payload",
            }),
            ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_single_use_wrapper(Default::default()),
                ))),
                category: Some(ClaimVerifierMemberRefusalCategory::ProofRefused),
                ..Default::default()
            },
        ),
    );
    let expected_unconsumed = ClaimVerifierUnconsumedInput::VoucherRequest(Some(
        build_single_use_wrapper(Default::default()),
    ));

    // Act
    let error = ClaimVerifierError::value_refusal(params);
    let downcast = error
        .member_source()
        .and_then(|src| src.downcast_ref::<StubMemberError>())
        .cloned();
    let disposition = error.disposition();
    let member_id = error.member_id();
    let category = error.member_refusal_category();
    let has_detail = error.refusal_detail().is_some();

    // Assert
    assert_send_sync_static::<ClaimVerifierMemberRefusalCategory>();
    assert_send_sync_static::<ClaimVerifierUnconsumedInput>();
    assert_send_sync_static::<ClaimVerifierMemberValueRefusalConstructorParams>();
    assert_send_sync_static::<ClaimVerifierMemberErrorConstructorParams>();
    assert_send_sync_static::<ClaimVerifierRefusalConstructorParams>();
    assert_send_sync_static::<ClaimVerifierError>();
    assert_eq!(size_of::<ClaimVerifierError>(), size_of::<usize>());
    assert_eq!(error, expected);
    assert_eq!(disposition, ClaimVerifierDisposition::ValueRefusal);
    assert_eq!(member_id, ClaimVerifierIdentifier::Attestor);
    assert_eq!(
        category,
        Some(ClaimVerifierMemberRefusalCategory::ProofRefused)
    );
    assert!(!has_detail);
    assert_eq!(downcast, Some(member_error));
    assert_eq!(error.into_unconsumed(), expected_unconsumed);
} // value_refusal_preserves_member_source_and_pointer_sized_send_sync_layout

/// Covers: PC-04@v2, PC-06@v2, XA-04@v2, XA-11@v2, BRANCH-MEMBER-REFUSAL-CATEGORY
/// Contract: member_refusal_category projects Some(category) for every ClaimVerifierMemberRefusalCategory on value_refusal and None on pre_effect_failure and family_refusal.
/// Arrange: four value_refusal errors spanning ClaimVerifierMemberRefusalCategory::ALL, one pre_effect_failure error, and one family_refusal error.
/// Act: evaluate member_refusal_category on each error.
/// Assert: each value_refusal returns Some(matching_category) and pre_effect_failure and family_refusal both return None.
#[test]
fn member_refusal_category_projects_some_on_value_refusal_and_none_otherwise() {
    // Arrange
    let value_errors: Vec<(ClaimVerifierMemberRefusalCategory, ClaimVerifierError)> =
        ClaimVerifierMemberRefusalCategory::ALL
            .into_iter()
            .map(|cat| {
                let err = ClaimVerifierError::value_refusal(
                    build_claim_verifier_member_value_refusal_constructor_params(
                        Box::new(StubMemberError {
                            code: 400,
                            detail: "value refusal category check",
                        }),
                        ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
                            category: Some(cat),
                            ..Default::default()
                        },
                    ),
                );
                (cat, err)
            })
            .collect();
    let pre_effect_err = ClaimVerifierError::pre_effect_failure(
        build_claim_verifier_member_error_constructor_params(
            Box::new(StubMemberError {
                code: 503,
                detail: "pre effect",
            }),
            Default::default(),
        ),
    );
    let family_err = build_claim_verifier_error(Default::default());

    // Act
    let projected: Vec<(
        ClaimVerifierMemberRefusalCategory,
        Option<ClaimVerifierMemberRefusalCategory>,
    )> = value_errors
        .iter()
        .map(|(cat, err)| (*cat, err.member_refusal_category()))
        .collect();
    let pre_cat = pre_effect_err.member_refusal_category();
    let fam_cat = family_err.member_refusal_category();

    // Assert
    for (expected_cat, actual_cat) in projected {
        assert_eq!(actual_cat, Some(expected_cat));
    }
    assert_eq!(pre_cat, None);
    assert_eq!(fam_cat, None);
} // member_refusal_category_projects_some_on_value_refusal_and_none_otherwise

/// Covers: PC-03, PC-06@v2, XA-11@v2, BRANCH-MEMBER-PRE-EFFECT-FAILURE, BRANCH-DISPOSITION-PROJECTION, BRANCH-MEMBER-REFUSAL-CATEGORY, BRANCH-CAUSE-MEMBER, BRANCH-INTO-UNCONSUMED
/// Contract: pre_effect_failure yields PreEffectFailure, None member_refusal_category, preserves opaque member source, and recovers the unconsumed ClaimVoucherProduct by move.
/// Arrange: member error constructor params with StubMemberError and VoucherVerification(Some(voucher)).
/// Act: construct ClaimVerifierError::pre_effect_failure, inspect accessors and member_source, then extract into_unconsumed.
/// Assert: whole error equals expected pre_effect_failure, disposition is PreEffectFailure, member_refusal_category is None, member_source downcasts to StubMemberError, refusal_detail is None, and into_unconsumed equals expected voucher.
#[test]
fn pre_effect_failure_preserves_source_and_recovers_voucher_by_move() {
    // Arrange
    let member_error = StubMemberError {
        code: 503,
        detail: "tls handshake refused under xa11",
    };
    let params = build_claim_verifier_member_error_constructor_params(
        Box::new(member_error.clone()),
        ClaimVerifierMemberErrorConstructorParamsOverrides {
            unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                Box::new(build_claim_voucher_product(Default::default())),
            ))),
            ..Default::default()
        },
    );
    let expected = ClaimVerifierError::pre_effect_failure(
        build_claim_verifier_member_error_constructor_params(
            Box::new(member_error.clone()),
            ClaimVerifierMemberErrorConstructorParamsOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                    Box::new(build_claim_voucher_product(Default::default())),
                ))),
                ..Default::default()
            },
        ),
    );
    let expected_unconsumed = ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
        build_claim_voucher_product(Default::default()),
    )));

    // Act
    let error = ClaimVerifierError::pre_effect_failure(params);
    let downcast = error
        .member_source()
        .and_then(|src| src.downcast_ref::<StubMemberError>())
        .cloned();
    let disposition = error.disposition();
    let category = error.member_refusal_category();
    let has_detail = error.refusal_detail().is_some();

    // Assert
    assert_eq!(error, expected);
    assert_eq!(disposition, ClaimVerifierDisposition::PreEffectFailure);
    assert_eq!(category, None);
    assert!(!has_detail);
    assert_eq!(downcast, Some(member_error));
    assert_eq!(error.into_unconsumed(), expected_unconsumed);
} // pre_effect_failure_preserves_source_and_recovers_voucher_by_move

/// Covers: PC-07, X33, BRANCH-FAMILY-REFUSAL, BRANCH-DISPOSITION-PROJECTION, BRANCH-MEMBER-REFUSAL-CATEGORY, BRANCH-CAUSE-FAMILY
/// Contract: family_refusal yields ValueRefusal, None member_refusal_category, exposes refusal_detail as Some, and returns member_source as None for every ClaimVerifierRefusalDetail variant.
/// Arrange: all five ClaimVerifierRefusalDetail variants constructed through build_claim_verifier_error.
/// Act: inspect disposition, member_id, member_refusal_category, refusal_detail, and member_source on each constructed error.
/// Assert: every error has ValueRefusal disposition, Attestor member_id, None member_refusal_category, matching Some(&detail), and None member_source.
#[test]
fn family_refusal_exposes_detail_and_value_refusal_disposition_for_all_variants() {
    // Arrange
    let details = [
        ClaimVerifierRefusalDetail::UnselectedIdentifier,
        ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::TlsProfileForm,
        },
        ClaimVerifierRefusalDetail::SlotRelationRefusal {
            relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
        },
        ClaimVerifierRefusalDetail::Declaration(ClaimVerifierDeclarationError::EmptyVerifierKeySet),
        ClaimVerifierRefusalDetail::VoucherForms(IntentAndVoucherFormsError::ZeroVoucherNonce),
    ];

    // Act
    let built: Vec<(ClaimVerifierRefusalDetail, ClaimVerifierError)> = details
        .into_iter()
        .map(|detail| {
            let error = build_claim_verifier_error(ClaimVerifierErrorOverrides {
                detail: Some(detail.clone()),
                ..Default::default()
            });
            (detail, error)
        })
        .collect();

    // Assert
    for (detail, error) in &built {
        assert_eq!(error.disposition(), ClaimVerifierDisposition::ValueRefusal);
        assert_eq!(error.member_id(), ClaimVerifierIdentifier::Attestor);
        assert_eq!(error.member_refusal_category(), None);
        assert_eq!(error.refusal_detail(), Some(detail));
        assert!(error.member_source().is_none());
    }
} // family_refusal_exposes_detail_and_value_refusal_disposition_for_all_variants

/// Covers: PC-03, PC-06@v2, BRANCH-OPERATION-PROJECTION, BRANCH-UNCONSUMED-BORROW, BRANCH-INTO-UNCONSUMED
/// Contract: operation_kind matches the unconsumed variant, unconsumed borrows in place without consuming, and into_unconsumed moves the payload out unchanged.
/// Arrange: five ClaimVerifierError instances spanning VoucherRequest(Some/None), KeyQuery, and VoucherVerification(Some/None).
/// Act: query operation_kind, borrow unconsumed, and consume via into_unconsumed on each error.
/// Assert: operation_kind returns RequestVoucher, QueryKeys, or VerifyVoucher; borrowed and moved unconsumed values match expected SingleUseWrapper and ClaimVoucherProduct equality.
#[test]
fn operation_projection_unconsumed_borrow_and_into_unconsumed_preserve_payloads() {
    // Arrange
    let cases = [
        (
            "voucher_request_some",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_single_use_wrapper(Default::default()),
                ))),
                ..Default::default()
            }),
            ClaimVerifierOperationKind::RequestVoucher,
            ClaimVerifierUnconsumedInput::VoucherRequest(Some(build_single_use_wrapper(
                Default::default(),
            ))),
        ),
        (
            "voucher_request_none",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(None)),
                ..Default::default()
            }),
            ClaimVerifierOperationKind::RequestVoucher,
            ClaimVerifierUnconsumedInput::VoucherRequest(None),
        ),
        (
            "key_query",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::KeyQuery),
                ..Default::default()
            }),
            ClaimVerifierOperationKind::QueryKeys,
            ClaimVerifierUnconsumedInput::KeyQuery,
        ),
        (
            "voucher_verification_some",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                    Box::new(build_claim_voucher_product(Default::default())),
                ))),
                ..Default::default()
            }),
            ClaimVerifierOperationKind::VerifyVoucher,
            ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                build_claim_voucher_product(Default::default()),
            ))),
        ),
        (
            "voucher_verification_none",
            build_claim_verifier_error(ClaimVerifierErrorOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(None)),
                ..Default::default()
            }),
            ClaimVerifierOperationKind::VerifyVoucher,
            ClaimVerifierUnconsumedInput::VoucherVerification(None),
        ),
    ];

    // Act
    let results: Vec<(
        &'static str,
        ClaimVerifierOperationKind,
        ClaimVerifierOperationKind,
        bool,
        ClaimVerifierUnconsumedInput,
        ClaimVerifierUnconsumedInput,
    )> = cases
        .into_iter()
        .map(|(name, error, expected_op, expected_unconsumed)| {
            let op = error.operation_kind();
            let borrowed_matches = error.unconsumed() == &expected_unconsumed;
            let moved = error.into_unconsumed();
            (
                name,
                op,
                expected_op,
                borrowed_matches,
                moved,
                expected_unconsumed,
            )
        })
        .collect();

    // Assert
    for (name, op, expected_op, borrowed_matches, moved, expected_unconsumed) in results {
        assert_eq!(op, expected_op, "operation_kind mismatch for {name}");
        assert!(borrowed_matches, "unconsumed borrow mismatch for {name}");
        assert_eq!(
            moved, expected_unconsumed,
            "into_unconsumed mismatch for {name}"
        );
    }
} // operation_projection_unconsumed_borrow_and_into_unconsumed_preserve_payloads
