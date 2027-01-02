//! Unit tests for `std::error::Error::source` in [`super`].

use std::error::Error;

use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;

use crate::declaration::{
    ClaimVerifierDeclarationError, ClaimVerifierDeclarationSetSlot, ClaimVerifierSlotRelation,
};

use super::interface::{ClaimVerifierError, ClaimVerifierRefusalDetail};
use super::mock::{
    ClaimVerifierErrorOverrides, build_claim_verifier_error,
    build_claim_verifier_member_error_constructor_params,
    build_claim_verifier_member_value_refusal_constructor_params,
};
use super::test::StubMemberError;

/// Covers: PC-06@v2, XA-04@v2, BRANCH-ERROR-SOURCE-MEMBER
/// Contract: std::error::Error::source surfaces the opaque member source unchanged for both value_refusal and pre_effect_failure.
/// Arrange: one value_refusal and one pre_effect_failure each wrapping a distinct StubMemberError.
/// Act: inspect Error::source and downcast to StubMemberError.
/// Assert: both return Some matching their respective StubMemberError values.
#[test]
fn error_source_surfaces_member_source_unchanged() {
    // Arrange
    let val_member = StubMemberError {
        code: 401,
        detail: "invalid proof",
    };
    let pre_member = StubMemberError {
        code: 502,
        detail: "bad gateway",
    };
    let val_error = ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(val_member.clone()),
            Default::default(),
        ),
    );
    let pre_error = ClaimVerifierError::pre_effect_failure(
        build_claim_verifier_member_error_constructor_params(
            Box::new(pre_member.clone()),
            Default::default(),
        ),
    );

    // Act
    let val_downcast = val_error
        .source()
        .and_then(|src| src.downcast_ref::<StubMemberError>());
    let pre_downcast = pre_error
        .source()
        .and_then(|src| src.downcast_ref::<StubMemberError>());

    // Assert
    assert_eq!(val_downcast, Some(&val_member));
    assert_eq!(pre_downcast, Some(&pre_member));
} // error_source_surfaces_member_source_unchanged

/// Covers: PC-03, PC-07, BRANCH-ERROR-SOURCE-CARRIED
/// Contract: std::error::Error::source surfaces the carried Declaration or VoucherForms error unchanged.
/// Arrange: one family_refusal carrying Declaration(ZeroVerifierKeyId) and one carrying VoucherForms(ZeroVoucherNonce).
/// Act: inspect Error::source and downcast each to its concrete error type.
/// Assert: each returns Some matching the exact carried error.
#[test]
fn error_source_surfaces_carried_declaration_and_voucher_forms_errors() {
    // Arrange
    let decl_inner = ClaimVerifierDeclarationError::ZeroVerifierKeyId;
    let voucher_inner = IntentAndVoucherFormsError::ZeroVoucherNonce;
    let decl_error = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        detail: Some(ClaimVerifierRefusalDetail::Declaration(decl_inner.clone())),
        ..Default::default()
    });
    let voucher_error = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        detail: Some(ClaimVerifierRefusalDetail::VoucherForms(
            voucher_inner.clone(),
        )),
        ..Default::default()
    });

    // Act
    let decl_downcast = decl_error
        .source()
        .and_then(|src| src.downcast_ref::<ClaimVerifierDeclarationError>());
    let voucher_downcast = voucher_error
        .source()
        .and_then(|src| src.downcast_ref::<IntentAndVoucherFormsError>());

    // Assert
    assert_eq!(decl_downcast, Some(&decl_inner));
    assert_eq!(voucher_downcast, Some(&voucher_inner));
} // error_source_surfaces_carried_declaration_and_voucher_forms_errors

/// Covers: XA-04@v2, BRANCH-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source returns None for family-level UnselectedIdentifier, ReceiptFormRefusal, and SlotRelationRefusal.
/// Arrange: three family_refusal errors for UnselectedIdentifier, ReceiptFormRefusal, and SlotRelationRefusal.
/// Act: call Error::source on each error.
/// Assert: all three return None.
#[test]
fn error_source_is_none_for_leaf_family_refusals() {
    // Arrange
    let errors = [
        build_claim_verifier_error(ClaimVerifierErrorOverrides {
            detail: Some(ClaimVerifierRefusalDetail::UnselectedIdentifier),
            ..Default::default()
        }),
        build_claim_verifier_error(ClaimVerifierErrorOverrides {
            detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::VoucherVersion,
            }),
            ..Default::default()
        }),
        build_claim_verifier_error(ClaimVerifierErrorOverrides {
            detail: Some(ClaimVerifierRefusalDetail::SlotRelationRefusal {
                relation: ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
            }),
            ..Default::default()
        }),
    ];

    // Act
    let sources: Vec<bool> = errors.iter().map(|err| err.source().is_some()).collect();

    // Assert
    assert_eq!(sources, vec![false, false, false]);
} // error_source_is_none_for_leaf_family_refusals
