//! Unit tests for `test-support` equality and mock builders in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, build_claim_voucher_product,
};

use crate::declaration::{ClaimVerifierDeclarationSetSlot, ClaimVerifierIdentifier};

use super::interface::{
    ClaimVerifierError, ClaimVerifierMemberRefusalCategory, ClaimVerifierRefusalConstructorParams,
    ClaimVerifierRefusalDetail, ClaimVerifierUnconsumedInput,
};
use super::mock::{
    ClaimVerifierErrorOverrides, ClaimVerifierMemberErrorConstructorParamsOverrides,
    ClaimVerifierMemberValueRefusalConstructorParamsOverrides,
    ClaimVerifierRefusalConstructorParamsOverrides, build_claim_verifier_error,
    build_claim_verifier_member_error_constructor_params,
    build_claim_verifier_member_value_refusal_constructor_params,
    build_claim_verifier_refusal_constructor_params,
};
use super::test::StubMemberError;

/// Covers: PC-06@v2, XA-04@v2, BRANCH-TEST-ERROR-EQ-MATCH@v2
/// Contract: PartialEq on ClaimVerifierError returns true when member_id, unconsumed, and cause arm match (including matching ClaimVerifierMemberRefusalCategory on MemberValueRefusal, matching refusal details, and differing opaque sources).
/// Arrange: pairs of equal family-refusal, member-value-refusal (same category), and member-pre-effect-failure errors carrying matching SingleUseWrapper and ClaimVoucherProduct values.
/// Act: compare each pair via PartialEq::eq.
/// Assert: every pair compares equal.
#[test]
fn test_error_equality_matches_equal_fields_and_cause_arms() {
    // Arrange
    let family_a = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
            build_single_use_wrapper(Default::default()),
        ))),
        detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::VoucherForm,
        }),
        ..Default::default()
    });
    let family_b = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
            build_single_use_wrapper(Default::default()),
        ))),
        detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::VoucherForm,
        }),
        ..Default::default()
    });
    let member_val_a = ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(StubMemberError {
                code: 1,
                detail: "first source",
            }),
            ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
                category: Some(ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable),
                ..Default::default()
            },
        ),
    );
    let member_val_b = ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(StubMemberError {
                code: 2,
                detail: "second source",
            }),
            ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
                category: Some(ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable),
                ..Default::default()
            },
        ),
    );
    let member_pre_a = ClaimVerifierError::pre_effect_failure(
        build_claim_verifier_member_error_constructor_params(
            Box::new(StubMemberError {
                code: 10,
                detail: "timeout a",
            }),
            ClaimVerifierMemberErrorConstructorParamsOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                    Box::new(build_claim_voucher_product(Default::default())),
                ))),
                ..Default::default()
            },
        ),
    );
    let member_pre_b = ClaimVerifierError::pre_effect_failure(
        build_claim_verifier_member_error_constructor_params(
            Box::new(StubMemberError {
                code: 11,
                detail: "timeout b",
            }),
            ClaimVerifierMemberErrorConstructorParamsOverrides {
                unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
                    Box::new(build_claim_voucher_product(Default::default())),
                ))),
                ..Default::default()
            },
        ),
    );

    // Act
    let family_eq = family_a == family_b;
    let member_val_eq = member_val_a == member_val_b;
    let member_pre_eq = member_pre_a == member_pre_b;

    // Assert
    assert!(family_eq);
    assert!(member_val_eq);
    assert!(member_pre_eq);
} // test_error_equality_matches_equal_fields_and_cause_arms

/// Covers: PC-06@v2, XA-04@v2, BRANCH-TEST-ERROR-EQ-MISMATCH@v2
/// Contract: PartialEq on ClaimVerifierError returns false whenever unconsumed payload, cause arm, ClaimVerifierMemberRefusalCategory on MemberValueRefusal, or refusal detail differs.
/// Arrange: error pairs differing across cause arm (MemberValueRefusal vs MemberPreEffectFailure vs FamilyRefusal), MemberValueRefusal category (RequestRefused vs ProofRefused), refusal detail, unconsumed variant, Some vs None, SingleUseWrapper bytes, and ClaimVoucherProduct payload.
/// Act: compare each mismatched pair via PartialEq::ne.
/// Assert: every mismatched pair compares not equal.
#[test]
fn test_error_equality_rejects_mismatched_cause_detail_or_unconsumed() {
    // Arrange
    let member_val = ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(StubMemberError {
                code: 1,
                detail: "val",
            }),
            Default::default(),
        ),
    );
    let member_val_other_cat = ClaimVerifierError::value_refusal(
        build_claim_verifier_member_value_refusal_constructor_params(
            Box::new(StubMemberError {
                code: 1,
                detail: "val",
            }),
            ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
                category: Some(ClaimVerifierMemberRefusalCategory::ProofRefused),
                ..Default::default()
            },
        ),
    );
    let member_pre = ClaimVerifierError::pre_effect_failure(
        build_claim_verifier_member_error_constructor_params(
            Box::new(StubMemberError {
                code: 1,
                detail: "pre",
            }),
            Default::default(),
        ),
    );
    let family_default = build_claim_verifier_error(Default::default());
    let family_other_detail = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::Operation,
        }),
        ..Default::default()
    });
    let req_proof_a = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
            build_single_use_wrapper(Default::default()),
        ))),
        ..Default::default()
    });
    let req_proof_b = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(Some(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x22; 32]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let req_none = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(None)),
        ..Default::default()
    });
    let voucher_a = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
            Box::new(build_claim_voucher_product(Default::default())),
        ))),
        ..Default::default()
    });
    let voucher_b = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherVerification(Some(
            Box::new(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    ..Default::default()
                },
            )),
        ))),
        ..Default::default()
    });

    // Act
    let mismatches = [
        member_val != member_val_other_cat,
        member_val != member_pre,
        member_val != family_default,
        member_pre != family_default,
        family_default != family_other_detail,
        family_default != req_none,
        req_proof_a != req_proof_b,
        req_proof_a != req_none,
        voucher_a != voucher_b,
    ];

    // Assert
    assert!(mismatches.into_iter().all(|differs| differs));
} // test_error_equality_rejects_mismatched_cause_detail_or_unconsumed

/// Covers: PC-06@v2, XA-04@v2, BRANCH-MEMBER-VALUE-REFUSAL@v2, BRANCH-FAMILY-REFUSAL
/// Contract: test-support builders default to Attestor, KeyQuery, RequestRefused for member value-refusal constructor params, and UnselectedIdentifier for refusal builders, and apply overrides faithfully.
/// Arrange: default and overridden parameters for build_claim_verifier_member_value_refusal_constructor_params, build_claim_verifier_refusal_constructor_params, and build_claim_verifier_error.
/// Act: construct default and overridden member value-refusal params, refusal params, and errors.
/// Assert: default and overridden params and errors match explicit structs and preserve handed member error sources.
#[test]
fn mock_builders_use_documented_defaults_and_construct_via_family_refusal() {
    // Arrange
    let expected_default = ClaimVerifierRefusalConstructorParams {
        member_id: ClaimVerifierIdentifier::Attestor,
        unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
        detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
    };
    let expected_override = ClaimVerifierRefusalConstructorParams {
        member_id: ClaimVerifierIdentifier::Attestor,
        unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(None),
        detail: ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::ProofMaterialForm,
        },
    };
    let val_source_default = StubMemberError {
        code: 400,
        detail: "default val source",
    };
    let val_source_override = StubMemberError {
        code: 503,
        detail: "override val source",
    };

    // Act
    let built_val_default = build_claim_verifier_member_value_refusal_constructor_params(
        Box::new(val_source_default.clone()),
        Default::default(),
    );
    let built_val_override = build_claim_verifier_member_value_refusal_constructor_params(
        Box::new(val_source_override.clone()),
        ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
            member_id: Some(ClaimVerifierIdentifier::Attestor),
            unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(None)),
            category: Some(ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable),
        },
    );
    let built_default_params = build_claim_verifier_refusal_constructor_params(Default::default());
    let built_default_error = build_claim_verifier_error(Default::default());
    let built_override_params = build_claim_verifier_refusal_constructor_params(
        ClaimVerifierRefusalConstructorParamsOverrides {
            member_id: Some(ClaimVerifierIdentifier::Attestor),
            unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(None)),
            detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
                slot: ClaimVerifierDeclarationSetSlot::ProofMaterialForm,
            }),
        },
    );
    let built_override_error = build_claim_verifier_error(ClaimVerifierErrorOverrides {
        member_id: Some(ClaimVerifierIdentifier::Attestor),
        unconsumed: Some(ClaimVerifierUnconsumedInput::VoucherRequest(None)),
        detail: Some(ClaimVerifierRefusalDetail::ReceiptFormRefusal {
            slot: ClaimVerifierDeclarationSetSlot::ProofMaterialForm,
        }),
    });

    // Assert
    assert_eq!(
        built_val_default.member_id,
        ClaimVerifierIdentifier::Attestor
    );
    assert_eq!(
        built_val_default.unconsumed,
        ClaimVerifierUnconsumedInput::KeyQuery
    );
    assert_eq!(
        built_val_default.category,
        ClaimVerifierMemberRefusalCategory::RequestRefused
    );
    assert_eq!(
        built_val_default.source.downcast_ref::<StubMemberError>(),
        Some(&val_source_default)
    );
    assert_eq!(
        built_val_override.member_id,
        ClaimVerifierIdentifier::Attestor
    );
    assert_eq!(
        built_val_override.unconsumed,
        ClaimVerifierUnconsumedInput::VoucherRequest(None)
    );
    assert_eq!(
        built_val_override.category,
        ClaimVerifierMemberRefusalCategory::VerifierIssuanceUnavailable
    );
    assert_eq!(
        built_val_override.source.downcast_ref::<StubMemberError>(),
        Some(&val_source_override)
    );
    assert_eq!(built_default_params, expected_default);
    assert_eq!(
        built_default_error,
        ClaimVerifierError::family_refusal(expected_default)
    );
    assert_eq!(built_override_params, expected_override);
    assert_eq!(
        built_override_error,
        ClaimVerifierError::family_refusal(expected_override)
    );
} // mock_builders_use_documented_defaults_and_construct_via_family_refusal
