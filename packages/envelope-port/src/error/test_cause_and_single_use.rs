//! Unit tests for [`EnvelopeErrorCause`] member-source boxing, projections, reference downcasting, outer equality, and [`EnvelopeUnconsumedSingleUseInputs`] secret-free inspection, extraction, and constant-time test equality.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MlKem1024PairwiseWrapCoinsViewOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_wrap_coins_product,
};

use crate::declaration::{EnvelopeIdentifier, EnvelopeOperation};

use super::{
    EnvelopeCauseKind, EnvelopeErrorCause, EnvelopeErrorValidationFailure, EnvelopeRefusalDetail,
    EnvelopeRefusalKind, EnvelopeUnconsumedSingleUseInputs,
    EnvelopeUnconsumedSingleUseInputsOverrides, SampleEnvelopeMemberError,
    SampleEnvelopeMemberErrorOverrides, build_envelope_unconsumed_single_use_inputs,
    build_populated_envelope_unconsumed_single_use_inputs, build_sample_envelope_member_error,
};

/// Covers: CR-04@v3, IW-05@v2, BRANCH-CAUSE-MEMBER-SOURCE
/// Contract: EnvelopeErrorCause::from_member_error boxes a concrete member error with unique ownership, projects MemberSource and Some(member_source), returns None for refusal accessors, and formats member_source ahead of the inner Display text.
/// Arrange: build a SampleEnvelopeMemberError for MlweCat5 during Wrap.
/// Act: wrap via EnvelopeErrorCause::from_member_error and query cause_kind(), member_source(), refusal_detail(), refusal_kind(), and to_string().
/// Assert: cause_kind is MemberSource, member_source renders the inner Display string, refusal_detail and refusal_kind are None, and Display formats "member_source: sample envelope member `mlwe_cat5` failed during `wrap`".
#[test]
fn error_cause_member_source_boxes_typed_error_projects_kind_and_formats_display() {
    // Arrange
    let member_error = build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
        member: Some(EnvelopeIdentifier::MlweCat5),
        operation: Some(EnvelopeOperation::Wrap),
    });

    // Act
    let cause = EnvelopeErrorCause::from_member_error(member_error);
    let source_display = cause.member_source().map(ToString::to_string);

    // Assert
    assert_eq!(cause.cause_kind(), EnvelopeCauseKind::MemberSource);
    assert_eq!(
        source_display.as_deref(),
        Some("sample envelope member `mlwe_cat5` failed during `wrap`")
    );
    assert_eq!(cause.refusal_detail(), None);
    assert_eq!(cause.refusal_kind(), None);
    assert_eq!(
        cause.to_string(),
        "member_source: sample envelope member `mlwe_cat5` failed during `wrap`"
    );
} // error_cause_member_source_boxes_typed_error_projects_kind_and_formats_display

/// Covers: CR-04@v3, IW-05@v2, BRANCH-CAUSE-FAMILY-REFUSAL
/// Contract: EnvelopeErrorCause::RefusalDetail projects FamilyRefusal, None for member_source, Some(detail), Some(detail.kind()), and delegates Display directly to EnvelopeRefusalDetail::fmt.
/// Arrange: construct EnvelopeErrorCause::RefusalDetail carrying UnselectedIdentifier(MlKem1024).
/// Act: query cause_kind(), member_source(), refusal_detail(), refusal_kind(), and to_string().
/// Assert: cause_kind is FamilyRefusal, member_source is None, refusal_detail equals Some(&UnselectedIdentifier { identifier: MlKem1024 }), refusal_kind is Some(UnselectedIdentifier), and Display equals "unselected_identifier: `ml_kem_1024`".
#[test]
fn error_cause_refusal_detail_projects_family_refusal_and_delegates_display() {
    // Arrange
    let detail = EnvelopeRefusalDetail::UnselectedIdentifier {
        identifier: EnvelopeIdentifier::MlKem1024,
    };
    let cause = EnvelopeErrorCause::RefusalDetail(detail.clone());

    // Act
    let kind = cause.cause_kind();
    let has_member_source = cause.member_source().is_some();
    let projected_detail = cause.refusal_detail();
    let projected_refusal_kind = cause.refusal_kind();
    let rendered = cause.to_string();

    // Assert
    assert_eq!(kind, EnvelopeCauseKind::FamilyRefusal);
    assert!(!has_member_source);
    assert_eq!(projected_detail, Some(&detail));
    assert_eq!(
        projected_refusal_kind,
        Some(EnvelopeRefusalKind::UnselectedIdentifier)
    );
    assert_eq!(rendered, "unselected_identifier: `ml_kem_1024`");
} // error_cause_refusal_detail_projects_family_refusal_and_delegates_display

/// Covers: CR-04@v3, IW-05@v2, BRANCH-CAUSE-DOWNCAST-MATCH, BRANCH-CAUSE-DOWNCAST-MISMATCH-OR-REFUSAL
/// Contract: downcast_member_source_ref borrows Some(&E) when MemberSource holds runtime type E, and returns None when E does not match or when self is RefusalDetail.
/// Arrange: one MemberSource wrapping SampleEnvelopeMemberError(MlKem1024P384, Unwrap) and one RefusalDetail(LiveLeaseConflict).
/// Act: downcast the MemberSource as SampleEnvelopeMemberError and as EnvelopeErrorValidationFailure, and downcast the RefusalDetail as SampleEnvelopeMemberError.
/// Assert: matching downcast returns Some(&expected_member_error) while both mismatched-type and RefusalDetail downcasts return None.
#[test]
fn error_cause_downcasts_matching_member_source_and_returns_none_on_mismatch_or_refusal() {
    // Arrange
    let expected_member_error =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlKem1024P384),
            operation: Some(EnvelopeOperation::Unwrap),
        });
    let member_cause = EnvelopeErrorCause::from_member_error(expected_member_error.clone());
    let refusal_cause = EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::LiveLeaseConflict);

    // Act
    let matched = member_cause.downcast_member_source_ref::<SampleEnvelopeMemberError>();
    let mismatched = member_cause.downcast_member_source_ref::<EnvelopeErrorValidationFailure>();
    let from_refusal = refusal_cause.downcast_member_source_ref::<SampleEnvelopeMemberError>();

    // Assert
    assert_eq!(matched, Some(&expected_member_error));
    assert_eq!(mismatched, None);
    assert_eq!(from_refusal, None);
} // error_cause_downcasts_matching_member_source_and_returns_none_on_mismatch_or_refusal

/// Covers: CR-04@v3, IW-05@v2, BRANCH-CAUSE-OUTER-EQUALITY
/// Contract: outer PartialEq on EnvelopeErrorCause matches any two MemberSource arms regardless of opaque inner payload, compares RefusalDetail arms by value, and returns false across differing arms.
/// Arrange: two MemberSource causes carrying distinct concrete error types, two equal RefusalDetail causes, and a third distinct RefusalDetail cause.
/// Act: compare pairs across (MemberSource, MemberSource), matching and non-matching (RefusalDetail, RefusalDetail), and mixed arms.
/// Assert: both MemberSource causes compare equal, matching RefusalDetail causes compare equal, differing RefusalDetail causes compare unequal, and mixed arms compare unequal.
#[test]
fn error_cause_outer_equality_matches_member_source_arm_presence_and_compares_refusal_details() {
    // Arrange
    let first_member = EnvelopeErrorCause::from_member_error(build_sample_envelope_member_error(
        SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::GenerateKeys),
        },
    ));
    let second_member =
        EnvelopeErrorCause::from_member_error(EnvelopeErrorValidationFailure::UnknownWireCode {
            domain: super::EnvelopeErrorDomain::Disposition,
            wire_code: 0,
        });
    let refusal_a1 = EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::KeyPayloadMismatch);
    let refusal_a2 = EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::KeyPayloadMismatch);
    let refusal_b = EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::LiveLeaseConflict);

    // Act
    // Assert
    assert_eq!(first_member, second_member);
    assert_eq!(refusal_a1, refusal_a2);
    assert_ne!(refusal_a1, refusal_b);
    assert_ne!(first_member, refusal_a1);
    assert_ne!(refusal_a1, first_member);
} // error_cause_outer_equality_matches_member_source_arm_presence_and_compares_refusal_details

/// Covers: CR-04@v3, IW-05@v2, BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-EXTRACT
/// Contract: EnvelopeUnconsumedSingleUseInputs::empty and from_wrap_coins expose non-consuming presence and form-descriptor checks, render form-descriptor-only Debug and Display, and return the intact WrapCoinsProduct by move on into_wrap_coins.
/// Arrange: an empty EnvelopeUnconsumedSingleUseInputs and a populated bundle carrying Q17g MlKem1024PairwiseSecretSync hedged coin m with ASCII marker "UNCONSUMED_WRAP_COINS_SECRET_32!".
/// Act: inspect has_any() and wrap_coins_form(), format Debug and Display on both bundles, and extract WrapCoinsProduct by move via into_wrap_coins().
/// Assert: empty reports false/None across presence, form, and extraction with "wrap_coins_form: None" in Debug and "unconsumed_wrap_coins=none" in Display; populated reports true/Some(MlKem1024PairwiseSecretSync), omits the secret marker in Debug/Display with canonical Display summary, and into_wrap_coins() recovers the exact WrapCoinsProduct.
#[test]
fn unconsumed_single_use_inputs_inspect_extract_and_format_without_secret_leakage() {
    // Arrange
    let empty_bundle = EnvelopeUnconsumedSingleUseInputs::empty();
    let secret_marker_bytes = b"UNCONSUMED_WRAP_COINS_SECRET_32!".to_vec();
    let coin_m_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(secret_marker_bytes.clone()),
    });
    let coin_m_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(secret_marker_bytes),
    });
    let arranged_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                transcript_digest: Some([0x31_u8; BYTES64_IDENTIFIER_BYTES]),
                hedged_mlkem_coin_m: Some(coin_m_a),
            }),
        )),
    });
    let expected_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                transcript_digest: Some([0x31_u8; BYTES64_IDENTIFIER_BYTES]),
                hedged_mlkem_coin_m: Some(coin_m_b),
            }),
        )),
    });
    let populated_bundle = EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(arranged_coins);

    // Act
    let empty_debug = format!("{empty_bundle:?}");
    let empty_display = format!("{empty_bundle}");
    let populated_has_any = populated_bundle.has_any();
    let populated_form = populated_bundle.wrap_coins_form();
    let populated_debug = format!("{populated_bundle:?}");
    let populated_display = format!("{populated_bundle}");
    let extracted_empty = empty_bundle.into_wrap_coins();
    let extracted_populated = populated_bundle.into_wrap_coins();

    // Assert
    assert!(!EnvelopeUnconsumedSingleUseInputs::empty().has_any());
    assert_eq!(
        EnvelopeUnconsumedSingleUseInputs::empty().wrap_coins_form(),
        None
    );
    assert!(empty_debug.contains("wrap_coins_form: None"));
    assert_eq!(empty_display, "unconsumed_wrap_coins=none");
    assert!(populated_has_any);
    assert_eq!(
        populated_form,
        Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync)
    );
    assert!(!populated_debug.contains("UNCONSUMED_WRAP_COINS_SECRET_32!"));
    assert!(!populated_display.contains("UNCONSUMED_WRAP_COINS_SECRET_32!"));
    assert_eq!(
        populated_display,
        "unconsumed_wrap_coins=wrap_coins_ml_kem_1024_pairwise_secret_sync"
    );
    assert_eq!(extracted_empty, None);
    assert_eq!(extracted_populated, Some(expected_coins));
} // unconsumed_single_use_inputs_inspect_extract_and_format_without_secret_leakage

/// Covers: CR-04@v3, IW-05@v2, BRANCH-UNCONSUMED-INPUTS-TEST-EQUALITY
/// Contract: under test and test-support configurations, EnvelopeUnconsumedSingleUseInputs::eq compares both form descriptor and secret content in constant time.
/// Arrange: two empty bundles, two identically populated MlKem1024PairwiseSecretSync bundles, one MlKem1024PairwiseSecretSync bundle differing in secret coin bytes, and one recipient C12MpCat5AssetMlwe bundle.
/// Act: compare empty-vs-empty, matching populated, same-form different-secret, different-form, and empty-vs-populated bundles.
/// Assert: empty-vs-empty and identical form-and-content bundles compare equal; same-form different-secret, different-form, and empty-vs-populated bundles compare unequal.
#[test]
fn unconsumed_single_use_inputs_compare_constant_time_form_and_content_in_tests() {
    // Arrange
    let empty_a = build_envelope_unconsumed_single_use_inputs(
        EnvelopeUnconsumedSingleUseInputsOverrides::default(),
    );
    let empty_b = build_envelope_unconsumed_single_use_inputs(
        EnvelopeUnconsumedSingleUseInputsOverrides::default(),
    );
    let matching_a = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        },
    );
    let matching_b = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        },
    );
    let distinct_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(vec![0xEE_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES]),
    });
    let same_form_different_secret = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_wrap_coins_view(
                    MlKem1024PairwiseWrapCoinsViewOverrides {
                        hedged_mlkem_coin_m: Some(distinct_secret),
                        ..MlKem1024PairwiseWrapCoinsViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let different_form = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        },
    );

    // Act
    // Assert
    assert_eq!(empty_a, empty_b);
    assert_eq!(matching_a, matching_b);
    assert_ne!(matching_a, same_form_different_secret);
    assert_ne!(matching_a, different_form);
    assert_ne!(empty_a, matching_a);
} // unconsumed_single_use_inputs_compare_constant_time_form_and_content_in_tests
