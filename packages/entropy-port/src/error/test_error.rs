//! Unit tests proving [`EntropyError`] construction, inspection, opaque member-source downcasting, outer equality, secret-free diagnostics, and `std::error::Error` chaining.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use crate::declaration::{
    EncodeEntropyDrawParamsOverrides, EntropyDeclarationError, EntropyDrawFormDescriptorOverrides,
    EntropyDrawProduct, EntropyDrawViewOverrides, build_entropy_draw_form_descriptor,
    build_entropy_draw_product, build_entropy_draw_view,
};

use super::interface::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyErrorCause, EntropyRefusalDetail,
    EntropySlot,
};
use super::mock::{
    EntropyErrorConstructorParamsOverrides, EntropyMemberSourceParamsOverrides,
    EntropyRefusalParamsOverrides, build_entropy_error, build_entropy_error_constructor_params,
    build_entropy_member_source_params, build_entropy_refusal_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05, BRANCH-ERROR-NEW-FROM-PARAMS, BRANCH-ERROR-INSPECT-DISPOSITION, BRANCH-ERROR-INSPECT-CAUSE-KIND
/// Contract: EntropyError::new moves disposition and cause into thread-safe private custody and exposes disposition() and cause_kind().
/// Arrange: EntropyErrorConstructorParams overridden to AmbiguousInFlightFailure with an opaque EntropyDeclarationError member source, alongside default ValueRefusal builder counterfactual.
/// Act: construct EntropyError via EntropyError::new and inspect disposition(), cause_kind(), and downcast_member_source.
/// Assert: constructed error is Send + Sync + 'static, exposes AmbiguousInFlightFailure and MemberSource, recovers UnknownIdentifierSpelling, and differs from the default ValueRefusal RefusalDetail error.
#[test]
fn entropy_error_new_from_constructor_params_binds_disposition_and_cause() {
    // Arrange
    assert_send_sync_static::<EntropyError>();
    let params = build_entropy_error_constructor_params(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
        cause: Some(EntropyErrorCause::member_source(
            EntropyDeclarationError::UnknownIdentifierSpelling,
        )),
    });
    let counterfactual_default = build_entropy_error(Default::default());

    // Act
    let error = EntropyError::new(params);

    // Assert
    assert_eq!(
        error.disposition(),
        EntropyDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(error.cause_kind(), EntropyCauseKind::MemberSource);
    assert_eq!(
        error.downcast_member_source::<EntropyDeclarationError>(),
        Some(&EntropyDeclarationError::UnknownIdentifierSpelling)
    );
    assert_eq!(
        counterfactual_default.disposition(),
        EntropyDisposition::ValueRefusal
    );
    assert_eq!(
        counterfactual_default.cause_kind(),
        EntropyCauseKind::RefusalDetail
    );
    assert_ne!(error, counterfactual_default);
} // entropy_error_new_from_constructor_params_binds_disposition_and_cause

/// Covers: CR-05, BRANCH-ERROR-FROM-MEMBER-SOURCE, BRANCH-ERROR-INSPECT-HAS-MEMBER-SOURCE-TRUE, BRANCH-ERROR-RECOVER-MEMBER-SOURCE-TYPE-MATCH
/// Contract: EntropyError::from_member_source boxes concrete member errors, reports has_member_source() == true and refusal_detail() == None, and recovers &E on matching downcast_member_source::<E>.
/// Arrange: EntropyMemberSourceParams carrying EntropyDeclarationError::ZeroDrawByteLength under SettledPostEffectFailure.
/// Act: construct EntropyError via from_member_source and evaluate outer equality, has_member_source, refusal_detail, member_source, and downcast_member_source.
/// Assert: outer error equals expected SettledPostEffectFailure MemberSource error, has_member_source is true, refusal_detail is None, member_source is Some, and downcast recovers &ZeroDrawByteLength.
#[test]
fn entropy_error_from_member_source_boxes_opaque_source_and_reports_no_refusal_detail() {
    // Arrange
    let params = build_entropy_member_source_params(
        EntropyDeclarationError::ZeroDrawByteLength,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::SettledPostEffectFailure),
        },
    );
    let expected_outer = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::SettledPostEffectFailure),
        cause: Some(EntropyErrorCause::member_source(
            EntropyDeclarationError::ZeroDrawByteLength,
        )),
    });

    // Act
    let error = EntropyError::from_member_source(params);

    // Assert
    assert_eq!(error, expected_outer);
    assert_eq!(
        error.disposition(),
        EntropyDisposition::SettledPostEffectFailure
    );
    assert_eq!(error.cause_kind(), EntropyCauseKind::MemberSource);
    assert!(error.has_member_source());
    assert_eq!(error.refusal_detail(), None);
    assert!(error.member_source().is_some());
    assert_eq!(
        error.downcast_member_source::<EntropyDeclarationError>(),
        Some(&EntropyDeclarationError::ZeroDrawByteLength)
    );
} // entropy_error_from_member_source_boxes_opaque_source_and_reports_no_refusal_detail

/// Covers: CR-05, BRANCH-ERROR-FROM-REFUSAL-DETAIL, BRANCH-ERROR-INSPECT-HAS-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-NO-MEMBER-SOURCE
/// Contract: EntropyError::from_refusal_detail wraps family-level EntropyRefusalDetail, reports has_member_source() == false and refusal_detail() == Some(&detail), and returns None from member_source and downcast_member_source.
/// Arrange: EntropyRefusalParams overridden to PreEffectFailure and EntropyRefusalDetail::LiveLeaseConflict.
/// Act: construct EntropyError via from_refusal_detail and evaluate outer equality, has_member_source, refusal_detail, member_source, and downcast_member_source.
/// Assert: outer error equals expected PreEffectFailure LiveLeaseConflict error, has_member_source is false, refusal_detail is Some(&LiveLeaseConflict), and both member_source and downcast_member_source return None.
#[test]
fn entropy_error_from_refusal_detail_preserves_detail_and_reports_no_member_source() {
    // Arrange
    let params = build_entropy_refusal_params(EntropyRefusalParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
    });
    let expected_outer = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::refusal_detail(
            EntropyRefusalDetail::LiveLeaseConflict,
        )),
    });

    // Act
    let error = EntropyError::from_refusal_detail(params);

    // Assert
    assert_eq!(error, expected_outer);
    assert_eq!(error.disposition(), EntropyDisposition::PreEffectFailure);
    assert_eq!(error.cause_kind(), EntropyCauseKind::RefusalDetail);
    assert!(!error.has_member_source());
    assert_eq!(
        error.refusal_detail(),
        Some(&EntropyRefusalDetail::LiveLeaseConflict)
    );
    assert!(error.member_source().is_none());
    assert_eq!(
        error.downcast_member_source::<EntropyDeclarationError>(),
        None
    );
} // entropy_error_from_refusal_detail_preserves_detail_and_reports_no_member_source

/// Covers: CR-05, BRANCH-ERROR-RECOVER-MEMBER-SOURCE-TYPE-MISMATCH
/// Contract: downcast_member_source::<E> returns None when the boxed runtime error type differs from E while member_source() remains Some and the stored source remains intact.
/// Arrange: EntropyError constructed from EntropyDeclarationError::ZeroMinDrawByteLength.
/// Act: inspect member_source(), attempt downcast_member_source::<SecretWrapperError>(), and then downcast_member_source::<EntropyDeclarationError>().
/// Assert: member_source() returns Some, mismatched SecretWrapperError downcast returns None, and subsequent EntropyDeclarationError downcast still recovers &ZeroMinDrawByteLength.
#[test]
fn entropy_error_downcast_member_source_rejects_mismatched_type_without_altering_source() {
    // Arrange
    let error = EntropyError::from_member_source(build_entropy_member_source_params(
        EntropyDeclarationError::ZeroMinDrawByteLength,
        Default::default(),
    ));

    // Act
    let untyped_source = error.member_source();
    let mismatched = error.downcast_member_source::<SecretWrapperError>();
    let matched = error.downcast_member_source::<EntropyDeclarationError>();

    // Assert
    assert!(untyped_source.is_some());
    assert_eq!(mismatched, None);
    assert_eq!(
        matched,
        Some(&EntropyDeclarationError::ZeroMinDrawByteLength)
    );
} // entropy_error_downcast_member_source_rejects_mismatched_type_without_altering_source

/// Covers: CR-05, BRANCH-ERROR-EQ-DISPOSITION-MISMATCH, BRANCH-ERROR-EQ-CAUSE-ARM-MISMATCH, BRANCH-ERROR-EQ-BOTH-MEMBER-SOURCES, BRANCH-ERROR-EQ-REFUSAL-DETAIL-MATCH, BRANCH-ERROR-EQ-REFUSAL-DETAIL-MISMATCH
/// Contract: EntropyError::eq compares disposition, cause arm, and structural EntropyRefusalDetail equality while treating two same-disposition MemberSource errors as outer-equal regardless of opaque runtime error types.
/// Arrange: table of EntropyError pairs spanning disposition mismatches, MemberSource-vs-RefusalDetail mismatches, distinct runtime member sources under identical disposition, matching refusal details, and mismatched refusal details.
/// Act: evaluate PartialEq::eq across every pair in the table.
/// Assert: only matching-disposition MemberSource pairs and matching-disposition identical-detail RefusalDetail pairs compare equal.
#[test]
fn entropy_error_partial_eq_evaluates_disposition_cause_arm_and_refusal_detail_excluding_opaque_sources()
 {
    // Arrange
    let cases = [
        (
            "BRANCH-ERROR-EQ-DISPOSITION-MISMATCH:refusal_dispositions_differ",
            build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
                cause: Some(EntropyErrorCause::refusal_detail(
                    EntropyRefusalDetail::LiveLeaseConflict,
                )),
            }),
            build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
                cause: Some(EntropyErrorCause::refusal_detail(
                    EntropyRefusalDetail::LiveLeaseConflict,
                )),
            }),
            false,
        ),
        (
            "BRANCH-ERROR-EQ-DISPOSITION-MISMATCH:member_source_dispositions_differ",
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::ZeroDrawByteLength,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::ZeroDrawByteLength,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
                },
            )),
            false,
        ),
        (
            "BRANCH-ERROR-EQ-CAUSE-ARM-MISMATCH:member_vs_refusal",
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::ZeroDrawByteLength,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
            EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                },
            )),
            false,
        ),
        (
            "BRANCH-ERROR-EQ-CAUSE-ARM-MISMATCH:refusal_vs_member",
            EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                },
            )),
            EntropyError::from_member_source(build_entropy_member_source_params(
                SecretWrapperError::EmptyDigestKey,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
            false,
        ),
        (
            "BRANCH-ERROR-EQ-BOTH-MEMBER-SOURCES:distinct_runtime_member_error_types",
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::ZeroDrawByteLength,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
            EntropyError::from_member_source(build_entropy_member_source_params(
                SecretWrapperError::EmptyDigestKey,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
            true,
        ),
        (
            "BRANCH-ERROR-EQ-REFUSAL-DETAIL-MATCH:same_disposition_and_detail",
            EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                        expected_slot: EntropySlot::RandomBytes,
                    }),
                },
            )),
            EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                        expected_slot: EntropySlot::RandomBytes,
                    }),
                },
            )),
            true,
        ),
        (
            "BRANCH-ERROR-EQ-REFUSAL-DETAIL-MISMATCH:different_refusal_variants",
            EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                        expected_slot: EntropySlot::Request,
                    }),
                },
            )),
            EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    detail: Some(EntropyRefusalDetail::KeyPayloadMismatch),
                },
            )),
            false,
        ),
    ];

    for (case_name, left, right, expected_equal) in cases {
        // Act
        let actual_equal = left == right;

        // Assert
        assert_eq!(actual_equal, expected_equal, "{case_name}");
    }
} // entropy_error_partial_eq_evaluates_disposition_cause_arm_and_refusal_detail_excluding_opaque_sources

/// Test-only member error holding a [`SecretWrapper`] and an [`EntropyDrawProduct`] to prove descriptor-only redaction through [`EntropyError`] `Debug` and `Display`.
#[derive(Debug)]
struct SecretHoldingMemberError(SecretWrapper, EntropyDrawProduct);

impl std::fmt::Display for SecretHoldingMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "adapter custody failure ({}, {})", self.0, self.1)
    }
}

impl std::error::Error for SecretHoldingMemberError {}

/// Covers: CR-05, BRANCH-ERROR-FORMAT-MEMBER-SOURCE, BRANCH-ERROR-FORMAT-REFUSAL-DETAIL
/// Contract: EntropyError formats secret-free Debug and Display output for both MemberSource (preserving descriptor-only rendering of SecretWrapper and EntropyDrawProduct) and RefusalDetail arms.
/// Arrange: MemberSource error carrying ZeroDrawByteLength, MemberSource error carrying SecretWrapper and EntropyDrawProduct populated with canary secret bytes, and RefusalDetail error carrying ReceiptFormRefusal on RandomBytes.
/// Act: format all three EntropyError values through std::fmt::Debug and std::fmt::Display.
/// Assert: exact Debug struct fields and Display messages match independent literals, and zero canary secret bytes appear in Debug or Display output.
#[test]
fn entropy_error_debug_and_display_render_secret_free_diagnostics_for_member_sources_and_refusal_details()
 {
    // Arrange
    let plain_member_error = EntropyError::from_member_source(build_entropy_member_source_params(
        EntropyDeclarationError::ZeroDrawByteLength,
        Default::default(),
    ));
    let secret_bearing_member_error =
        EntropyError::from_member_source(build_entropy_member_source_params(
            SecretHoldingMemberError(
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: 16,
                    }),
                    secret_bytes: Some(b"RAW_SECRET_16BYT".to_vec()),
                }),
                build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
                    form_descriptor: Some(build_entropy_draw_form_descriptor(
                        EntropyDrawFormDescriptorOverrides {
                            draw_byte_length: Some(16),
                        },
                    )),
                    view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                        random_bytes: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                                    declared_byte_length: 16,
                                }),
                                secret_bytes: Some(b"RAW_DRAW_16BYTES".to_vec()),
                            },
                        )),
                    })),
                }),
            ),
            Default::default(),
        ));
    let refusal_error = EntropyError::from_refusal_detail(build_entropy_refusal_params(
        EntropyRefusalParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::RandomBytes,
            }),
        },
    ));

    // Act
    let plain_display = format!("{plain_member_error}");
    let plain_debug = format!("{plain_member_error:?}");
    let secret_display = format!("{secret_bearing_member_error}");
    let secret_debug = format!("{secret_bearing_member_error:?}");
    let refusal_display = format!("{refusal_error}");
    let refusal_debug = format!("{refusal_error:?}");

    // Assert
    assert_eq!(
        plain_display,
        "entropy error (pre_effect_failure): entropy draw byte length must be at least 1"
    );
    assert_eq!(
        plain_debug,
        "EntropyError { disposition: PreEffectFailure, cause_kind: MemberSource, source: ZeroDrawByteLength }"
    );
    assert!(!secret_display.contains("RAW_SECRET"));
    assert!(!secret_display.contains("RAW_DRAW"));
    assert!(!secret_debug.contains("RAW_SECRET"));
    assert!(!secret_debug.contains("RAW_DRAW"));
    assert!(secret_display.contains("entropy error (pre_effect_failure): adapter custody failure"));
    assert!(secret_display.contains("EntropyDrawProduct(entropy_draw:secret_random_bytes:16B)"));
    assert!(secret_debug.contains("cause_kind: MemberSource"));
    assert_eq!(
        refusal_display,
        "entropy error (value_refusal): entropy receipt form refusal on slot random_bytes"
    );
    assert_eq!(
        refusal_debug,
        "EntropyError { disposition: ValueRefusal, cause_kind: RefusalDetail, detail: ReceiptFormRefusal { expected_slot: RandomBytes } }"
    );
} // entropy_error_debug_and_display_render_secret_free_diagnostics_for_member_sources_and_refusal_details

/// Covers: CR-05, BRANCH-ERROR-STD-SOURCE-MEMBER, BRANCH-ERROR-STD-SOURCE-REFUSAL-DETAIL
/// Contract: std::error::Error::source borrows &**source on MemberSource for standard error-chain traversal and downcasting, and returns None on RefusalDetail including ReplayedFailure.
/// Arrange: MemberSource EntropyError carrying IdempotencyPrimitiveError::ZeroFencingToken and RefusalDetail EntropyError carrying ReplayedFailure over a SettlementOutcomeEnvelope.
/// Act: evaluate std::error::Error::source on both EntropyError values and downcast the MemberSource chain target.
/// Assert: MemberSource Error::source downcasts to Some(&IdempotencyPrimitiveError::ZeroFencingToken), and RefusalDetail Error::source returns None.
#[test]
fn entropy_error_std_error_source_exposes_member_source_and_hides_refusal_details() {
    // Arrange
    let member_error = EntropyError::from_member_source(build_entropy_member_source_params(
        IdempotencyPrimitiveError::ZeroFencingToken,
        Default::default(),
    ));
    let replayed_refusal_error = EntropyError::from_refusal_detail(build_entropy_refusal_params(
        EntropyRefusalParamsOverrides {
            disposition: Some(EntropyDisposition::SettledPostEffectFailure),
            detail: Some(EntropyRefusalDetail::ReplayedFailure {
                outcome: build_settlement_outcome_envelope(Default::default()),
            }),
        },
    ));

    // Act
    let member_std_source = member_error
        .source()
        .and_then(|source| source.downcast_ref::<IdempotencyPrimitiveError>())
        .copied();
    let refusal_std_source = replayed_refusal_error.source();

    // Assert
    assert_eq!(
        member_std_source,
        Some(IdempotencyPrimitiveError::ZeroFencingToken)
    );
    assert!(refusal_std_source.is_none());
} // entropy_error_std_error_source_exposes_member_source_and_hides_refusal_details
