//! Unit tests for [`super::FilesystemError`] construction, opaque member-source downcasting, pre-custody input decomposition, outer equality, construction errors, and `test-support` builders and `proptest` strategies in [`super`].

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_settlement_outcome_envelope;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot};

use super::{
    FilesystemCauseKind, FilesystemDisposition, FilesystemError, FilesystemErrorCause,
    FilesystemErrorConstructionErrorOverrides, FilesystemErrorConstructionReason,
    FilesystemErrorConstructorParamsOverrides, FilesystemErrorOverrides,
    FilesystemRecoveredInputsOverrides, FilesystemRefusalDetail, FilesystemRefusalKind,
    FilesystemStageErrorContextError, FilesystemStageErrorContextOverrides,
    SyntheticFilesystemMemberError, SyntheticFilesystemMemberErrorOverrides,
    build_filesystem_error, build_filesystem_error_construction_error,
    build_filesystem_error_constructor_params, build_filesystem_recovered_inputs,
    build_filesystem_stage_error_context, build_filesystem_unconsumed_inputs,
    build_synthetic_filesystem_member_error,
};

/// Covers: SI-05, BRANCH-ERROR-TRY-NEW-RECEIPT-FORM-REQUIRES-VALUE-REFUSAL
/// Contract: FilesystemError::try_new refuses pairing ReceiptFormRefusal with any non-ValueRefusal disposition and preserves passed recovered inputs unconsumed inside FilesystemErrorConstructionError.
/// Arrange: ReceiptFormRefusal paired with PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure, each carrying recovered single-use inputs.
/// Act: invoke FilesystemError::try_new for each non-ValueRefusal disposition, compare against the whole expected FilesystemErrorConstructionError, and extract unconsumed_inputs.
/// Assert: every call returns ReceiptFormRefusalRequiresValueRefusal { disposition } and preserves the unconsumed single-use wrapper intact.
#[test]
fn filesystem_error_try_new_refuses_non_value_refusal_on_receipt_form_and_recovers_inputs() {
    // Arrange
    let disallowed_dispositions = [
        FilesystemDisposition::PreEffectFailure,
        FilesystemDisposition::SettledPostEffectFailure,
        FilesystemDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    for disposition in disallowed_dispositions {
        let params =
            build_filesystem_error_constructor_params(FilesystemErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(FilesystemErrorCause::RefusalDetail(
                    FilesystemRefusalDetail::ReceiptFormRefusal {
                        expected_slot: FilesystemInputSlot::AtomicWritePayload,
                    },
                )),
                optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                    Default::default(),
                ))),
                ..Default::default()
            });
        let expected_err =
            build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
                reason: Some(
                    FilesystemErrorConstructionReason::ReceiptFormRefusalRequiresValueRefusal {
                        disposition,
                    },
                ),
                unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(Default::default())),
            });
        let actual_err = FilesystemError::try_new(params)
            .expect_err("ReceiptFormRefusal with non-ValueRefusal must fail");

        // Assert
        assert_eq!(actual_err, expected_err);
        let extracted = actual_err.into_unconsumed_inputs();
        assert_eq!(extracted.single_use_wrappers.len(), 1);
    }
} // filesystem_error_try_new_refuses_non_value_refusal_on_receipt_form_and_recovers_inputs

/// Covers: SI-05, BRANCH-ERROR-TRY-NEW-PRE-EFFECT-REFUSAL-POST-EFFECT-DISPOSITION
/// Contract: FilesystemError::try_new refuses pairing UnselectedIdentifier, LiveLeaseConflict, or KeyPayloadMismatch with SettledPostEffectFailure or AmbiguousInFlightFailure and preserves recovered inputs intact.
/// Arrange: UnselectedIdentifier, LiveLeaseConflict, and KeyPayloadMismatch paired with SettledPostEffectFailure and AmbiguousInFlightFailure alongside recovered inputs.
/// Act: invoke FilesystemError::try_new across all six disallowed pairs and extract unconsumed_inputs.
/// Assert: every call returns PreEffectRefusalDisallowedForPostEffectDisposition { refusal_kind, disposition } with intact unconsumed wrappers.
#[test]
fn filesystem_error_try_new_refuses_post_effect_dispositions_on_pre_effect_refusals_and_recovers_inputs()
 {
    // Arrange
    let pre_effect_details = [
        FilesystemRefusalDetail::UnselectedIdentifier {
            identifier: FilesystemIdentifier::Os,
        },
        FilesystemRefusalDetail::LiveLeaseConflict,
        FilesystemRefusalDetail::KeyPayloadMismatch,
    ];
    let post_dispositions = [
        FilesystemDisposition::SettledPostEffectFailure,
        FilesystemDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    for detail in &pre_effect_details {
        for disposition in post_dispositions {
            let params = build_filesystem_error_constructor_params(
                FilesystemErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    cause: Some(FilesystemErrorCause::RefusalDetail(detail.clone())),
                    optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                        Default::default(),
                    ))),
                    ..Default::default()
                },
            );
            let expected_err = build_filesystem_error_construction_error(
                FilesystemErrorConstructionErrorOverrides {
                    reason: Some(
                        FilesystemErrorConstructionReason::PreEffectRefusalDisallowedForPostEffectDisposition {
                            refusal_kind: detail.kind(),
                            disposition,
                        },
                    ),
                    unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(Default::default())),
                },
            );
            let actual_err = FilesystemError::try_new(params)
                .expect_err("pre-effect refusal with post-effect disposition must fail");

            // Assert
            assert_eq!(actual_err, expected_err);
            assert_eq!(
                actual_err
                    .into_unconsumed_inputs()
                    .single_use_wrappers
                    .len(),
                1
            );
        }
    }
} // filesystem_error_try_new_refuses_post_effect_dispositions_on_pre_effect_refusals_and_recovers_inputs

/// Covers: PR-04, BRANCH-ERROR-TRY-NEW-SETTLED-REFUSAL-AMBIGUOUS-DISPOSITION
/// Contract: FilesystemError::try_new refuses pairing ReplayedFailure or AlreadyClaimedSingleUseOutput with AmbiguousInFlightFailure and preserves any passed recovered inputs intact.
/// Arrange: ReplayedFailure and AlreadyClaimedSingleUseOutput paired with AmbiguousInFlightFailure and recovered single-use inputs.
/// Act: invoke FilesystemError::try_new on both settled refusal details under AmbiguousInFlightFailure.
/// Assert: both calls return SettledRefusalDisallowedForAmbiguousDisposition { refusal_kind } and preserve unconsumed single-use inputs.
#[test]
fn filesystem_error_try_new_refuses_ambiguous_disposition_on_settled_refusals_and_recovers_inputs()
{
    // Arrange
    let settled_details = [
        FilesystemRefusalDetail::ReplayedFailure {
            outcome: build_settlement_outcome_envelope(Default::default()),
        },
        FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    for detail in settled_details {
        let refusal_kind = detail.kind();
        let params =
            build_filesystem_error_constructor_params(FilesystemErrorConstructorParamsOverrides {
                disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
                cause: Some(FilesystemErrorCause::RefusalDetail(detail)),
                optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                    Default::default(),
                ))),
                ..Default::default()
            });
        let expected_err = build_filesystem_error_construction_error(
            FilesystemErrorConstructionErrorOverrides {
                reason: Some(
                    FilesystemErrorConstructionReason::SettledRefusalDisallowedForAmbiguousDisposition {
                        refusal_kind,
                    },
                ),
                unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(Default::default())),
            },
        );
        let actual_err = FilesystemError::try_new(params)
            .expect_err("settled refusal with AmbiguousInFlightFailure must fail");

        // Assert
        assert_eq!(actual_err, expected_err);
        assert_eq!(
            actual_err
                .into_unconsumed_inputs()
                .single_use_wrappers
                .len(),
            1
        );
    }
} // filesystem_error_try_new_refuses_ambiguous_disposition_on_settled_refusals_and_recovers_inputs

/// Covers: PR-04, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-FORBIDS-RECOVERED-INPUTS
/// Contract: FilesystemError::try_new refuses attaching recovered pre-custody inputs to SettledPostEffectFailure or AmbiguousInFlightFailure even when cause compatibility holds, returning the wrappers unconsumed.
/// Arrange: MemberSource cause paired with SettledPostEffectFailure and AmbiguousInFlightFailure, each carrying Some(FilesystemRecoveredInputs).
/// Act: invoke FilesystemError::try_new for both post-custody dispositions.
/// Assert: both calls return PostCustodyDispositionForbidsRecoveredInputs { disposition } with intact unconsumed wrappers.
#[test]
fn filesystem_error_try_new_refuses_recovered_inputs_on_post_custody_dispositions_and_preserves_inputs()
 {
    // Arrange
    let post_custody_dispositions = [
        FilesystemDisposition::SettledPostEffectFailure,
        FilesystemDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    for disposition in post_custody_dispositions {
        let params =
            build_filesystem_error_constructor_params(FilesystemErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                    Default::default(),
                ))),
                ..Default::default()
            });
        let expected_err = build_filesystem_error_construction_error(
            FilesystemErrorConstructionErrorOverrides {
                reason: Some(
                    FilesystemErrorConstructionReason::PostCustodyDispositionForbidsRecoveredInputs {
                        disposition,
                    },
                ),
                unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(Default::default())),
            },
        );
        let actual_err = FilesystemError::try_new(params)
            .expect_err("post-custody disposition must reject recovered inputs");

        // Assert
        assert_eq!(actual_err, expected_err);
        assert_eq!(
            actual_err
                .into_unconsumed_inputs()
                .single_use_wrappers
                .len(),
            1
        );
    }
} // filesystem_error_try_new_refuses_recovered_inputs_on_post_custody_dispositions_and_preserves_inputs

/// Covers: SI-05, BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-FORBIDS-RECOVERED-INPUTS
/// Contract: FilesystemError::try_new refuses attaching recovered inputs to ReplayedFailure or AlreadyClaimedSingleUseOutput even under ValueRefusal and returns the wrappers unconsumed.
/// Arrange: ReplayedFailure and AlreadyClaimedSingleUseOutput under ValueRefusal carrying Some(FilesystemRecoveredInputs).
/// Act: invoke FilesystemError::try_new for both settled/claim-once refusal details.
/// Assert: both calls return RefusalDetailForbidsRecoveredInputs { refusal_kind } with intact unconsumed wrappers.
#[test]
fn filesystem_error_try_new_refuses_recovered_inputs_on_replayed_or_already_claimed_refusals() {
    // Arrange
    let details = [
        FilesystemRefusalDetail::ReplayedFailure {
            outcome: build_settlement_outcome_envelope(Default::default()),
        },
        FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    for detail in details {
        let refusal_kind = detail.kind();
        let params =
            build_filesystem_error_constructor_params(FilesystemErrorConstructorParamsOverrides {
                disposition: Some(FilesystemDisposition::ValueRefusal),
                cause: Some(FilesystemErrorCause::RefusalDetail(detail)),
                optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                    Default::default(),
                ))),
                ..Default::default()
            });
        let expected_err =
            build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
                reason: Some(
                    FilesystemErrorConstructionReason::RefusalDetailForbidsRecoveredInputs {
                        refusal_kind,
                    },
                ),
                unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(Default::default())),
            });
        let actual_err = FilesystemError::try_new(params).expect_err(
            "ReplayedFailure and AlreadyClaimedSingleUseOutput forbid recovered inputs",
        );

        // Assert
        assert_eq!(actual_err, expected_err);
        assert_eq!(
            actual_err
                .into_unconsumed_inputs()
                .single_use_wrappers
                .len(),
            1
        );
    }
} // filesystem_error_try_new_refuses_recovered_inputs_on_replayed_or_already_claimed_refusals

/// Covers: SI-05, PR-04, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST-HIT
/// Contract: FilesystemError holding MemberSource exposes FilesystemCauseKind::MemberSource, Some(source) on member_source and Error::source, None on refusal_detail/refusal_kind, and downcasts to Some(&E) for the concrete member error type.
/// Arrange: FilesystemError constructed with PreEffectFailure and MemberSource carrying a custom SyntheticFilesystemMemberError.
/// Act: inspect disposition, stage_context, cause, cause_kind, refusal_detail, refusal_kind, member_source, Error::source, and downcast_member_source_ref::<SyntheticFilesystemMemberError>.
/// Assert: member_source and Error::source are Some, refusal_detail and refusal_kind are None, and downcast_member_source_ref returns Some(&expected_member).
#[test]
fn filesystem_error_member_source_exposes_error_source_and_downcasts_matching_type() {
    // Arrange
    let expected_member =
        build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
            label: Some("rename-permission-denied".to_owned()),
            code: Some(403),
        });
    let expected_ctx = build_filesystem_stage_error_context(Default::default());
    let err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        stage_context: Some(expected_ctx.clone()),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_member.clone(),
        ))),
        optional_recovered_inputs: Some(None),
    });

    // Act
    let downcast_hit = err.downcast_member_source_ref::<SyntheticFilesystemMemberError>();
    let member_ref = err.member_source();
    let std_source = err.source();

    // Assert
    assert_eq!(err.disposition(), FilesystemDisposition::PreEffectFailure);
    assert_eq!(err.stage_context(), &expected_ctx);
    assert_eq!(err.cause().kind(), FilesystemCauseKind::MemberSource);
    assert_eq!(err.cause_kind(), FilesystemCauseKind::MemberSource);
    assert_eq!(err.refusal_detail(), None);
    assert_eq!(err.refusal_kind(), None);
    assert!(member_ref.is_some());
    assert!(std_source.is_some());
    assert_eq!(downcast_hit, Some(&expected_member));
} // filesystem_error_member_source_exposes_error_source_and_downcasts_matching_type

/// Covers: SI-05, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-DOWNCAST-MISS
/// Contract: FilesystemError::downcast_member_source_ref returns None fail-closed when MemberSource holds an error type other than E.
/// Arrange: FilesystemError holding MemberSource(SyntheticFilesystemMemberError).
/// Act: query downcast_member_source_ref::<FilesystemStageErrorContextError>().
/// Assert: returns None without altering the error.
#[test]
fn filesystem_error_member_source_downcast_returns_none_for_non_matching_error_type() {
    // Arrange
    let err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        ..Default::default()
    });

    // Act
    let downcast_miss = err.downcast_member_source_ref::<FilesystemStageErrorContextError>();

    // Assert
    assert_eq!(downcast_miss, None);
    assert!(
        err.downcast_member_source_ref::<SyntheticFilesystemMemberError>()
            .is_some()
    );
} // filesystem_error_member_source_downcast_returns_none_for_non_matching_error_type

/// Covers: SI-05, BRANCH-ERROR-INSPECT-REFUSAL-DETAIL
/// Contract: FilesystemError holding RefusalDetail exposes FilesystemCauseKind::RefusalDetail, Some(detail), Some(detail.kind()), and None for member_source, Error::source, and downcast_member_source_ref.
/// Arrange: FilesystemError constructed with ValueRefusal and RefusalDetail(LiveLeaseConflict).
/// Act: inspect cause_kind, refusal_detail, refusal_kind, member_source, Error::source, and downcast_member_source_ref.
/// Assert: refusal_detail equals Some(&LiveLeaseConflict), refusal_kind equals Some(LiveLeaseConflict), and all member-source queries return None.
#[test]
fn filesystem_error_refusal_detail_inspectors_return_detail_and_none_for_member_source() {
    // Arrange
    let err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });

    // Act
    let detail = err.refusal_detail();
    let kind = err.refusal_kind();
    let member_ref = err.member_source();
    let std_source = err.source();
    let downcast = err.downcast_member_source_ref::<SyntheticFilesystemMemberError>();

    // Assert
    assert_eq!(err.cause_kind(), FilesystemCauseKind::RefusalDetail);
    assert_eq!(detail, Some(&FilesystemRefusalDetail::LiveLeaseConflict));
    assert_eq!(kind, Some(FilesystemRefusalKind::LiveLeaseConflict));
    assert!(member_ref.is_none());
    assert!(std_source.is_none());
    assert_eq!(downcast, None);
} // filesystem_error_refusal_detail_inspectors_return_detail_and_none_for_member_source

/// Covers: SI-05, BRANCH-ERROR-RECOVERED-INPUTS-EXTRACT-AND-INTO-PARTS
/// Contract: FilesystemError exposes recovered_inputs, has_recovered_inputs, and has_unconsumed_single_use_inputs, extracts recovered inputs directly via into_recovered_inputs, and lifts recovered inputs via into_parts while retaining the downcastable opaque MemberSource intact.
/// Arrange: two pre-custody FilesystemError values holding MemberSource(SyntheticFilesystemMemberError) and recovered single-use wrappers, plus one secret-only pre-custody FilesystemError.
/// Act: inspect recovery flags, extract the first error via into_recovered_inputs, and decompose the second error via into_parts and downcast its retained MemberSource.
/// Assert: direct extraction returns Some(expected_recovered), secret-only error reports has_recovered_inputs true and has_unconsumed_single_use_inputs false, and into_parts clears recovered inputs on error_without_recovered_inputs while preserving the downcastable SyntheticFilesystemMemberError.
#[test]
fn filesystem_error_extracts_recovered_inputs_directly_and_via_into_parts_retaining_member_source()
{
    // Arrange
    let expected_member =
        build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
            label: Some("pre-stage-disk-full".to_owned()),
            code: Some(28),
        });
    let direct_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        optional_recovered_inputs: Some(Some(
            build_filesystem_recovered_inputs(Default::default()),
        )),
        ..Default::default()
    });
    let parts_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_member.clone(),
        ))),
        optional_recovered_inputs: Some(Some(
            build_filesystem_recovered_inputs(Default::default()),
        )),
        ..Default::default()
    });
    let secret_only_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(Vec::new()),
                optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                    Default::default(),
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let expected_recovered = build_filesystem_recovered_inputs(Default::default());

    // Act
    let had_recovered = parts_err.has_recovered_inputs();
    let had_single_use = parts_err.has_unconsumed_single_use_inputs();
    let borrowed_matches = parts_err.recovered_inputs() == Some(&expected_recovered);
    let direct_extracted = direct_err.into_recovered_inputs();
    let decomposed = parts_err.into_parts();

    // Assert
    assert!(had_recovered);
    assert!(had_single_use);
    assert!(borrowed_matches);
    assert!(secret_only_err.has_recovered_inputs());
    assert!(!secret_only_err.has_unconsumed_single_use_inputs());
    assert_eq!(direct_extracted, Some(expected_recovered));
    assert!(
        !decomposed
            .error_without_recovered_inputs
            .has_recovered_inputs()
    );
    assert!(
        !decomposed
            .error_without_recovered_inputs
            .has_unconsumed_single_use_inputs()
    );
    assert_eq!(
        decomposed
            .error_without_recovered_inputs
            .downcast_member_source_ref::<SyntheticFilesystemMemberError>(),
        Some(&expected_member)
    );
    assert_eq!(
        decomposed.optional_recovered_inputs,
        Some(build_filesystem_recovered_inputs(Default::default()))
    );
} // filesystem_error_extracts_recovered_inputs_directly_and_via_into_parts_retaining_member_source

/// Covers: SI-05, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: FilesystemError Debug and Display render disposition, stage_context, cause, and form-descriptor-only recovered-input metadata without reading or exposing raw secret bytes.
/// Arrange: FilesystemError carrying a SecretWrapper with ASCII marker bytes "NEVER_LEAK_SECRET1" in optional_recovered_inputs across both RefusalDetail and MemberSource causes.
/// Act: format both FilesystemError instances via Debug and Display.
/// Assert: formatted outputs contain canonical disposition and cause identifiers and omit "NEVER_LEAK_SECRET1".
#[test]
fn filesystem_error_debug_and_display_render_identifiers_and_form_descriptors_without_secret_bytes()
{
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 18,
    };
    let refusal_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::KeyPayloadMismatch,
        )),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"NEVER_LEAK_SECRET1".to_vec()),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let member_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"NEVER_LEAK_SECRET1".to_vec()),
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let refusal_debug = format!("{refusal_err:?}");
    let refusal_display = format!("{refusal_err}");
    let member_debug = format!("{member_err:?}");
    let member_display = format!("{member_err}");

    // Assert
    assert!(refusal_display.contains("value_refusal"));
    assert!(refusal_display.contains("key_payload_mismatch"));
    assert!(member_display.contains("pre_effect_failure"));
    assert!(!refusal_debug.contains("NEVER_LEAK_SECRET1"));
    assert!(!refusal_display.contains("NEVER_LEAK_SECRET1"));
    assert!(!member_debug.contains("NEVER_LEAK_SECRET1"));
    assert!(!member_display.contains("NEVER_LEAK_SECRET1"));
} // filesystem_error_debug_and_display_render_identifiers_and_form_descriptors_without_secret_bytes

/// Covers: SI-05, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: FilesystemError PartialEq matches two MemberSource arms at the opaque source boundary when outer fields match, compares RefusalDetail values directly, and returns false across distinct arms or divergent outer fields.
/// Arrange: two MemberSource errors with distinct inner SyntheticFilesystemMemberError payloads and identical outer fields, two RefusalDetail errors, and one error differing in stage_context.
/// Act: compare opaque MemberSource pairs, RefusalDetail pairs, cross-arm pairs, and stage-context-divergent pairs via PartialEq::eq.
/// Assert: distinct MemberSource errors with matching outer fields compare equal; cross-arm and outer-field mismatches compare unequal.
#[test]
fn filesystem_error_outer_equality_matches_opaque_member_sources_and_compares_outer_fields() {
    // Arrange
    let member_a = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
                label: Some("first-os-error".to_owned()),
                code: Some(1),
            }),
        ))),
        ..Default::default()
    });
    let member_b = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
                label: Some("second-os-error".to_owned()),
                code: Some(2),
            }),
        ))),
        ..Default::default()
    });
    let refusal_pre = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });
    let refusal_pre_same = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });
    let refusal_other_scope = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::TemporaryDirectory),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });

    // Act
    let opaque_eq = member_a == member_b;
    let refusal_eq = refusal_pre == refusal_pre_same;
    let cross_arm_eq = member_a == refusal_pre;
    let scope_mismatch_eq = refusal_pre == refusal_other_scope;

    // Assert
    assert!(opaque_eq);
    assert!(refusal_eq);
    assert!(!cross_arm_eq);
    assert!(!scope_mismatch_eq);
} // filesystem_error_outer_equality_matches_opaque_member_sources_and_compares_outer_fields
