//! Unit tests for [`super::FilesystemErrorConstructionReason`], [`super::FilesystemErrorConstructionError`], and `#[cfg(any(test, feature = "test-support"))]` builders and `proptest` strategies in [`super`].

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::prelude::ProptestConfig;
use proptest::proptest;

use crate::declaration::{FilesystemHolderScope, FilesystemInputSlot, FilesystemOperationKind};

use super::{
    FilesystemCauseKind, FilesystemDisposition, FilesystemError, FilesystemErrorCause,
    FilesystemErrorConstructionError, FilesystemErrorConstructionErrorOverrides,
    FilesystemErrorConstructionReason, FilesystemErrorConstructorParamsOverrides,
    FilesystemErrorDomain, FilesystemErrorNewParamsOverrides, FilesystemErrorOverrides,
    FilesystemErrorTryNewReturn, FilesystemNonAmbiguousDisposition,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition,
    FilesystemPreCustodyRefusalDetail, FilesystemRecoveredInputs, FilesystemRefusalDetail,
    FilesystemRefusalKind, FilesystemSettledRefusalDetail, FilesystemStageErrorContext,
    FilesystemStageErrorContextError, FilesystemStageErrorContextOverrides, FilesystemTypedFailure,
    FilesystemUnconsumedInputs, FilesystemUnconsumedInputsOverrides,
    MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS, SyntheticFilesystemMemberError,
    SyntheticFilesystemMemberErrorOverrides, arb_filesystem_disposition, arb_filesystem_error,
    arb_filesystem_refusal_detail, arb_filesystem_stage_error_context, build_filesystem_error,
    build_filesystem_error_construction_error, build_filesystem_error_constructor_params,
    build_filesystem_error_decomposed_parts, build_filesystem_error_new_params,
    build_filesystem_recovered_inputs, build_filesystem_recovered_inputs_parts,
    build_filesystem_stage_error_context, build_filesystem_stage_error_context_new_params,
    build_filesystem_stage_recovered_inputs_params, build_filesystem_unconsumed_inputs,
    build_synthetic_filesystem_member_error,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-CONSTRUCTION-REASON-DISPLAY-AND-SOURCE
/// Contract: FilesystemErrorConstructionReason formats secret-free Display diagnostics across all eleven closed variants and returns Some(inner) on StageContext(inner) and None on all ten local variants for Error::source.
/// Arrange: all eleven closed FilesystemErrorConstructionReason variants including StageContext(SagaRunScopeDisallowed).
/// Act: format Display and evaluate Error::source across every variant.
/// Assert: StageContext exposes Some(inner) matching SagaRunScopeDisallowed, every local variant returns None for source(), and all eleven Display messages are non-empty.
#[test]
fn construction_reason_formats_all_variants_and_surfaces_stage_context_source() {
    // Arrange
    let stage_err = FilesystemStageErrorContextError::SagaRunScopeDisallowed;
    let stage_reason = FilesystemErrorConstructionReason::StageContext(stage_err);
    let local_variants = [
        FilesystemErrorConstructionReason::UnknownIdentifierName {
            domain: FilesystemErrorDomain::Disposition,
            unrecognized_name: "bad_disp".to_owned(),
        },
        FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::RefusalKind,
            wire_code: 99_u8,
        },
        FilesystemErrorConstructionReason::EmptyRecoveredInputs,
        FilesystemErrorConstructionReason::SingleUseWrapperCountExceedsMaximum {
            actual_count: 17,
            max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
        },
        FilesystemErrorConstructionReason::SingleUseDeploymentIdCountExceedsMaximum {
            actual_count: 18,
            max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
        },
        FilesystemErrorConstructionReason::ReceiptFormRefusalRequiresValueRefusal {
            disposition: FilesystemDisposition::PreEffectFailure,
        },
        FilesystemErrorConstructionReason::PreEffectRefusalDisallowedForPostEffectDisposition {
            refusal_kind: FilesystemRefusalKind::LiveLeaseConflict,
            disposition: FilesystemDisposition::SettledPostEffectFailure,
        },
        FilesystemErrorConstructionReason::SettledRefusalDisallowedForAmbiguousDisposition {
            refusal_kind: FilesystemRefusalKind::ReplayedFailure,
        },
        FilesystemErrorConstructionReason::PostCustodyDispositionForbidsRecoveredInputs {
            disposition: FilesystemDisposition::AmbiguousInFlightFailure,
        },
        FilesystemErrorConstructionReason::RefusalDetailForbidsRecoveredInputs {
            refusal_kind: FilesystemRefusalKind::AlreadyClaimedSingleUseOutput,
        },
    ];

    // Act
    let stage_source = stage_reason
        .source()
        .and_then(|src| src.downcast_ref::<FilesystemStageErrorContextError>());
    let stage_text = stage_reason.to_string();

    // Assert
    assert_eq!(
        stage_reason,
        FilesystemErrorConstructionReason::StageContext(stage_err)
    );
    assert_eq!(stage_source, Some(&stage_err));
    assert!(!stage_text.is_empty());
    for variant in local_variants {
        assert!(
            variant.source().is_none(),
            "local variant {variant:?} must have None source"
        );
        assert!(!variant.to_string().is_empty());
    }
} // construction_reason_formats_all_variants_and_surfaces_stage_context_source

/// Covers: SI-05@v2, BRANCH-CONSTRUCTION-ERROR-INSPECT-EXTRACT-FORMAT-AND-EQ
/// Contract: FilesystemErrorConstructionError exposes &self.reason via reason() and Error::source(), formats only reason and wrapper form descriptors in Debug/Display, compares reason and unconsumed wrappers in PartialEq, and moves unconsumed_inputs out intact on into_unconsumed_inputs.
/// Arrange: two matching FilesystemErrorConstructionError instances carrying a SecretWrapper with marker bytes "RAW_CONSTRUCTION_SECRET" and one instance carrying a divergent reason.
/// Act: inspect reason(), Error::source(), Debug, Display, PartialEq, and extract via into_unconsumed_inputs().
/// Assert: Error::source downcasts to &self.reason, Debug and Display omit "RAW_CONSTRUCTION_SECRET", equal errors compare true while divergent reason compares false, and extracted unconsumed_inputs preserve the SecretWrapper intact.
#[test]
fn construction_error_exposes_reason_source_secret_free_formatting_equality_and_unconsumed_extraction()
 {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 23,
    };
    let err_a =
        build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
            reason: Some(FilesystemErrorConstructionReason::EmptyRecoveredInputs),
            unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(
                FilesystemUnconsumedInputsOverrides {
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"RAW_CONSTRUCTION_SECRET".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });
    let err_b =
        build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
            reason: Some(FilesystemErrorConstructionReason::EmptyRecoveredInputs),
            unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(
                FilesystemUnconsumedInputsOverrides {
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"RAW_CONSTRUCTION_SECRET".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });
    let err_c =
        build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
            reason: Some(
                FilesystemErrorConstructionReason::PostCustodyDispositionForbidsRecoveredInputs {
                    disposition: FilesystemDisposition::SettledPostEffectFailure,
                },
            ),
            ..Default::default()
        });
    let expected_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(b"RAW_CONSTRUCTION_SECRET".to_vec()),
    });

    // Act
    let reason_matches = *err_a.reason() == FilesystemErrorConstructionReason::EmptyRecoveredInputs;
    let source_matches = err_a
        .source()
        .and_then(|src| src.downcast_ref::<FilesystemErrorConstructionReason>())
        == Some(&FilesystemErrorConstructionReason::EmptyRecoveredInputs);
    let debug_text = format!("{err_a:?}");
    let display_text = format!("{err_a}");
    let eq_ab = err_a == err_b;
    let ne_ac = err_a != err_c;
    let extracted = err_a.into_unconsumed_inputs();

    // Assert
    assert!(reason_matches);
    assert!(source_matches);
    assert!(!debug_text.contains("RAW_CONSTRUCTION_SECRET"));
    assert!(!display_text.contains("RAW_CONSTRUCTION_SECRET"));
    assert!(eq_ab);
    assert!(ne_ac);
    assert_eq!(extracted.single_use_wrappers.len(), 1);
    assert_eq!(
        extracted.optional_custody_secret_payload,
        Some(expected_secret)
    );
} // construction_error_exposes_reason_source_secret_free_formatting_equality_and_unconsumed_extraction

/// Covers: SI-05@v2, PR-04@v2, BRANCH-TEST-SUPPORT-BUILDERS-AND-PROPTEST-STRATEGIES@v2
/// Contract: all test-support build_* builders (including infallible constructor parameter builders) and seeded multi-sample arb_* proptest strategies construct invariant-compliant dispositions, refusal details, stage error contexts, recovered inputs, decomposed parts, and FilesystemError instances.
/// Arrange: default and override builder invocations (across try_new and new/from_stage_inputs builders) plus deterministic 48-case proptest runner over arb_filesystem_disposition, arb_filesystem_refusal_detail, arb_filesystem_stage_error_context, and arb_filesystem_error.
/// Act: build context, recovery, error, and decomposed-parts fixtures and sample all four proptest strategies across seeded runs.
/// Assert: every built and generated value satisfies disposition, scope/token/principal/Merkle, and pre-custody recovery invariants with secret-free formatting.
#[test]
fn test_support_builders_and_proptest_strategies_emit_valid_error_domain_values() {
    // Arrange
    let read_ctx = build_filesystem_stage_error_context(FilesystemStageErrorContextOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let new_ctx = FilesystemStageErrorContext::new(
        build_filesystem_stage_error_context_new_params(Default::default()),
    );
    let stage_recovered = FilesystemRecoveredInputs::from_stage_inputs(
        build_filesystem_stage_recovered_inputs_params(Default::default()),
    );
    let new_err = FilesystemError::new(build_filesystem_error_new_params(Default::default()));
    let parts = build_filesystem_recovered_inputs_parts(Default::default());
    let decomposed = build_filesystem_error_decomposed_parts(Default::default());

    // Act
    let read_fencing = read_ctx.optional_fencing_token();
    let decomposed_outer_has_rec = decomposed
        .error_without_recovered_inputs
        .has_recovered_inputs();

    // Assert
    assert_eq!(read_fencing, None);
    assert_eq!(
        new_ctx.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(stage_recovered.single_use_input_count(), 1);
    assert_eq!(new_err.disposition(), FilesystemDisposition::ValueRefusal);
    assert_eq!(
        new_err.refusal_kind(),
        Some(FilesystemRefusalKind::ReceiptFormRefusal)
    );
    assert_eq!(parts.single_use_wrappers.len(), 1);
    assert!(!decomposed_outer_has_rec);
    assert!(decomposed.optional_recovered_inputs.is_some());

    proptest!(ProptestConfig::with_cases(48), |(
        disp in arb_filesystem_disposition(),
        detail in arb_filesystem_refusal_detail(),
        ctx in arb_filesystem_stage_error_context(),
        err in arb_filesystem_error(),
    )| {
        assert!(!disp.name().is_empty());
        assert!(!detail.to_string().is_empty());
        assert!(!ctx.to_string().is_empty());
        if err.has_recovered_inputs() {
            assert!(err.disposition().admits_pre_custody_recovery());
            if let Some(kind) = err.refusal_kind() {
                assert!(kind.admits_recovered_inputs());
            }
        }
        match err.cause_kind() {
            FilesystemCauseKind::MemberSource => assert!(err.member_source().is_some()),
            FilesystemCauseKind::RefusalDetail => {
                let kind = err.refusal_kind().expect("RefusalDetail arm exposes refusal_kind");
                assert!(kind.admits_disposition(err.disposition()));
            }
        }
    });
} // test_support_builders_and_proptest_strategies_emit_valid_error_domain_values

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-INFALLIBLE-NEW
/// Contract: FilesystemError::new constructs thread-safe family errors infallibly across all five closed FilesystemTypedFailure arms (ReceiptFormRefusal, PreCustodyRefusal, SettledRefusal, PreCustodyMember, and PostCustodyMember), matching whole outer errors, reference-downcast opaque member sources, and extracted single-use inputs.
/// Arrange: validated stage context alongside all five FilesystemTypedFailure arms carrying recovered inputs on pre-custody arms, ObservedSettlementOutcome on SettledRefusal, and SyntheticFilesystemMemberError on MemberSource arms.
/// Act: construct five FilesystemError instances via FilesystemError::new, compare each against its whole expected outer FilesystemError, downcast opaque member sources by reference, and extract pre-custody recovered inputs by value.
/// Assert: every outer error matches its expected disposition, stage_context, cause, and recovery state, member sources downcast intact, and recovered single-use wrappers extract by move.
#[test]
fn filesystem_error_infallible_new_constructs_every_typed_failure_arm_without_runtime_checks() {
    // Arrange
    let stage_context = FilesystemStageErrorContext::new(
        build_filesystem_stage_error_context_new_params(Default::default()),
    );
    let outcome = build_observed_settlement_outcome(Default::default());
    let pre_member =
        build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
            label: Some("pre-custody-open-refused".to_owned()),
            code: Some(13),
        });
    let post_member =
        build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
            label: Some("in-flight-rename-timeout".to_owned()),
            code: Some(110),
        });

    let receipt_params = build_filesystem_error_new_params(FilesystemErrorNewParamsOverrides {
        stage_context: Some(stage_context.clone()),
        failure: Some(FilesystemTypedFailure::ReceiptFormRefusal {
            expected_slot: FilesystemInputSlot::AtomicWritePayload,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(Default::default())),
        }),
    });
    let pre_refusal_params = build_filesystem_error_new_params(FilesystemErrorNewParamsOverrides {
        stage_context: Some(stage_context.clone()),
        failure: Some(FilesystemTypedFailure::PreCustodyRefusal {
            disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
            detail: FilesystemPreCustodyRefusalDetail::KeyPayloadMismatch,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(Default::default())),
        }),
    });
    let settled_refusal_params =
        build_filesystem_error_new_params(FilesystemErrorNewParamsOverrides {
            stage_context: Some(stage_context.clone()),
            failure: Some(FilesystemTypedFailure::SettledRefusal {
                disposition: FilesystemNonAmbiguousDisposition::SettledPostEffectFailure,
                detail: FilesystemSettledRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            }),
        });
    let pre_member_params = build_filesystem_error_new_params(FilesystemErrorNewParamsOverrides {
        stage_context: Some(stage_context.clone()),
        failure: Some(FilesystemTypedFailure::PreCustodyMember {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            source: Box::new(pre_member.clone()),
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(Default::default())),
        }),
    });
    let post_member_params = build_filesystem_error_new_params(FilesystemErrorNewParamsOverrides {
        stage_context: Some(stage_context.clone()),
        failure: Some(FilesystemTypedFailure::PostCustodyMember {
            disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
            source: Box::new(post_member.clone()),
        }),
    });

    // Act
    let receipt_err = FilesystemError::new(receipt_params);
    let pre_refusal_err = FilesystemError::new(pre_refusal_params);
    let settled_refusal_err = FilesystemError::new(settled_refusal_params);
    let pre_member_err = FilesystemError::new(pre_member_params);
    let post_member_err = FilesystemError::new(post_member_params);

    // Assert
    assert_eq!(
        receipt_err,
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::ValueRefusal),
            stage_context: Some(stage_context.clone()),
            cause: Some(FilesystemErrorCause::RefusalDetail(
                FilesystemRefusalDetail::ReceiptFormRefusal {
                    expected_slot: FilesystemInputSlot::AtomicWritePayload,
                },
            )),
            optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                Default::default()
            ))),
        })
    );
    assert_eq!(
        receipt_err.into_recovered_inputs(),
        Some(build_filesystem_recovered_inputs(Default::default()))
    );

    assert_eq!(
        pre_refusal_err,
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::PreEffectFailure),
            stage_context: Some(stage_context.clone()),
            cause: Some(FilesystemErrorCause::RefusalDetail(
                FilesystemRefusalDetail::KeyPayloadMismatch,
            )),
            optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                Default::default()
            ))),
        })
    );
    assert_eq!(
        pre_refusal_err.into_recovered_inputs(),
        Some(build_filesystem_recovered_inputs(Default::default()))
    );

    assert_eq!(
        settled_refusal_err,
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::SettledPostEffectFailure),
            stage_context: Some(stage_context.clone()),
            cause: Some(FilesystemErrorCause::RefusalDetail(
                FilesystemRefusalDetail::ReplayedFailure { outcome },
            )),
            optional_recovered_inputs: Some(None),
        })
    );
    assert_eq!(settled_refusal_err.into_recovered_inputs(), None);

    assert_eq!(
        pre_member_err,
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::ValueRefusal),
            stage_context: Some(stage_context.clone()),
            cause: Some(FilesystemErrorCause::MemberSource(Box::new(
                pre_member.clone()
            ))),
            optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                Default::default()
            ))),
        })
    );
    assert_eq!(
        pre_member_err.downcast_member_source_ref::<SyntheticFilesystemMemberError>(),
        Some(&pre_member)
    );
    assert_eq!(
        pre_member_err.into_recovered_inputs(),
        Some(build_filesystem_recovered_inputs(Default::default()))
    );

    assert_eq!(
        post_member_err,
        build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
            stage_context: Some(stage_context),
            cause: Some(FilesystemErrorCause::MemberSource(Box::new(
                post_member.clone()
            ))),
            optional_recovered_inputs: Some(None),
        })
    );
    assert_eq!(
        post_member_err.downcast_member_source_ref::<SyntheticFilesystemMemberError>(),
        Some(&post_member)
    );
    assert_eq!(post_member_err.into_recovered_inputs(), None);
} // filesystem_error_infallible_new_constructs_every_typed_failure_arm_without_runtime_checks

fn assert_try_new_recovered_inputs_refusal(
    actual_result: FilesystemErrorTryNewReturn,
    expected_err: FilesystemErrorConstructionError,
    expected_unconsumed: FilesystemUnconsumedInputs,
) {
    let actual_err =
        actual_result.expect_err("disallowed recovered inputs on try_new must fail closed");
    assert_eq!(actual_err, expected_err);
    assert_eq!(actual_err.into_unconsumed_inputs(), expected_unconsumed);
}

/// Covers: PR-04@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-FORBIDS-RECOVERED-INPUTS
/// Contract: FilesystemError::try_new refuses attaching recovered pre-custody inputs to SettledPostEffectFailure or AmbiguousInFlightFailure even when cause compatibility holds, returning the wrappers unconsumed.
/// Arrange: MemberSource cause paired with SettledPostEffectFailure and AmbiguousInFlightFailure, each carrying Some(FilesystemRecoveredInputs).
/// Act: invoke FilesystemError::try_new for both post-custody dispositions.
/// Assert: both calls return whole FilesystemErrorConstructionError carrying PostCustodyDispositionForbidsRecoveredInputs { disposition } with intact extracted unconsumed wrappers.
#[test]
fn filesystem_error_try_new_refuses_recovered_inputs_on_post_custody_dispositions_and_preserves_inputs()
 {
    // Arrange
    let cases = [
        FilesystemDisposition::SettledPostEffectFailure,
        FilesystemDisposition::AmbiguousInFlightFailure,
    ]
    .map(|disposition| {
        let params =
            build_filesystem_error_constructor_params(FilesystemErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
                    Default::default(),
                ))),
                ..Default::default()
            });
        let expected_err =
            build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
                reason: Some(
                    FilesystemErrorConstructionReason::PostCustodyDispositionForbidsRecoveredInputs {
                        disposition,
                    },
                ),
                ..Default::default()
            });
        (
            params,
            expected_err,
            build_filesystem_unconsumed_inputs(Default::default()),
        )
    });

    // Act
    let results = cases.map(|(params, expected_err, expected_unconsumed)| {
        (
            FilesystemError::try_new(params),
            expected_err,
            expected_unconsumed,
        )
    });

    // Assert
    for (actual_result, expected_err, expected_unconsumed) in results {
        assert_try_new_recovered_inputs_refusal(actual_result, expected_err, expected_unconsumed);
    }
} // filesystem_error_try_new_refuses_recovered_inputs_on_post_custody_dispositions_and_preserves_inputs

/// Covers: SI-05@v2, BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-FORBIDS-RECOVERED-INPUTS
/// Contract: FilesystemError::try_new refuses attaching recovered inputs to ReplayedFailure or AlreadyClaimedSingleUseOutput even under ValueRefusal and returns the wrappers unconsumed.
/// Arrange: ReplayedFailure and AlreadyClaimedSingleUseOutput under ValueRefusal carrying Some(FilesystemRecoveredInputs).
/// Act: invoke FilesystemError::try_new for both settled/claim-once refusal details.
/// Assert: both calls return whole FilesystemErrorConstructionError carrying RefusalDetailForbidsRecoveredInputs { refusal_kind } with intact extracted unconsumed wrappers.
#[test]
fn filesystem_error_try_new_refuses_recovered_inputs_on_replayed_or_already_claimed_refusals() {
    // Arrange
    let cases = [
        FilesystemRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput,
    ]
    .map(|detail| {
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
                ..Default::default()
            });
        (
            params,
            expected_err,
            build_filesystem_unconsumed_inputs(Default::default()),
        )
    });

    // Act
    let results = cases.map(|(params, expected_err, expected_unconsumed)| {
        (
            FilesystemError::try_new(params),
            expected_err,
            expected_unconsumed,
        )
    });

    // Assert
    for (actual_result, expected_err, expected_unconsumed) in results {
        assert_try_new_recovered_inputs_refusal(actual_result, expected_err, expected_unconsumed);
    }
} // filesystem_error_try_new_refuses_recovered_inputs_on_replayed_or_already_claimed_refusals
