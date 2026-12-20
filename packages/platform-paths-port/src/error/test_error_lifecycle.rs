//! Unit tests covering infallible `PlatformPathsError` constructors and `PlatformPathsError::try_new` admission and refusal paths in [`super`].

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::single_use_wrapper::{
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::{PlatformPathsIdentifier, StoreRootKind};

use super::{
    MemberSourceErrorParamsOverrides, NonRecoveryPlatformPathsDisposition,
    NonReplayPlatformPathsRefusalDetail, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsErrorCause, PlatformPathsErrorConstructionErrorOverrides,
    PlatformPathsErrorConstructorParamsOverrides, PlatformPathsErrorInvalidRecoveryReason,
    PlatformPathsFailedCapability, PlatformPathsFailureContextOverrides,
    PlatformPathsRecoveryAction, PlatformPathsRefusalDetail,
    PreEffectMemberSourceRecoveryParamsOverrides, PreEffectPlatformPathsDisposition,
    PreEffectRefusalRecoveryParamsOverrides, RefusalDetailErrorParamsOverrides,
    build_member_source_error_params, build_platform_paths_error,
    build_platform_paths_error_construction_error, build_platform_paths_error_constructor_params,
    build_platform_paths_failure_context, build_pre_effect_member_source_recovery_params,
    build_pre_effect_refusal_recovery_params, build_refusal_detail_error_params,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrimaryAdapterError {
    code: u16,
}

impl std::fmt::Display for PrimaryAdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "primary adapter refusal code {}", self.code)
    }
}

impl std::error::Error for PrimaryAdapterError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SecondaryAdapterError;

impl std::fmt::Display for SecondaryAdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("secondary adapter failure")
    }
}

impl std::error::Error for SecondaryAdapterError {}

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ERROR-FROM-MEMBER-SOURCE, BRANCH-ERROR-FROM-PRE-EFFECT-MEMBER-SOURCE-WITH-RECOVERY
/// Contract: from_member_source preserves disposition, context, opaque source, and empty recovery inputs; from_pre_effect_member_source_with_recovery widens pre-effect dispositions and moves source and single-use inputs intact.
/// Arrange: PrimaryAdapterError, custom context, and a built SingleUseWrapper for pre-effect recovery.
/// Act: construct PlatformPathsError via from_member_source and from_pre_effect_member_source_with_recovery.
/// Assert: disposition, context, downcast concrete member error, and extracted SingleUseWrapper match expected values exactly.
#[test]
fn infallible_member_source_constructors_preserve_opaque_source_and_optional_pre_effect_recovery() {
    // Arrange
    let member_err = PrimaryAdapterError { code: 42 };
    let context = build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
        member: Some(Some(PlatformPathsIdentifier::Windows)),
        store_root: Some(Some(StoreRootKind::CiphertextStore)),
        ..Default::default()
    });
    let expected_wrapper = build_single_use_wrapper(Default::default());
    let member_params = build_member_source_error_params(MemberSourceErrorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::SettledPostEffectFailure),
        context: Some(context),
        source: Some(Box::new(member_err)),
    });
    let recovery_params = build_pre_effect_member_source_recovery_params(
        PreEffectMemberSourceRecoveryParamsOverrides {
            disposition: Some(PreEffectPlatformPathsDisposition::ValueRefusal),
            context: Some(context),
            source: Some(Box::new(member_err)),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        },
    );

    // Act
    let plain_error = PlatformPathsError::from_member_source(member_params);
    let recovery_error =
        PlatformPathsError::from_pre_effect_member_source_with_recovery(recovery_params);

    // Assert
    assert_eq!(
        plain_error.disposition(),
        PlatformPathsDisposition::SettledPostEffectFailure
    );
    assert_eq!(plain_error.context(), &context);
    assert_eq!(
        plain_error.downcast_member_source::<PrimaryAdapterError>(),
        Some(&member_err)
    );
    assert_eq!(plain_error.unconsumed_single_use_count(), 0);
    assert!(plain_error.into_unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        recovery_error.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(recovery_error.context(), &context);
    assert_eq!(
        recovery_error.downcast_member_source::<PrimaryAdapterError>(),
        Some(&member_err)
    );
    assert_eq!(recovery_error.unconsumed_single_use_count(), 1);
    let extracted = recovery_error.into_unconsumed_single_use_inputs();
    assert_eq!(extracted, vec![expected_wrapper]);
} // infallible_member_source_constructors_preserve_opaque_source_and_optional_pre_effect_recovery

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ERROR-FROM-REFUSAL-DETAIL, BRANCH-ERROR-FROM-PRE-EFFECT-REFUSAL-WITH-RECOVERY
/// Contract: from_refusal_detail preserves disposition, context, refusal detail, and empty recovery inputs; from_pre_effect_refusal_with_recovery widens pre-effect disposition and non-replay detail while moving single-use inputs intact.
/// Arrange: a ReplayedFailure detail for from_refusal_detail and a NonReplayPlatformPathsRefusalDetail with one SingleUseWrapper for from_pre_effect_refusal_with_recovery.
/// Act: construct PlatformPathsError via from_refusal_detail and from_pre_effect_refusal_with_recovery.
/// Assert: disposition, context, refusal_detail, and extracted SingleUseWrapper match expected values exactly.
#[test]
fn infallible_refusal_detail_constructors_preserve_detail_and_optional_pre_effect_recovery() {
    // Arrange
    let context = build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
        failed_capability: Some(PlatformPathsFailedCapability::ExecutionIdempotencyGuard),
        recovery_action: Some(PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey),
        ..Default::default()
    });
    let outcome = build_observed_settlement_outcome(Default::default());
    let replayed_detail = PlatformPathsRefusalDetail::ReplayedFailure { outcome };
    let expected_wrapper = build_single_use_wrapper(Default::default());
    let refusal_params = build_refusal_detail_error_params(RefusalDetailErrorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::SettledPostEffectFailure),
        context: Some(context),
        detail: Some(replayed_detail.clone()),
    });
    let recovery_params =
        build_pre_effect_refusal_recovery_params(PreEffectRefusalRecoveryParamsOverrides {
            disposition: Some(PreEffectPlatformPathsDisposition::PreEffectFailure),
            context: Some(context),
            detail: Some(NonReplayPlatformPathsRefusalDetail::KeyPayloadMismatch),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        });

    // Act
    let plain_error = PlatformPathsError::from_refusal_detail(refusal_params);
    let recovery_error = PlatformPathsError::from_pre_effect_refusal_with_recovery(recovery_params);

    // Assert
    assert_eq!(
        plain_error.disposition(),
        PlatformPathsDisposition::SettledPostEffectFailure
    );
    assert_eq!(plain_error.context(), &context);
    assert_eq!(plain_error.refusal_detail(), Some(&replayed_detail));
    assert_eq!(plain_error.unconsumed_single_use_count(), 0);
    assert!(plain_error.into_unconsumed_single_use_inputs().is_empty());

    assert_eq!(
        recovery_error.disposition(),
        PlatformPathsDisposition::PreEffectFailure
    );
    assert_eq!(recovery_error.context(), &context);
    assert_eq!(
        recovery_error.refusal_detail(),
        Some(&PlatformPathsRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(recovery_error.unconsumed_single_use_count(), 1);
    let extracted = recovery_error.into_unconsumed_single_use_inputs();
    assert_eq!(extracted, vec![expected_wrapper]);
} // infallible_refusal_detail_constructors_preserve_detail_and_optional_pre_effect_recovery

/// Covers: XA-04, BRANCH-TRY-NEW-DISALLOWED-DISPOSITION-RECOVERY
/// Contract: try_new refuses non-empty single-use inputs on SettledPostEffectFailure and AmbiguousInFlightFailure with DisallowedDisposition and returns all wrappers unchanged by move.
/// Arrange: PlatformPathsErrorConstructorParams for both non-recovery dispositions carrying one SingleUseWrapper (including paired with ReplayedFailure to confirm disposition precedence).
/// Act: invoke PlatformPathsError::try_new on each non-recovery parameter bundle.
/// Assert: each returns Err matching the whole expected PlatformPathsErrorConstructionError with matching reason, count, form descriptors, and moved SingleUseWrapper values.
#[test]
fn try_new_refuses_single_use_recovery_on_non_recovery_dispositions_and_returns_wrappers_by_move() {
    // Arrange
    let cases = [
        (
            PlatformPathsDisposition::SettledPostEffectFailure,
            NonRecoveryPlatformPathsDisposition::SettledPostEffect,
            PlatformPathsErrorCause::RefusalDetail(PlatformPathsRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            }),
        ),
        (
            PlatformPathsDisposition::AmbiguousInFlightFailure,
            NonRecoveryPlatformPathsDisposition::AmbiguousInFlight,
            PlatformPathsErrorCause::MemberSource(Box::new(SecondaryAdapterError)),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(disposition, expected_non_recovery, cause)| {
            let params = build_platform_paths_error_constructor_params(
                PlatformPathsErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    cause: Some(cause),
                    unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                        Default::default(),
                    )]),
                    ..Default::default()
                },
            );
            (expected_non_recovery, PlatformPathsError::try_new(params))
        })
        .collect();

    // Assert
    for (expected_non_recovery, result) in outcomes {
        let expected_wrapper = build_single_use_wrapper(Default::default());
        let expected_form = expected_wrapper.form_descriptor();
        let expected_reason = PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
            disposition: expected_non_recovery,
        };
        let expected_err = build_platform_paths_error_construction_error(
            PlatformPathsErrorConstructionErrorOverrides {
                reason: Some(expected_reason),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            },
        );
        let construction_err = match result {
            Ok(_) => panic!("expected try_new to refuse non-recovery disposition with wrappers"),
            Err(err) => err,
        };

        assert_eq!(construction_err, expected_err);
        assert_eq!(construction_err.reason(), expected_reason);
        assert_eq!(construction_err.unconsumed_single_use_count(), 1);
        assert_eq!(
            construction_err.unconsumed_single_use_forms(),
            vec![expected_form]
        );
        assert_eq!(
            construction_err.into_unconsumed_single_use_inputs(),
            vec![expected_wrapper]
        );
    }
} // try_new_refuses_single_use_recovery_on_non_recovery_dispositions_and_returns_wrappers_by_move

/// Covers: XA-04, BRANCH-TRY-NEW-REPLAYED-FAILURE-RECOVERY
/// Contract: try_new refuses non-empty single-use inputs on PreEffect dispositions paired with ReplayedFailure with ReplayedFailureCarry and returns all wrappers unchanged by move.
/// Arrange: PlatformPathsErrorConstructorParams for ValueRefusal and PreEffectFailure paired with ReplayedFailure and one SingleUseWrapper.
/// Act: invoke PlatformPathsError::try_new on both parameter bundles.
/// Assert: both return Err matching the whole expected PlatformPathsErrorConstructionError with ReplayedFailureCarry and the intact moved SingleUseWrapper.
#[test]
fn try_new_refuses_single_use_recovery_on_replayed_failure_and_returns_wrappers_by_move() {
    // Arrange
    let pre_dispositions = [
        PlatformPathsDisposition::ValueRefusal,
        PlatformPathsDisposition::PreEffectFailure,
    ];

    // Act
    let outcomes: Vec<_> = pre_dispositions
        .into_iter()
        .map(|disposition| {
            let params = build_platform_paths_error_constructor_params(
                PlatformPathsErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    cause: Some(PlatformPathsErrorCause::RefusalDetail(
                        PlatformPathsRefusalDetail::ReplayedFailure {
                            outcome: build_observed_settlement_outcome(Default::default()),
                        },
                    )),
                    unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                        Default::default(),
                    )]),
                    ..Default::default()
                },
            );
            PlatformPathsError::try_new(params)
        })
        .collect();

    // Assert
    for result in outcomes {
        let expected_wrapper = build_single_use_wrapper(Default::default());
        let expected_form = expected_wrapper.form_descriptor();
        let expected_err = build_platform_paths_error_construction_error(
            PlatformPathsErrorConstructionErrorOverrides {
                reason: Some(PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            },
        );
        let construction_err = match result {
            Ok(_) => panic!("expected try_new to refuse replayed failure with wrappers"),
            Err(err) => err,
        };

        assert_eq!(construction_err, expected_err);
        assert_eq!(
            construction_err.reason(),
            PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry
        );
        assert_eq!(construction_err.unconsumed_single_use_count(), 1);
        assert_eq!(
            construction_err.unconsumed_single_use_forms(),
            vec![expected_form]
        );
        assert_eq!(
            construction_err.into_unconsumed_single_use_inputs(),
            vec![expected_wrapper]
        );
    }
} // try_new_refuses_single_use_recovery_on_replayed_failure_and_returns_wrappers_by_move

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-TRY-NEW-ADMITTED
/// Contract: try_new admits empty single-use inputs for every disposition and cause (including ReplayedFailure), and admits non-empty single-use inputs for pre-effect dispositions with non-replay causes.
/// Arrange: empty-recovery params across all four dispositions (with ReplayedFailure) plus non-empty recovery params on ValueRefusal (non-replay refusal) and PreEffectFailure (member source).
/// Act: invoke PlatformPathsError::try_new on every admitted combination.
/// Assert: every call returns Ok(PlatformPathsError) matching whole expected outer errors and returning moved wrappers intact.
#[test]
fn try_new_admits_empty_recovery_for_all_dispositions_and_pre_effect_non_replay_recovery() {
    // Arrange
    let context = build_platform_paths_failure_context(Default::default());
    let outcome = build_observed_settlement_outcome(Default::default());
    let expected_wrapper = build_single_use_wrapper(Default::default());
    let expected_refusal_wrapper = build_public_single_use_wrapper(Default::default());

    // Act
    let empty_results: Vec<_> = PlatformPathsDisposition::ALL
        .into_iter()
        .map(|disposition| {
            let params = build_platform_paths_error_constructor_params(
                PlatformPathsErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    context: Some(context),
                    cause: Some(PlatformPathsErrorCause::RefusalDetail(
                        PlatformPathsRefusalDetail::ReplayedFailure {
                            outcome: outcome.clone(),
                        },
                    )),
                    unconsumed_single_use_inputs: Some(Vec::new()),
                },
            );
            (disposition, PlatformPathsError::try_new(params))
        })
        .collect();
    let pre_member = PlatformPathsError::try_new(build_platform_paths_error_constructor_params(
        PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::PreEffectFailure),
            context: Some(context),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                PrimaryAdapterError { code: 7 },
            ))),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        },
    ));
    let pre_refusal = PlatformPathsError::try_new(build_platform_paths_error_constructor_params(
        PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(context),
            cause: Some(PlatformPathsErrorCause::RefusalDetail(
                PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            unconsumed_single_use_inputs: Some(vec![build_public_single_use_wrapper(
                Default::default(),
            )]),
        },
    ));

    // Assert
    for (disposition, admitted) in empty_results {
        let expected = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            context: Some(context),
            cause: Some(PlatformPathsErrorCause::RefusalDetail(
                PlatformPathsRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            )),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
        assert_eq!(admitted, Ok(expected));
    }
    let expected_pre_member = PlatformPathsError::from_pre_effect_member_source_with_recovery(
        build_pre_effect_member_source_recovery_params(
            PreEffectMemberSourceRecoveryParamsOverrides {
                disposition: Some(PreEffectPlatformPathsDisposition::PreEffectFailure),
                context: Some(context),
                source: Some(Box::new(PrimaryAdapterError { code: 7 })),
                unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                    Default::default(),
                )]),
            },
        ),
    );
    let pre_member_err = match pre_member {
        Ok(err) => err,
        Err(err) => panic!("expected Ok for pre-effect member source recovery, got {err}"),
    };
    assert_eq!(pre_member_err, expected_pre_member);
    assert_eq!(
        pre_member_err.downcast_member_source::<PrimaryAdapterError>(),
        Some(&PrimaryAdapterError { code: 7 })
    );
    assert_eq!(
        pre_member_err.into_unconsumed_single_use_inputs(),
        vec![expected_wrapper]
    );
    let expected_pre_refusal = PlatformPathsError::from_pre_effect_refusal_with_recovery(
        build_pre_effect_refusal_recovery_params(PreEffectRefusalRecoveryParamsOverrides {
            disposition: Some(PreEffectPlatformPathsDisposition::ValueRefusal),
            context: Some(context),
            detail: Some(NonReplayPlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput),
            unconsumed_single_use_inputs: Some(vec![build_public_single_use_wrapper(
                Default::default(),
            )]),
        }),
    );
    let pre_refusal_err = match pre_refusal {
        Ok(err) => err,
        Err(err) => panic!("expected Ok for pre-effect non-replay refusal recovery, got {err}"),
    };
    assert_eq!(pre_refusal_err, expected_pre_refusal);
    assert_eq!(
        pre_refusal_err.refusal_detail(),
        Some(&PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert_eq!(
        pre_refusal_err.into_unconsumed_single_use_inputs(),
        vec![expected_refusal_wrapper]
    );
} // try_new_admits_empty_recovery_for_all_dispositions_and_pre_effect_non_replay_recovery
