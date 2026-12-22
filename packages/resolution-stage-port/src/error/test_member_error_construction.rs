//! Unit tests proving `ResolutionStageError::try_from_member_source` validation, single-use recovery and batch ceiling gating, and move preservation on refusal for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use crate::declaration::{
    MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionOperatingMode, ResolutionStageOperationKind,
    ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    build_resolution_stage_unconsumed_single_use_inputs,
};

use super::interface::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageErrorValidationError,
};
use super::mock::{
    ResolutionStageErrorBuildErrorOverrides, ResolutionStageMemberErrorParamsOverrides,
    build_resolution_stage_error_build_error, build_resolution_stage_member_error_params,
};

#[derive(Debug, PartialEq, Eq)]
struct SampleMemberError {
    code: u16,
}

impl Display for SampleMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "sample member diagnostic code {}", self.code)
    }
}

impl Error for SampleMemberError {}

/// Covers: XA-04, BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-FORBIDDEN
/// Contract: `try_from_member_source` forbids non-empty single-use inputs on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, returning `SingleUseInputsForbiddenForDispositionOrDetail { disposition, detail_kind: None }`, moved single-use inputs, and `Some(source)` intact.
/// Arrange: `SettledPostEffectFailure` and `AmbiguousInFlightFailure` member-source params carrying a `SampleMemberError` and non-empty single-use inputs.
/// Act: invoke `ResolutionStageError::try_from_member_source` on both dispositions.
/// Assert: both match whole `ResolutionStageErrorBuildError` equality with `SingleUseInputsForbiddenForDispositionOrDetail { disposition, detail_kind: None }`, preserve the exact `SampleMemberError` via downcasting, and preserve the exact single-use inputs.
#[test]
fn try_from_member_source_forbids_single_use_inputs_on_settled_or_ambiguous_dispositions() {
    // Arrange
    let dispositions = [
        ResolutionStageDisposition::SettledPostEffectFailure,
        ResolutionStageDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let results: Vec<_> = dispositions
        .into_iter()
        .map(|disposition| {
            let params = build_resolution_stage_member_error_params(
                Box::new(SampleMemberError { code: 409 }),
                ResolutionStageMemberErrorParamsOverrides {
                    disposition: Some(disposition),
                    unconsumed_single_use_inputs: Some(
                        build_resolution_stage_unconsumed_single_use_inputs(
                            ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
                        ),
                    ),
                    ..Default::default()
                },
            );
            let build_err = ResolutionStageError::try_from_member_source(params)
                .expect_err("non-empty single-use inputs must be refused");
            (disposition, build_err)
        })
        .collect();

    // Assert
    for (disposition, build_err) in results {
        let expected_inputs = build_resolution_stage_unconsumed_single_use_inputs(
            ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
        );
        let expected_reason =
            ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                disposition,
                detail_kind: None,
            };
        assert_eq!(
            build_err,
            build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
                reason: Some(expected_reason.clone()),
                unconsumed_single_use_inputs: Some(
                    build_resolution_stage_unconsumed_single_use_inputs(
                        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
                    ),
                ),
                returned_source: Some(Some(Box::new(SampleMemberError { code: 409 }))),
            })
        );
        assert!(build_err.has_returned_source());
        assert_eq!(
            build_err.downcast_returned_source::<SampleMemberError>(),
            Some(&SampleMemberError { code: 409 })
        );
        let parts = build_err.into_parts();
        assert_eq!(parts.reason, expected_reason);
        assert!(parts.returned_source.is_some());
        assert_eq!(parts.unconsumed_single_use_inputs, expected_inputs);
    }
} // try_from_member_source_forbids_single_use_inputs_on_settled_or_ambiguous_dispositions

/// Covers: PR-10, XA-04, BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-COUNT-EXCEEDS-MAX
/// Contract: `try_from_member_source` refuses single-use buckets exceeding `MAX_GRANT_REQUEST_BATCH_SIZE` (`256`) and returns both moved single-use inputs and `Some(source)` intact.
/// Arrange: one `PreEffectFailure` member-source params with `257` signed intents (`0` extra single-use) and another with `257` extra single-use wrappers (`0` signed intents), each carrying `SampleMemberError { code: 503 }`.
/// Act: invoke `ResolutionStageError::try_from_member_source` on both oversized batches.
/// Assert: both return `Err` matching whole `ResolutionStageErrorBuildError` equality with exact `SingleUseInputCountExceedsMaximum`, preserve `SampleMemberError { code: 503 }` via `downcast_returned_source`, and preserve all `257` moved single-use inputs in the corresponding bucket.
#[test]
fn try_from_member_source_rejects_oversized_single_use_buckets_and_preserves_source_and_inputs() {
    // Arrange
    let max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE);
    let over = max_count + 1;
    let params_signed = build_resolution_stage_member_error_params(
        Box::new(SampleMemberError { code: 503 }),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(
                            (0..over)
                                .map(|_| {
                                    build_signed_intent_product(
                                        SignedIntentConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                        extra_single_use: Some(Vec::new()),
                    },
                ),
            ),
            ..Default::default()
        },
    );
    let params_extra = build_resolution_stage_member_error_params(
        Box::new(SampleMemberError { code: 503 }),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(
                            (0..over)
                                .map(|_| {
                                    build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                    },
                ),
            ),
            ..Default::default()
        },
    );

    // Act
    let err_signed = ResolutionStageError::try_from_member_source(params_signed)
        .expect_err("oversized signed-intent bucket must be refused");
    let err_extra = ResolutionStageError::try_from_member_source(params_extra)
        .expect_err("oversized extra-single-use bucket must be refused");

    // Assert
    let expected_signed_reason =
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_signed_intent_count: over,
            actual_extra_single_use_count: 0,
            max_count,
        };
    assert_eq!(
        err_signed,
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(expected_signed_reason.clone()),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(
                            (0..over)
                                .map(|_| {
                                    build_signed_intent_product(
                                        SignedIntentConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                        extra_single_use: Some(Vec::new()),
                    },
                ),
            ),
            returned_source: Some(Some(Box::new(SampleMemberError { code: 503 }))),
        })
    );
    assert_eq!(
        err_signed.downcast_returned_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 503 })
    );
    let parts_signed = err_signed.into_parts();
    assert_eq!(parts_signed.reason, expected_signed_reason);
    assert!(parts_signed.returned_source.is_some());
    assert_eq!(
        parts_signed
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        over
    );

    let expected_extra_reason =
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_signed_intent_count: 0,
            actual_extra_single_use_count: over,
            max_count,
        };
    assert_eq!(
        err_extra,
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(expected_extra_reason.clone()),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(
                            (0..over)
                                .map(|_| {
                                    build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                    },
                ),
            ),
            returned_source: Some(Some(Box::new(SampleMemberError { code: 503 }))),
        })
    );
    assert_eq!(
        err_extra.downcast_returned_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 503 })
    );
    let parts_extra = err_extra.into_parts();
    assert_eq!(parts_extra.reason, expected_extra_reason);
    assert!(parts_extra.returned_source.is_some());
    assert_eq!(
        parts_extra
            .unconsumed_single_use_inputs
            .extra_single_use_count(),
        over
    );
} // try_from_member_source_rejects_oversized_single_use_buckets_and_preserves_source_and_inputs

/// Covers: XA-04, BRANCH-ERROR-FROM-MEMBER-SOURCE-VALID
/// Contract: `try_from_member_source` wraps an opaque `Box<dyn Error + Send + Sync + 'static>` unchanged alongside concrete-independent metadata and valid single-use inputs.
/// Arrange: a `PreEffectFailure` member error carrying non-empty single-use inputs and an `AmbiguousInFlightFailure` member error carrying empty single-use inputs.
/// Act: construct both errors via `ResolutionStageError::try_from_member_source` and inspect metadata and downcasted source.
/// Assert: both succeed, expose exact disposition/mode/operation/capability/recovery, and preserve the opaque `SampleMemberError`.
#[test]
fn try_from_member_source_constructs_valid_member_backed_errors() {
    // Arrange
    let inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let pre_effect_params = build_resolution_stage_member_error_params(
        Box::new(SampleMemberError { code: 701 }),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::GrantRequestBatching),
            recovery_action: Some(
                ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            ),
            unconsumed_single_use_inputs: Some(inputs),
        },
    );
    let ambiguous_params = build_resolution_stage_member_error_params(
        Box::new(SampleMemberError { code: 702 }),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::AmbiguousInFlightFailure),
            recovery_action: Some(ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect),
            ..Default::default()
        },
    );

    // Act
    let pre_effect = ResolutionStageError::try_from_member_source(pre_effect_params)
        .expect("valid PreEffectFailure member params construct ResolutionStageError");
    let ambiguous = ResolutionStageError::try_from_member_source(ambiguous_params)
        .expect("valid AmbiguousInFlightFailure member params construct ResolutionStageError");

    // Assert
    assert_eq!(
        pre_effect.disposition(),
        ResolutionStageDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_effect.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert_eq!(
        pre_effect.operation_kind(),
        ResolutionStageOperationKind::EnqueueGrantRequestBatch
    );
    assert_eq!(
        pre_effect.failed_capability(),
        ResolutionFailedCapability::GrantRequestBatching
    );
    assert_eq!(
        pre_effect.recovery_action(),
        ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability
    );
    assert_eq!(
        pre_effect.downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 701 })
    );
    assert!(pre_effect.has_unconsumed_single_use_inputs());
    assert_eq!(
        ambiguous.disposition(),
        ResolutionStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert_eq!(
        ambiguous.operation_kind(),
        ResolutionStageOperationKind::EnqueueGrantRequestBatch
    );
    assert_eq!(
        ambiguous.failed_capability(),
        ResolutionFailedCapability::GrantRequestBatching
    );
    assert_eq!(
        ambiguous.recovery_action(),
        ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect
    );
    assert_eq!(
        ambiguous.downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 702 })
    );
    assert!(!ambiguous.has_unconsumed_single_use_inputs());
} // try_from_member_source_constructs_valid_member_backed_errors
