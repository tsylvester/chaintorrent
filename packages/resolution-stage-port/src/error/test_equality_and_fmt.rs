//! Unit tests proving `ResolutionStageError` and `ResolutionStageErrorBuildError` outer equality for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageOperationKind,
    ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    build_resolution_stage_unconsumed_single_use_inputs,
};

use super::interface::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageErrorValidationError, ResolutionStageRefusalDetail,
};
use super::mock::{
    ResolutionStageErrorBuildErrorOverrides, ResolutionStageMemberErrorParamsOverrides,
    ResolutionStageRefusalErrorParamsOverrides, build_resolution_stage_error_build_error,
    build_resolution_stage_member_error, build_resolution_stage_refusal_error,
};

#[derive(Debug)]
struct AlphaOpaqueError;

impl Display for AlphaOpaqueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("alpha member failure")
    }
}

impl Error for AlphaOpaqueError {}

#[derive(Debug)]
struct BetaOpaqueError;

impl Display for BetaOpaqueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("beta member failure")
    }
}

impl Error for BetaOpaqueError {}

/// Covers: XA-04, BRANCH-ERROR-OUTER-EQUALITY-REFUSAL
/// Contract: `ResolutionStageError::eq` over refusal-backed errors compares disposition, operating mode, operation kind, failed capability, recovery action, refusal detail, and both single-use bucket counts, and returns `false` against any member-source error.
/// Arrange: default baseline refusal error with `(0, 0)` single-use counts, identical refusal error, eight single-field perturbations (including `(1, 0)` signed-intent count alone and `(0, 1)` extra-single-use count alone), and a matching-outer-field member-source error.
/// Act: evaluate `==` and `!=` between baseline and each comparison error.
/// Assert: baseline equals the identical refusal error and differs from every single-field perturbation (including signed-intent count alone and extra-single-use count alone) and from the member-source error.
#[test]
fn refusal_error_outer_equality_checks_every_field_detail_and_single_use_count() {
    // Arrange
    let baseline =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides::default());
    let identical =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides::default());
    let diff_disposition =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            ..Default::default()
        });
    let diff_mode =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            ..Default::default()
        });
    let diff_operation =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            ..Default::default()
        });
    let diff_capability =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            failed_capability: Some(ResolutionFailedCapability::SetMatchPrefetch),
            ..Default::default()
        });
    let diff_recovery =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            recovery_action: Some(ResolutionRecoveryAction::VerifyPlaintextCasLocally),
            ..Default::default()
        });
    let diff_detail =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            detail: Some(ResolutionStageRefusalDetail::LiveLeaseConflict),
            ..Default::default()
        });
    let diff_signed_count =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        extra_single_use: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        });
    let diff_extra_count =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        });
    let member_with_same_outer = build_resolution_stage_member_error(
        Box::new(AlphaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::HedgedSourceResolution),
            recovery_action: Some(ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition),
            ..Default::default()
        },
    );

    // Act
    let eq_identical = baseline == identical;
    let ne_disposition = baseline != diff_disposition;
    let ne_mode = baseline != diff_mode;
    let ne_operation = baseline != diff_operation;
    let ne_capability = baseline != diff_capability;
    let ne_recovery = baseline != diff_recovery;
    let ne_detail = baseline != diff_detail;
    let ne_signed_count = baseline != diff_signed_count;
    let ne_extra_count = baseline != diff_extra_count;
    let ne_member_lr = baseline != member_with_same_outer;
    let ne_member_rl = member_with_same_outer != baseline;

    // Assert
    assert!(eq_identical);
    assert!(ne_disposition);
    assert!(ne_mode);
    assert!(ne_operation);
    assert!(ne_capability);
    assert!(ne_recovery);
    assert!(ne_detail);
    assert!(ne_signed_count);
    assert!(ne_extra_count);
    assert!(ne_member_lr);
    assert!(ne_member_rl);
} // refusal_error_outer_equality_checks_every_field_detail_and_single_use_count

/// Covers: XA-04, BRANCH-ERROR-OUTER-EQUALITY-MEMBER-SOURCE
/// Contract: two member-source `ResolutionStageError` values compare equal iff every outer field and single-use bucket count matches, ignoring opaque member-source identity.
/// Arrange: two default member-source errors wrapping distinct opaque types (`AlphaOpaqueError` vs `BetaOpaqueError`) with matching outer fields and `(0, 0)` single-use counts, plus perturbations differing in `recovery_action`, in `signed_intents` count alone (`(1, 0)`), and in `extra_single_use` count alone (`(0, 1)`).
/// Act: compare the pairs using `PartialEq`.
/// Assert: matching outer fields with distinct opaque sources compare equal; differing `recovery_action`, differing `signed_intents` count alone, and differing `extra_single_use` count alone each compare unequal.
#[test]
fn member_source_error_outer_equality_ignores_opaque_source_identity_and_checks_outer_fields() {
    // Arrange
    let alpha = build_resolution_stage_member_error(
        Box::new(AlphaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides::default(),
    );
    let beta = build_resolution_stage_member_error(
        Box::new(BetaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides::default(),
    );
    let diff_recovery = build_resolution_stage_member_error(
        Box::new(AlphaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides {
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            ..Default::default()
        },
    );
    let diff_signed_count = build_resolution_stage_member_error(
        Box::new(AlphaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        extra_single_use: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        },
    );
    let diff_extra_count = build_resolution_stage_member_error(
        Box::new(AlphaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        },
    );

    // Act
    let eq_alpha_beta = alpha == beta;
    let ne_recovery = alpha != diff_recovery;
    let ne_signed_count = alpha != diff_signed_count;
    let ne_extra_count = alpha != diff_extra_count;

    // Assert
    assert!(eq_alpha_beta);
    assert!(ne_recovery);
    assert!(ne_signed_count);
    assert!(ne_extra_count);
} // member_source_error_outer_equality_ignores_opaque_source_identity_and_checks_outer_fields

/// Covers: XA-04, BRANCH-BUILD-ERROR-OUTER-EQUALITY
/// Contract: `ResolutionStageErrorBuildError::eq` compares `reason`, `has_returned_source()`, and single-use bucket counts while ignoring opaque `returned_source` identity.
/// Arrange: two build errors with identical `reason`, `(0, 0)` single-use counts, and distinct opaque returned sources (`AlphaOpaqueError` vs `BetaOpaqueError`), plus variants differing in `has_returned_source`, `reason`, `signed_intents` count alone (`(1, 0)`), and `extra_single_use` count alone (`(0, 1)`).
/// Act: evaluate `==` and `!=` across the build errors.
/// Assert: matching `reason`, `has_returned_source`, and counts compare equal regardless of opaque source type; differing `has_returned_source`, `reason`, `signed_intents` count alone, and `extra_single_use` count alone each compare unequal.
#[test]
fn build_error_outer_equality_compares_reason_source_presence_and_single_use_counts() {
    // Arrange
    let reason_a = ResolutionStageErrorValidationError::DuplicateCompetingRoot;
    let reason_b = ResolutionStageErrorValidationError::IdenticalParameterSetsNotAMismatch;
    let err_alpha =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(reason_a.clone()),
            returned_source: Some(Some(Box::new(AlphaOpaqueError))),
            ..Default::default()
        });
    let err_beta =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(reason_a.clone()),
            returned_source: Some(Some(Box::new(BetaOpaqueError))),
            ..Default::default()
        });
    let err_no_source =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(reason_a.clone()),
            returned_source: Some(None),
            ..Default::default()
        });
    let err_diff_reason =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(reason_b),
            returned_source: Some(Some(Box::new(AlphaOpaqueError))),
            ..Default::default()
        });
    let err_diff_signed_count =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(reason_a.clone()),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        extra_single_use: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            returned_source: Some(Some(Box::new(AlphaOpaqueError))),
        });
    let err_diff_extra_count =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(reason_a),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            returned_source: Some(Some(Box::new(AlphaOpaqueError))),
        });

    // Act
    let eq_alpha_beta = err_alpha == err_beta;
    let ne_no_source = err_alpha != err_no_source;
    let ne_diff_reason = err_alpha != err_diff_reason;
    let ne_signed_count = err_alpha != err_diff_signed_count;
    let ne_extra_count = err_alpha != err_diff_extra_count;

    // Assert
    assert!(eq_alpha_beta);
    assert!(ne_no_source);
    assert!(ne_diff_reason);
    assert!(ne_signed_count);
    assert!(ne_extra_count);
} // build_error_outer_equality_compares_reason_source_presence_and_single_use_counts
