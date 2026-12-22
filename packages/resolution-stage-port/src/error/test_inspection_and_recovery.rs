//! Unit tests proving `ResolutionStageError` cause inspection, opaque source downcasting, single-use move recovery, and `ResolutionStageErrorBuildError` recovery for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    ResolutionStageUnconsumedSingleUseInputs,
    ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    build_resolution_stage_unconsumed_single_use_inputs,
};

use super::interface::{
    ResolutionStageDisposition, ResolutionStageErrorValidationError, ResolutionStageRefusalDetail,
    ResolutionStageRefusalDetailKind,
};
use super::mock::{
    ResolutionStageErrorBuildErrorOverrides, ResolutionStageErrorBuildErrorPartsOverrides,
    ResolutionStageMemberErrorParamsOverrides, ResolutionStageRefusalErrorParamsOverrides,
    build_resolution_stage_error_build_error, build_resolution_stage_error_build_error_parts,
    build_resolution_stage_member_error, build_resolution_stage_refusal_error,
};

#[derive(Debug, PartialEq, Eq)]
struct FirstOpaqueMemberError {
    tag: &'static str,
}

impl Display for FirstOpaqueMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "first opaque member error: {}", self.tag)
    }
}

impl Error for FirstOpaqueMemberError {}

#[derive(Debug, PartialEq, Eq)]
struct SecondOpaqueMemberError {
    id: u32,
}

impl Display for SecondOpaqueMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "second opaque member error: {}", self.id)
    }
}

impl Error for SecondOpaqueMemberError {}

/// Covers: XA-04, BRANCH-ERROR-INSPECT-REFUSAL-CAUSE
/// Contract: a refusal-backed `ResolutionStageError` exposes `Some(&ResolutionStageRefusalDetail)` from `refusal_detail()` and returns `false`/`None` across all member-source inspection and `Error::source()` methods.
/// Arrange: a refusal-backed `ResolutionStageError` carrying `LiveLeaseConflict`.
/// Act: call `refusal_detail()`, `has_member_source()`, `member_source()`, `downcast_member_source::<FirstOpaqueMemberError>()`, and `Error::source()`.
/// Assert: `refusal_detail()` returns `Some(&LiveLeaseConflict)`, `has_member_source()` is `false`, and `member_source()`, `downcast_member_source`, and `Error::source()` all return `None`.
#[test]
fn refusal_backed_error_exposes_detail_and_reports_no_member_source() {
    // Arrange
    let error = build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
        detail: Some(ResolutionStageRefusalDetail::LiveLeaseConflict),
        ..Default::default()
    });

    // Act
    let detail = error.refusal_detail();
    let has_member = error.has_member_source();
    let member_src = error.member_source();
    let downcast = error.downcast_member_source::<FirstOpaqueMemberError>();
    let std_source = Error::source(&error);

    // Assert
    assert_eq!(
        detail,
        Some(&ResolutionStageRefusalDetail::LiveLeaseConflict)
    );
    assert!(!has_member);
    assert!(member_src.is_none());
    assert!(downcast.is_none());
    assert!(std_source.is_none());
} // refusal_backed_error_exposes_detail_and_reports_no_member_source

/// Covers: XA-04, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MATCH, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MISMATCH
/// Contract: a member-source-backed `ResolutionStageError` returns `None` from `refusal_detail()`, exposes the opaque source via `has_member_source()`, `member_source()`, and `Error::source()`, downcasts cleanly to its exact type, and returns `None` when downcast to a different error type.
/// Arrange: a `ResolutionStageError` wrapping `FirstOpaqueMemberError { tag: "transport_timeout" }`.
/// Act: inspect `refusal_detail`, `has_member_source`, `member_source`, `Error::source`, matching `downcast_member_source::<FirstOpaqueMemberError>`, and mismatched `downcast_member_source::<SecondOpaqueMemberError>`.
/// Assert: `refusal_detail` is `None`, `has_member_source` is `true`, `member_source` and `Error::source` render the source text, matching downcast returns `Some(&FirstOpaqueMemberError)`, and mismatched downcast returns `None`.
#[test]
fn member_source_error_supports_matching_downcast_and_returns_none_on_mismatch() {
    // Arrange
    let error = build_resolution_stage_member_error(
        Box::new(FirstOpaqueMemberError {
            tag: "transport_timeout",
        }),
        ResolutionStageMemberErrorParamsOverrides::default(),
    );

    // Act
    let detail = error.refusal_detail();
    let has_member = error.has_member_source();
    let member_display = error.member_source().map(ToString::to_string);
    let std_source_display = Error::source(&error).map(ToString::to_string);
    let matched = error.downcast_member_source::<FirstOpaqueMemberError>();
    let mismatched = error.downcast_member_source::<SecondOpaqueMemberError>();

    // Assert
    assert!(detail.is_none());
    assert!(has_member);
    assert_eq!(
        member_display.as_deref(),
        Some("first opaque member error: transport_timeout")
    );
    assert_eq!(
        std_source_display.as_deref(),
        Some("first opaque member error: transport_timeout")
    );
    assert_eq!(
        matched,
        Some(&FirstOpaqueMemberError {
            tag: "transport_timeout",
        })
    );
    assert!(mismatched.is_none());
} // member_source_error_supports_matching_downcast_and_returns_none_on_mismatch

/// Covers: PR-10, XA-04, BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY
/// Contract: a `ResolutionStageError` carrying non-empty `ResolutionStageUnconsumedSingleUseInputs` reports exact bucket counts and shared reference and moves the exact carrier out intact via `into_unconsumed_single_use_inputs`.
/// Arrange: a `PreEffectFailure` refusal error carrying one signed intent and one extra single-use wrapper, plus an equal expected carrier for constant-time comparison.
/// Act: inspect `has_unconsumed_single_use_inputs`, `unconsumed_signed_intent_count`, `unconsumed_extra_single_use_count`, `unconsumed_single_use_inputs`, and extract via `into_unconsumed_single_use_inputs`.
/// Assert: `has_unconsumed_single_use_inputs()` is `true`, both bucket counts equal `1`, shared reference counts match, and the moved carrier equals `expected_inputs`.
#[test]
fn non_empty_single_use_inputs_are_inspected_and_recovered_by_move() {
    // Arrange
    let inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let expected_inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let error = build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
        disposition: Some(ResolutionStageDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(inputs),
        ..Default::default()
    });

    // Act
    let has_inputs = error.has_unconsumed_single_use_inputs();
    let signed_count = error.unconsumed_signed_intent_count();
    let extra_count = error.unconsumed_extra_single_use_count();
    let borrowed_signed_count = error.unconsumed_single_use_inputs().signed_intent_count();
    let borrowed_extra_count = error
        .unconsumed_single_use_inputs()
        .extra_single_use_count();
    let borrowed_empty = error.unconsumed_single_use_inputs().is_empty();
    let recovered = error.into_unconsumed_single_use_inputs();

    // Assert
    assert!(has_inputs);
    assert_eq!(signed_count, 1);
    assert_eq!(extra_count, 1);
    assert_eq!(borrowed_signed_count, 1);
    assert_eq!(borrowed_extra_count, 1);
    assert!(!borrowed_empty);
    assert_eq!(recovered, expected_inputs);
} // non_empty_single_use_inputs_are_inspected_and_recovered_by_move

/// Covers: XA-04, BRANCH-SINGLE-USE-RECOVERY-EMPTY
/// Contract: a `ResolutionStageError` carrying empty single-use inputs (across `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`) reports `false` and `0` counts and extracts an empty carrier.
/// Arrange: four valid errors covering `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` with empty single-use inputs.
/// Act: inspect `has_unconsumed_single_use_inputs`, both bucket counts, and `into_unconsumed_single_use_inputs` on each error.
/// Assert: every error reports `false`, zero counts, and yields `ResolutionStageUnconsumedSingleUseInputs::empty()`.
#[test]
fn empty_single_use_inputs_report_zero_and_extract_empty_carrier() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let errors = [
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::SettledPostEffectFailure),
            detail: Some(ResolutionStageRefusalDetail::ReplayedFailure { outcome }),
            ..Default::default()
        }),
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::SettledPostEffectFailure),
            detail: Some(ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput),
            ..Default::default()
        }),
        build_resolution_stage_member_error(
            Box::new(FirstOpaqueMemberError { tag: "settled" }),
            ResolutionStageMemberErrorParamsOverrides {
                disposition: Some(ResolutionStageDisposition::SettledPostEffectFailure),
                ..Default::default()
            },
        ),
        build_resolution_stage_member_error(
            Box::new(SecondOpaqueMemberError { id: 9 }),
            ResolutionStageMemberErrorParamsOverrides {
                disposition: Some(ResolutionStageDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            },
        ),
    ];

    // Act
    let inspected: Vec<_> = errors
        .into_iter()
        .map(|error| {
            let has_inputs = error.has_unconsumed_single_use_inputs();
            let signed_count = error.unconsumed_signed_intent_count();
            let extra_count = error.unconsumed_extra_single_use_count();
            let borrowed_empty = error.unconsumed_single_use_inputs().is_empty();
            let recovered = error.into_unconsumed_single_use_inputs();
            (
                has_inputs,
                signed_count,
                extra_count,
                borrowed_empty,
                recovered,
            )
        })
        .collect();

    // Assert
    for (has_inputs, signed_count, extra_count, borrowed_empty, recovered) in inspected {
        assert!(!has_inputs);
        assert_eq!(signed_count, 0);
        assert_eq!(extra_count, 0);
        assert!(borrowed_empty);
        assert_eq!(recovered, ResolutionStageUnconsumedSingleUseInputs::empty());
    }
} // empty_single_use_inputs_report_zero_and_extract_empty_carrier

/// Covers: XA-04, BRANCH-BUILD-ERROR-RECOVERY
/// Contract: `ResolutionStageErrorBuildError` exposes `reason`, `Error::source()`, single-use counts and reference, `has_returned_source`, matching and mismatching `downcast_returned_source`, `into_unconsumed_single_use_inputs`, and `into_parts` without losing moved values.
/// Arrange: two build errors constructed via `build_resolution_stage_error_build_error` (one default without source and one with `FirstOpaqueMemberError` and non-empty single-use inputs) plus `build_resolution_stage_error_build_error_parts`.
/// Act: inspect every accessor, `Error::source()`, matching/mismatching `downcast_returned_source`, `into_unconsumed_single_use_inputs`, and `into_parts`.
/// Assert: every accessor and extractor preserves exact `reason`, `Error::source()` matches `reason`, matching downcast succeeds with exact `FirstOpaqueMemberError` while mismatched downcast returns `None`, `built_parts.returned_source` is `None`, and moved single-use inputs equal expected values.
#[test]
fn build_error_preserves_reason_source_and_single_use_inputs_across_inspection_and_extraction() {
    // Arrange
    let inputs_a = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let inputs_b = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let expected_inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let reason =
        ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ResolutionStageDisposition::AmbiguousInFlightFailure,
            detail_kind: None,
        };
    let build_err_with_source =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_inputs: Some(inputs_a),
            returned_source: Some(Some(Box::new(FirstOpaqueMemberError {
                tag: "returned_opaque",
            }))),
        });
    let build_err_default =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            unconsumed_single_use_inputs: Some(inputs_b),
            ..Default::default()
        });
    let built_parts = build_resolution_stage_error_build_error_parts(
        ResolutionStageErrorBuildErrorPartsOverrides::default(),
    );

    // Act
    let src_display = Error::source(&build_err_with_source).map(ToString::to_string);
    let mismatched_downcast = build_err_with_source
        .downcast_returned_source::<SecondOpaqueMemberError>()
        .is_some();
    let signed_count = build_err_with_source.unconsumed_signed_intent_count();
    let extra_count = build_err_with_source.unconsumed_extra_single_use_count();
    let borrowed_signed = build_err_with_source
        .unconsumed_single_use_inputs()
        .signed_intent_count();
    let has_source = build_err_with_source.has_returned_source();

    let default_reason = build_err_default.reason().clone();
    let default_downcast_none = build_err_default
        .downcast_returned_source::<FirstOpaqueMemberError>()
        .is_none();
    let default_recovered = build_err_default.into_unconsumed_single_use_inputs();

    // Assert
    assert!(has_source);
    assert_eq!(signed_count, 1);
    assert_eq!(extra_count, 1);
    assert_eq!(borrowed_signed, 1);
    assert_eq!(
        build_err_with_source.downcast_returned_source::<FirstOpaqueMemberError>(),
        Some(&FirstOpaqueMemberError {
            tag: "returned_opaque",
        })
    );
    assert!(!mismatched_downcast);
    assert_eq!(src_display, Some(reason.to_string()));
    let parts = build_err_with_source.into_parts();
    assert_eq!(parts.reason, reason);
    assert!(parts.returned_source.is_some());
    assert_eq!(parts.unconsumed_single_use_inputs, expected_inputs);

    assert_eq!(
        default_reason,
        ResolutionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
            disposition: ResolutionStageDisposition::SettledPostEffectFailure,
            detail_kind: ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
        }
    );
    assert!(default_downcast_none);
    assert_eq!(default_recovered, expected_inputs);
    assert!(built_parts.returned_source.is_none());
} // build_error_preserves_reason_source_and_single_use_inputs_across_inspection_and_extraction
