//! Unit tests proving [`super::SidecarStageError`] construction, validation refusals, non-consuming inspection, and opaque member-source downcasting.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::single_use_wrapper::build_single_use_wrapper;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_piece_group_key_product,
};
use protocol_products::piece_geometry::{GroupIndexConstructorParamsOverrides, build_group_index};

use crate::declaration::{
    SidecarStageDeclarationError, SidecarStageIdentifier, SidecarStageOperationKind,
    SidecarUnconsumedSingleUseItem, SidecarValidationPhase,
};

use super::{
    NonRecoverableSidecarRefusalKind, PostCustodyMemberSourceErrorParamsOverrides,
    PostCustodySidecarDisposition, PreEffectMemberSourceErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, PreEffectSidecarDisposition,
    PreEffectSidecarRefusalDetail, RefusalWithoutRecoveryErrorParamsOverrides, SidecarStageCause,
    SidecarStageCauseKind, SidecarStageDisposition, SidecarStageError,
    SidecarStageErrorConstructorParamsOverrides, SidecarStageErrorTryNewError,
    SidecarStageRefusalDetail, SidecarUnconsumedItemDescriptor, SyntheticSidecarMemberError,
    SyntheticSidecarMemberErrorOverrides, build_post_custody_member_source_error_params,
    build_pre_effect_member_source_error_params, build_pre_effect_refusal_error_params,
    build_refusal_without_recovery_error_params, build_sidecar_stage_error,
    build_sidecar_stage_error_constructor_params, build_synthetic_sidecar_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct AlternateConcreteError(u32);

impl Display for AlternateConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "alternate_concrete_error({})", self.0)
    }
}

impl Error for AlternateConcreteError {}

/// Covers: CR-06, EC-01, BRANCH-ERROR-TRY-NEW-REFUSE-POST-CUSTODY-UNCONSUMED, BRANCH-ERROR-INSPECTION-AND-METADATA, BRANCH-ERROR-RECOVER-SINGLE-USE-INPUTS
/// Contract: SidecarStageError::try_new refuses non-empty unconsumed single-use inputs under SettledPostEffectFailure and AmbiguousInFlightFailure, preserving moved wrappers intact in SidecarStageErrorTryNewError::DisallowedForPostCustodyDisposition.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure constructor params each carrying one unconsumed NinetySixIvThirtyTwo PieceGroupKey wrapper.
/// Act: call SidecarStageError::try_new, inspect unconsumed_single_use_count, unconsumed_single_use_descriptors, and Error::source on the returned error, and consume into_unconsumed_single_use_inputs().
/// Assert: both return Err(DisallowedForPostCustodyDisposition) with matching PostCustodySidecarDisposition, count 1, exact NinetySixIvThirtyTwo descriptor, source None, and identical recovered wrapper.
#[test]
fn try_new_refuses_post_custody_unconsumed_inputs_and_preserves_wrappers() {
    // Arrange
    let cases = [
        (
            SidecarStageDisposition::SettledPostEffectFailure,
            PostCustodySidecarDisposition::SettledPostEffect,
        ),
        (
            SidecarStageDisposition::AmbiguousInFlightFailure,
            PostCustodySidecarDisposition::AmbiguousInFlight,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, expected_post)| {
            let item = SidecarUnconsumedSingleUseItem::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        ..Default::default()
                    },
                ),
            );
            let params = build_sidecar_stage_error_constructor_params(
                SidecarStageErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    unconsumed_single_use_inputs: Some(vec![item]),
                    ..Default::default()
                },
            );
            (expected_post, SidecarStageError::try_new(params))
        })
        .collect();

    // Assert
    for (expected_post, result) in results {
        let err = result.expect_err("post-custody unconsumed single-use inputs must be refused");
        assert_eq!(
            err,
            SidecarStageErrorTryNewError::DisallowedForPostCustodyDisposition {
                disposition: expected_post,
                unconsumed_single_use_inputs: vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
                            ),
                            ..Default::default()
                        },
                    ),
                )],
            }
        );
        assert_eq!(err.unconsumed_single_use_count(), 1);
        assert_eq!(
            err.unconsumed_single_use_descriptors(),
            vec![SidecarUnconsumedItemDescriptor::PieceGroupKey(
                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
            )]
        );
        assert!(err.source().is_none());
        let recovered = err.into_unconsumed_single_use_inputs();
        assert_eq!(
            recovered,
            vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        ..Default::default()
                    },
                ),
            )]
        );
    }
} // try_new_refuses_post_custody_unconsumed_inputs_and_preserves_wrappers

/// Covers: CR-06, EC-01, BRANCH-ERROR-TRY-NEW-REFUSE-REPLAY-OR-CLAIMED-UNCONSUMED, BRANCH-ERROR-INSPECTION-AND-METADATA, BRANCH-ERROR-RECOVER-SINGLE-USE-INPUTS
/// Contract: SidecarStageError::try_new refuses non-empty unconsumed single-use inputs on ReplayedFailure and AlreadyClaimedSingleUseOutput even under PreEffect dispositions, preserving moved wrappers in ForbiddenOnReplayOrClaimedOutput.
/// Arrange: ValueRefusal and PreEffectFailure constructor params paired with ReplayedFailure and AlreadyClaimedSingleUseOutput plus one unconsumed NinetySixIvThirtyTwo PieceGroupKey wrapper.
/// Act: call SidecarStageError::try_new, inspect count/descriptors/source, and recover moved wrappers via into_unconsumed_single_use_inputs().
/// Assert: both return Err(ForbiddenOnReplayOrClaimedOutput) with matching NonRecoverableSidecarRefusalKind, count 1, exact NinetySixIvThirtyTwo descriptor, source None, and identical recovered wrapper.
#[test]
fn try_new_refuses_replay_or_claimed_unconsumed_inputs_and_preserves_wrappers() {
    // Arrange
    let cases = [
        (
            SidecarStageDisposition::ValueRefusal,
            SidecarStageRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
            NonRecoverableSidecarRefusalKind::ReplayedFailure,
        ),
        (
            SidecarStageDisposition::PreEffectFailure,
            SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            NonRecoverableSidecarRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, detail, expected_kind)| {
            let item = SidecarUnconsumedSingleUseItem::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        ..Default::default()
                    },
                ),
            );
            let params = build_sidecar_stage_error_constructor_params(
                SidecarStageErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    cause: Some(SidecarStageCause::RefusalDetail(detail)),
                    unconsumed_single_use_inputs: Some(vec![item]),
                    ..Default::default()
                },
            );
            (expected_kind, SidecarStageError::try_new(params))
        })
        .collect();

    // Assert
    for (expected_kind, result) in results {
        let err = result.expect_err("replay/claimed unconsumed single-use inputs must be refused");
        assert_eq!(
            err,
            SidecarStageErrorTryNewError::ForbiddenOnReplayOrClaimedOutput {
                refusal_kind: expected_kind,
                unconsumed_single_use_inputs: vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
                            ),
                            ..Default::default()
                        },
                    ),
                )],
            }
        );
        assert_eq!(err.unconsumed_single_use_count(), 1);
        assert_eq!(
            err.unconsumed_single_use_descriptors(),
            vec![SidecarUnconsumedItemDescriptor::PieceGroupKey(
                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
            )]
        );
        assert!(err.source().is_none());
        let recovered = err.into_unconsumed_single_use_inputs();
        assert_eq!(
            recovered,
            vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(
                build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                        ..Default::default()
                    },
                ),
            )]
        );
    }
} // try_new_refuses_replay_or_claimed_unconsumed_inputs_and_preserves_wrappers

/// Covers: CR-06, EC-01, BRANCH-ERROR-CONSTRUCT-ADMITTED, BRANCH-ERROR-INSPECTION-AND-METADATA
/// Contract: SidecarStageError::try_new admits empty recovery across any (disposition, cause) and non-empty pre-effect MemberSource or PreEffectSidecarRefusalDetail, and all four infallible typed-state constructors construct SidecarStageError directly with exact metadata projections.
/// Arrange: valid parameter values for try_new (post-custody empty, replay empty, pre-effect with wrapper) and all four infallible constructors via mock.rs builders.
/// Act: construct every SidecarStageError and query disposition, operation, member_identifier, cause_kind, refusal_detail, validation_phase, member_source, unconsumed_single_use_count, has_unconsumed_single_use_inputs, and unconsumed_single_use_descriptors.
/// Assert: every constructor succeeds and every accessor projects the exact expected stage metadata, phase, cause arm (including whole-error member_source downcast), and single-use counts/descriptors.
#[test]
fn admitted_try_new_and_all_four_infallible_constructors_project_exact_metadata() {
    // Arrange
    let post_custody_empty = SidecarStageError::try_new(
        build_sidecar_stage_error_constructor_params(SidecarStageErrorConstructorParamsOverrides {
            disposition: Some(SidecarStageDisposition::SettledPostEffectFailure),
            operation: Some(None),
            member_identifier: Some(None),
            cause: Some(SidecarStageCause::RefusalDetail(
                SidecarStageRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(Default::default()),
                },
            )),
            unconsumed_single_use_inputs: Some(Vec::new()),
        }),
    );
    let pre_member = SidecarStageError::from_pre_effect_member_source(
        build_pre_effect_member_source_error_params(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(PreEffectSidecarDisposition::ValueRefusal),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        }),
    );
    let post_member = SidecarStageError::from_post_custody_member_source(
        build_post_custody_member_source_error_params(
            PostCustodyMemberSourceErrorParamsOverrides {
                disposition: Some(PostCustodySidecarDisposition::AmbiguousInFlight),
                ..Default::default()
            },
        ),
    );
    let phase_detail = PreEffectSidecarRefusalDetail::Declaration(
        SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
            phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
        },
    );
    let pre_refusal = SidecarStageError::from_pre_effect_refusal(
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(PreEffectSidecarDisposition::PreEffectFailure),
            detail: Some(phase_detail.clone()),
            unconsumed_single_use_inputs: Some(vec![
                SidecarUnconsumedSingleUseItem::PieceGroupKey(
                    build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                            ),
                            ..Default::default()
                        },
                    ),
                ),
            ]),
            ..Default::default()
        }),
    );
    let refusal_no_recovery = SidecarStageError::from_refusal_without_recovery(
        build_refusal_without_recovery_error_params(
            RefusalWithoutRecoveryErrorParamsOverrides::default(),
        ),
    );
    let try_new_pre_refusal = SidecarStageError::try_new(
        build_sidecar_stage_error_constructor_params(SidecarStageErrorConstructorParamsOverrides {
            disposition: Some(SidecarStageDisposition::ValueRefusal),
            cause: Some(SidecarStageCause::RefusalDetail(
                SidecarStageRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        }),
    );
    let built_default = build_sidecar_stage_error(Default::default());

    // Act
    let post_empty = post_custody_empty.expect("empty post-custody replay must be admitted");
    let pre_refusal_via_try_new =
        try_new_pre_refusal.expect("pre-effect refusal with unconsumed input must be admitted");

    // Assert
    assert_eq!(
        post_empty.disposition(),
        SidecarStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(post_empty.operation(), None);
    assert_eq!(post_empty.member_identifier(), None);
    assert_eq!(
        post_empty.cause_kind(),
        SidecarStageCauseKind::RefusalDetail
    );
    assert_eq!(post_empty.validation_phase(), None);
    assert!(!post_empty.has_unconsumed_single_use_inputs());
    assert_eq!(post_empty.unconsumed_single_use_count(), 0);
    assert!(post_empty.unconsumed_single_use_descriptors().is_empty());

    assert_eq!(
        pre_member.disposition(),
        SidecarStageDisposition::ValueRefusal
    );
    assert_eq!(
        pre_member.operation(),
        Some(SidecarStageOperationKind::WrapPieceGroupKey)
    );
    assert_eq!(
        pre_member.member_identifier(),
        Some(SidecarStageIdentifier::SidecarStage)
    );
    assert_eq!(pre_member.cause_kind(), SidecarStageCauseKind::MemberSource);
    assert_eq!(pre_member.refusal_detail(), None);
    assert_eq!(pre_member.validation_phase(), None);
    assert_eq!(
        pre_member
            .member_source()
            .and_then(|src| src.downcast_ref::<SyntheticSidecarMemberError>()),
        Some(&build_synthetic_sidecar_member_error(Default::default()))
    );
    assert!(pre_member.has_unconsumed_single_use_inputs());
    assert_eq!(pre_member.unconsumed_single_use_count(), 1);

    assert_eq!(
        post_member.disposition(),
        SidecarStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(post_member.unconsumed_single_use_count(), 0);
    assert!(!post_member.has_unconsumed_single_use_inputs());

    assert_eq!(
        pre_refusal.disposition(),
        SidecarStageDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_refusal.cause_kind(),
        SidecarStageCauseKind::RefusalDetail
    );
    assert_eq!(
        pre_refusal.refusal_detail(),
        Some(&phase_detail.into_refusal_detail())
    );
    assert_eq!(
        pre_refusal.validation_phase(),
        Some(SidecarValidationPhase::LiveParameterSetAndSidecarRoot)
    );
    assert!(pre_refusal.member_source().is_none());
    assert_eq!(
        pre_refusal.unconsumed_single_use_descriptors(),
        vec![SidecarUnconsumedItemDescriptor::PieceGroupKey(
            PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo
        )]
    );

    assert_eq!(
        refusal_no_recovery.refusal_detail(),
        Some(&SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert_eq!(refusal_no_recovery.unconsumed_single_use_count(), 0);
    assert_eq!(
        built_default.disposition(),
        SidecarStageDisposition::ValueRefusal
    );
    assert_eq!(
        pre_refusal_via_try_new.refusal_detail(),
        Some(&SidecarStageRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(pre_refusal_via_try_new.unconsumed_single_use_count(), 1);
} // admitted_try_new_and_all_four_infallible_constructors_project_exact_metadata

/// Covers: CR-06, EC-01, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISS
/// Contract: SidecarStageError::downcast_member_source::<E>() borrows Some(&E) when a MemberSource carries runtime type E and returns None on a RefusalDetail error or a MemberSource carrying a different concrete error type.
/// Arrange: one MemberSource error carrying SyntheticSidecarMemberError at group_index 7 and one RefusalDetail error.
/// Act: invoke downcast_member_source::<SyntheticSidecarMemberError>() and downcast_member_source::<AlternateConcreteError>() on both errors.
/// Assert: matching downcast returns Some(&expected) with exact equality, while mismatched type and RefusalDetail return None.
#[test]
fn downcast_member_source_matches_exact_concrete_type_and_misses_otherwise() {
    // Arrange
    let expected = build_synthetic_sidecar_member_error(SyntheticSidecarMemberErrorOverrides {
        operation: Some(SidecarStageOperationKind::BuildHeaderSidecar),
        group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
            index: Some(7),
        })),
    });
    let member_error = SidecarStageError::from_pre_effect_member_source(
        build_pre_effect_member_source_error_params(PreEffectMemberSourceErrorParamsOverrides {
            source: Some(Box::new(expected.clone())),
            ..Default::default()
        }),
    );
    let refusal_error = SidecarStageError::from_refusal_without_recovery(
        build_refusal_without_recovery_error_params(
            RefusalWithoutRecoveryErrorParamsOverrides::default(),
        ),
    );

    // Act
    let matched = member_error.downcast_member_source::<SyntheticSidecarMemberError>();
    let wrong_type = member_error.downcast_member_source::<AlternateConcreteError>();
    let refusal_miss = refusal_error.downcast_member_source::<SyntheticSidecarMemberError>();

    // Assert
    assert_eq!(matched, Some(&expected));
    assert_eq!(wrong_type, None);
    assert_eq!(refusal_miss, None);
} // downcast_member_source_matches_exact_concrete_type_and_misses_otherwise
