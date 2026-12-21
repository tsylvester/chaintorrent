//! Unit tests proving [`super::PairingStageError`] infallible constructors, inspection, opaque member-source downcasting, move-only single-use input recovery, and `into_parts` decomposition.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    build_execution_stage_idempotency_key, build_observed_settlement_outcome,
};

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingKemSuite, PairingOutputSlot,
    PairingRecoverableSingleUseInputs, PairingSasConfirmationFormDescriptor,
    build_commit_reveal_root_wrap_recovery, build_hedged_coins_recovery,
    build_qr_root_wrap_recovery, build_reader_unwrap_recovery,
};

use super::{
    PairingFailedCapability, PairingNonRecoverableRefusalDetail, PairingPostCustodyDisposition,
    PairingPostCustodyMemberErrorParamsOverrides, PairingPreEffectDisposition,
    PairingPreEffectMemberErrorParamsOverrides, PairingPreEffectRefusalDetail,
    PairingPreEffectRefusalParamsOverrides, PairingRecoverableInputsKind, PairingRecoveryAction,
    PairingReplayOrClaimRefusalParamsOverrides, PairingStageCause, PairingStageCauseRef,
    PairingStageDisposition, PairingStageError, PairingStageErrorPartsOverrides,
    SyntheticPairingMemberError, SyntheticPairingMemberErrorOverrides,
    build_pairing_post_custody_member_error_params, build_pairing_pre_effect_member_error_params,
    build_pairing_pre_effect_refusal_params, build_pairing_replay_or_claim_refusal_params,
    build_pairing_stage_error, build_pairing_stage_error_parts,
    build_pre_effect_member_pairing_stage_error, build_synthetic_pairing_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct InnerFamilyLeafError(u16);

impl Display for InnerFamilyLeafError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "inner_family_leaf_error({})", self.0)
    }
}

impl Error for InnerFamilyLeafError {}

#[derive(Debug, PartialEq, Eq)]
struct NestedConcreteMemberError {
    code: u32,
    inner: InnerFamilyLeafError,
}

impl Display for NestedConcreteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "nested_concrete_member_error(code={})", self.code)
    }
}

impl Error for NestedConcreteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct UnrelatedMemberError;

impl Display for UnrelatedMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("unrelated_member_error")
    }
}

impl Error for UnrelatedMemberError {}

/// Covers: IW-05, XA-02, XA-04, BRANCH-CONSTRUCT-PRE-EFFECT-REFUSAL, BRANCH-INSPECT-DISPOSITION-AND-XA04-METADATA, BRANCH-CAUSE-REFUSAL-DETAIL-NO-MEMBER-SOURCE
/// Contract: from_pre_effect_refusal widens disposition and detail, derives failed_capability and recovery_action from detail.kind(), exposes RefusalDetail cause with None member source / Error::source / downcast, and preserves recoverable single-use inputs.
/// Arrange: PairingPreEffectRefusalParams for SasTranscriptMismatch under ValueRefusal carrying QrRootWrap recoverable inputs.
/// Act: construct via PairingStageError::from_pre_effect_refusal, inspect disposition, XA-04 metadata, cause, refusal_detail, member_source, Error::source, downcast_member_ref, has_recoverable_single_use_inputs, and recoverable_inputs_kind.
/// Assert: disposition is ValueRefusal, capability/action match SasTranscriptMismatch, cause is RefusalDetail(expected_detail), all member-source accessors return None, has_recoverable_single_use_inputs() is true, and recoverable_inputs_kind() is QrRootWrap.
#[test]
fn from_pre_effect_refusal_derives_xa04_metadata_and_reports_no_member_source() {
    // Arrange
    let pre_detail = PairingPreEffectRefusalDetail::SasTranscriptMismatch {
        sas_form: PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
        commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
        kem_suite: PairingKemSuite::PureMlKem1024,
    };
    let expected_detail = pre_detail.clone().into_refusal_detail();
    let params = build_pairing_pre_effect_refusal_params(PairingPreEffectRefusalParamsOverrides {
        disposition: Some(PairingPreEffectDisposition::ValueRefusal),
        detail: Some(pre_detail),
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
            build_qr_root_wrap_recovery(Default::default()),
        )),
    });

    // Act
    let error = PairingStageError::from_pre_effect_refusal(params);
    let disposition = error.disposition();
    let failed_capability = error.failed_capability();
    let recovery_action = error.recovery_action();
    let cause = error.cause();
    let refusal_detail = error.refusal_detail();
    let member_source = error.member_source();
    let std_source = error.source();
    let downcast = error.downcast_member_ref::<SyntheticPairingMemberError>();
    let has_inputs = error.has_recoverable_single_use_inputs();
    let inputs_kind = error.recoverable_inputs_kind();

    // Assert
    assert_eq!(disposition, PairingStageDisposition::ValueRefusal);
    assert_eq!(
        failed_capability,
        PairingFailedCapability::SasTranscriptVerification
    );
    assert_eq!(
        recovery_action,
        PairingRecoveryAction::AbortAndStartFreshPairingSession
    );
    assert_eq!(cause, PairingStageCauseRef::RefusalDetail(&expected_detail));
    assert_eq!(refusal_detail, Some(&expected_detail));
    assert!(member_source.is_none());
    assert!(std_source.is_none());
    assert!(downcast.is_none());
    assert!(has_inputs);
    assert_eq!(inputs_kind, PairingRecoverableInputsKind::QrRootWrap);
} // from_pre_effect_refusal_derives_xa04_metadata_and_reports_no_member_source

/// Covers: IW-05, XA-04, X33, BRANCH-CONSTRUCT-PRE-EFFECT-MEMBER-ERROR, BRANCH-INSPECT-DISPOSITION-AND-XA04-METADATA, BRANCH-CAUSE-AND-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-CAUSE-AND-DOWNCAST-MEMBER-SOURCE-WRONG-TYPE
/// Contract: from_pre_effect_member_error preserves a concrete member error (including nested inner-family sources) for non-consuming reference downcasting while refusing mismatched target types safely.
/// Arrange: PairingPreEffectMemberErrorParams wrapping NestedConcreteMemberError carrying InnerFamilyLeafError(55) under PreEffectFailure with HedgedCoins recoverable inputs.
/// Act: construct via PairingStageError::from_pre_effect_member_error, inspect disposition, XA-04 metadata, cause, refusal_detail, member_source, Error::source, matching downcast_member_ref, nested source downcast, mismatched downcast_member_ref, has_recoverable_single_use_inputs, and recoverable_inputs_kind.
/// Assert: metadata matches, refusal_detail is None, cause is MemberSource, member_source and Error::source are Some, matching downcast recovers the exact NestedConcreteMemberError and its InnerFamilyLeafError(55), mismatched downcast returns None, has_recoverable_single_use_inputs() is true, and recoverable_inputs_kind() is HedgedCoins.
#[test]
fn from_pre_effect_member_error_preserves_nested_opaque_source_and_refuses_wrong_type() {
    // Arrange
    let expected_member = NestedConcreteMemberError {
        code: 404,
        inner: InnerFamilyLeafError(55),
    };
    let params =
        build_pairing_pre_effect_member_error_params(PairingPreEffectMemberErrorParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
            failed_capability: Some(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap),
            recovery_action: Some(
                PairingRecoveryAction::AdvanceExplicitSessionNonceWithHedgedRandomness,
            ),
            member_source: Some(Box::new(NestedConcreteMemberError {
                code: 404,
                inner: InnerFamilyLeafError(55),
            })),
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                build_hedged_coins_recovery(Default::default()),
            )),
        });

    // Act
    let error = PairingStageError::from_pre_effect_member_error(params);
    let disposition = error.disposition();
    let failed_capability = error.failed_capability();
    let recovery_action = error.recovery_action();
    let cause_is_member = match error.cause() {
        PairingStageCauseRef::MemberSource(_) => true,
        PairingStageCauseRef::RefusalDetail(_) => false,
    };
    let refusal_detail = error.refusal_detail();
    let has_member_source = error.member_source().is_some();
    let has_std_source = error.source().is_some();
    let matched = error.downcast_member_ref::<NestedConcreteMemberError>();
    let nested_inner = matched
        .and_then(Error::source)
        .and_then(|src| src.downcast_ref::<InnerFamilyLeafError>());
    let mismatched = error.downcast_member_ref::<UnrelatedMemberError>();
    let has_inputs = error.has_recoverable_single_use_inputs();
    let inputs_kind = error.recoverable_inputs_kind();

    // Assert
    assert_eq!(disposition, PairingStageDisposition::PreEffectFailure);
    assert_eq!(
        failed_capability,
        PairingFailedCapability::HedgedPairwiseKemAndSecretWrap
    );
    assert_eq!(
        recovery_action,
        PairingRecoveryAction::AdvanceExplicitSessionNonceWithHedgedRandomness
    );
    assert!(cause_is_member);
    assert!(refusal_detail.is_none());
    assert!(has_member_source);
    assert!(has_std_source);
    assert_eq!(matched, Some(&expected_member));
    assert_eq!(nested_inner, Some(&InnerFamilyLeafError(55)));
    assert_eq!(mismatched, None);
    assert!(has_inputs);
    assert_eq!(inputs_kind, PairingRecoverableInputsKind::HedgedCoins);
} // from_pre_effect_member_error_preserves_nested_opaque_source_and_refuses_wrong_type

/// Covers: IW-05, XA-04, BRANCH-CONSTRUCT-POST-CUSTODY-MEMBER-ERROR, BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED
/// Contract: from_post_custody_member_error widens SettledPostEffect and AmbiguousInFlight, preserves opaque member sources for downcasting, and fixes recoverable_inputs to NoneSupplied.
/// Arrange: PairingPostCustodyMemberErrorParams for SettledPostEffect and AmbiguousInFlight wrapping distinct SyntheticPairingMemberError sequences.
/// Act: construct both errors via PairingStageError::from_post_custody_member_error, inspect disposition, member downcast, has_recoverable_single_use_inputs(), and recoverable_inputs_kind(), and consume into_recoverable_single_use_inputs().
/// Assert: dispositions widen to SettledPostEffectFailure and AmbiguousInFlightFailure, downcasts recover exact SyntheticPairingMemberError values, has_recoverable_single_use_inputs() is false, recoverable_inputs_kind() is NoneSupplied, and move recovery yields NoneSupplied.
#[test]
fn from_post_custody_member_error_widens_disposition_and_fixes_none_supplied() {
    // Arrange
    let cases = [
        (
            "settled_post_effect",
            "BRANCH-CONSTRUCT-POST-CUSTODY-MEMBER-ERROR, BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED",
            build_pairing_post_custody_member_error_params(
                PairingPostCustodyMemberErrorParamsOverrides {
                    disposition: Some(PairingPostCustodyDisposition::SettledPostEffect),
                    member_source: Some(Box::new(build_synthetic_pairing_member_error(
                        SyntheticPairingMemberErrorOverrides {
                            sequence: Some(11_u32),
                        },
                    ))),
                    ..Default::default()
                },
            ),
            PairingStageDisposition::SettledPostEffectFailure,
            11_u32,
        ),
        (
            "ambiguous_in_flight",
            "BRANCH-CONSTRUCT-POST-CUSTODY-MEMBER-ERROR, BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED",
            build_pairing_post_custody_member_error_params(
                PairingPostCustodyMemberErrorParamsOverrides {
                    disposition: Some(PairingPostCustodyDisposition::AmbiguousInFlight),
                    member_source: Some(Box::new(build_synthetic_pairing_member_error(
                        SyntheticPairingMemberErrorOverrides {
                            sequence: Some(22_u32),
                        },
                    ))),
                    ..Default::default()
                },
            ),
            PairingStageDisposition::AmbiguousInFlightFailure,
            22_u32,
        ),
    ];

    for (case_name, branch_tag, params, expected_disposition, sequence) in cases {
        // Act
        let error = PairingStageError::from_post_custody_member_error(params);
        let disposition = error.disposition();
        let downcast = error
            .downcast_member_ref::<SyntheticPairingMemberError>()
            .copied();
        let has_inputs = error.has_recoverable_single_use_inputs();
        let inputs_kind = error.recoverable_inputs_kind();
        let recovered = error.into_recoverable_single_use_inputs();

        // Assert
        assert_eq!(
            disposition, expected_disposition,
            "{case_name} ({branch_tag}) disposition"
        );
        assert_eq!(
            downcast,
            Some(SyntheticPairingMemberError { sequence }),
            "{case_name} ({branch_tag}) downcast"
        );
        assert!(
            !has_inputs,
            "{case_name} ({branch_tag}) has_recoverable_single_use_inputs"
        );
        assert_eq!(
            inputs_kind,
            PairingRecoverableInputsKind::NoneSupplied,
            "{case_name} ({branch_tag}) recoverable_inputs_kind"
        );
        assert_eq!(
            recovered,
            PairingRecoverableSingleUseInputs::NoneSupplied,
            "{case_name} ({branch_tag}) into_recoverable_single_use_inputs"
        );
    }
} // from_post_custody_member_error_widens_disposition_and_fixes_none_supplied

/// Covers: IW-05, XA-04, BRANCH-CONSTRUCT-REPLAY-OR-CLAIM-REFUSAL, BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED
/// Contract: from_settled_replay_or_claim_refusal derives IdempotencyCustodyGuard and InspectIdempotencyOutcomeOrAwaitLeaseExpiry, preserves ReplayedFailure / AlreadyClaimedSingleUseOutput details, and fixes recoverable_inputs to NoneSupplied.
/// Arrange: PairingReplayOrClaimRefusalParams for ReplayedFailure and AlreadyClaimedSingleUseOutput under ValueRefusal and PreEffectFailure.
/// Act: construct errors via PairingStageError::from_settled_replay_or_claim_refusal, inspect disposition, XA-04 metadata, refusal_detail, member_source, has_recoverable_single_use_inputs(), and recoverable_inputs_kind(), and consume into_recoverable_single_use_inputs().
/// Assert: disposition widens as expected, metadata equals (IdempotencyCustodyGuard, InspectIdempotencyOutcomeOrAwaitLeaseExpiry), refusal_detail matches widened detail, member_source is None, has_recoverable_single_use_inputs() is false, recoverable_inputs_kind() is NoneSupplied, and move recovery yields NoneSupplied.
#[test]
fn from_settled_replay_or_claim_refusal_fixes_none_supplied_and_derives_custody_action() {
    // Arrange
    let replayed_detail = PairingNonRecoverableRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(Default::default()),
    };
    let claimed_detail = PairingNonRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput {
        execution_key: build_execution_stage_idempotency_key(Default::default()),
        output_slot: PairingOutputSlot::SyncedReaderSecrets,
    };
    let cases = [
        (
            "replayed_failure",
            "BRANCH-CONSTRUCT-REPLAY-OR-CLAIM-REFUSAL, BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED",
            build_pairing_replay_or_claim_refusal_params(
                PairingReplayOrClaimRefusalParamsOverrides {
                    disposition: Some(PairingPreEffectDisposition::ValueRefusal),
                    detail: Some(replayed_detail.clone()),
                },
            ),
            PairingStageDisposition::ValueRefusal,
            replayed_detail.into_refusal_detail(),
        ),
        (
            "already_claimed_single_use_output",
            "BRANCH-CONSTRUCT-REPLAY-OR-CLAIM-REFUSAL, BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED",
            build_pairing_replay_or_claim_refusal_params(
                PairingReplayOrClaimRefusalParamsOverrides {
                    disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
                    detail: Some(claimed_detail.clone()),
                },
            ),
            PairingStageDisposition::PreEffectFailure,
            claimed_detail.into_refusal_detail(),
        ),
    ];

    for (case_name, branch_tag, params, expected_disp, expected_detail) in cases {
        // Act
        let error = PairingStageError::from_settled_replay_or_claim_refusal(params);
        let disposition = error.disposition();
        let capability = error.failed_capability();
        let action = error.recovery_action();
        let detail_matches = error.refusal_detail() == Some(&expected_detail);
        let member_is_none = error.member_source().is_none();
        let has_inputs = error.has_recoverable_single_use_inputs();
        let inputs_kind = error.recoverable_inputs_kind();
        let recovered: PairingRecoverableSingleUseInputs =
            error.into_recoverable_single_use_inputs();

        // Assert
        assert_eq!(
            disposition, expected_disp,
            "{case_name} ({branch_tag}) disposition"
        );
        assert_eq!(
            capability,
            PairingFailedCapability::IdempotencyCustodyGuard,
            "{case_name} ({branch_tag}) failed_capability"
        );
        assert_eq!(
            action,
            PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
            "{case_name} ({branch_tag}) recovery_action"
        );
        assert!(
            detail_matches,
            "{case_name} ({branch_tag}) refusal_detail matches expected"
        );
        assert!(member_is_none, "{case_name} ({branch_tag}) member_source");
        assert!(
            !has_inputs,
            "{case_name} ({branch_tag}) has_recoverable_single_use_inputs"
        );
        assert_eq!(
            inputs_kind,
            PairingRecoverableInputsKind::NoneSupplied,
            "{case_name} ({branch_tag}) recoverable_inputs_kind"
        );
        assert_eq!(
            recovered,
            PairingRecoverableSingleUseInputs::NoneSupplied,
            "{case_name} ({branch_tag}) into_recoverable_single_use_inputs"
        );
    }
} // from_settled_replay_or_claim_refusal_fixes_none_supplied_and_derives_custody_action

/// Covers: IW-05, XA-02, X33, BRANCH-RECOVER-SINGLE-USE-INPUTS-PRESENT, BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED
/// Contract: into_recoverable_single_use_inputs consumes PairingStageError and returns every populated single-use recovery arm (HedgedCoins, QrRootWrap, CommitRevealRootWrap, ReaderUnwrap) intact by move, or NoneSupplied when absent.
/// Arrange: pre-effect refusal errors carrying NoneSupplied and each of the four populated PairingRecoverableSingleUseInputs arms.
/// Act: inspect has_recoverable_single_use_inputs() and recoverable_inputs_kind(), then consume via into_recoverable_single_use_inputs().
/// Assert: each populated arm reports has_recoverable_single_use_inputs() == true, its exact PairingRecoverableInputsKind, and recovered single-use inputs equal to the expected built inputs; NoneSupplied reports false and yields NoneSupplied.
#[test]
fn into_recoverable_single_use_inputs_returns_all_five_arms_intact_by_move() {
    // Arrange
    let cases: [(
        &str,
        &str,
        PairingStageError,
        PairingRecoverableSingleUseInputs,
        PairingRecoverableInputsKind,
        bool,
    ); 5] = [
        (
            "none_supplied",
            "BRANCH-RECOVER-SINGLE-USE-INPUTS-NONE-SUPPLIED",
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::NoneSupplied),
                ..Default::default()
            }),
            PairingRecoverableSingleUseInputs::NoneSupplied,
            PairingRecoverableInputsKind::NoneSupplied,
            false,
        ),
        (
            "hedged_coins",
            "BRANCH-RECOVER-SINGLE-USE-INPUTS-PRESENT",
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                    build_hedged_coins_recovery(Default::default()),
                )),
                ..Default::default()
            }),
            PairingRecoverableSingleUseInputs::HedgedCoins(build_hedged_coins_recovery(
                Default::default(),
            )),
            PairingRecoverableInputsKind::HedgedCoins,
            true,
        ),
        (
            "qr_root_wrap",
            "BRANCH-RECOVER-SINGLE-USE-INPUTS-PRESENT",
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::QrRootWrap(
                    build_qr_root_wrap_recovery(Default::default()),
                )),
                ..Default::default()
            }),
            PairingRecoverableSingleUseInputs::QrRootWrap(build_qr_root_wrap_recovery(
                Default::default(),
            )),
            PairingRecoverableInputsKind::QrRootWrap,
            true,
        ),
        (
            "commit_reveal_root_wrap",
            "BRANCH-RECOVER-SINGLE-USE-INPUTS-PRESENT",
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
                    build_commit_reveal_root_wrap_recovery(Default::default()),
                )),
                ..Default::default()
            }),
            PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
                build_commit_reveal_root_wrap_recovery(Default::default()),
            ),
            PairingRecoverableInputsKind::CommitRevealRootWrap,
            true,
        ),
        (
            "reader_unwrap",
            "BRANCH-RECOVER-SINGLE-USE-INPUTS-PRESENT",
            build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
                recoverable_inputs: Some(PairingRecoverableSingleUseInputs::ReaderUnwrap(
                    build_reader_unwrap_recovery(Default::default()),
                )),
                ..Default::default()
            }),
            PairingRecoverableSingleUseInputs::ReaderUnwrap(build_reader_unwrap_recovery(
                Default::default(),
            )),
            PairingRecoverableInputsKind::ReaderUnwrap,
            true,
        ),
    ];

    for (case_name, branch_tag, error, expected_recovered, expected_kind, expected_has) in cases {
        // Act
        let has_inputs = error.has_recoverable_single_use_inputs();
        let inputs_kind = error.recoverable_inputs_kind();
        let recovered = error.into_recoverable_single_use_inputs();

        // Assert
        assert_eq!(
            has_inputs, expected_has,
            "{case_name} ({branch_tag}) has_recoverable_single_use_inputs"
        );
        assert_eq!(
            inputs_kind, expected_kind,
            "{case_name} ({branch_tag}) recoverable_inputs_kind"
        );
        assert_eq!(
            recovered, expected_recovered,
            "{case_name} ({branch_tag}) into_recoverable_single_use_inputs"
        );
    }
} // into_recoverable_single_use_inputs_returns_all_five_arms_intact_by_move

/// Covers: IW-05, XA-02, XA-04, BRANCH-INTO-PARTS-FULL-DECOMPOSITION
/// Contract: into_parts decomposes PairingStageError into PairingStageErrorParts preserving all five fields by move without dropping opaque member sources or single-use wrappers.
/// Arrange: a PreEffectFailure member error carrying SyntheticPairingMemberError(77) and ReaderUnwrap recoverable inputs, alongside expected PairingStageErrorParts built via build_pairing_stage_error_parts.
/// Act: consume the error via into_parts(), inspect outer equality and decomposed fields against expected parts, downcast the moved cause, and compare moved recoverable_inputs.
/// Assert: decomposed parts equal expected parts, disposition and XA-04 metadata match, member source downcasts to SyntheticPairingMemberError { sequence: 77 }, and recoverable_inputs equals the expected ReaderUnwrap payload.
#[test]
fn into_parts_moves_all_five_components_intact() {
    // Arrange
    let error =
        build_pre_effect_member_pairing_stage_error(PairingPreEffectMemberErrorParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
            failed_capability: Some(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap),
            recovery_action: Some(PairingRecoveryAction::AbortAndStartFreshPairingSession),
            member_source: Some(Box::new(build_synthetic_pairing_member_error(
                SyntheticPairingMemberErrorOverrides { sequence: Some(77) },
            ))),
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::ReaderUnwrap(
                build_reader_unwrap_recovery(Default::default()),
            )),
        });
    let expected_parts = build_pairing_stage_error_parts(PairingStageErrorPartsOverrides {
        disposition: Some(PairingStageDisposition::PreEffectFailure),
        failed_capability: Some(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap),
        recovery_action: Some(PairingRecoveryAction::AbortAndStartFreshPairingSession),
        cause: Some(PairingStageCause::MemberSource(Box::new(
            build_synthetic_pairing_member_error(SyntheticPairingMemberErrorOverrides {
                sequence: Some(99),
            }),
        ))),
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::ReaderUnwrap(
            build_reader_unwrap_recovery(Default::default()),
        )),
    });

    // Act
    let parts = error.into_parts();

    // Assert
    assert_eq!(parts, expected_parts);
    assert_eq!(parts.disposition, PairingStageDisposition::PreEffectFailure);
    assert_eq!(
        parts.failed_capability,
        PairingFailedCapability::HedgedPairwiseKemAndSecretWrap
    );
    assert_eq!(
        parts.recovery_action,
        PairingRecoveryAction::AbortAndStartFreshPairingSession
    );
    match parts.cause {
        PairingStageCause::MemberSource(source) => {
            let err_ref: &(dyn Error + 'static) = &*source;
            assert_eq!(
                err_ref.downcast_ref::<SyntheticPairingMemberError>(),
                Some(&SyntheticPairingMemberError { sequence: 77 })
            );
        }
        PairingStageCause::RefusalDetail(_) => {
            panic!("expected MemberSource cause in decomposed parts");
        }
    }
    assert_eq!(
        parts.recoverable_inputs,
        PairingRecoverableSingleUseInputs::ReaderUnwrap(build_reader_unwrap_recovery(
            Default::default()
        ))
    );
} // into_parts_moves_all_five_components_intact
