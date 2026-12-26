//! Unit tests for outcome inspection, replay projection, error source downcasting, single-use recovery, secret-free formatting, test equality, and builders/mock.

use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, ObservedSettlementOutcomeRecord,
    ObservedSettlementOutcomeRecordConstructorParamsOverrides,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
    ReplayedFailureErrorParams,
};

use crate::error::{
    RedirectDisposition, RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams,
    RedirectReplayDisposition, RedirectReplayedFailureParams,
};

use super::interface::{
    ReconcileRedirectFn, RedirectReconcileError, RedirectReconcileErrorKind,
    RedirectReconcileOutcome, RedirectReconcileOutcomeKind, RedirectRefusalSettlementError,
    RedirectRefusalSettlementFailure, RedirectSettledObservedState,
};
use super::mock::{
    RedirectPriorSnapshotFormMismatchOverrides, RedirectReconcileDepsOverrides,
    RedirectReconcileErrorSingleUseSplitOverrides, RedirectReconcileMemberOverrides,
    RedirectReconcileParamsOverrides, RedirectReconcilePayloadOverrides,
    RedirectReconciledOutputOverrides, RedirectRefusalSettlementFailureOverrides,
    RedirectSettledObservedStateOverrides, build_redirect_prior_snapshot_form_mismatch,
    build_redirect_reconcile_deps, build_redirect_reconcile_error_single_use_split,
    build_redirect_reconcile_member, build_redirect_reconcile_params,
    build_redirect_reconcile_payload, build_redirect_reconciled_output,
    build_redirect_refusal_settlement_failure, build_redirect_settled_observed_state,
    mock_reconcile_redirect,
};
use super::test_harness::{
    ScriptedRedirectPort, SyntheticHostMemberError, SyntheticStoreMemberError,
    TEST_HOST_MEMBER_MESSAGE, TEST_SENTINEL_SECRET, TEST_STORE_MEMBER_MESSAGE, make_presence_nonce,
    poll_ready,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn make_observed_state(
    fact_kind: ObservedSettlementFactKind,
    released_single_use: Option<SingleUseWrapper>,
) -> Result<RedirectSettledObservedState, String> {
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind,
            observed_at_unix_millis: 1_700_000_001_000,
            observed_fact_bytes: Vec::new(),
        })
        .map_err(|err| format!("{err}"))?;
    let settled_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial()
                .advance()
                .map_err(|err| format!("{err}"))?,
            settled_at_unix_millis: 1_700_000_002_000,
            observation,
        })
        .map_err(|err| format!("{err}"))?;
    Ok(build_redirect_settled_observed_state(
        RedirectSettledObservedStateOverrides {
            settled_outcome: Some(settled_outcome),
            released_single_use: Some(released_single_use),
            ..Default::default()
        },
    ))
}

/// Covers: XA-03@v4, SI-07@v3, IC-06@v4, BRANCH-OUTCOME-INSPECT-REPLAY-PROJECTION-AND-RECOVERY@v2
/// Contract: RedirectReconcileOutcome and RedirectSettledObservedState map all arms to exact kinds, borrows, replay dispositions, ReplayedFailure RedirectErrors, and moved SingleUseWrapper recovery.
/// Arrange: all four RedirectReconcileOutcome variants and RedirectSettledObservedState across all four ObservedSettlementFactKind variants with a PresenceConfirmationNonce SingleUseWrapper.
/// Act: inspect kind(), reconciled_output(), observed_settlement(), replay_disposition(), to_replayed_redirect_error(), has_released_single_use(), released_single_use_form(), released_secret_form(), and into_released_single_use().
/// Assert: kinds, borrows, replay dispositions (ValueRefusal vs SettledPostEffectFailure), data-only ReplayedFailure RedirectError, form descriptors, and single-use recovery match identically.
#[test]
fn outcome_and_observed_state_inspect_project_and_recover() -> Result<(), String> {
    // Arrange
    assert_send_sync_static::<RedirectReconcileOutcome>();
    assert_send_sync_static::<RedirectSettledObservedState>();
    let rec = build_redirect_reconciled_output(RedirectReconciledOutputOverrides::default());
    let nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_nonce = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_descriptor = nonce.form_descriptor();
    let replayed = RedirectReconcileOutcome::ReplayedOutput(Box::new(rec.clone()));
    let committed = RedirectReconcileOutcome::CommittedHostOutput(Box::new(rec.clone()));
    let re_executed = RedirectReconcileOutcome::ReExecutedHostOutput(Box::new(rec.clone()));
    let observed_no_effect =
        make_observed_state(ObservedSettlementFactKind::NoEffectObserved, Some(nonce))?;
    let expected_no_effect_outcome = observed_no_effect.settled_outcome.clone();
    let expected_no_effect_outcome_for_obs = expected_no_effect_outcome.clone();
    let observed_occupied =
        make_observed_state(ObservedSettlementFactKind::CounterpartyStateOccupied, None)?;
    let observed_deadline =
        make_observed_state(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled, None)?;
    let observed_reverted =
        make_observed_state(ObservedSettlementFactKind::RevertedOnServiceState, None)?;
    let expected_reverted_outcome = observed_reverted.settled_outcome.clone();

    // Act
    let replayed_err_no_effect = observed_no_effect.to_replayed_redirect_error();
    let replayed_err_reverted = observed_reverted.to_replayed_redirect_error();
    let outcome_observed =
        RedirectReconcileOutcome::ObservedServiceSettlement(Box::new(observed_no_effect));

    // Assert
    assert_eq!(
        replayed.kind(),
        RedirectReconcileOutcomeKind::ReplayedOutput
    );
    assert_eq!(replayed.reconciled_output(), Some(&rec));
    assert!(replayed.observed_settlement().is_none());
    assert!(!replayed.has_released_single_use());
    assert!(replayed.released_single_use_form().is_none());
    assert!(replayed.into_released_single_use().is_none());

    assert_eq!(
        committed.kind(),
        RedirectReconcileOutcomeKind::CommittedHostOutput
    );
    assert_eq!(committed.reconciled_output(), Some(&rec));
    assert_eq!(
        re_executed.kind(),
        RedirectReconcileOutcomeKind::ReExecutedHostOutput
    );
    assert_eq!(re_executed.reconciled_output(), Some(&rec));

    assert_eq!(
        observed_occupied.replay_disposition(),
        RedirectReplayDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        observed_deadline.replay_disposition(),
        RedirectReplayDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        observed_reverted.replay_disposition(),
        RedirectReplayDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed_err_no_effect,
        RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
            disposition: RedirectReplayDisposition::ValueRefusal,
            outcome: expected_no_effect_outcome,
        })
    );
    assert_eq!(
        replayed_err_no_effect.disposition(),
        RedirectDisposition::ValueRefusal
    );
    assert!(!replayed_err_no_effect.has_unconsumed_single_use());
    assert_eq!(
        replayed_err_reverted,
        RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
            disposition: RedirectReplayDisposition::SettledPostEffectFailure,
            outcome: expected_reverted_outcome,
        })
    );
    assert_eq!(
        replayed_err_reverted.disposition(),
        RedirectDisposition::SettledPostEffectFailure
    );

    assert_eq!(
        outcome_observed.kind(),
        RedirectReconcileOutcomeKind::ObservedServiceSettlement
    );
    assert!(outcome_observed.reconciled_output().is_none());
    let obs = outcome_observed
        .observed_settlement()
        .ok_or_else(|| "expected ObservedServiceSettlement borrow".to_owned())?;
    assert_eq!(obs.settled_outcome, expected_no_effect_outcome_for_obs);
    assert!(obs.has_released_single_use());
    assert_eq!(obs.released_single_use_form(), Some(expected_descriptor));
    assert_eq!(obs.released_secret_form(), None);
    assert!(outcome_observed.has_released_single_use());
    assert_eq!(
        outcome_observed.released_single_use_form(),
        Some(expected_descriptor)
    );
    let recovered = outcome_observed.into_released_single_use();
    assert_eq!(recovered, Some(expected_nonce));
    Ok(())
} // outcome_and_observed_state_inspect_project_and_recover

/// Covers: XA-03@v4, SI-07@v3, IC-06@v4, BRANCH-RECONCILE-ERROR-INSPECT-SOURCE-AND-RECOVERY
/// Contract: RedirectReconcileError stays under 128 bytes, maps every variant to its exact RedirectReconcileErrorKind, exposes redirect_error/idempotency_store_error/replayed_outcome_record, downcasts both host and store opaque member sources through find_source_in_chain (including both branches of RefusalSettlement), and extracts unconsumed SingleUseWrapper via into_unconsumed_single_use and take_unconsumed_single_use.
/// Arrange: RedirectReconcileError values covering RedirectPort (with opaque host error + SingleUseWrapper), IdempotencyStore (ReplayedFailure + opaque store error), RefusalSettlement (carrying BOTH host opaque error + SingleUseWrapper AND store opaque error), and non-single-use variants.
/// Act: inspect size_of, kind(), redirect_error(), idempotency_store_error(), replayed_outcome_record(), Error::source(), find_source_in_chain(), single-use form accessors, and take_unconsumed_single_use().
/// Assert: size_of < 128, all kinds/borrows/downcasts match, and take_unconsumed_single_use returns the wrapper while keeping the outer error and both opaque member sources intact.
#[test]
fn reconcile_error_inspect_source_chain_and_single_use_recovery() -> Result<(), String> {
    // Arrange
    assert_send_sync_static::<RedirectReconcileError>();
    assert_send_sync_static::<RedirectRefusalSettlementFailure>();
    assert_send_sync_static::<RedirectRefusalSettlementError>();
    assert!(size_of::<RedirectReconcileError>() < 128);

    let nonce_a = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_nonce_a = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let nonce_b = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_nonce_b = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let expected_descriptor = nonce_a.form_descriptor();

    let host_err = RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
        disposition: RedirectPreEffectDisposition::ValueRefusal,
        member_source: Box::new(SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE,
        }),
        unconsumed_single_use: Some(nonce_a),
    });
    let expected_split_host_err =
        RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(SyntheticHostMemberError {
                message: TEST_HOST_MEMBER_MESSAGE,
            }),
            unconsumed_single_use: None,
        });
    let store_member_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(
                idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
            ),
            source: Box::new(SyntheticStoreMemberError {
                message: TEST_STORE_MEMBER_MESSAGE,
            }),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_store_member_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(
                idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
            ),
            source: Box::new(SyntheticStoreMemberError {
                message: TEST_STORE_MEMBER_MESSAGE,
            }),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_split_failure = RedirectRefusalSettlementFailure {
        redirect_error: RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            member_source: Box::new(SyntheticHostMemberError {
                message: TEST_HOST_MEMBER_MESSAGE,
            }),
            unconsumed_single_use: None,
        }),
        settlement_error: RedirectRefusalSettlementError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: Some(
                    idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
                ),
                source: Box::new(SyntheticStoreMemberError {
                    message: TEST_STORE_MEMBER_MESSAGE,
                }),
                unconsumed_single_use_slots: Vec::new(),
            }),
        )),
    };
    let refusal_settlement_err =
        RedirectReconcileError::RefusalSettlement(Box::new(RedirectRefusalSettlementFailure {
            redirect_error: host_err,
            settlement_error: RedirectRefusalSettlementError::IdempotencyStore(Box::new(
                store_member_err,
            )),
        }));

    let replayed_record: ObservedSettlementOutcomeRecord = build_observed_settlement_outcome_record(
        ObservedSettlementOutcomeRecordConstructorParamsOverrides::default(),
    );
    let store_replay_err = RedirectReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(
                idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
            ),
            observed_outcome: replayed_record.clone(),
        }),
    ));

    let port_err = RedirectReconcileError::RedirectPort(Box::new(
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            detail: RedirectLiveRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use: Some(nonce_b),
        }),
    ));

    // Act
    let kind_refusal = refusal_settlement_err.kind();
    let has_su_refusal = refusal_settlement_err.has_unconsumed_single_use();
    let form_refusal = refusal_settlement_err.unconsumed_single_use_form();
    let secret_form_refusal = refusal_settlement_err.unconsumed_secret_form();
    let host_downcast = refusal_settlement_err
        .find_source_in_chain::<SyntheticHostMemberError>()
        .cloned();
    let store_downcast = refusal_settlement_err
        .find_source_in_chain::<SyntheticStoreMemberError>()
        .cloned();
    let split = refusal_settlement_err.take_unconsumed_single_use();

    let replay_found = store_replay_err.replayed_outcome_record().cloned();
    let port_su = port_err.into_unconsumed_single_use();

    // Assert
    assert_eq!(kind_refusal, RedirectReconcileErrorKind::RefusalSettlement);
    assert!(has_su_refusal);
    assert_eq!(form_refusal, Some(expected_descriptor));
    assert_eq!(secret_form_refusal, None);
    assert_eq!(split.error.redirect_error(), Some(&expected_split_host_err));
    assert_eq!(
        split.error.idempotency_store_error(),
        Some(&expected_store_member_err)
    );
    assert_eq!(
        split
            .error
            .source()
            .and_then(|src| src.downcast_ref::<RedirectRefusalSettlementFailure>()),
        Some(&expected_split_failure)
    );
    assert_eq!(
        host_downcast,
        Some(SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE
        })
    );
    assert_eq!(
        store_downcast,
        Some(SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE
        })
    );
    assert_eq!(split.unconsumed_single_use, Some(expected_nonce_a));
    assert!(!split.error.has_unconsumed_single_use());
    assert_eq!(
        split
            .error
            .find_source_in_chain::<SyntheticHostMemberError>(),
        Some(&SyntheticHostMemberError {
            message: TEST_HOST_MEMBER_MESSAGE
        })
    );
    assert_eq!(
        split
            .error
            .find_source_in_chain::<SyntheticStoreMemberError>(),
        Some(&SyntheticStoreMemberError {
            message: TEST_STORE_MEMBER_MESSAGE
        })
    );
    assert_eq!(replay_found, Some(replayed_record));
    assert_eq!(port_su, Some(expected_nonce_b));
    assert_eq!(
        RedirectReconcileError::ZeroStartTimestamp.kind(),
        RedirectReconcileErrorKind::ZeroStartTimestamp
    );
    assert!(
        RedirectReconcileError::ZeroStartTimestamp
            .source()
            .is_none()
    );
    Ok(())
} // reconcile_error_inspect_source_chain_and_single_use_recovery

/// Covers: XA-03@v4, SI-07@v3, IC-06@v4, BRANCH-RECONCILE-DEBUG-DISPLAY-SECRET-FREE-AND-EQUALITY
/// Contract: Debug and Display formatting across RedirectReconcileMember, outcomes, and errors omits raw secret/single-use bytes and opaque adapter state, PartialEq compares move-only values deterministically, and mock_reconcile_redirect matches ReconcileRedirectFn.
/// Arrange: a RedirectReconcileMember, two identical RedirectSettledObservedState values carrying TEST_SENTINEL_SECRET, a RedirectReconcileError::RedirectPort carrying TEST_SENTINEL_SECRET, builder fixtures, and mock_reconcile_redirect.
/// Act: format Debug/Display across each type, evaluate PartialEq on move-only values, and invoke mock_reconcile_redirect through ReconcileRedirectFn.
/// Assert: all formatted strings omit TEST_SENTINEL_SECRET, member Debug names "RedirectReconcileMember", equal move-only values compare equal while distinct nonces compare unequal, and mock_reconcile_redirect resolves to Ok(ReplayedOutput).
#[test]
fn debug_display_secret_free_equality_and_mock_surface() -> Result<(), String> {
    // Arrange
    let port = ScriptedRedirectPort::new(Vec::new(), Vec::new());
    let member = build_redirect_reconcile_member(port, RedirectReconcileMemberOverrides::default());
    let nonce1 = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let nonce2 = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let nonce_diff = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 32,
        },
        material: SingleUseMaterial::Public(vec![0xAA_u8; 32]),
    })
    .map_err(|err| format!("{err}"))?;
    let obs1 = make_observed_state(ObservedSettlementFactKind::NoEffectObserved, Some(nonce1))?;
    let obs2 = make_observed_state(ObservedSettlementFactKind::NoEffectObserved, Some(nonce2))?;
    let obs_diff = make_observed_state(
        ObservedSettlementFactKind::NoEffectObserved,
        Some(nonce_diff),
    )?;
    let nonce_err = make_presence_nonce(32, TEST_SENTINEL_SECRET.as_bytes().to_vec())?;
    let err = RedirectReconcileError::RedirectPort(Box::new(
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use: Some(nonce_err),
        }),
    ));
    let mismatch_err = RedirectReconcileError::PriorSnapshotFormMismatch(Box::new(
        build_redirect_prior_snapshot_form_mismatch(
            RedirectPriorSnapshotFormMismatchOverrides::default(),
        ),
    ));
    let failure = build_redirect_refusal_settlement_failure(
        RedirectRefusalSettlementFailureOverrides::default(),
    );
    let split = build_redirect_reconcile_error_single_use_split(
        RedirectReconcileErrorSingleUseSplitOverrides::default(),
    );

    // Act
    let member_dbg = format!("{member:?}");
    let obs_dbg = format!("{obs1:?}");
    let err_dbg = format!("{err:?}");
    let err_disp = format!("{err}");
    let mismatch_disp = format!("{mismatch_err}");
    let fail_dbg = format!("{failure:?}");
    let fail_disp = format!("{failure}");
    let split_dbg = format!("{split:?}");
    let equal_obs = obs1 == obs2;
    let unequal_obs = obs1 != obs_diff;

    let fn_ptr: ReconcileRedirectFn = mock_reconcile_redirect;
    let deps = build_redirect_reconcile_deps(RedirectReconcileDepsOverrides::default());
    let params = build_redirect_reconcile_params(RedirectReconcileParamsOverrides::default());
    let payload = build_redirect_reconcile_payload(RedirectReconcilePayloadOverrides::default());
    let mock_outcome = poll_ready(fn_ptr(&deps, params, payload))?
        .map_err(|e| format!("mock_reconcile_redirect returned Err: {e}"))?;

    // Assert
    assert!(member_dbg.contains("RedirectReconcileMember"));
    assert!(member_dbg.contains("declaration"));
    assert!(!obs_dbg.contains(TEST_SENTINEL_SECRET));
    assert!(!err_dbg.contains(TEST_SENTINEL_SECRET));
    assert!(!err_disp.contains(TEST_SENTINEL_SECRET));
    assert!(mismatch_disp.contains("prior_snapshot_form_mismatch"));
    assert!(fail_dbg.contains("RedirectRefusalSettlementFailure"));
    assert!(fail_disp.contains("refusal settlement"));
    assert!(split_dbg.contains("RedirectReconcileErrorSingleUseSplit"));
    assert!(equal_obs);
    assert!(unequal_obs);
    assert_eq!(
        mock_outcome.kind(),
        RedirectReconcileOutcomeKind::ReplayedOutput
    );
    Ok(())
} // debug_display_secret_free_equality_and_mock_surface
