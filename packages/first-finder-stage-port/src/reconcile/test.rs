//! Shared async polling, synthetic port fixtures, and function-mock tests for [`super`].

use std::collections::VecDeque;
use std::fmt::{self, Display, Formatter};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn,
};

use crate::declaration::FirstFinderStageIdentifier;
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderStageError, FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
};
use crate::port::{
    FirstFinderStageCallFuture, FirstFinderStageLifecycleAction, FirstFinderStagePortParams,
    FirstFinderStagePortPayload, FirstFinderStagePortReturn, IFirstFinderStagePort,
};

use super::interface::{
    FirstFinderDurableBootstrapPhase, FirstFinderDurablePhaseAction,
    FirstFinderReconcileRecordOutcome, FirstFinderReconcileTarget, FirstFinderReconcileTargetKind,
    FirstFinderReconciledRecord, FirstFinderSettledFailureSummary,
    FirstFinderSettledOutputsSummary, FirstFinderUnresolvableRecord, ReconcileFirstFinderStageFn,
};
use super::mock::{
    FirstFinderReconcileTargetKeyOverrides, FirstFinderStageReconcileParamsOverrides,
    FirstFinderStageReconcilePayloadOverrides, build_first_finder_reconcile_target_key,
    build_first_finder_stage_reconcile_deps, build_first_finder_stage_reconcile_params,
    build_first_finder_stage_reconcile_payload, mock_reconcile_first_finder_stage,
};

struct ThreadParkWaker {
    thread: thread::Thread,
}

impl Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadParkWaker {
        thread: thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SyntheticMemberError {
    pub(super) code: u32,
}

impl Display for SyntheticMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "synthetic_member_error({})", self.code)
    }
}

impl std::error::Error for SyntheticMemberError {}

pub(super) struct RecordedStageCall {
    pub(super) params: FirstFinderStagePortParams,
    pub(super) payload: FirstFinderStagePortPayload,
}

pub(super) struct QueueStagePort {
    responses: Mutex<VecDeque<FirstFinderStagePortReturn>>,
    recorded_calls: Mutex<Vec<RecordedStageCall>>,
    call_count: AtomicUsize,
}

impl QueueStagePort {
    pub(super) fn new(responses: Vec<FirstFinderStagePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            recorded_calls: Mutex::new(Vec::new()),
            call_count: AtomicUsize::new(0),
        })
    }

    pub(super) fn call_count(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    pub(super) fn take_recorded_calls(&self) -> Vec<RecordedStageCall> {
        let mut guard = self
            .recorded_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }
}

impl IFirstFinderStagePort for QueueStagePort {
    fn invoke<'a>(
        &'a self,
        params: FirstFinderStagePortParams,
        payload: FirstFinderStagePortPayload,
    ) -> FirstFinderStageCallFuture<'a> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        self.recorded_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RecordedStageCall { params, payload });
        let next = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or_else(|| {
                Err(FirstFinderStageError::from_validated(
                    FirstFinderValidatedErrorParams {
                        phase: params.target_phase(),
                        failed_capability: FirstFinderFailedCapability::StageAdmission,
                        recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                            disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                            source: Box::new(SyntheticMemberError { code: 999 }),
                            unconsumed_inputs: None,
                        },
                    },
                ))
            });
        Box::pin(std::future::ready(next))
    }
}

pub(super) struct QueueStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
    call_count: AtomicUsize,
}

impl QueueStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            call_count: AtomicUsize::new(0),
        })
    }

    pub(super) fn call_count(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }
}

impl IIdempotencyStorePort for QueueStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let op = payload.input_form.operation_kind();
        let next = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or_else(|| {
                Err(IdempotencyStoreError::from_pre_custody_member(
                    PreCustodyMemberErrorParams {
                        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                        operation_kind: op,
                        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                        source: Box::new(SyntheticMemberError { code: 888 }),
                        unconsumed_single_use_slots: Vec::new(),
                    },
                ))
            });
        Box::pin(std::future::ready(next))
    }
}

pub(super) fn expect_reconciled(
    outcome: &FirstFinderReconcileRecordOutcome,
) -> Result<&FirstFinderReconciledRecord, String> {
    match outcome {
        FirstFinderReconcileRecordOutcome::Reconciled(rec) => Ok(rec),
        FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
        | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_)
        | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
        | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
        | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. }
        | FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(_) => {
            Err(format!("expected Reconciled, got {outcome:?}"))
        }
    }
}

pub(super) fn expect_settled_outputs(
    outcome: &FirstFinderReconcileRecordOutcome,
) -> Result<&FirstFinderSettledOutputsSummary, String> {
    match outcome {
        FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(summary) => Ok(summary),
        FirstFinderReconcileRecordOutcome::Reconciled(_)
        | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_)
        | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
        | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
        | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. }
        | FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(_) => {
            Err(format!("expected AlreadySettledOutputs, got {outcome:?}"))
        }
    }
}

pub(super) fn expect_settled_failure(
    outcome: &FirstFinderReconcileRecordOutcome,
) -> Result<&FirstFinderSettledFailureSummary, String> {
    match outcome {
        FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(summary) => Ok(summary),
        FirstFinderReconcileRecordOutcome::Reconciled(_)
        | FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
        | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
        | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
        | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. }
        | FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(_) => Err(format!(
            "expected AlreadySettledObservedFailure, got {outcome:?}"
        )),
    }
}

pub(super) fn expect_unresolvable(
    outcome: &FirstFinderReconcileRecordOutcome,
) -> Result<&FirstFinderUnresolvableRecord, String> {
    match outcome {
        FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(rec) => Ok(rec),
        FirstFinderReconcileRecordOutcome::Reconciled(_)
        | FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
        | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_)
        | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
        | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
        | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. } => Err(format!(
            "expected UnresolvableForEscalation, got {outcome:?}"
        )),
    }
}

/// Covers: XA-03@v3, FF-03, BRANCH-REPORT-SUMMARY-PROJECTION
/// Contract: mock_reconcile_first_finder_stage matches ReconcileFirstFinderStageFn exactly and returns a report aligned with stage_member, target_phase, lifecycle_action, and target_kind.
/// Arrange: empty deps, params targeting CompensateProvisional on KemSetupAndEncryption, and a TargetKey payload.
/// Act: invoke mock_reconcile_first_finder_stage through a ReconcileFirstFinderStageFn function pointer and poll to completion.
/// Assert: resolves to Ok report carrying Bootstrap, KemSetupAndEncryption, CompensateProvisional, TargetKey, observed_at_unix_millis = None, and zero records.
#[test]
fn mock_reconcile_function_matches_signature_and_aligns_report_metadata() -> Result<(), String> {
    // Arrange
    let fn_ptr: ReconcileFirstFinderStageFn = mock_reconcile_first_finder_stage;
    let deps = build_first_finder_stage_reconcile_deps(Default::default());
    let params =
        build_first_finder_stage_reconcile_params(FirstFinderStageReconcileParamsOverrides {
            phase_action: Some(FirstFinderDurablePhaseAction::CompensateProvisional {
                target_phase:
                    super::interface::FirstFinderDurableCompensablePhase::KemSetupAndEncryption,
            }),
            ..Default::default()
        });
    let payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(
                    FirstFinderReconcileTargetKeyOverrides::default(),
                ),
            ))),
            ..Default::default()
        });

    // Act
    let report = block_on_future(fn_ptr(&deps, params, payload))
        .map_err(|err| format!("expected Ok report from mock: {err}"))?;

    // Assert
    assert_eq!(
        report.member_identifier,
        FirstFinderStageIdentifier::Bootstrap
    );
    assert_eq!(
        report.target_phase,
        FirstFinderDurableBootstrapPhase::KemSetupAndEncryption
    );
    assert_eq!(
        report.lifecycle_action,
        FirstFinderStageLifecycleAction::CompensateProvisional
    );
    assert_eq!(
        report.target_kind,
        FirstFinderReconcileTargetKind::TargetKey
    );
    assert_eq!(report.observed_at_unix_millis, None);
    assert_eq!(report.reconciled_count(), 0);
    assert_eq!(report.already_settled_count(), 0);
    assert_eq!(report.skipped_count(), 0);
    assert_eq!(report.escalation_required_count(), 0);
    assert!(!report.has_unresolvable_records());
    assert!(report.unresolvable_summaries().is_empty());
    Ok(())
} // mock_reconcile_function_matches_signature_and_aligns_report_metadata
