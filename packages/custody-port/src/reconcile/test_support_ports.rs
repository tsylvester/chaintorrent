//! Test-only future poller, scripted [`ICustodyPort`] / [`IIdempotencyStorePort`] harnesses, and real [`IdempotencyStorePortSubstitute`] lapsed-lease helpers for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, InputFingerprintRecord,
    InputFingerprintRecordOverrides, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm, build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePortParams,
    IdempotencyStorePortReturn, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteSnapshot,
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{CustodyIdentifier, CustodyMemberDeclaration};
use crate::port::{
    CustodyCallFuture, CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload,
    CustodyPortReturn, ICustodyPort,
};

use super::{
    CustodyReconcileDeps, CustodyReconcileMemberOverrides, build_custody_reconcile_member,
};

/// Coerces a concrete `Arc<P>` into a trait-object [`Arc<dyn ICustodyPort>`] without `as` conversion.
pub(super) fn into_shared_custody_port<P: ICustodyPort + 'static>(
    port: Arc<P>,
) -> Arc<dyn ICustodyPort> {
    port
}

/// Coerces a concrete `Arc<P>` into a trait-object [`Arc<dyn IIdempotencyStorePort>`] without `as` conversion.
pub(super) fn into_shared_store_port<P: IIdempotencyStorePort + 'static>(
    port: Arc<P>,
) -> Arc<dyn IIdempotencyStorePort> {
    port
}

/// Polls a synchronous/ready future to completion without any real-time wait or async runtime.
pub(super) fn poll_ready_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("reconcile test future unexpectedly returned Pending"),
    }
}

/// Scripted [`ICustodyPort`] harness tracking invocation counts and verifying `ResumeByKey` envelopes.
pub(super) struct ScriptedCustodyPort {
    outcomes: Mutex<VecDeque<CustodyPortReturn>>,
    invoke_count: AtomicUsize,
    resume_envelope_count: AtomicUsize,
    private_sentinel: &'static str,
}

impl ScriptedCustodyPort {
    pub(super) fn from_outcomes(outcomes: Vec<CustodyPortReturn>) -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(VecDeque::from(outcomes)),
            invoke_count: AtomicUsize::new(0),
            resume_envelope_count: AtomicUsize::new(0),
            private_sentinel: "CUSTODY_PORT_PRIVATE_SENTINEL_9D4A",
        })
    }

    pub(super) fn invoke_count(&self) -> usize {
        self.invoke_count.load(Ordering::SeqCst)
    }

    pub(super) fn resume_envelope_count(&self) -> usize {
        self.resume_envelope_count.load(Ordering::SeqCst)
    }
}

impl ICustodyPort for ScriptedCustodyPort {
    fn invoke<'a>(
        &'a self,
        _params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        let _ = self.private_sentinel;
        self.invoke_count.fetch_add(1, Ordering::SeqCst);
        if matches!(payload.envelope, CustodyInvocationEnvelope::ResumeByKey) {
            self.resume_envelope_count.fetch_add(1, Ordering::SeqCst);
        }
        let next = self
            .outcomes
            .lock()
            .expect("scripted custody port lock poisoned")
            .pop_front()
            .expect("scripted custody port had no scripted outcome remaining");
        Box::pin(std::future::ready(next))
    }
}

/// Scripted [`IIdempotencyStorePort`] harness used strictly for unexpected-variant and post-custody-failure store error tests.
pub(super) struct ScriptedStorePort {
    outcomes: Mutex<VecDeque<IdempotencyStorePortReturn>>,
    invoke_count: AtomicUsize,
}

impl ScriptedStorePort {
    pub(super) fn from_outcomes(outcomes: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(VecDeque::from(outcomes)),
            invoke_count: AtomicUsize::new(0),
        })
    }

    pub(super) fn invoke_count(&self) -> usize {
        self.invoke_count.load(Ordering::SeqCst)
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        _payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        self.invoke_count.fetch_add(1, Ordering::SeqCst);
        let next = self
            .outcomes
            .lock()
            .expect("scripted store port lock poisoned")
            .pop_front()
            .expect("scripted store port had no scripted outcome remaining");
        Box::pin(std::future::ready(next))
    }
}

/// Captures a real stateful [`IdempotencyStorePortSubstitute`] wired into [`CustodyReconcileDeps`] together with the initial lease grant.
pub(super) struct RealStoreFixture {
    pub(super) store_substitute: Arc<IdempotencyStorePortSubstitute>,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) initial_token: FencingToken,
    pub(super) composite_fingerprint: InputFingerprint,
    pub(super) current_unix_millis: u64,
}

impl RealStoreFixture {
    pub(super) fn snapshot(&self) -> IdempotencyStoreSubstituteSnapshot {
        self.store_substitute.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload,
        )
    }

    pub(super) fn advance_past_lease(&self, store_params: &IdempotencyStoreCallParams) -> u64 {
        let lease_ms = store_params
            .plan_params
            .timing_policy()
            .lease_duration_millis();
        self.store_substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: lease_ms.saturating_add(1_000_u64),
                },
                AdvanceSubstituteClockPayload,
            )
            .expect("advancing substitute virtual clock past lease must succeed")
            .current_unix_millis
    }

    pub(super) fn is_stage_settled(
        &self,
        store_params: &IdempotencyStoreCallParams,
        run_key: StageIdempotencyKey,
        stage_key: StageIdempotencyKey,
        custodied_input_slots: Vec<SingleUseCustodySlotForm>,
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    ) -> bool {
        let now = self.advance_past_lease(store_params);
        let op_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: stage_key.scope_kind(),
            custodied_input_slots,
            expected_outcome_form: expected_outcome_form.clone(),
        };
        let input_form = op_slots.to_input_form();
        let payload = IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: now,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(
                    idempotency_store_port::port::ResumeStageByKeyRequest {
                        stage_key,
                        expected_fingerprint: None,
                        expected_outcome_form: Some(expected_outcome_form),
                    },
                )),
            },
        };
        match poll_ready_future(call_idempotency_store(
            &self.store_deps,
            store_params.clone(),
            payload,
        )) {
            Ok(idempotency_store_port::port::IdempotencyStoreOutput::StageResumedOrReplay(
                resp,
            )) => matches!(
                resp.decision,
                idempotency_store_port::port::StageResumeDecision::SettledReplay(_)
            ),
            Err(store_err) => matches!(
                store_err.refusal_kind(),
                Some(idempotency_store_port::error::IdempotencyStoreRefusalKind::ReplayedFailure)
            ),
            Ok(other) => panic!("unexpected ResumeStageByKey probe output: {other:?}"),
        }
    }

    pub(super) fn build_reconcile_deps<P: ICustodyPort + 'static>(
        &self,
        custody_port: Arc<P>,
        declaration: Option<CustodyMemberDeclaration>,
    ) -> CustodyReconcileDeps {
        let member = build_custody_reconcile_member(
            into_shared_custody_port(custody_port),
            CustodyReconcileMemberOverrides { declaration },
        );
        let identifier = member.declaration.identifier();
        CustodyReconcileDeps {
            custody_members: BTreeMap::from([(identifier, member)]),
            idempotency_store: self.store_deps.clone(),
        }
    }
}

/// Parameters seeding an in-flight stage record in a real [`IdempotencyStorePortSubstitute`].
pub(super) struct SeedStageParams {
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) store_params: IdempotencyStoreCallParams,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) custody_slots: Vec<SingleUseCustodySlot>,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) advance_past_lease: bool,
}

/// Seeds an in-flight stage record into a real [`IdempotencyStorePortSubstitute`] and optionally advances virtual time past `lease_duration_millis`.
pub(super) fn seed_real_store_stage(seed: SeedStageParams) -> RealStoreFixture {
    let initial_unix_millis = seed.stage_key.issued_at_unix_millis();
    let substitute = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    ));
    let store_member = build_idempotency_store_registered_member(
        into_shared_store_port(Arc::clone(&substitute)),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(IdempotencyStoreIdentifier::Redb, store_member)]),
    };

    let fingerprint_record: InputFingerprintRecord =
        build_input_fingerprint_record(InputFingerprintRecordOverrides::default());
    let composite_fingerprint = fingerprint_record.composite_fingerprint();
    let fingerprint_slot_forms = fingerprint_record
        .slots()
        .iter()
        .map(|slot| slot.slot_form())
        .collect();
    let custody_slot_forms: Vec<SingleUseCustodySlotForm> = seed
        .custody_slots
        .iter()
        .map(|slot| slot.slot_form())
        .collect();
    let deduplication_form = seed
        .deduplication_identity
        .as_ref()
        .map(ServiceDeduplicationIdentity::form_descriptor);

    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: seed.stage_key.scope_kind(),
        fingerprint_slots: fingerprint_slot_forms,
        custody_slots: custody_slot_forms,
        deduplication_form,
        expected_outcome_form: seed.expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let acquire_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: seed.run_key,
            call_started_at_unix_millis: initial_unix_millis,
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: seed.stage_key,
                input_fingerprint: fingerprint_record,
                single_use_custody_inputs: seed.custody_slots,
                deduplication_identity: seed.deduplication_identity,
                expected_outcome_form: seed.expected_outcome_form,
            })),
        },
    };

    let acquire_out = poll_ready_future(call_idempotency_store(
        &store_deps,
        seed.store_params.clone(),
        acquire_payload,
    ))
    .expect("seeding in-flight stage via AcquireStageLease must succeed");

    let initial_token = match acquire_out {
        idempotency_store_port::port::IdempotencyStoreOutput::StageLeaseOrReplay(resp) => {
            match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
                StageLeaseAcquisitionDecision::SettledReplay(_) => {
                    panic!("freshly acquired stage unexpectedly replayed as settled")
                }
            }
        }
        other @ (idempotency_store_port::port::IdempotencyStoreOutput::StageResumedOrReplay(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::StageLeaseRenewed(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::StageOutcomeSettled(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::SingleUseOutputsClaimed(
            _,
        )
        | idempotency_store_port::port::IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::LapsedRecordsListed(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            panic!("unexpected AcquireStageLease output: {other:?}")
        }
    };

    let current_unix_millis = if seed.advance_past_lease {
        let lease_ms = seed
            .store_params
            .plan_params
            .timing_policy()
            .lease_duration_millis();
        let delta = lease_ms.saturating_add(1_000_u64);
        let advanced = substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: delta,
                },
                AdvanceSubstituteClockPayload,
            )
            .expect("advancing substitute virtual clock past lease must succeed");
        advanced.current_unix_millis
    } else {
        initial_unix_millis
    };

    RealStoreFixture {
        store_substitute: substitute,
        store_deps,
        initial_token,
        composite_fingerprint,
        current_unix_millis,
    }
}

/// Builds a `CustodyReconcileDeps` containing only a scripted custody port and scripted store port.
pub(super) fn scripted_reconcile_deps<
    C: ICustodyPort + 'static,
    S: IIdempotencyStorePort + 'static,
>(
    custody_port: Arc<C>,
    store_port: Arc<S>,
) -> CustodyReconcileDeps {
    let custody_member = build_custody_reconcile_member(
        into_shared_custody_port(custody_port),
        CustodyReconcileMemberOverrides::default(),
    );
    let store_member = build_idempotency_store_registered_member(
        into_shared_store_port(store_port),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    CustodyReconcileDeps {
        custody_members: BTreeMap::from([(CustodyIdentifier::Keyring, custody_member)]),
        idempotency_store: IdempotencyStoreCallDeps {
            members: BTreeMap::from([(IdempotencyStoreIdentifier::Redb, store_member)]),
        },
    }
}

/// Helper asserting `IdempotencyScopeKind::StageExecution` default key derivation stays consistent.
pub(super) fn assert_stage_key_scope(key: StageIdempotencyKey, expected: IdempotencyScopeKind) {
    assert_eq!(key.scope_kind(), expected);
}
