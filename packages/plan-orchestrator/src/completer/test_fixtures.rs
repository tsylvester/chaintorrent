//! Shared deterministic `#[cfg(test)]` fixture builders for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, InputFingerprint,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    build_clock_declaration,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    ClockProductSlot, ClockRefusalDetail, build_clock_error,
};
use clock_port::port::{
    ClockCallFuture, ClockPortParams, ClockPortPayload, ClockPortReturn, IClockPort,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, IdempotencyStorePlanParamsOverrides,
    build_idempotency_namespace, build_idempotency_store_declaration,
    build_idempotency_store_plan_params,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreOutput,
    IdempotencyStorePayload, IdempotencyStorePortParams, LapsedRecordsListedResponse,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use operator_escalation_port::call::OperatorEscalationCallDeps;
use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use operator_escalation_port::port::IOperatorEscalationPort;
use operator_escalation_port::port_substitute::{
    InspectEscalationSubstituteParams, InspectEscalationSubstitutePayload,
    OperatorEscalationPortSubstitute, OperatorEscalationPortSubstituteConstructorParamsOverrides,
    build_operator_escalation_port_substitute,
};

use super::interface::{
    CompleterParams, CompleterPassTarget, CompleterPayload, MIN_COMPLETER_SCAN_BATCH_RECORDS,
};
use super::mock::{
    CompleterParamsOverrides, StageLeasesSweepInputOverrides, build_completer_params,
    build_stage_leases_sweep_input,
};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("deterministic completer future must resolve immediately"),
    }
}

pub(super) fn sample_key(scope_kind: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000_u64),
    })
}

pub(super) fn sample_fingerprint(tag: u8) -> InputFingerprint {
    build_input_fingerprint(
        boundary_wrappers::idempotency_primitives::InputFingerprintConstructorParamsOverrides {
            digest: Some(boundary_wrappers::secret_wrapper::KeyedDigest { bytes: [tag; 64] }),
        },
    )
}

pub(super) fn make_clock_deps(
    initial_wall_unix_millis: u64,
    initial_monotonic_millis: u64,
    auto_step_millis: u64,
) -> CallClockDeps {
    let declaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
        initial_wall_unix_millis: Some(initial_wall_unix_millis),
        initial_monotonic_millis: Some(initial_monotonic_millis),
        auto_step_millis: Some(auto_step_millis),
        ..Default::default()
    });
    CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration,
                port: Box::new(substitute),
            },
        )]),
    }
}

pub(super) fn make_store(
    namespace: &str,
) -> (
    Arc<IdempotencyStorePortSubstitute>,
    IdempotencyStoreCallDeps,
    IdempotencyStorePlanParams,
    IdempotencyStoreCallParams,
) {
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        identifier: Some(IdempotencyStoreIdentifier::Redb),
        supported_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        supported_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
        supported_record_versions: Some(BTreeSet::from(SettlementOutcomeRecordVersion::ALL)),
        ..Default::default()
    });
    let substitute = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_unix_millis: Some(1_700_000_000_000_u64),
            ..Default::default()
        },
    ));
    let port: Arc<dyn IIdempotencyStorePort> = substitute.clone();
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember { declaration, port },
        )]),
    };
    let plan_params = build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
        namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some(namespace.to_owned()),
        })),
        admitted_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        admitted_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
        ..Default::default()
    });
    let store_call_params = IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params: plan_params.clone(),
    };
    (substitute, call_deps, plan_params, store_call_params)
}

pub(super) fn make_escalation_deps() -> (
    Arc<OperatorEscalationPortSubstitute>,
    OperatorEscalationCallDeps,
) {
    let substitute = Arc::new(build_operator_escalation_port_substitute(
        OperatorEscalationPortSubstituteConstructorParamsOverrides::default(),
    ));
    let port: Arc<dyn IOperatorEscalationPort> = substitute.clone();
    let deps = OperatorEscalationCallDeps {
        members: BTreeMap::from([(OperatorEscalationIdentifier::Ipc, port)]),
    };
    (substitute, deps)
}

pub(super) fn make_completer_params(
    run_tag: u8,
    store_plan_params: IdempotencyStorePlanParams,
) -> CompleterParams {
    build_completer_params(CompleterParamsOverrides {
        completer_run_key: Some(sample_key(IdempotencyScopeKind::SagaRun, run_tag)),
        store_plan_params: Some(store_plan_params),
        scan_batch_limit: Some(MIN_COMPLETER_SCAN_BATCH_RECORDS.saturating_add(15)),
        ..Default::default()
    })
}

pub(super) fn initial_token() -> FencingToken {
    FencingToken::initial()
}

pub(super) fn empty_stage_leases_payload() -> CompleterPayload<'static> {
    CompleterPayload {
        target: CompleterPassTarget::StageLeasesBatch(Box::new(build_stage_leases_sweep_input(
            StageLeasesSweepInputOverrides::default(),
        ))),
    }
}

pub(super) fn inspect_escalation_count(esc_sub: &OperatorEscalationPortSubstitute) -> usize {
    esc_sub
        .inspect_snapshot(
            InspectEscalationSubstituteParams {
                incident_kind_filter: None,
                protocol_profile_filter: None,
            },
            InspectEscalationSubstitutePayload {},
        )
        .recorded_incidents
        .len()
}

pub(super) fn failing_clock_error() -> ClockError {
    build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
        )),
    })
}

struct FailingClockPort;

impl IClockPort for FailingClockPort {
    fn read(&self, _params: ClockPortParams, _payload: ClockPortPayload) -> ClockPortReturn {
        Err(failing_clock_error())
    }

    fn wait_retry<'a>(
        &'a self,
        _params: ClockPortParams,
        _payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        unreachable!("completer never calls wait_retry")
    }
}

pub(super) fn make_failing_clock_deps() -> CallClockDeps {
    let decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ])),
        ..Default::default()
    });
    CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: decl,
                port: Box::new(FailingClockPort),
            },
        )]),
    }
}

struct MismatchedTableStorePort;

impl IIdempotencyStorePort for MismatchedTableStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        _payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let ns = params.plan_params.namespace().clone();
        Box::pin(async move {
            Ok(IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                LapsedRecordsListedResponse {
                    output_form:
                        idempotency_store_port::declaration::IdempotencyStoreOutputForm::LapsedRecordsListed {
                            namespace: ns,
                            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                            max_records: 16,
                        },
                    table_kind: IdempotencyRecordTableKind::SagaRuns,
                    observed_at_unix_millis: 1_700_000_000_000,
                    entries: Vec::new(),
                    next_cursor: None,
                },
            )))
        })
    }
}

pub(super) fn make_mismatched_table_store_deps() -> IdempotencyStoreCallDeps {
    let decl = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        identifier: Some(IdempotencyStoreIdentifier::Redb),
        supported_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        supported_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
        ..Default::default()
    });
    IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: decl,
                port: Arc::new(MismatchedTableStorePort),
            },
        )]),
    }
}
