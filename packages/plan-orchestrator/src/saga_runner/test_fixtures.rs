//! Shared deterministic `#[cfg(test)]` fixture builders for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    ClockRequestProduct, ClockRequestView, ClockStagePlanParams, EncodeClockRequestParams,
    build_clock_declaration,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    ClockProductSlot, ClockRefusalDetail, build_clock_error,
};
use clock_port::port::ClockInvocationEnvelope;
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParamsOverrides,
    build_idempotency_namespace, build_idempotency_store_declaration,
    build_idempotency_store_plan_params,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::error::{StageFinalityMode, StageId, StageIdConstructorParamsOverrides, build_stage_id};
use crate::fold::{
    FoldedPlan, FoldedPlanOverrides, FoldedStageOverrides, IrreversibleStageEffectParams,
    StageCrashRepetitionRequirement, StageEffectProfile, StageRefusalPosture, build_folded_plan,
    build_folded_stage,
};
use crate::plan_intake::AdmittedMemberSelection;

use super::interface::SagaCustodyConfig;
use super::interface_io::StageCallInvocation;
use super::mock::{SagaCustodyConfigOverrides, build_saga_custody_config};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("deterministic saga future must resolve immediately"),
    }
}

pub(super) fn stage_id(raw: &str) -> StageId {
    build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some(raw.to_owned()),
    })
}

pub(super) fn sample_key(scope_kind: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000_u64),
    })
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
    SagaCustodyConfig,
) {
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        identifier: Some(IdempotencyStoreIdentifier::Redb),
        supported_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        supported_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
        supported_record_versions: Some(BTreeSet::from(SettlementOutcomeRecordVersion::ALL)),
        max_saga_compensable_stages: Some(16),
        ..Default::default()
    });
    let substitute = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_unix_millis: Some(1_700_000_100_000_u64),
            ..Default::default()
        },
    ));
    let port: Arc<dyn IIdempotencyStorePort> = substitute.clone();
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember { declaration, port },
        )]),
    };
    let plan_params = build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
        namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some(namespace.to_owned()),
        })),
        admitted_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
        admitted_operations: Some(BTreeSet::from([
            IdempotencyStoreOperationKind::CheckpointSagaRun,
        ])),
        ..Default::default()
    });
    let custody = build_saga_custody_config(SagaCustodyConfigOverrides {
        store_identifier: Some(IdempotencyStoreIdentifier::Redb),
        store_plan_params: Some(plan_params),
        record_version: Some(SettlementOutcomeRecordVersion::V1),
    });
    (substitute, store_deps, custody)
}

pub(super) fn valid_clock_invocation(tag: u8) -> StageCallInvocation<'static> {
    let req = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::MonotonicSample,
        view: ClockRequestView::MonotonicSample,
    })
    .expect("clock req");
    StageCallInvocation::Clock {
        params: Box::new(CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        }),
        payload: Box::new(CallClockPayload {
            idempotency_key: sample_key(IdempotencyScopeKind::StageExecution, tag),
            envelope: ClockInvocationEnvelope::Fresh(req),
        }),
    }
}

pub(super) fn failing_clock_invocation(tag: u8) -> StageCallInvocation<'static> {
    StageCallInvocation::Clock {
        params: Box::new(CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        }),
        payload: Box::new(CallClockPayload {
            idempotency_key: sample_key(IdempotencyScopeKind::StageExecution, tag),
            envelope: ClockInvocationEnvelope::ResumeByKey,
        }),
    }
}

pub(super) fn expected_clock_resume_refusal() -> ClockError {
    build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
        )),
    })
}

pub(super) fn make_single_comp_plan(s1: &StageId) -> FoldedPlan {
    let st1 = build_folded_stage(FoldedStageOverrides {
        stage_id: Some(s1.clone()),
        selection: Some(AdmittedMemberSelection::Clock(ClockIdentifier::OsClock)),
        effect_profile: Some(StageEffectProfile::irreversible(
            IrreversibleStageEffectParams {
                finality_mode: StageFinalityMode::Compensable,
                refusal_posture: StageRefusalPosture::PreEffectOnly,
                crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
            },
        )),
        ..Default::default()
    });
    build_folded_plan(FoldedPlanOverrides {
        topological_stage_order: Some(vec![s1.clone()]),
        compensable_stage_order: Some(vec![s1.clone()]),
        reverse_compensable_stage_order: Some(vec![s1.clone()]),
        stages: Some(BTreeMap::from([(s1.clone(), st1)])),
        ..Default::default()
    })
}

pub(super) fn make_two_stage_compensable_plan(s1: &StageId, s2: &StageId) -> FoldedPlan {
    let st1 = build_folded_stage(FoldedStageOverrides {
        stage_id: Some(s1.clone()),
        selection: Some(AdmittedMemberSelection::Clock(ClockIdentifier::OsClock)),
        effect_profile: Some(StageEffectProfile::irreversible(
            IrreversibleStageEffectParams {
                finality_mode: StageFinalityMode::Compensable,
                refusal_posture: StageRefusalPosture::PreEffectOnly,
                crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
            },
        )),
        ..Default::default()
    });
    let st2 = build_folded_stage(FoldedStageOverrides {
        stage_id: Some(s2.clone()),
        selection: Some(AdmittedMemberSelection::Clock(ClockIdentifier::OsClock)),
        ..Default::default()
    });
    build_folded_plan(FoldedPlanOverrides {
        topological_stage_order: Some(vec![s1.clone(), s2.clone()]),
        compensable_stage_order: Some(vec![s1.clone()]),
        reverse_compensable_stage_order: Some(vec![s1.clone()]),
        stages: Some(BTreeMap::from([(s1.clone(), st1), (s2.clone(), st2)])),
        ..Default::default()
    })
}
