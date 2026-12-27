//! Unit tests for closed-set ordering, internal error formatting, mode/IO projections, secret-free Debug, and `mock_run_saga` for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    ClockRequestProduct, ClockRequestView, ClockStagePlanParams, ClockTimestampForm,
    ClockTimestampProduct, ClockTimestampView, EncodeClockRequestParams,
    EncodeClockTimestampParams, build_clock_declaration,
};
use clock_port::port::ClockInvocationEnvelope;
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};

use crate::error::{
    OrchestratorError, OrchestratorErrorConstructorParamsOverrides, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, RecoveredInputOrigin, RecoveredSingleUseInputParamsOverrides,
    SlotNameConstructorParamsOverrides, StageFailureContextOverrides,
    StageIdConstructorParamsOverrides, build_orchestrator_error, build_recovered_single_use_input,
    build_slot_name, build_stage_failure_context, build_stage_id,
};
use crate::fold::{FoldedPlan, FoldedPlanOverrides, build_folded_plan};

use super::interface::{
    EmptySagaFamilyCallDepsParams, MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE,
    MAX_SAGA_COMPENSABLE_STAGES, MAX_SAGA_STAGES, RunSagaFn, SagaCompletionStatus,
    SagaExecutionMode, SagaExecutionModeKind, SagaExecutionPhase, SagaInternalFailureKind,
    SagaRunnerInternalError,
};
use super::interface_deps::SagaFamilyCallDeps;
use super::interface_io::{StageCallInvocation, StageCallOutput};
use super::mock::{
    FreshSagaRunInputOverrides, QueuedSingleUseInputOverrides, SagaRunnerDepsOverrides,
    SagaRunnerInternalErrorOverrides, SagaRunnerParamsOverrides, SagaRunnerPayloadOverrides,
    build_fresh_saga_run_input, build_queued_single_use_input, build_reconcile_lapsed_saga_input,
    build_saga_runner_deps, build_saga_runner_internal_error, build_saga_runner_params,
    build_saga_runner_payload, mock_run_saga,
};
use super::run_saga;

fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("deterministic saga future must resolve immediately"),
    }
}

fn sample_key(scope_kind: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000_u64),
    })
}

fn make_clock_deps() -> CallClockDeps {
    let declaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let substitute: ClockPortSubstitute =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_wall_unix_millis: Some(1_700_000_100_000_u64),
            initial_monotonic_millis: Some(5_000_u64),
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

/// Covers: XA-03@v2, XA-04@v4, SI-10, NF-R13, BRANCH-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: closed-set identifier `ALL` arrays match `BTreeSet` ascending `Ord` order, carry distinct canonical snake-case `name()` spellings, and match declared runner bounds.
/// Arrange: `ALL` arrays of `SagaExecutionPhase`, `SagaExecutionModeKind`, `SagaCompletionStatus`, and `SagaInternalFailureKind`.
/// Act: collect each `ALL` array into a `BTreeSet` and map `SagaInternalFailureKind::ALL` through `name()`.
/// Assert: declared constants equal `128`/`64`/`64`, every `BTreeSet` iteration order matches `ALL`, all `name()` spellings are distinct, and mode/status names match canonical spellings.
#[test]
fn closed_set_identifiers_order_and_canonical_spellings() {
    // Arrange
    let phases = SagaExecutionPhase::ALL;
    let modes = SagaExecutionModeKind::ALL;
    let statuses = SagaCompletionStatus::ALL;
    let kinds = SagaInternalFailureKind::ALL;

    // Act
    let phase_set: Vec<_> = phases
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mode_set: Vec<_> = modes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let status_set: Vec<_> = statuses
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_set: Vec<_> = kinds
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_names: BTreeSet<&'static str> = kinds.iter().map(|k| k.name()).collect();

    // Assert
    assert_eq!(MAX_SAGA_STAGES, 128);
    assert_eq!(MAX_SAGA_COMPENSABLE_STAGES, 64);
    assert_eq!(MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE, 64);
    assert_eq!(phase_set, phases);
    assert_eq!(mode_set, modes);
    assert_eq!(status_set, statuses);
    assert_eq!(kind_set, kinds);
    assert_eq!(kind_names.len(), kinds.len());
    assert_eq!(modes[0].name(), "fresh");
    assert_eq!(modes[1].name(), "reconcile_lapsed");
    assert_eq!(statuses[0].name(), "finished");
    assert_eq!(statuses[1].name(), "converged_completed");
    assert_eq!(statuses[2].name(), "converged_compensated");
} // closed_set_identifiers_order_and_canonical_spellings

/// Covers: XA-04@v4, SI-10, BRANCH-INTERNAL-ERROR-DISPLAY-AND-SOURCE
/// Contract: `SagaRunnerInternalError::fmt` renders secret-free kind, phase, optional stage, and optional family attribution while `Error::source` returns `None`.
/// Arrange: a built `SagaRunnerInternalError` with `MissingStageInvocation`, `Forward`, `stage_alpha`, and `Clock`.
/// Act: format via `Display` and call `std::error::Error::source()`.
/// Assert: rendered `Display` includes kind, phase, stage ID, and family name, and `source()` is `None`.
#[test]
fn internal_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    let stage_id = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_alpha".to_owned()),
    });
    let err = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::MissingStageInvocation),
        phase: Some(SagaExecutionPhase::Forward),
        stage_id: Some(Some(stage_id)),
        family: Some(Some(OrchestratorFamilyIdentifier::Clock)),
    });

    // Act
    let display = err.to_string();
    let source = err.source();

    // Assert
    assert!(display.contains("missing_stage_invocation"));
    assert!(display.contains("forward"));
    assert!(display.contains("stage_alpha"));
    assert!(display.contains("clock"));
    assert!(source.is_none());
} // internal_error_display_is_secret_free_and_source_is_none

/// Covers: XA-03@v2, SI-10, XA-10@v3, BRANCH-EXECUTION-MODE-AND-IO-PROJECTIONS
/// Contract: `SagaExecutionMode::kind`, `StageCallInvocation::{family, stage_idempotency_key}`, and `StageCallOutput::family` project each closed variant onto its owning identifier and key.
/// Arrange: `FreshRun` and `ReconcileLapsed` modes plus `StageCallInvocation::Clock` and `StageCallOutput::Clock`.
/// Act: query `kind()`, `family()`, and `stage_idempotency_key()`.
/// Assert: returned mode kinds, family identifiers, and idempotency key match the arranged inputs.
#[test]
fn execution_mode_and_clock_io_projections_match_family_and_key() {
    // Arrange
    let fresh_mode =
        SagaExecutionMode::FreshRun(Box::new(build_fresh_saga_run_input(Default::default())));
    let reconcile_mode = SagaExecutionMode::ReconcileLapsed(Box::new(
        build_reconcile_lapsed_saga_input(Default::default()),
    ));
    let exec_key = sample_key(IdempotencyScopeKind::StageExecution, 0x22);
    let clock_req = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::MonotonicSample,
        view: ClockRequestView::MonotonicSample,
    })
    .expect("clock req");
    let invocation = StageCallInvocation::Clock {
        params: Box::new(CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        }),
        payload: Box::new(CallClockPayload {
            idempotency_key: exec_key,
            envelope: ClockInvocationEnvelope::Fresh(clock_req),
        }),
    };
    let output_product = ClockTimestampProduct::encode(EncodeClockTimestampParams {
        form: ClockTimestampForm::Monotonic,
        view: ClockTimestampView::Monotonic {
            monotonic_millis: 42_u64,
        },
    })
    .expect("clock output");
    let output = StageCallOutput::Clock(Box::new(output_product));

    // Act
    let fresh_kind = fresh_mode.kind();
    let reconcile_kind = reconcile_mode.kind();
    let inv_family = invocation.family();
    let inv_key = invocation.stage_idempotency_key();
    let out_family = output.family();

    // Assert
    assert_eq!(fresh_kind, SagaExecutionModeKind::Fresh);
    assert_eq!(reconcile_kind, SagaExecutionModeKind::ReconcileLapsed);
    assert_eq!(inv_family, OrchestratorFamilyIdentifier::Clock);
    assert_eq!(inv_key, Some(exec_key));
    assert_eq!(out_family, OrchestratorFamilyIdentifier::Clock);
} // execution_mode_and_clock_io_projections_match_family_and_key

/// Covers: XA-04@v4, SI-10, BRANCH-DEPS-AND-CUSTODY-SECRET-FREE-DEBUG
/// Contract: `SagaFamilyCallDeps::empty` initializes all slots to `None`, and `Debug` on deps and `QueuedSingleUseInput` renders metadata without raw secret bytes.
/// Arrange: an empty `SagaFamilyCallDeps`, `SagaRunnerDeps`, and a `QueuedSingleUseInput` holding a `0xAB`-filled `DerivedKeyMaterial` secret wrapper.
/// Act: format all three values via `std::fmt::Debug`.
/// Assert: outputs include type names, `has_idempotency_store: false`, slot name, and `DerivedKeyMaterial`, and omit raw secret bytes (`171` / `0xab`).
#[test]
fn deps_and_queued_single_use_debug_omit_raw_secret_bytes() {
    // Arrange
    let clock_deps = make_clock_deps();
    let family_calls = SagaFamilyCallDeps::empty(EmptySagaFamilyCallDepsParams {});
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            family_calls: Some(family_calls),
            ..Default::default()
        },
    );
    let secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 32,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0xAB_u8; 32]),
    });
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let queued = build_queued_single_use_input(QueuedSingleUseInputOverrides {
        slot_name: Some(build_slot_name(SlotNameConstructorParamsOverrides {
            raw: Some("secret_slot".to_owned()),
        })),
        custody_slot_index: Some(3),
        encrypt_in_flight: Some(true),
        wrapper: Some(wrapper),
    });

    // Act
    let family_debug = format!("{family_calls:?}");
    let runner_debug = format!("{runner_deps:?}");
    let queued_debug = format!("{queued:?}");

    // Assert
    assert!(family_debug.contains("SagaFamilyCallDeps"));
    assert!(runner_debug.contains("SagaRunnerDeps"));
    assert!(runner_debug.contains("has_idempotency_store: false"));
    assert!(queued_debug.contains("secret_slot"));
    assert!(queued_debug.contains("DerivedKeyMaterial"));
    assert!(!queued_debug.contains("171"));
    assert!(!queued_debug.contains("0xab"));
} // deps_and_queued_single_use_debug_omit_raw_secret_bytes

/// Covers: XA-04@v4, SI-10, BRANCH-RUN-INVALID-RUN-KEY-SCOPE
/// Contract: `run_saga` refuses a non-`SagaRun` run idempotency key fail-closed with `PreEffectFailure`, `InvalidRunKeyScope`, and move recovery of all queued single-use wrappers, while `mock_run_saga` conforms to `RunSagaFn`.
/// Arrange: `SagaRunnerParams` with a `StageExecution`-scoped run key and one queued single-use input on `stage_one`.
/// Act: invoke `run_saga` and `mock_run_saga` through `RunSagaFn` pointers.
/// Assert: `run_saga` returns `OrchestratorError` equal to the expected whole outer error with whole `SagaRunnerInternalError` equal to `InvalidRunKeyScope` and recovers the queued wrapper as `UnexecutedDownstreamStage`; `mock_run_saga` returns `Finished`.
#[test]
fn run_saga_refuses_non_saga_run_key_scope_and_recovers_queued_wrappers() {
    // Arrange
    let clock_deps = make_clock_deps();
    let runner_deps = build_saga_runner_deps(&clock_deps, Default::default());
    let plan: FoldedPlan = build_folded_plan(FoldedPlanOverrides::default());
    let bad_key = sample_key(IdempotencyScopeKind::StageExecution, 0x33);
    let params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(bad_key),
            ..Default::default()
        },
    );
    let stage_id = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_one".to_owned()),
    });
    let queued = build_queued_single_use_input(Default::default());
    let expected_slot = queued.slot_name.clone();
    let expected_form = queued.wrapper.form_descriptor();
    let payload = build_saga_runner_payload(SagaRunnerPayloadOverrides {
        mode: Some(SagaExecutionMode::FreshRun(Box::new(
            build_fresh_saga_run_input(FreshSagaRunInputOverrides {
                queued_single_use_inputs: Some(BTreeMap::from([(stage_id.clone(), vec![queued])])),
                ..Default::default()
            }),
        ))),
    });
    let expected_internal = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::InvalidRunKeyScope),
        phase: Some(SagaExecutionPhase::Preflight),
        stage_id: Some(None),
        family: Some(None),
    });
    let expected_err = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
            stage_id: Some(build_stage_id(StageIdConstructorParamsOverrides {
                raw: Some("saga_runner".to_owned()),
            })),
            family: Some(OrchestratorFamilyIdentifier::IdempotencyStore),
            stage_idempotency_key: Some(None),
        })),
        run_idempotency_key: Some(None),
        disposition: Some(OrchestratorFailureDisposition::PreEffectFailure),
        trigger_source: Some(Box::new(expected_internal.clone())),
        recovered_single_use_inputs: Some(vec![build_recovered_single_use_input(
            RecoveredSingleUseInputParamsOverrides {
                stage_id: Some(stage_id.clone()),
                slot_name: Some(expected_slot),
                origin: Some(RecoveredInputOrigin::UnexecutedDownstreamStage),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let fn_ptr: RunSagaFn = run_saga;
    let mock_ptr: RunSagaFn = mock_run_saga;

    // Act
    let err: OrchestratorError = poll_ready(fn_ptr(&runner_deps, params, payload))
        .expect_err("non-SagaRun key must fail closed");
    let mock_out = poll_ready(mock_ptr(
        &runner_deps,
        build_saga_runner_params(&plan, SagaRunnerParamsOverrides::default()),
        build_saga_runner_payload(Default::default()),
    ))
    .expect("mock_run_saga returns Ok");

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&expected_internal)
    );
    let recovered = err.into_recovered_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].stage_id(), &stage_id);
    assert_eq!(
        recovered[0].origin(),
        RecoveredInputOrigin::UnexecutedDownstreamStage
    );
    assert_eq!(recovered[0].form_descriptor(), expected_form);
    assert_eq!(mock_out.completion_status, SagaCompletionStatus::Finished);
} // run_saga_refuses_non_saga_run_key_scope_and_recovers_queued_wrappers
