//! Unit tests proving `dyn`-compatibility, `Send + Sync` object bounds, `Send` future bounds, and direct validated-output dispatch across all five operations for [`super`].

use std::future::ready;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    DurableGrantRequestState, EnqueueGrantRequestBatchInputOverrides,
    EvaluateIndependenceHealthInputOverrides,
    EvaluatedIndependenceHealthOutputConstructorParamsOverrides, PrefetchSetMatchInputOverrides,
    ResolutionPathReason, ResolutionSourceStage,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFreshInput,
    ResolutionStageInvocationEnvelope, ResolutionStageOperationKind, ResolutionStageOutput,
    ResolutionStagePayload, ResolutionStagePayloadOverrides,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParams,
    ResolutionStagePortParamsOverrides, ResolvePackageInputOverrides,
    ResolvedPackageOutputConstructorParamsOverrides, SynthesizeOutagePackumentInputOverrides,
    build_enqueue_grant_request_batch_input, build_enqueued_grant_request_batch_output,
    build_evaluate_independence_health_input, build_evaluated_independence_health_output,
    build_prefetch_set_match_input, build_prefetched_set_match_output,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
    build_resolution_stage_plan_parameters, build_resolution_stage_port_params,
    build_resolve_package_input, build_resolved_package_output,
    build_synthesize_outage_packument_input, build_synthesized_outage_packument_output,
};
use crate::error::{
    ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParamsOverrides,
    build_resolution_stage_refusal_error,
};

use super::interface::{
    IResolutionStagePort, ResolutionStageCallFuture, ResolutionStageCallReturn,
};

pub(super) struct QueueingTestPort {
    label: String,
    next_outcome: Mutex<Option<ResolutionStageCallReturn>>,
}

impl QueueingTestPort {
    pub(super) fn with_outcome(label: &'static str, outcome: ResolutionStageCallReturn) -> Self {
        Self {
            label: label.to_owned(),
            next_outcome: Mutex::new(Some(outcome)),
        }
    }
}

impl IResolutionStagePort for QueueingTestPort {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        let mode = params.plan_parameters.operating_mode();
        let operation = payload.execution_context.operation_kind();
        let borrowed_label: &str = self.label.as_str();
        let queued = self
            .next_outcome
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        let outcome = match queued {
            Some(result) => result,
            None => Err(build_resolution_stage_refusal_error(
                ResolutionStageRefusalErrorParamsOverrides {
                    operating_mode: Some(mode),
                    operation_kind: Some(operation),
                    detail: Some(ResolutionStageRefusalDetail::LiveLeaseConflict),
                    ..Default::default()
                },
            )),
        };
        Box::pin(async move {
            let _ = borrowed_label.len();
            ready(outcome).await
        })
    }
}

fn require_send_sync_sized<T: Send + Sync>() {}
fn require_send_sync_unsized<T: Send + Sync + ?Sized>() {}

pub(super) fn require_send_future<'a>(
    future: ResolutionStageCallFuture<'a>,
) -> ResolutionStageCallFuture<'a> {
    fn require_send<T: Send>(_value: &T) {}
    require_send(&future);
    future
}

pub(super) fn poll_ready_once(
    mut future: ResolutionStageCallFuture<'_>,
) -> Option<ResolutionStageCallReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => Some(outcome),
        Poll::Pending => None,
    }
}

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20
/// Contract: `IResolutionStagePort` is `dyn`-compatible across `Send + Sync` trait-object boundaries (`dyn IResolutionStagePort`, `Box<dyn IResolutionStagePort>`, `&dyn IResolutionStagePort`) and `invoke` returns a `Send` `ResolutionStageCallFuture<'a>` borrowing `&'a self` across its lifetime.
/// Arrange: a `QueueingTestPort` boxed as `Box<dyn IResolutionStagePort>` queued with a validated `LocalPlaintextCas` `ResolvedPackageOutput`, plus default `ResolutionStagePortParams` and `ResolutionStagePayload`.
/// Act: verify compile-time `Send + Sync` bounds on `dyn IResolutionStagePort`, `Box<dyn IResolutionStagePort>`, and `&dyn IResolutionStagePort`, dispatch `invoke` via `&dyn IResolutionStagePort`, verify `Send` on the returned `ResolutionStageCallFuture<'_>`, and poll it to completion.
/// Assert: all trait-object and future bounds hold and the polled future yields `Some(Ok(ResolutionStageOutput::ResolvedPackage(expected)))` directly without any per-function wrapper.
#[test]
fn trait_object_and_future_satisfy_dyn_compatibility_and_send_sync_bounds() {
    // Arrange
    let expected = build_resolved_package_output(ResolvedPackageOutputConstructorParamsOverrides {
        chosen_stage: Some(ResolutionSourceStage::LocalPlaintextCas),
        path_reason: Some(ResolutionPathReason::PlaintextCasHit),
        decryption_authorized: Some(false),
        served_without_blocking_background: Some(true),
        ..Default::default()
    });
    let boxed_port: Box<dyn IResolutionStagePort> = Box::new(QueueingTestPort::with_outcome(
        "hedged_resolution",
        Ok(ResolutionStageOutput::ResolvedPackage(expected.clone())),
    ));
    let dyn_ref: &dyn IResolutionStagePort = boxed_port.as_ref();
    let params = build_resolution_stage_port_params(ResolutionStagePortParamsOverrides::default());
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides::default());

    // Act
    require_send_sync_unsized::<dyn IResolutionStagePort>();
    require_send_sync_sized::<Box<dyn IResolutionStagePort>>();
    require_send_sync_sized::<&dyn IResolutionStagePort>();
    let future = require_send_future(dyn_ref.invoke(params, payload));
    let outcome = poll_ready_once(future);

    // Assert
    assert_eq!(
        outcome,
        Some(Ok(ResolutionStageOutput::ResolvedPackage(expected)))
    );
} // trait_object_and_future_satisfy_dyn_compatibility_and_send_sync_bounds

/// Covers: PR-03, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13
/// Contract: every `ResolutionStageOperationKind` dispatches uniformly through `IResolutionStagePort::invoke` on `&dyn IResolutionStagePort` and returns its validated `ResolutionStageOutput` variant directly with zero per-function wrapper.
/// Arrange: five table cases covering `ResolvePackage` (non-blocking `IngestSource`), `SynthesizeOutagePackument` (`dist_tags_best_effort == true`), `EnqueueGrantRequestBatch` (`Open` state conferring zero decryption authorization), `PrefetchSetMatch` (`SET_MATCH` satisfied), and `EvaluateIndependenceHealth` (`project_independent == true`, `overall_ready == true`), each wired to a `Box<dyn IResolutionStagePort>`.
/// Act: dispatch `invoke` over `&dyn IResolutionStagePort` for each case and poll the returned `Send` future.
/// Assert: each case yields `Some(Ok(expected_output))` matching the exact validated output and its domain invariant (`served_without_blocking_background`, `dist_tags_best_effort`, `!confers_authorization_without_entitlement_view`, `satisfies_set_match`, and `project_independent && overall_ready`).
#[test]
fn dyn_port_dispatches_all_five_operations_returning_validated_outputs_directly() {
    // Arrange
    struct OperationCase {
        name: &'static str,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
        expected: ResolutionStageOutput,
    }

    let cases = [
        OperationCase {
            name: "resolve_package_ingest_non_blocking_pr03_pr08",
            params: build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
                plan_parameters: Some(build_resolution_stage_plan_parameters(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                    ResolutionStageFreshInput::ResolvePackage(build_resolve_package_input(
                        ResolvePackageInputOverrides {
                            ingest_available: Some(true),
                            ..Default::default()
                        },
                    )),
                ))),
            }),
            expected: ResolutionStageOutput::ResolvedPackage(build_resolved_package_output(
                ResolvedPackageOutputConstructorParamsOverrides {
                    chosen_stage: Some(ResolutionSourceStage::IngestSource),
                    path_reason: Some(ResolutionPathReason::IngestWonHedgeRace),
                    served_without_blocking_background: Some(true),
                    decryption_authorized: Some(false),
                    ..Default::default()
                },
            )),
        },
        OperationCase {
            name: "synthesize_outage_packument_pr09",
            params: build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
                plan_parameters: Some(build_resolution_stage_plan_parameters(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::SynthesizeOutagePackument,
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::SynthesizeOutagePackument,
                        ),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                    ResolutionStageFreshInput::SynthesizeOutagePackument(
                        build_synthesize_outage_packument_input(
                            SynthesizeOutagePackumentInputOverrides::default(),
                        ),
                    ),
                ))),
            }),
            expected: ResolutionStageOutput::SynthesizedOutagePackument(
                build_synthesized_outage_packument_output(Default::default()),
            ),
        },
        OperationCase {
            name: "enqueue_grant_request_batch_pr10_lc12",
            params: build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
                plan_parameters: Some(build_resolution_stage_plan_parameters(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                        ),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                    ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                        build_enqueue_grant_request_batch_input(
                            EnqueueGrantRequestBatchInputOverrides::default(),
                        ),
                    ),
                ))),
            }),
            expected: ResolutionStageOutput::EnqueuedGrantRequestBatch(
                build_enqueued_grant_request_batch_output(Default::default()),
            ),
        },
        OperationCase {
            name: "prefetch_set_match_pr11",
            params: build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
                plan_parameters: Some(build_resolution_stage_plan_parameters(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                    ResolutionStageFreshInput::PrefetchSetMatch(build_prefetch_set_match_input(
                        PrefetchSetMatchInputOverrides::default(),
                    )),
                ))),
            }),
            expected: ResolutionStageOutput::PrefetchedSetMatch(build_prefetched_set_match_output(
                Default::default(),
            )),
        },
        OperationCase {
            name: "evaluate_independence_health_pr12_si13",
            params: build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
                plan_parameters: Some(build_resolution_stage_plan_parameters(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::EvaluateIndependenceHealth,
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::EvaluateIndependenceHealth,
                        ),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                    ResolutionStageFreshInput::EvaluateIndependenceHealth(
                        build_evaluate_independence_health_input(
                            EvaluateIndependenceHealthInputOverrides::default(),
                        ),
                    ),
                ))),
            }),
            expected: ResolutionStageOutput::EvaluatedIndependenceHealth(
                build_evaluated_independence_health_output(
                    EvaluatedIndependenceHealthOutputConstructorParamsOverrides::default(),
                ),
            ),
        },
    ];

    // Act & Assert
    for case in cases {
        let port: Box<dyn IResolutionStagePort> = Box::new(QueueingTestPort::with_outcome(
            case.name,
            Ok(case.expected.clone()),
        ));

        // Act
        let outcome = poll_ready_once(require_send_future(
            port.as_ref().invoke(case.params, case.payload),
        ));

        // Assert
        assert_eq!(
            outcome,
            Some(Ok(case.expected)),
            "case {} must return exact validated ResolutionStageOutput directly",
            case.name
        );
        if let Some(Ok(returned)) = outcome {
            match returned {
                ResolutionStageOutput::ResolvedPackage(ref output) => {
                    assert!(
                        output.served_without_blocking_background(),
                        "case {} must preserve PR-08 non-blocking upstream serve",
                        case.name
                    );
                }
                ResolutionStageOutput::SynthesizedOutagePackument(ref output) => {
                    assert!(
                        output.dist_tags_best_effort(),
                        "case {} must preserve PR-09 best-effort dist-tags",
                        case.name
                    );
                }
                ResolutionStageOutput::EnqueuedGrantRequestBatch(ref output) => {
                    assert_eq!(
                        output.request_state(),
                        DurableGrantRequestState::Open,
                        "case {} must record Open grant request state",
                        case.name
                    );
                    assert!(
                        !output
                            .request_state()
                            .confers_authorization_without_entitlement_view(),
                        "case {} must enforce LC-12 zero authorization on open grant requests",
                        case.name
                    );
                }
                ResolutionStageOutput::PrefetchedSetMatch(ref output) => {
                    assert!(
                        output.set_match_status().satisfies_set_match(),
                        "case {} must confirm PR-11 SET_MATCH satisfaction",
                        case.name
                    );
                }
                ResolutionStageOutput::EvaluatedIndependenceHealth(ref output) => {
                    assert!(
                        output.project_independent() && output.overall_ready(),
                        "case {} must confirm PR-12 independence and SI-13 active readiness",
                        case.name
                    );
                }
            }
        }
    }
} // dyn_port_dispatches_all_five_operations_returning_validated_outputs_directly
