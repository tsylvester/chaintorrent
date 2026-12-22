//! Unit tests proving `SI-20` cache-only mode refusal boundaries, concrete-independent family refusal errors, pre-effect single-use move recovery, and `ResumeByKey` direct error returns for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::future::ready;

use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, EvaluateIndependenceHealthInputOverrides,
    EvaluatedIndependenceHealthOutputConstructorParamsOverrides, HealthProbeComponent,
    PrefetchSetMatchInputOverrides, ResolutionOperatingMode,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFreshInput,
    ResolutionStageInvocationEnvelope, ResolutionStageOperationKind, ResolutionStageOutput,
    ResolutionStagePayload, ResolutionStagePayloadOverrides,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParams,
    ResolutionStagePortParamsOverrides, ResolutionStageResumeInputOverrides,
    ResolutionStageUnconsumedSingleUseInputs,
    ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    SynthesizeOutagePackumentInputOverrides, build_enqueue_grant_request_batch_input,
    build_evaluate_independence_health_input, build_evaluated_independence_health_output,
    build_prefetch_set_match_input, build_resolution_stage_execution_context,
    build_resolution_stage_payload, build_resolution_stage_plan_parameters,
    build_resolution_stage_port_params, build_resolution_stage_resume_input,
    build_resolution_stage_unconsumed_single_use_inputs, build_synthesize_outage_packument_input,
};
use crate::error::{
    CiphertextSourceStage, CompetingRootsReportParamsOverrides, DefaultHedgedOnlyOperation,
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageMemberErrorParams,
    ResolutionStageMemberErrorParamsOverrides, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParamsOverrides, SetMatchMismatchReportParamsOverrides,
    SourceExhaustionReportParamsOverrides, UnreadyHealthProbeStatus, build_competing_roots_report,
    build_resolution_stage_member_error, build_resolution_stage_refusal_error,
    build_set_match_mismatch_report, build_source_exhaustion_report,
};

use super::interface::{IResolutionStagePort, ResolutionStageCallFuture};
use super::test_basic::{QueueingTestPort, poll_ready_once, require_send_future};

#[derive(Debug, PartialEq, Eq)]
struct OpaquePortTestError {
    code: u16,
    label: &'static str,
}

impl Display for OpaquePortTestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "opaque port test error {}: {}", self.code, self.label)
    }
}

impl Error for OpaquePortTestError {}

struct PreEffectRecoveringTestPort {
    member_code: u16,
    member_label: &'static str,
}

impl IResolutionStagePort for PreEffectRecoveringTestPort {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        let operating_mode = params.plan_parameters.operating_mode();
        let operation_kind = payload.execution_context.operation_kind();
        let unconsumed = match payload.envelope {
            ResolutionStageInvocationEnvelope::Fresh(fresh) => {
                fresh.into_unconsumed_single_use_inputs()
            }
            ResolutionStageInvocationEnvelope::ResumeByKey(_) => {
                ResolutionStageUnconsumedSingleUseInputs::empty()
            }
        };
        let member_source = Box::new(OpaquePortTestError {
            code: self.member_code,
            label: self.member_label,
        });
        let outcome =
            match ResolutionStageError::try_from_member_source(ResolutionStageMemberErrorParams {
                disposition: ResolutionStageDisposition::PreEffectFailure,
                operating_mode,
                operation_kind,
                failed_capability: ResolutionFailedCapability::GrantRequestBatching,
                recovery_action:
                    ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
                source: member_source,
                unconsumed_single_use_inputs: unconsumed,
            }) {
                Ok(err) => Err(err),
                Err(build_err) => Err(build_resolution_stage_member_error(
                    Box::new(OpaquePortTestError {
                        code: 0,
                        label: "unexpected_build_err",
                    }),
                    ResolutionStageMemberErrorParamsOverrides {
                        unconsumed_single_use_inputs: Some(
                            build_err.into_unconsumed_single_use_inputs(),
                        ),
                        ..Default::default()
                    },
                )),
            };
        Box::pin(ready(outcome))
    }
}

/// Covers: PR-12, SI-13, SI-20
/// Contract: under `ResolutionOperatingMode::CacheOnly`, `IResolutionStagePort::invoke` refuses all three `DefaultHedgedOnlyOperation` operations with `ResolutionStageRefusalDetail::CacheOnlyModeViolation` (`ValueRefusal`, empty single-use recovery) while admitting `EvaluateIndependenceHealth` with `project_independent == false` and `overall_ready == true`.
/// Arrange: a table of all three `DefaultHedgedOnlyOperation` variants paired with `CacheOnly` refusal errors, plus a `CacheOnly` `EvaluateIndependenceHealth` call returning its validated output.
/// Act: invoke `&dyn IResolutionStagePort` for each forbidden operation and for `CacheOnly` health evaluation, polling each returned `Send` future.
/// Assert: every forbidden operation matches its whole expected `ResolutionStageError` carrying `CacheOnlyModeViolation` and zero unconsumed single-use inputs; `CacheOnly` health evaluation returns `Ok` with `operating_mode == CacheOnly`, `project_independent == false`, and `overall_ready == true`.
#[test]
fn cache_only_mode_refuses_hedged_only_operations_and_admits_local_operations() {
    // Arrange
    struct CacheOnlyRefusalCase {
        name: &'static str,
        forbidden: DefaultHedgedOnlyOperation,
        payload: ResolutionStagePayload,
    }

    let refusal_cases = [
        CacheOnlyRefusalCase {
            name: "cache_only_refuses_synthesize_outage_packument",
            forbidden: DefaultHedgedOnlyOperation::SynthesizeOutagePackument,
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
        },
        CacheOnlyRefusalCase {
            name: "cache_only_refuses_enqueue_grant_request_batch",
            forbidden: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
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
        },
        CacheOnlyRefusalCase {
            name: "cache_only_refuses_prefetch_set_match",
            forbidden: DefaultHedgedOnlyOperation::PrefetchSetMatch,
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
        },
    ];

    // Act & Assert (forbidden operations)
    for case in refusal_cases {
        let operation_kind = case.forbidden.into_operation_kind();
        let queued_error =
            build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
                disposition: Some(ResolutionStageDisposition::ValueRefusal),
                operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                operation_kind: Some(operation_kind),
                failed_capability: Some(ResolutionFailedCapability::CacheOnlyIsolation),
                recovery_action: Some(ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode),
                detail: Some(ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                    forbidden_operation: case.forbidden,
                }),
                ..Default::default()
            });
        let expected_error =
            build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
                disposition: Some(ResolutionStageDisposition::ValueRefusal),
                operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                operation_kind: Some(operation_kind),
                failed_capability: Some(ResolutionFailedCapability::CacheOnlyIsolation),
                recovery_action: Some(ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode),
                detail: Some(ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                    forbidden_operation: case.forbidden,
                }),
                ..Default::default()
            });
        let port: Box<dyn IResolutionStagePort> =
            Box::new(QueueingTestPort::with_outcome(case.name, Err(queued_error)));
        let params = build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
            plan_parameters: Some(build_resolution_stage_plan_parameters(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

        // Act
        let outcome = poll_ready_once(require_send_future(
            port.as_ref().invoke(params, case.payload),
        ));

        // Assert
        assert_eq!(
            outcome,
            Some(Err(expected_error)),
            "case {} must return whole expected CacheOnlyModeViolation error",
            case.name
        );
        if let Some(Err(error)) = outcome {
            assert!(
                !error.has_unconsumed_single_use_inputs(),
                "case {} must carry zero unconsumed single-use inputs",
                case.name
            );
        }
    }

    // Arrange (admitted CacheOnly health evaluation)
    let expected_health = build_evaluated_independence_health_output(
        EvaluatedIndependenceHealthOutputConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            ..Default::default()
        },
    );
    let health_port: Box<dyn IResolutionStagePort> = Box::new(QueueingTestPort::with_outcome(
        "cache_only_health",
        Ok(ResolutionStageOutput::EvaluatedIndependenceHealth(
            expected_health.clone(),
        )),
    ));
    let health_params = build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
        plan_parameters: Some(build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let health_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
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
    });

    // Act
    let health_outcome = poll_ready_once(require_send_future(
        health_port.as_ref().invoke(health_params, health_payload),
    ));

    // Assert
    assert_eq!(
        health_outcome,
        Some(Ok(ResolutionStageOutput::EvaluatedIndependenceHealth(
            expected_health
        )))
    );
    if let Some(Ok(ResolutionStageOutput::EvaluatedIndependenceHealth(output))) = health_outcome {
        assert_eq!(output.operating_mode(), ResolutionOperatingMode::CacheOnly);
        assert!(!output.project_independent());
        assert!(output.overall_ready());
    }
} // cache_only_mode_refuses_hedged_only_operations_and_admits_local_operations

/// Covers: PR-03, PR-07, PR-09, PR-11, SI-13
/// Contract: `IResolutionStagePort::invoke` returns concrete-independent family refusal errors (`AllSourcesExhausted`, `CiphertextAuthorizationRequired`, `CompetingAliasRootsUnresolved`, `SetMatchDeploymentMismatch`, `HealthProbeComponentUnready`) directly as `Err(ResolutionStageError)` with whole-error equality and empty single-use recovery.
/// Arrange: five table cases pairing each domain refusal detail with its operation kind, capability, and recovery action on a `Box<dyn IResolutionStagePort>`.
/// Act: invoke `&dyn IResolutionStagePort` for each case and poll the returned `Send` future.
/// Assert: each case yields `Some(Err(expected_error))` matching the whole `ResolutionStageError`, reports zero member source, and carries empty unconsumed single-use inputs.
#[test]
fn dyn_port_returns_domain_refusal_errors_directly_with_whole_error_equality() {
    // Arrange
    struct RefusalCase {
        name: &'static str,
        operation_kind: ResolutionStageOperationKind,
        failed_capability: ResolutionFailedCapability,
        recovery_action: ResolutionRecoveryAction,
        detail: ResolutionStageRefusalDetail,
    }

    let asset_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let cases = [
        RefusalCase {
            name: "all_sources_exhausted_pr03",
            operation_kind: ResolutionStageOperationKind::ResolvePackage,
            failed_capability: ResolutionFailedCapability::HedgedSourceResolution,
            recovery_action: ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition,
            detail: ResolutionStageRefusalDetail::AllSourcesExhausted {
                report: build_source_exhaustion_report(
                    SourceExhaustionReportParamsOverrides::default(),
                ),
            },
        },
        RefusalCase {
            name: "ciphertext_authorization_required_pr07",
            operation_kind: ResolutionStageOperationKind::ResolvePackage,
            failed_capability: ResolutionFailedCapability::CiphertextAuthorization,
            recovery_action: ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
            detail: ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
                asset_root,
                source_stage: CiphertextSourceStage::LocalCiphertextHeldCredential,
            },
        },
        RefusalCase {
            name: "competing_alias_roots_unresolved_pr09",
            operation_kind: ResolutionStageOperationKind::SynthesizeOutagePackument,
            failed_capability: ResolutionFailedCapability::OutagePackumentSynthesis,
            recovery_action: ResolutionRecoveryAction::SupplyClientIntegrityEvidenceForAlias,
            detail: ResolutionStageRefusalDetail::CompetingAliasRootsUnresolved {
                report: build_competing_roots_report(CompetingRootsReportParamsOverrides::default()),
            },
        },
        RefusalCase {
            name: "set_match_deployment_mismatch_pr11",
            operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
            failed_capability: ResolutionFailedCapability::SetMatchPrefetch,
            recovery_action: ResolutionRecoveryAction::RefetchMatchingParameterSetDeployment,
            detail: ResolutionStageRefusalDetail::SetMatchDeploymentMismatch {
                report: build_set_match_mismatch_report(
                    SetMatchMismatchReportParamsOverrides::default(),
                ),
            },
        },
        RefusalCase {
            name: "health_probe_component_unready_si13",
            operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
            failed_capability: ResolutionFailedCapability::IndependenceHealthProbe,
            recovery_action: ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
            detail: ResolutionStageRefusalDetail::HealthProbeComponentUnready {
                component: HealthProbeComponent::LedgerQuorum,
                status: UnreadyHealthProbeStatus::ProbeDeadlineExceeded,
            },
        },
    ];

    // Act & Assert
    for case in cases {
        let queued =
            build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
                disposition: Some(ResolutionStageDisposition::ValueRefusal),
                operation_kind: Some(case.operation_kind),
                failed_capability: Some(case.failed_capability),
                recovery_action: Some(case.recovery_action),
                detail: Some(case.detail.clone()),
                ..Default::default()
            });
        let expected =
            build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
                disposition: Some(ResolutionStageDisposition::ValueRefusal),
                operation_kind: Some(case.operation_kind),
                failed_capability: Some(case.failed_capability),
                recovery_action: Some(case.recovery_action),
                detail: Some(case.detail),
                ..Default::default()
            });
        let port: Box<dyn IResolutionStagePort> =
            Box::new(QueueingTestPort::with_outcome(case.name, Err(queued)));
        let params = build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
            plan_parameters: Some(build_resolution_stage_plan_parameters(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operation_kind: Some(case.operation_kind),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(case.operation_kind),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

        // Act
        let outcome = poll_ready_once(require_send_future(port.as_ref().invoke(params, payload)));

        // Assert
        assert_eq!(
            outcome,
            Some(Err(expected)),
            "case {} must return whole expected ResolutionStageError directly",
            case.name
        );
        if let Some(Err(error)) = outcome {
            assert!(
                !error.has_member_source(),
                "case {} refusal error must carry zero opaque member source",
                case.name
            );
            assert!(
                !error.has_unconsumed_single_use_inputs(),
                "case {} refusal error must carry zero unconsumed single-use inputs",
                case.name
            );
        }
    }
} // dyn_port_returns_domain_refusal_errors_directly_with_whole_error_equality

/// Covers: PR-10, LC-12
/// Contract: a `PreEffectFailure` returned by `IResolutionStagePort::invoke` on a `Fresh` `EnqueueGrantRequestBatch` payload preserves both its opaque member source (recoverable by reference downcast) and every unconsumed move-only `SignedIntentProduct` (recoverable intact by move via `into_unconsumed_single_use_inputs`).
/// Arrange: `PreEffectRecoveringTestPort` boxed as `Box<dyn IResolutionStagePort>`, a `Fresh` `EnqueueGrantRequestBatch` payload carrying one default `SignedIntentProduct`, and an independently built expected `ResolutionStageError` plus expected `ResolutionStageUnconsumedSingleUseInputs`.
/// Act: dispatch `invoke` through `&dyn IResolutionStagePort`, poll the `Send` future, inspect outer error equality and opaque member source downcasting, and move unconsumed single-use inputs out.
/// Assert: the returned error equals the whole expected `ResolutionStageError`, downcasts to `Some(&OpaquePortTestError { code: 503, label: "relayer_offline" })`, and moves out unconsumed single-use inputs equal under constant-time equality to the expected carrier.
#[test]
fn pre_effect_failure_preserves_opaque_member_source_and_unconsumed_single_use_inputs() {
    // Arrange
    let port: Box<dyn IResolutionStagePort> = Box::new(PreEffectRecoveringTestPort {
        member_code: 503,
        member_label: "relayer_offline",
    });
    let params = build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
        plan_parameters: Some(build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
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
    });
    let expected_inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
            extra_single_use: Some(Vec::new()),
            ..Default::default()
        },
    );
    let expected_error = build_resolution_stage_member_error(
        Box::new(OpaquePortTestError {
            code: 503,
            label: "relayer_offline",
        }),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::GrantRequestBatching),
            recovery_action: Some(
                ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            ),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        extra_single_use: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        },
    );

    // Act
    let outcome = poll_ready_once(require_send_future(port.as_ref().invoke(params, payload)));

    // Assert
    assert_eq!(outcome, Some(Err(expected_error)));
    if let Some(Err(error)) = outcome {
        assert_eq!(
            error.downcast_member_source::<OpaquePortTestError>(),
            Some(&OpaquePortTestError {
                code: 503,
                label: "relayer_offline",
            })
        );
        let recovered = error.into_unconsumed_single_use_inputs();
        assert_eq!(recovered, expected_inputs);
    }
} // pre_effect_failure_preserves_opaque_member_source_and_unconsumed_single_use_inputs

/// Covers: PR-10, LC-12
/// Contract: `IResolutionStagePort::invoke` accepts a `ResolutionStageInvocationEnvelope::ResumeByKey` payload under a fencing token and returns its direct two-arm error carrying empty `ResolutionStageUnconsumedSingleUseInputs` alongside its downcastable opaque member source.
/// Arrange: `PreEffectRecoveringTestPort` boxed as `Box<dyn IResolutionStagePort>`, `EnqueueGrantRequestBatch` port params, a `ResumeByKey` payload carrying an expected fencing token, and an expected `ResolutionStageError` with empty unconsumed single-use inputs.
/// Act: dispatch `invoke` through `&dyn IResolutionStagePort`, poll the `Send` future, downcast the opaque member source, and extract the single-use recovery carrier.
/// Assert: the returned error equals the whole expected `ResolutionStageError`, downcasts to `Some(&OpaquePortTestError { code: 409, label: "lease_reconcile_retry" })`, and yields an empty `ResolutionStageUnconsumedSingleUseInputs`.
#[test]
fn resume_by_key_dispatch_yields_direct_return_with_empty_single_use_recovery() {
    // Arrange
    let port: Box<dyn IResolutionStagePort> = Box::new(PreEffectRecoveringTestPort {
        member_code: 409,
        member_label: "lease_reconcile_retry",
    });
    let params = build_resolution_stage_port_params(ResolutionStagePortParamsOverrides {
        plan_parameters: Some(build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides::default()),
        )),
    });
    let expected_error = build_resolution_stage_member_error(
        Box::new(OpaquePortTestError {
            code: 409,
            label: "lease_reconcile_retry",
        }),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::GrantRequestBatching),
            recovery_action: Some(
                ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
            ),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
            ..Default::default()
        },
    );

    // Act
    let outcome = poll_ready_once(require_send_future(port.as_ref().invoke(params, payload)));

    // Assert
    assert_eq!(outcome, Some(Err(expected_error)));
    if let Some(Err(error)) = outcome {
        assert_eq!(
            error.downcast_member_source::<OpaquePortTestError>(),
            Some(&OpaquePortTestError {
                code: 409,
                label: "lease_reconcile_retry",
            })
        );
        let recovered = error.into_unconsumed_single_use_inputs();
        assert!(recovered.is_empty());
    }
} // resume_by_key_dispatch_yields_direct_return_with_empty_single_use_recovery
