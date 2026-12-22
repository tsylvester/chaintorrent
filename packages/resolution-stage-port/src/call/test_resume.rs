//! Unit tests covering `ResumeByKey` non-reconcilable refusal, fencing-token conflict, `ReplayedFailure` short-circuiting, and oversized-batch single-use fallback for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_fencing_token,
    build_observed_service_settlement, build_observed_settlement_outcome,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    EnqueueGrantRequestBatchInputOverrides, MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionOperatingMode,
    ResolutionStageCallParamsOverrides, ResolutionStageExecutionContextConstructorParamsOverrides,
    ResolutionStageFinalityMode, ResolutionStageFreshInput, ResolutionStageIdentifier,
    ResolutionStageInputForm, ResolutionStageInputSlot, ResolutionStageInvocationEnvelope,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePayloadOverrides,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParamsOverrides,
    ResolutionStageResumeInputOverrides, ResolutionStageUnconsumedSingleUseInputs,
    build_enqueue_grant_request_batch_input, build_resolution_stage_call_params,
    build_resolution_stage_execution_context, build_resolution_stage_payload,
    build_resolution_stage_plan_parameters, build_resolution_stage_port_params,
    build_resolution_stage_resume_input,
};
use crate::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParamsOverrides,
    build_resolution_stage_refusal_error,
};
use crate::port::IResolutionStagePort;

use super::call_resolution_stage;
use super::mock::{ResolutionStageCallDepsOverrides, build_resolution_stage_call_deps};
use super::test_support_port::{CountingConformantPort, grant_batch_call_params, poll_call_ready};

/// Covers: PR-10, PR-11, LC-12, BRANCH-CALL-RESUME-NON-RECONCILABLE-OPERATION-REFUSED
/// Contract: `ResumeByKey` on a non-reconcilable operation (`ResolvePackage`) is refused with `ReceiptFormRefusal { expected_slot }` and empty single-use recovery before port dispatch.
/// Arrange: wired `ResolutionStageCallDeps`, admitted `ResolvePackage` call params, and an aligned `ResumeByKey` payload.
/// Act: invoke `call_resolution_stage`.
/// Assert: returns whole expected `ReceiptFormRefusal` error on `PackageRequest` with empty single-use recovery.
#[test]
fn call_resolution_stage_refuses_resume_by_key_on_non_reconcilable_operation() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let params = build_resolution_stage_call_params(ResolutionStageCallParamsOverrides::default());
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                ..Default::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                input_form: Some(params.port_params.accepted_input_form),
                ..Default::default()
            }),
        )),
    });
    let expected_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::PackageRequest,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let outcome = poll_call_ready(call_resolution_stage(&deps, params, payload));

    // Assert
    assert_eq!(outcome, Some(Err(expected_err)));
} // call_resolution_stage_refuses_resume_by_key_on_non_reconcilable_operation

/// Covers: PR-10, PR-11, LC-12, BRANCH-CALL-RESUME-FENCING-TOKEN-CONFLICT
/// Contract: `ResumeByKey` on a reconcilable operation whose context fencing token is `Superseded` or `AheadOfGrant` fails closed with `LiveLeaseConflict` and `ReconcileLeaseFencedResolutionEffect`.
/// Arrange: wired `ResolutionStageCallDeps`, admitted `EnqueueGrantRequestBatch` params, one superseded token `(1 vs 2)` and one ahead-of-grant token `(3 vs 2)`.
/// Act: invoke `call_resolution_stage` on both fencing-token mismatches.
/// Assert: both return whole expected `LiveLeaseConflict` errors with empty single-use recovery.
#[test]
fn call_resolution_stage_refuses_superseded_and_ahead_of_grant_fencing_tokens() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let params = grant_batch_call_params();
    let token_one = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(1_u64),
    });
    let token_two = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let token_three = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(3_u64),
    });
    let expected_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect),
            detail: Some(ResolutionStageRefusalDetail::LiveLeaseConflict),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let superseded_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        params.clone(),
        build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    fencing_token: Some(Some(token_one)),
                    ..Default::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
                build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                    expected_fencing_token: Some(token_two),
                    ..Default::default()
                }),
            )),
        }),
    ));
    let ahead_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        params,
        build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    fencing_token: Some(Some(token_three)),
                    ..Default::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
                build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                    expected_fencing_token: Some(token_two),
                    ..Default::default()
                }),
            )),
        }),
    ));

    // Assert
    assert_eq!(superseded_outcome, Some(Err(expected_err)));
    let expected_ahead =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::ReceiptValidation),
            recovery_action: Some(ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect),
            detail: Some(ResolutionStageRefusalDetail::LiveLeaseConflict),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });
    assert_eq!(ahead_outcome, Some(Err(expected_ahead)));
} // call_resolution_stage_refuses_superseded_and_ahead_of_grant_fencing_tokens

/// Covers: PR-10, PR-11, LC-12, BRANCH-CALL-RESUME-REPLAYED-FAILURE-SHORT-CIRCUIT
/// Contract: `ResumeByKey` with matching `FencingToken` and `recorded_settlement: Some(outcome)` short-circuits before port dispatch, projecting `NoEffectObserved` to `ValueRefusal` and all other facts to `SettledPostEffectFailure`, and projecting capability to `GrantRequestBatching` or `SetMatchPrefetch`.
/// Arrange: wired `ResolutionStageCallDeps`, admitted `EnqueueGrantRequestBatch` and `PrefetchSetMatch` call params, and all four `ObservedSettlementFactKind::ALL` outcomes.
/// Act: invoke `call_resolution_stage` for every `(operation, fact_kind)` combination.
/// Assert: every call returns the exact expected `ReplayedFailure { outcome }` error with projected disposition, capability, and empty single-use carrier.
#[test]
fn call_resolution_stage_short_circuits_replayed_failure_across_all_settlement_facts() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let grant_params = grant_batch_call_params();
    let prefetch_input_form = ResolutionStageInputForm::PrefetchSetMatch {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        credential_form: CredentialForm::C12MpCat5Asset,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let prefetch_params = build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
        port_params: Some(build_resolution_stage_port_params(
            ResolutionStagePortParamsOverrides {
                plan_parameters: Some(build_resolution_stage_plan_parameters(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
                        finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                        ..Default::default()
                    },
                )),
                accepted_input_form: Some(prefetch_input_form),
                expected_output_form: Some(ResolutionStageOutputForm::PrefetchedSetMatch {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                    credential_form: CredentialForm::C12MpCat5Asset,
                    finality_mode: ResolutionStageFinalityMode::Compensable,
                }),
            },
        )),
        ..Default::default()
    });
    let active_token = FencingToken::initial();

    // Act & Assert
    for fact_kind in ObservedSettlementFactKind::ALL {
        let expected_disposition = match fact_kind {
            ObservedSettlementFactKind::NoEffectObserved => {
                ResolutionStageDisposition::ValueRefusal
            }
            ObservedSettlementFactKind::CounterpartyStateOccupied
            | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
            | ObservedSettlementFactKind::RevertedOnServiceState => {
                ResolutionStageDisposition::SettledPostEffectFailure
            }
        };
        let recorded = build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides {
                fencing_token: Some(active_token),
                observation: Some(build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(fact_kind),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let cases = [
            (
                grant_params.clone(),
                ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                ResolutionFailedCapability::GrantRequestBatching,
            ),
            (
                prefetch_params.clone(),
                ResolutionStageOperationKind::PrefetchSetMatch,
                ResolutionFailedCapability::SetMatchPrefetch,
            ),
        ];
        for (params, operation_kind, expected_capability) in cases {
            let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
                execution_context: Some(build_resolution_stage_execution_context(
                    ResolutionStageExecutionContextConstructorParamsOverrides {
                        operation_kind: Some(operation_kind),
                        fencing_token: Some(Some(active_token)),
                        ..Default::default()
                    },
                )),
                envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
                    build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                        operation_kind: Some(operation_kind),
                        input_form: Some(params.port_params.accepted_input_form),
                        expected_fencing_token: Some(active_token),
                        recorded_settlement: Some(Some(recorded.clone())),
                    }),
                )),
            });
            let expected_err =
                build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
                    disposition: Some(expected_disposition),
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    operation_kind: Some(operation_kind),
                    failed_capability: Some(expected_capability),
                    recovery_action: Some(
                        ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                    ),
                    detail: Some(ResolutionStageRefusalDetail::ReplayedFailure {
                        outcome: recorded.clone(),
                    }),
                    unconsumed_single_use_inputs: Some(
                        ResolutionStageUnconsumedSingleUseInputs::empty(),
                    ),
                });

            // Act
            let outcome = poll_call_ready(call_resolution_stage(&deps, params, payload));

            // Assert
            assert_eq!(outcome, Some(Err(expected_err)));
        }
    }
} // call_resolution_stage_short_circuits_replayed_failure_across_all_settlement_facts

/// Covers: PR-10, LC-12, BRANCH-CALL-OVERSIZED-FRESH-SINGLE-USE-FALLBACK
/// Contract: a pre-dispatch `ValueRefusal` on a malformed `Fresh(EnqueueGrantRequestBatch)` holding more than `MAX_GRANT_REQUEST_BATCH_SIZE` (`256`) signed intents falls back cleanly without panicking to the same refusal detail with empty single-use inputs, while a `256`-intent batch preserves every intent intact.
/// Arrange: an empty `ResolutionStageCallDeps`, one `Fresh(EnqueueGrantRequestBatch)` carrying `257` signed intents, and one carrying `256` signed intents.
/// Act: invoke `call_resolution_stage` on both payloads.
/// Assert: the `257`-intent call returns `UnselectedIdentifier` with `0` unconsumed signed intents without panicking; the `256`-intent call returns `UnselectedIdentifier` preserving all `256` signed intents.
#[test]
fn call_resolution_stage_falls_back_cleanly_on_oversized_single_use_batch() {
    // Arrange
    let deps =
        build_resolution_stage_call_deps(BTreeMap::new(), ResolutionStageCallDepsOverrides {});
    let params = grant_batch_call_params();
    let max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE);
    let oversized_count = max_count.saturating_add(1_usize);
    let oversized_intents = (0..oversized_count)
        .map(|_| build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()))
        .collect();
    let boundary_intents = (0..max_count)
        .map(|_| build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()))
        .collect();
    let make_payload = |signed_intents| {
        build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    ..Default::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::Fresh(Box::new(
                ResolutionStageFreshInput::EnqueueGrantRequestBatch(
                    build_enqueue_grant_request_batch_input(
                        EnqueueGrantRequestBatchInputOverrides {
                            signed_intents: Some(signed_intents),
                            ..Default::default()
                        },
                    ),
                ),
            ))),
        })
    };
    let expected_oversized_err =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::ValueRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            failed_capability: Some(ResolutionFailedCapability::FamilyDispatch),
            recovery_action: Some(ResolutionRecoveryAction::AlignPlanDeclarationAndRetry),
            detail: Some(ResolutionStageRefusalDetail::UnselectedIdentifier {
                identifier: ResolutionStageIdentifier::HedgedResolution,
            }),
            unconsumed_single_use_inputs: Some(ResolutionStageUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let oversized_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        params.clone(),
        make_payload(oversized_intents),
    ));
    let boundary_outcome = poll_call_ready(call_resolution_stage(
        &deps,
        params,
        make_payload(boundary_intents),
    ));

    // Assert
    assert_eq!(oversized_outcome, Some(Err(expected_oversized_err)));
    let Some(Err(boundary_err)) = boundary_outcome else {
        assert!(boundary_outcome.as_ref().is_some_and(Result::is_err));
        return;
    };
    assert_eq!(
        boundary_err.refusal_detail(),
        Some(&ResolutionStageRefusalDetail::UnselectedIdentifier {
            identifier: ResolutionStageIdentifier::HedgedResolution,
        })
    );
    assert_eq!(boundary_err.unconsumed_signed_intent_count(), max_count);
    assert_eq!(
        boundary_err
            .into_unconsumed_single_use_inputs()
            .into_signed_intents()
            .len(),
        max_count
    );
} // call_resolution_stage_falls_back_cleanly_on_oversized_single_use_batch
