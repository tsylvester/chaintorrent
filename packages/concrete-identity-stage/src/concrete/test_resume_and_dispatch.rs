//! Unit tests covering `ResumeByKey` branches (`BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-REPLAYED`, `BRANCH-INVOKE-RESUME-RECLAIMED-FENCING-DRIFT`, `BRANCH-INVOKE-RESUME-INNER-RECONCILE-ERROR`, `BRANCH-INVOKE-RESUME-COMPLETED-SUCCESS`) using [`IdempotencyStorePortSubstitute`], defensive non-monotonic fencing drift refusal, and `align_principal` `EvmBytes20` alignment.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken, StageIdempotencyKey,
    build_execution_stage_idempotency_key,
};
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileParamsOverrides, CustodyReconcilePayloadOverrides,
    build_custody_reconcile_params, build_custody_reconcile_payload,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    build_idempotency_store_declaration,
};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayload, IdempotencyStorePortParams,
    ResumedInFlightStageOverrides, StageResumeDecision, StageResumedOrReplayResponseOverrides,
    build_resumed_in_flight_stage, build_stage_resumed_or_replay_response,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteState,
    build_idempotency_store_port_substitute,
};
use identity_stage_port::declaration::{
    BindIdentityPlanParams, IdentityLocalPurgeTarget, IdentityStageInvocationEnvelope,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStageOutput,
    IdentityStagePayload, IdentityStagePortParams, IdentityStageUnconsumedInputs,
    IdentitySubmissionMode, PurgeRevokedDevicePlanParams,
};
use identity_stage_port::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStageFailedCapability,
    IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
    IdentityStageRecoveryAction, IdentityStageSettledOrInFlightRefusalDetail,
    IdentityStageSettledOrInFlightRefusalParams,
};
use identity_stage_port::port::IIdentityStagePort;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView, SettlementTierIdentifier, build_principal_id,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
};
use submission_port::reconcile::{
    SubmissionReconcileDeps, SubmissionReconcileParamsOverrides,
    SubmissionReconcilePayloadOverrides, build_submission_reconcile_params,
    build_submission_reconcile_payload,
};

use crate::error::{
    IdentityLifecycleError, LifecycleStageRefusal, RestoreFsmRefusal, RestoreFsmState,
};

use super::mock_config::{
    AccountLifecycleResumeDefaultsOverrides, build_account_lifecycle_resume_defaults,
};
use super::store_helpers::acquire_stage_lease;
use super::test_env::{block_on_ready, build_real_stage_deps, make_evm_port_params};
use super::{
    AccountLifecycleConstructorParamsOverrides, AccountLifecycleDepsOverrides,
    AccountLifecycleRuntimeConfigOverrides, build_account_lifecycle_runtime_config,
    build_account_lifecycle_stage,
};

/// Minimal defensive test double emitting non-monotonic `FencingToken` drift (`active == previous_lapsed`), which a conforming [`IdempotencyStorePortSubstitute`] cannot emit.
struct NonMonotonicFencingDriftStorePort;

impl IIdempotencyStorePort for NonMonotonicFencingDriftStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        Box::pin(async move {
            let namespace = params.plan_params.namespace().clone();
            match payload.input {
                IdempotencyStoreInput::ResumeStageByKey(req) => {
                    let same_token = FencingToken::initial();
                    let resumed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                        stage_key: Some(req.stage_key),
                        previous_lapsed_token: Some(same_token),
                        active_fencing_token: Some(same_token),
                        in_flight_custody_slots: Some(Vec::new()),
                        ..ResumedInFlightStageOverrides::default()
                    });
                    let resp = build_stage_resumed_or_replay_response(
                        StageResumedOrReplayResponseOverrides {
                            output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                                namespace,
                                scope_kind: req.stage_key.scope_kind(),
                                custodied_input_slots: Vec::new(),
                                expected_outcome_form: req
                                    .expected_outcome_form
                                    .unwrap_or_else(|| unreachable!()),
                            }),
                            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                                resumed,
                            ))),
                        },
                    );
                    Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(resp)))
                }
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => unreachable!(),
            }
        })
    }
}

pub(super) fn build_store_substitute(
    initial_state: IdempotencyStoreSubstituteState,
) -> (IdempotencyStorePortSubstitute, IdempotencyStoreCallDeps) {
    let sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_state: Some(initial_state),
            ..IdempotencyStorePortSubstituteConstructorParamsOverrides::default()
        },
    );
    let mut members = BTreeMap::new();
    let _ = members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: build_idempotency_store_declaration(Default::default()),
            port: Arc::new(sub.clone()),
        },
    );
    (sub, IdempotencyStoreCallDeps { members })
}

pub(super) fn bind_port_params() -> IdentityStagePortParams {
    make_evm_port_params(IdentityStageOperationPlanParams::BindIdentity(
        BindIdentityPlanParams {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            submission_mode: IdentitySubmissionMode::PaymasterSponsored,
        },
    ))
}

pub(super) fn pre_acquire_unsettled_lease(
    stage: &super::AccountLifecycleStage,
    stage_key: StageIdempotencyKey,
    operation: IdentityStageOperationKind,
) {
    let _ = block_on_ready(acquire_stage_lease(stage, stage_key, operation, || {
        IdentityStageUnconsumedInputs::None
    }))
    .unwrap_or_else(|err| panic!("failed to pre-acquire unsettled lease: {err}"));
}

/// Covers: `XA-03@v4`, `XA-04`, `BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-REPLAYED`
/// Contract: `ResumeByKey` maps `LiveLeaseConflict` to `LiveLeaseConflictInFlight`, `KeyPayloadMismatch` to pre-effect `KeyPayloadMismatch`, and `RecordNotFound` unchanged through `IdentityLifecycleError::IdempotencyStore` with empty unconsumed inputs.
/// Arrange: three stages wired with real `IdempotencyStorePortSubstitute` instances in live-lease (`BindIdentity`), cross-operation mismatch (`RevokeDevice`), and empty-store states.
/// Act: invoke `ResumeByKey` on all three stages.
/// Assert: `LiveLeaseConflict` and `KeyPayloadMismatch` match exact whole `IdentityStageError` values; `RecordNotFound` returns `ValueRefusal` and `FixPlanOrReceiptForm`, downcasts to `IdentityLifecycleError::IdempotencyStore(store_err)` carrying `IdempotencyStoreRefusalDetail::RecordNotFound` for the exact `stage_key`, and emits empty unconsumed inputs.
#[test]
fn invoke_resume_store_refusals_map_exact_dispositions_and_sources() {
    // Arrange
    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let stage_key = exec_key.into_stage_idempotency_key();

    let (_, conflict_store) = build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let stage_conflict =
        build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
            deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
                idempotency_store: Some(conflict_store),
                ..AccountLifecycleDepsOverrides::default()
            })),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });
    pre_acquire_unsettled_lease(
        &stage_conflict,
        stage_key,
        IdentityStageOperationKind::BindIdentity,
    );

    let (_, mismatch_store) = build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let stage_mismatch =
        build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
            deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
                idempotency_store: Some(mismatch_store),
                ..AccountLifecycleDepsOverrides::default()
            })),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });
    pre_acquire_unsettled_lease(
        &stage_mismatch,
        stage_key,
        IdentityStageOperationKind::RevokeDevice,
    );

    let (_, empty_store) = build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let stage_not_found =
        build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
            deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
                idempotency_store: Some(empty_store),
                ..AccountLifecycleDepsOverrides::default()
            })),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });

    let mk_resume = || IdentityStagePayload {
        idempotency_key: exec_key,
        envelope: IdentityStageInvocationEnvelope::ResumeByKey,
    };

    // Act
    let err_conflict =
        block_on_ready(stage_conflict.invoke(bind_port_params(), mk_resume())).unwrap_err();
    let err_mismatch =
        block_on_ready(stage_mismatch.invoke(bind_port_params(), mk_resume())).unwrap_err();
    let err_not_found =
        block_on_ready(stage_not_found.invoke(bind_port_params(), mk_resume())).unwrap_err();

    // Assert
    assert_eq!(
        err_conflict,
        IdentityStageError::settled_or_in_flight_refusal(
            IdentityStageSettledOrInFlightRefusalParams {
                detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
            }
        )
    );
    assert_eq!(
        err_mismatch,
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        })
    );
    assert_eq!(
        err_not_found.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        err_not_found.recovery_action(),
        IdentityStageRecoveryAction::FixPlanOrReceiptForm
    );
    let inner = err_not_found
        .downcast_member_source_ref::<IdentityLifecycleError>()
        .expect("opaque IdentityLifecycleError source");
    let IdentityLifecycleError::IdempotencyStore(store_err) = inner else {
        panic!("expected IdentityLifecycleError::IdempotencyStore, got {inner:?}");
    };
    assert_eq!(
        store_err.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        store_err.operation_kind(),
        IdempotencyStoreOperationKind::ResumeStageByKey
    );
    let Some(IdempotencyStoreRefusalDetail::RecordNotFound(ctx)) = store_err.refusal_detail()
    else {
        panic!(
            "expected RecordNotFound refusal detail, got {:?}",
            store_err.refusal_detail()
        );
    };
    assert_eq!(ctx.stage_key(), stage_key);
    assert!(err_not_found.into_unconsumed_inputs().is_empty());
} // invoke_resume_store_refusals_map_exact_dispositions_and_sources

/// Covers: `XA-03@v4`, `XA-04`, `BRANCH-INVOKE-RESUME-RECLAIMED-FENCING-DRIFT`
/// Contract: `ResumeByKey` refuses non-monotonic fencing tokens (`active_fencing_token <= previous_lapsed_token`) fail-closed with `LiveLeaseConflictInFlight` and empty unconsumed inputs.
/// Arrange: a stage wired with `NonMonotonicFencingDriftStorePort` returning `active_fencing_token == previous_lapsed_token`.
/// Act: invoke `ResumeByKey`.
/// Assert: returns exact whole-error `LiveLeaseConflictInFlight` with empty unconsumed inputs.
#[test]
fn invoke_resume_refuses_non_monotonic_fencing_token_drift() {
    // Arrange
    let mut members = BTreeMap::new();
    let _ = members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: build_idempotency_store_declaration(Default::default()),
            port: Arc::new(NonMonotonicFencingDriftStorePort),
        },
    );
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
            idempotency_store: Some(IdempotencyStoreCallDeps { members }),
            ..AccountLifecycleDepsOverrides::default()
        })),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let payload = IdentityStagePayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        envelope: IdentityStageInvocationEnvelope::ResumeByKey,
    };

    // Act
    let err = block_on_ready(stage.invoke(bind_port_params(), payload)).unwrap_err();

    // Assert
    assert_eq!(
        err,
        IdentityStageError::settled_or_in_flight_refusal(
            IdentityStageSettledOrInFlightRefusalParams {
                detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
            }
        )
    );
    assert!(err.into_unconsumed_inputs().is_empty());
} // invoke_resume_refuses_non_monotonic_fencing_token_drift

/// Covers: `XA-03@v4`, `XA-04`, `BRANCH-INVOKE-RESUME-INNER-RECONCILE-ERROR`
/// Contract: `ResumeByKey` propagates inner `reconcile_custody` and `reconcile_submission_lapsed_lease` failures unchanged inside `IdentityLifecycleError` with empty unconsumed inputs.
/// Arrange: two stages wired with real lapsed `IdempotencyStorePortSubstitute` leases plus unpopulated `custody_reconcile` (for `PurgeRevokedDeviceLocalState`) and `submission_reconcile` (for `BindIdentity`).
/// Act: advance each substitute's virtual clock past lease expiry and invoke `ResumeByKey` on both stages.
/// Assert: `stage_custody` returns `ValueRefusal` / `FixPlanOrReceiptForm` downcasting to exact `RestoreFsmRefusal::InvalidStateTransition { from_state: CrashResumeAndRoleGate, to_state: ActiveSignerAudit }` with empty unconsumed inputs; `stage_sub` returns `ValueRefusal` / `FixPlanOrReceiptForm` downcasting to exact `LifecycleStageRefusal::MissingInFlightCheckpoint` with empty unconsumed inputs.
#[test]
fn invoke_resume_confines_inner_custody_and_submission_reconcile_errors() {
    // Arrange
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let stage_key = key.into_stage_idempotency_key();

    let (custody_store_sub, custody_store_deps) =
        build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let custody_reconcile = CustodyReconcileDeps {
        custody_members: BTreeMap::new(),
        idempotency_store: custody_store_deps.clone(),
    };
    let stage_custody = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        runtime_config: Some(build_account_lifecycle_runtime_config(
            AccountLifecycleRuntimeConfigOverrides {
                custody_reconcile_config: Some(Some((
                    build_custody_reconcile_params(CustodyReconcileParamsOverrides::default()),
                    build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default()),
                ))),
                ..AccountLifecycleRuntimeConfigOverrides::default()
            },
        )),
        deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
            custody_reconcile: Some(Some(custody_reconcile)),
            idempotency_store: Some(custody_store_deps),
            ..AccountLifecycleDepsOverrides::default()
        })),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    pre_acquire_unsettled_lease(
        &stage_custody,
        stage_key,
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
    );
    let _ = custody_store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: 60_000_u64,
            },
            AdvanceSubstituteClockPayload,
        )
        .unwrap_or_else(|_| unreachable!());

    let (sub_store_sub, sub_store_deps) =
        build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let (_, empty_reconcile_store) =
        build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let submission_reconcile = SubmissionReconcileDeps {
        submission_members: BTreeMap::new(),
        idempotency_store_deps: empty_reconcile_store,
    };
    let stage_sub = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        runtime_config: Some(build_account_lifecycle_runtime_config(
            AccountLifecycleRuntimeConfigOverrides {
                submission_reconcile_config: Some(Some((
                    build_submission_reconcile_params(SubmissionReconcileParamsOverrides::default()),
                    build_submission_reconcile_payload(
                        SubmissionReconcilePayloadOverrides::default(),
                    ),
                ))),
                ..AccountLifecycleRuntimeConfigOverrides::default()
            },
        )),
        deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
            idempotency_store: Some(sub_store_deps),
            submission_reconcile: Some(Some(submission_reconcile)),
            ..AccountLifecycleDepsOverrides::default()
        })),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    pre_acquire_unsettled_lease(
        &stage_sub,
        stage_key,
        IdentityStageOperationKind::BindIdentity,
    );
    let _ = sub_store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: 60_000_u64,
            },
            AdvanceSubstituteClockPayload,
        )
        .unwrap_or_else(|_| unreachable!());

    let purge_params = make_evm_port_params(
        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
            PurgeRevokedDevicePlanParams {
                minimum_revocation_tier: SettlementTierIdentifier::Hard,
                max_view_age_seconds: 60_u32,
                purge_targets: BTreeSet::from([
                    IdentityLocalPurgeTarget::PersistedEnvelopes,
                    IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                ]),
            },
        ),
    );

    // Act
    let err_custody = block_on_ready(stage_custody.invoke(
        purge_params,
        IdentityStagePayload {
            idempotency_key: key,
            envelope: IdentityStageInvocationEnvelope::ResumeByKey,
        },
    ))
    .unwrap_err();
    let err_sub = block_on_ready(stage_sub.invoke(
        bind_port_params(),
        IdentityStagePayload {
            idempotency_key: key,
            envelope: IdentityStageInvocationEnvelope::ResumeByKey,
        },
    ))
    .unwrap_err();

    // Assert
    let expected_custody_src =
        IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::InvalidStateTransition {
            from_state: RestoreFsmState::CrashResumeAndRoleGate,
            to_state: RestoreFsmState::ActiveSignerAudit,
        });
    assert_eq!(
        err_custody.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        err_custody.recovery_action(),
        IdentityStageRecoveryAction::FixPlanOrReceiptForm
    );
    assert_eq!(
        err_custody.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_custody_src)
    );
    assert!(err_custody.into_unconsumed_inputs().is_empty());

    let expected_sub_src =
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint);
    assert_eq!(
        err_sub.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        err_sub.recovery_action(),
        IdentityStageRecoveryAction::FixPlanOrReceiptForm
    );
    assert_eq!(
        err_sub.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_sub_src)
    );
    assert!(err_sub.into_unconsumed_inputs().is_empty());
} // invoke_resume_confines_inner_custody_and_submission_reconcile_errors

/// Covers: `IW-01@v3`, `XA-03@v4`, `BRANCH-INVOKE-RESUME-COMPLETED-SUCCESS`
/// Contract: `ResumeByKey` settles a monotonically reclaimed in-flight lease and aligns replayed `PrincipalId` to `EvmBytes20` even when `resume_defaults.principal` holds `ProtocolBytes64`.
/// Arrange: a stage with a real lapsed `IdempotencyStorePortSubstitute` lease and `resume_defaults.principal` set to `ProtocolBytes64`, invoked with an `Evm` `BindIdentity` plan.
/// Act: advance the store virtual clock past lease expiry and invoke `ResumeByKey`.
/// Assert: resolves to `Ok(IdentityStageOutput::BoundIdentity(out))` with `out.principal.form_descriptor() == PrincipalIdFormDescriptor::EvmBytes20`.
#[test]
fn invoke_resume_completed_success_aligns_evm_principal_from_protocol_bytes64_default() {
    // Arrange
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let (store_sub, store_deps) = build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        runtime_config: Some(build_account_lifecycle_runtime_config(
            AccountLifecycleRuntimeConfigOverrides {
                resume_defaults: Some(build_account_lifecycle_resume_defaults(
                    AccountLifecycleResumeDefaultsOverrides {
                        principal: Some(proto_principal),
                        ..AccountLifecycleResumeDefaultsOverrides::default()
                    },
                )),
                ..AccountLifecycleRuntimeConfigOverrides::default()
            },
        )),
        deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
            idempotency_store: Some(store_deps),
            ..AccountLifecycleDepsOverrides::default()
        })),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let payload = IdentityStagePayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        envelope: IdentityStageInvocationEnvelope::ResumeByKey,
    };
    pre_acquire_unsettled_lease(
        &stage,
        payload.idempotency_key.into_stage_idempotency_key(),
        IdentityStageOperationKind::BindIdentity,
    );

    // Act
    let _ = store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: 60_000_u64,
            },
            AdvanceSubstituteClockPayload,
        )
        .unwrap_or_else(|_| unreachable!());
    let out = block_on_ready(stage.invoke(bind_port_params(), payload))
        .unwrap_or_else(|err| panic!("resume completed failed: {err}"));

    // Assert
    match out {
        IdentityStageOutput::BoundIdentity(bound) => {
            assert_eq!(
                bound.principal.form_descriptor(),
                PrincipalIdFormDescriptor::EvmBytes20
            );
        }
        other @ (IdentityStageOutput::RegisteredEnvelopeKeys(_)
        | IdentityStageOutput::RotatedPqKeyCommitment(_)
        | IdentityStageOutput::PairedReaderEnvelopeSync(_)
        | IdentityStageOutput::AdmittedDevice(_)
        | IdentityStageOutput::RescopedDevice(_)
        | IdentityStageOutput::RevokedDevice(_)
        | IdentityStageOutput::PurgedRevokedDevice(_)
        | IdentityStageOutput::UpgradedCustody(_)
        | IdentityStageOutput::RecoveredIdentity(_)
        | IdentityStageOutput::RotatedAuthority(_)) => {
            panic!("expected BoundIdentity, got {other:?}")
        }
    }
} // invoke_resume_completed_success_aligns_evm_principal_from_protocol_bytes64_default
