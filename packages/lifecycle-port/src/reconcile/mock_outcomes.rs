//! Reusable `test-support` outcome-flavor builders and [`mock_reconcile_lifecycle`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token,
};
use idempotency_store_port::declaration::{
    ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordOverrides,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    build_compatibility_suite_id, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    MerkleRootForm, MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root,
    build_merkle_root_product,
};

use crate::declaration::{
    LifecycleFamilyOutput, LifecycleFamilyOutputOverrides, LifecycleLockOutcomeViewOverrides,
    LifecycleOutcomeFormDescriptor, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParamsOverrides, LifecycleOutcomeView,
    LifecycleServiceOutcomeViewOverrides, build_lifecycle_family_output,
    build_lifecycle_lock_outcome_view, build_lifecycle_outcome_product,
    build_lifecycle_service_outcome_view,
};

use super::interface::{
    LifecycleReconcileDeps, LifecycleReconcileFuture, LifecycleReconcileParams,
    LifecycleReconcilePayload, LifecycleReconcileSuccessReturn, LifecycleUnresolvableReason,
    ReconcileEscalationNotice, ReconciledConflictSettlement, ReconciledHostObservation,
    ReconciledPortExecution, ReconciledSettledReplay,
};

const DEFAULT_OBSERVED_OFFSET_MILLIS: u64 = 10_000_u64;
const DEFAULT_RETENTION_OFFSET_MILLIS: u64 = 70_000_u64;
const DEFAULT_LEASE_OFFSET_MILLIS: u64 = 5_000_u64;

/// Optional field overrides for [`build_reconciled_settled_replay`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledSettledReplayOverrides {
    /// Optional replacement stage execution key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement settled fencing token.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement settlement timestamp in Unix milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement retention expiry timestamp in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement family output.
    pub output: Option<LifecycleFamilyOutput>,
}

/// Builds a valid [`ReconciledSettledReplay`].
#[must_use]
pub fn build_reconciled_settled_replay(
    overrides: ReconciledSettledReplayOverrides,
) -> ReconciledSettledReplay {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_OBSERVED_OFFSET_MILLIS)
    });
    ReconciledSettledReplay {
        stage_key,
        settled_fencing_token: overrides.settled_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        settled_at_unix_millis,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or_else(|| {
                settled_at_unix_millis.saturating_add(DEFAULT_RETENTION_OFFSET_MILLIS)
            }),
        output: overrides.output.unwrap_or_else(|| {
            build_lifecycle_family_output(LifecycleFamilyOutputOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_reconciled_host_observation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledHostObservationOverrides {
    /// Optional replacement stage execution key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement superseded lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement settled fencing token.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement settlement timestamp in Unix milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement retention expiry timestamp in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement family output.
    pub output: Option<LifecycleFamilyOutput>,
}

/// Builds a valid [`ReconciledHostObservation`].
#[must_use]
pub fn build_reconciled_host_observation(
    overrides: ReconciledHostObservationOverrides,
) -> ReconciledHostObservation {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let settled_fencing_token = overrides.settled_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1)),
        })
    });
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_OBSERVED_OFFSET_MILLIS)
    });
    ReconciledHostObservation {
        stage_key,
        previous_lapsed_token,
        settled_fencing_token,
        settled_at_unix_millis,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or_else(|| {
                settled_at_unix_millis.saturating_add(DEFAULT_RETENTION_OFFSET_MILLIS)
            }),
        output: overrides.output.unwrap_or_else(|| {
            build_lifecycle_family_output(LifecycleFamilyOutputOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_reconciled_conflict_settlement`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconciledConflictSettlementOverrides {
    /// Optional replacement stage execution key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement superseded lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement settled fencing token.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement narrowed observed-settlement outcome record.
    pub observed_outcome: Option<ObservedSettlementOutcomeRecord>,
    /// Optional replacement retention expiry timestamp in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement released move-only single-use inputs.
    pub released_unconsumed_inputs: Option<RecoveredSingleUseInputs>,
}

/// Builds a valid move-only [`ReconciledConflictSettlement`].
#[must_use]
pub fn build_reconciled_conflict_settlement(
    overrides: ReconciledConflictSettlementOverrides,
) -> ReconciledConflictSettlement {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let settled_fencing_token = overrides.settled_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1)),
        })
    });
    let observed_outcome = overrides.observed_outcome.unwrap_or_else(|| {
        build_observed_settlement_outcome_record(ObservedSettlementOutcomeRecordOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            fencing_token: Some(settled_fencing_token),
            ..Default::default()
        })
    });
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or_else(|| {
            observed_outcome
                .settled_at_unix_millis()
                .saturating_add(DEFAULT_RETENTION_OFFSET_MILLIS)
        });
    ReconciledConflictSettlement {
        stage_key,
        previous_lapsed_token,
        settled_fencing_token,
        observed_outcome,
        retention_expires_at_unix_millis,
        released_unconsumed_inputs: overrides
            .released_unconsumed_inputs
            .unwrap_or_else(|| RecoveredSingleUseInputs::from_custody_slots(Vec::new())),
    }
}

/// Optional field overrides for [`build_reconciled_port_execution`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledPortExecutionOverrides {
    /// Optional replacement stage execution key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement settled fencing token.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement settlement timestamp in Unix milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement retention expiry timestamp in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement family output.
    pub output: Option<LifecycleFamilyOutput>,
}

/// Builds a valid [`ReconciledPortExecution`].
#[must_use]
pub fn build_reconciled_port_execution(
    overrides: ReconciledPortExecutionOverrides,
) -> ReconciledPortExecution {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let settled_fencing_token = overrides.settled_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1)),
        })
    });
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_OBSERVED_OFFSET_MILLIS)
    });
    ReconciledPortExecution {
        stage_key,
        previous_lapsed_token,
        settled_fencing_token,
        settled_at_unix_millis,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or_else(|| {
                settled_at_unix_millis.saturating_add(DEFAULT_RETENTION_OFFSET_MILLIS)
            }),
        output: overrides.output.unwrap_or_else(|| {
            build_lifecycle_family_output(LifecycleFamilyOutputOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_reconcile_escalation_notice`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileEscalationNoticeOverrides {
    /// Optional replacement stage execution key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement lapsed fencing token.
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement expired lease deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement escalation reason.
    pub reason: Option<LifecycleUnresolvableReason>,
}

/// Builds a valid [`ReconcileEscalationNotice`].
#[must_use]
pub fn build_reconcile_escalation_notice(
    overrides: ReconcileEscalationNoticeOverrides,
) -> ReconcileEscalationNotice {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    ReconcileEscalationNotice {
        stage_key,
        lapsed_fencing_token: overrides
            .lapsed_fencing_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis: overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            stage_key
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_OFFSET_MILLIS)
        }),
        reason: overrides
            .reason
            .unwrap_or(LifecycleUnresolvableReason::FailedRuntimeState),
    }
}

/// Optional field overrides for closed-union [`build_lifecycle_reconcile_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LifecycleReconcileSuccessReturnOverrides {
    /// Optional explicit move-only [`LifecycleReconcileSuccessReturn`] variant.
    pub outcome: Option<LifecycleReconcileSuccessReturn>,
}

/// Builds a valid move-only [`LifecycleReconcileSuccessReturn`] defaulting to `AlreadySettled`.
#[must_use]
pub fn build_lifecycle_reconcile_success_return(
    overrides: LifecycleReconcileSuccessReturnOverrides,
) -> LifecycleReconcileSuccessReturn {
    overrides.outcome.unwrap_or_else(|| {
        LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(build_reconciled_settled_replay(
            ReconciledSettledReplayOverrides::default(),
        )))
    })
}

fn build_outcome_for_form(form: LifecycleOutcomeFormDescriptor) -> LifecycleOutcomeProduct {
    match form {
        LifecycleOutcomeFormDescriptor::LockOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            provisional,
        } => {
            let owner_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_id_form),
                view: None,
            });
            let view = LifecycleOutcomeView::LockOutcome(build_lifecycle_lock_outcome_view(
                LifecycleLockOutcomeViewOverrides {
                    host_platform: Some(host_platform),
                    privilege_scope: Some(privilege_scope),
                    lock_scope: Some(lock_scope),
                    provisional: Some(provisional),
                    owner_principal: Some(owner_principal),
                    ..Default::default()
                },
            ));
            build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(view),
            })
        }
        LifecycleOutcomeFormDescriptor::ServiceOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form,
            binary_root_codec,
            provisional,
        } => {
            let owner_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_id_form),
                view: None,
            });
            let compatibility_suite_id =
                build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
                    form_descriptor: Some(suite_id_form),
                    view: None,
                });
            let binary_commitment =
                build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: binary_root_codec,
                    }),
                    view: Some(MerkleRootView::PlaintextPublic {
                        root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            bytes: Some([0x6B_u8; MERKLE_ROOT_BYTE_LENGTH]),
                        }),
                    }),
                });
            let view = LifecycleOutcomeView::ServiceOutcome(build_lifecycle_service_outcome_view(
                LifecycleServiceOutcomeViewOverrides {
                    host_platform: Some(host_platform),
                    privilege_scope: Some(privilege_scope),
                    lock_scope: Some(lock_scope),
                    provisional: Some(provisional),
                    owner_principal: Some(owner_principal),
                    compatibility_suite_id: Some(compatibility_suite_id),
                    binary_root_codec: Some(binary_root_codec),
                    active_binary_commitment: Some(Some(binary_commitment)),
                    ..Default::default()
                },
            ));
            build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(view),
            })
        }
    }
}

/// Standalone function mock matching [`super::LifecycleReconcileFn`] with zero extra parameters and zero call-recording state.
#[must_use]
pub fn mock_reconcile_lifecycle<'a>(
    _deps: &'a LifecycleReconcileDeps,
    params: LifecycleReconcileParams,
    payload: LifecycleReconcilePayload,
) -> LifecycleReconcileFuture<'a> {
    let outcome = build_outcome_for_form(params.stage_plan_params.computed_outcome_form());
    let settled = build_reconciled_settled_replay(ReconciledSettledReplayOverrides {
        stage_key: Some(payload.stage_key),
        output: Some(LifecycleFamilyOutput { outcome }),
        ..Default::default()
    });
    Box::pin(std::future::ready(Ok(
        LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(settled)),
    )))
}
