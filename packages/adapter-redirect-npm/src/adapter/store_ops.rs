//! Private `call_idempotency_store` helpers, slot-mapping, and store-error mapping for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreInputForm, ObservedSettlementOutcomeFormParams,
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest,
};
use protocol_products::merkle_commitment::MerkleRoot;
use redirect_port::acceptance::RedirectCompositionRefusal;
use redirect_port::declaration::{
    RedirectBackupBaselineState, RedirectDeclarationError, RedirectOperationKind, RedirectOutput,
    RedirectOutputSlotForms, RedirectScope, RedirectScopedBindingForm,
};
use redirect_port::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPreEffectDisposition, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
    RedirectReplayDisposition, RedirectReplayedFailureParams,
};
use redirect_port::reconcile::{
    RedirectOutcomeSlotVersion, RedirectSettledOutcomeRecordParams, RedirectSettledOutput,
    ValidatedRedirectBaselineParts, ValidatedRedirectBindingParts,
    ValidatedRedirectSettledOutputParams,
};

use crate::error::{
    NpmRedirectError, NpmRedirectIdempotencyStoreErrorParams, NpmRedirectLocalDetail,
    NpmRedirectLocalPostCustodyParams, map_idempotency_store_disposition,
};

use super::interface::{InternalInvokeReturn, NpmRedirectAdapter};

/// Converts `(RedirectScopedBindingForm, Option<MerkleRoot>)` into a validated [`ValidatedRedirectBindingParts`].
pub(super) fn binding_parts_from_form_and_root(
    form: RedirectScopedBindingForm,
    directory_root: Option<MerkleRoot>,
) -> Result<ValidatedRedirectBindingParts, RedirectDeclarationError> {
    match (form, directory_root) {
        (RedirectScopedBindingForm::User, None) => Ok(ValidatedRedirectBindingParts::User),
        (RedirectScopedBindingForm::Project { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::Project {
                directory_root: root,
            })
        }
        (RedirectScopedBindingForm::Workspace { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::Workspace {
                directory_root: root,
            })
        }
        (RedirectScopedBindingForm::ProxyUser, None) => {
            Ok(ValidatedRedirectBindingParts::ProxyUser)
        }
        (RedirectScopedBindingForm::ProxyDirectory { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::ProxyDirectory {
                directory_root: root,
            })
        }
        (RedirectScopedBindingForm::CustomRegistryUser, None) => {
            Ok(ValidatedRedirectBindingParts::CustomRegistryUser)
        }
        (RedirectScopedBindingForm::CustomRegistryDirectory { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::CustomRegistryDirectory {
                directory_root: root,
            })
        }
        (
            RedirectScopedBindingForm::User
            | RedirectScopedBindingForm::ProxyUser
            | RedirectScopedBindingForm::CustomRegistryUser,
            Some(_),
        ) => Err(RedirectDeclarationError::ScopeDisallowsDirectoryRoot {
            scope: form.scope(),
        }),
        (
            RedirectScopedBindingForm::Project { .. }
            | RedirectScopedBindingForm::Workspace { .. }
            | RedirectScopedBindingForm::ProxyDirectory { .. }
            | RedirectScopedBindingForm::CustomRegistryDirectory { .. },
            None,
        ) => Err(RedirectDeclarationError::ScopeRequiresDirectoryRoot {
            scope: form.scope(),
        }),
    }
}

/// Constructs a secret-free `ServiceDeduplicationIdentity::HostResource` scoped to `(operation, scope, idempotency_key)`.
pub(super) fn build_host_resource_dedup(
    operation: RedirectOperationKind,
    scope: RedirectScope,
    idempotency_key: ExecutionStageIdempotencyKey,
) -> Option<ServiceDeduplicationIdentity> {
    let mut suffix = String::with_capacity(32_usize);
    for byte in idempotency_key.correlation_id().iter().take(8_usize) {
        let _ = std::fmt::Write::write_fmt(&mut suffix, format_args!("{byte:02x}"));
    }
    for byte in idempotency_key.stage_identity_digest().iter().take(8_usize) {
        let _ = std::fmt::Write::write_fmt(&mut suffix, format_args!("{byte:02x}"));
    }
    let resource_label = format!("npm:{}:{}:{suffix}", operation.name(), scope.name());
    ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource { resource_label },
    )
    .ok()
}

/// Maps a [`RedirectCompositionRefusal`] onto its canonical [`RedirectReceiptSlot`].
pub(super) const fn receipt_slot_for_acceptance_refusal(
    refusal: &RedirectCompositionRefusal,
) -> RedirectReceiptSlot {
    match refusal {
        RedirectCompositionRefusal::DisallowedExecutionScope { .. } => {
            RedirectReceiptSlot::ExecutionIdempotencyScope
        }
        RedirectCompositionRefusal::ConsentFormOperationDisallowed(_)
        | RedirectCompositionRefusal::PresenceNonceBoundsExceeded(_) => {
            RedirectReceiptSlot::InputConsentNonce
        }
        RedirectCompositionRefusal::MissingPriorSnapshotForTransition { .. }
        | RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle { .. }
        | RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply(_)
        | RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch(_) => {
            RedirectReceiptSlot::InputPriorSnapshot
        }
        RedirectCompositionRefusal::FinalityModeMismatch { .. }
        | RedirectCompositionRefusal::MissingCompensationWiring { .. }
        | RedirectCompositionRefusal::MissingFinalizerWiring { .. }
        | RedirectCompositionRefusal::CrashRepetitionDisallowed { .. }
        | RedirectCompositionRefusal::ScopeTargetScopeMismatch { .. }
        | RedirectCompositionRefusal::ScopeTargetBackupPolicyMismatch { .. }
        | RedirectCompositionRefusal::UnacceptedScope(_)
        | RedirectCompositionRefusal::UnacceptedBackupPolicy(_)
        | RedirectCompositionRefusal::UnacceptedTargetBinding(_)
        | RedirectCompositionRefusal::UnacceptedPrincipalForm(_)
        | RedirectCompositionRefusal::UnacceptedCommitmentScheme(_)
        | RedirectCompositionRefusal::UnacceptedMerkleCodec(_) => {
            RedirectReceiptSlot::InputScopeTarget
        }
    }
}

/// Maps a [`RedirectDeclarationError`] onto its canonical [`RedirectReceiptSlot`].
pub(super) const fn receipt_slot_for_declaration_error(
    error: &RedirectDeclarationError,
) -> RedirectReceiptSlot {
    match error {
        RedirectDeclarationError::ExecutionScopeDisallowedForOperation { .. } => {
            RedirectReceiptSlot::ExecutionIdempotencyScope
        }
        RedirectDeclarationError::ConsentFormDisallowedForOperation { .. }
        | RedirectDeclarationError::ConsentSlotFormMismatch { .. }
        | RedirectDeclarationError::InvalidPresenceNonceDescriptor { .. }
        | RedirectDeclarationError::PresenceNonceLengthOutOfBounds { .. }
        | RedirectDeclarationError::SingleUseWrapper(_) => RedirectReceiptSlot::InputConsentNonce,
        RedirectDeclarationError::BackupSnapshotFormMismatch { .. }
        | RedirectDeclarationError::UnexpectedPriorSnapshotForApply
        | RedirectDeclarationError::MissingPriorSnapshotForTransition { .. }
        | RedirectDeclarationError::InvalidPriorSnapshotLifecycleForOperation { .. } => {
            RedirectReceiptSlot::InputPriorSnapshot
        }
        RedirectDeclarationError::OutputOperationMismatch { .. } => {
            RedirectReceiptSlot::OutputOperation
        }
        RedirectDeclarationError::SecretWrapper(_)
        | RedirectDeclarationError::IdempotencyPrimitive(_)
        | RedirectDeclarationError::DeploymentIdentity(_)
        | RedirectDeclarationError::MerkleCommitment(_)
        | RedirectDeclarationError::UnknownIdentifierName { .. }
        | RedirectDeclarationError::UnknownIdentifierTag { .. }
        | RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { .. }
        | RedirectDeclarationError::PassthroughCountExceedsMaximum { .. }
        | RedirectDeclarationError::InvalidPresentMerkleRootForm { .. }
        | RedirectDeclarationError::ScopeDisallowsDirectoryRoot { .. }
        | RedirectDeclarationError::ScopeRequiresDirectoryRoot { .. }
        | RedirectDeclarationError::NonIrreversibleDeclaration
        | RedirectDeclarationError::UnsupportedFinalityMode { .. }
        | RedirectDeclarationError::EmptyAcceptedSet { .. }
        | RedirectDeclarationError::IncompleteCohesiveOperationSet { .. }
        | RedirectDeclarationError::IncompleteRequiredRelationSet { .. }
        | RedirectDeclarationError::IncompatibleAcceptedTargetBindings { .. }
        | RedirectDeclarationError::InvertedPresenceNonceBounds { .. }
        | RedirectDeclarationError::PostAdmissionRefusalRequired
        | RedirectDeclarationError::ScopedBindingFormMismatch { .. }
        | RedirectDeclarationError::ScopeFormMismatch { .. }
        | RedirectDeclarationError::LoopbackPortMismatch { .. }
        | RedirectDeclarationError::TranscriptLengthOverflow => {
            RedirectReceiptSlot::InputScopeTarget
        }
    }
}

/// Constructs a pre-effect `ValueRefusal` `ReceiptFormRefusal` carrying any unconsumed [`SingleUseWrapper`].
pub(super) fn pre_effect_receipt_refusal(
    expected_slot: RedirectReceiptSlot,
    declaration_error: Option<RedirectDeclarationError>,
    unconsumed_single_use: Option<SingleUseWrapper>,
) -> RedirectError {
    RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
        disposition: RedirectPreEffectDisposition::ValueRefusal,
        detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot,
            declaration_error,
        },
        unconsumed_single_use,
    })
}

/// Maps an [`IdempotencyStoreError`] onto [`RedirectError`], preserving single-use move recovery on pre-custody refusals and preserving inner store errors via [`NpmRedirectError`].
pub(super) fn map_store_error_to_redirect_error(
    store_error: IdempotencyStoreError,
    operation: RedirectOperationKind,
    scope: RedirectScope,
    execution_scope: Option<ExecutionIdempotencyScopeKind>,
) -> RedirectError {
    let mut split = store_error.split_unconsumed_single_use_inputs();
    let recovered_single_use = if split.recovered_inputs.raw_wrappers.is_empty() {
        None
    } else {
        Some(split.recovered_inputs.raw_wrappers.remove(0).wrapper)
    };
    let err = split.error_without_inputs;

    match err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
            return RedirectError::from_pre_effect_refusal_detail(
                RedirectPreEffectRefusalDetailParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    detail: RedirectLiveRefusalDetail::KeyPayloadMismatch,
                    unconsumed_single_use: recovered_single_use,
                },
            );
        }
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
            return RedirectError::from_pre_effect_refusal_detail(
                RedirectPreEffectRefusalDetailParams {
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                    unconsumed_single_use: recovered_single_use,
                },
            );
        }
        Some(IdempotencyStoreRefusalDetail::ReplayedFailure(outcome_record)) => {
            if let SettlementOutcomeNarrowing::ObservedSettlement(observed) =
                outcome_record.record().envelope().clone().into_narrowing()
            {
                let disposition = match observed.observation().fact_kind() {
                    ObservedSettlementFactKind::NoEffectObserved => {
                        RedirectReplayDisposition::ValueRefusal
                    }
                    ObservedSettlementFactKind::CounterpartyStateOccupied
                    | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                    | ObservedSettlementFactKind::RevertedOnServiceState => {
                        RedirectReplayDisposition::SettledPostEffectFailure
                    }
                };
                return RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
                    disposition,
                    outcome: observed,
                });
            }
        }
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
        )
        | None => {}
    }

    let mapped_disposition = map_idempotency_store_disposition(err.disposition());
    let nonce_for_wrap = if mapped_disposition.admits_unconsumed_single_use() {
        recovered_single_use
    } else {
        None
    };
    match NpmRedirectError::try_from_idempotency_store_error(
        NpmRedirectIdempotencyStoreErrorParams {
            operation,
            scope: Some(scope),
            execution_scope,
            idempotency_store_error: err,
            unconsumed_presence_nonce: nonce_for_wrap,
        },
    ) {
        Ok(npm_err) => npm_err.into_redirect_error(),
        Err(_) => NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
            operation,
            scope: Some(scope),
            execution_scope,
            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
        })
        .into_redirect_error(),
    }
}

/// Parameters for settling a validated [`RedirectOutput`] via `call_idempotency_store(SettleStageOutcome)`.
pub(super) struct SettleOutputArgs<'a> {
    pub(super) operation: RedirectOperationKind,
    pub(super) scope: RedirectScope,
    pub(super) execution_scope: Option<ExecutionIdempotencyScopeKind>,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) expected_output_forms: &'a RedirectOutputSlotForms,
    pub(super) output: RedirectOutput,
}

fn build_settled_output(
    output: RedirectOutput,
    expected_forms: &RedirectOutputSlotForms,
) -> Result<RedirectSettledOutput, RedirectDeclarationError> {
    let view = output.verify_receipt(expected_forms)?;
    let snap_view = view.backup_snapshot;
    let binding_parts =
        binding_parts_from_form_and_root(snap_view.form.scoped_binding, snap_view.directory_root)?;
    let baseline_parts = match (
        snap_view.prior_baseline_state,
        snap_view.prior_config_root,
        snap_view.preserved_passthrough_count,
    ) {
        (RedirectBackupBaselineState::PriorAbsent, _, _) => {
            ValidatedRedirectBaselineParts::PriorAbsent
        }
        (
            RedirectBackupBaselineState::PriorPresent,
            Some(prior_root),
            Some(preserved_passthrough_count),
        ) => ValidatedRedirectBaselineParts::PriorPresent {
            prior_root,
            preserved_passthrough_count,
        },
        (RedirectBackupBaselineState::PriorPresent, None, _)
        | (RedirectBackupBaselineState::PriorPresent, Some(_), None) => {
            return Err(RedirectDeclarationError::BackupSnapshotFormMismatch {
                expected_form: snap_view.form,
                actual_form: output.backup_snapshot.form(),
            });
        }
    };
    Ok(RedirectSettledOutput::from_validated_output(
        ValidatedRedirectSettledOutputParams {
            output,
            principal_view: snap_view.authorizing_principal,
            binding_parts,
            baseline_parts,
            applied_config_root: snap_view.applied_config_root,
        },
    ))
}

/// Persists a validated [`RedirectOutput`] to `idempotency-store-port` under `fencing_token`.
pub(super) async fn store_settle_output(
    adapter: &NpmRedirectAdapter,
    args: SettleOutputArgs<'_>,
) -> InternalInvokeReturn {
    let settled_output = match build_settled_output(args.output, args.expected_output_forms) {
        Ok(s) => s,
        Err(decl_err) => {
            return Err(Box::new(
                NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                    operation: args.operation,
                    scope: Some(args.scope),
                    execution_scope: args.execution_scope,
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    detail: NpmRedirectLocalDetail::RedirectDeclaration(decl_err),
                })
                .into_redirect_error(),
            ));
        }
    };
    let stage_key = args.idempotency_key.into_stage_idempotency_key();
    let outcome_record =
        match settled_output.to_outcome_record(RedirectSettledOutcomeRecordParams {
            namespace: adapter.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: args.input_fingerprint,
            deduplication_identity: args.deduplication_identity,
            fencing_token: args.fencing_token,
            settled_at_unix_millis: args.settled_at_unix_millis,
        }) {
            Ok(rec) => rec,
            Err(_) => {
                return Err(Box::new(
                    NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                        operation: args.operation,
                        scope: Some(args.scope),
                        execution_scope: args.execution_scope,
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                            operation: args.operation,
                        },
                    })
                    .into_redirect_error(),
                ));
            }
        };
    let outcome_record_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let store_res = call_idempotency_store(
        &adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: adapter.store_member,
            plan_params: adapter.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: args.settled_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_record_form.clone(),
                observed_fact_kind: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: outcome_record_form,
                    observed_fact_kind: None,
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: args.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await;

    match store_res {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(_)) => Ok(settled_output.into_output()),
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(Box::new(
            NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                operation: args.operation,
                scope: Some(args.scope),
                execution_scope: args.execution_scope,
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                    operation: args.operation,
                },
            })
            .into_redirect_error(),
        )),
        Err(store_err) => Err(Box::new(map_store_error_to_redirect_error(
            store_err,
            args.operation,
            args.scope,
            args.execution_scope,
        ))),
    }
}

/// Settles a data-only `CounterpartyStateOccupied` observation to `idempotency-store-port` when fenced drift occurs post-custody.
pub(super) async fn store_settle_observed_drift(
    adapter: &NpmRedirectAdapter,
    idempotency_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    deduplication_identity: Option<ServiceDeduplicationIdentity>,
    observed_at_unix_millis: u64,
) -> Option<ObservedServiceSettlement> {
    let Ok(observation) =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis,
            observed_fact_bytes: Vec::new(),
        })
    else {
        return None;
    };
    let Ok(envelope) =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token,
            settled_at_unix_millis: observed_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(observation.clone()),
        })
    else {
        return None;
    };
    let stage_key = idempotency_key.into_stage_idempotency_key();
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
        },
    );
    let Ok(outcome_record) =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity,
            envelope,
            output_slot_declarations: Vec::new(),
        })
    else {
        return None;
    };
    let res = call_idempotency_store(
        &adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: adapter.store_member,
            plan_params: adapter.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: observed_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_form.clone(),
                observed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form,
                    observed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await;
    if res.is_ok() { Some(observation) } else { None }
}
