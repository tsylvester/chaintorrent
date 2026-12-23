//! `RedbIdempotencyStoreAdapter` constructor, accessors, and `IIdempotencyStorePort::invoke` dispatch for [`super`].

use at_rest_cipher_port::declaration::{AtRestCipherIdentifier, AtRestCipherOperation};
use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};
use clock_port::declaration::ClockIdentifier;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockRefusalDetail,
};
use filesystem_port::port::{ScopedRelativePath, ScopedRelativePathParams};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyStoreIdentifier, IdempotencyStoreInputForm,
};
use idempotency_store_port::error::{
    IdempotencyStorePreCustodyDisposition, IdempotencyStoreStageOperationKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreInput,
    IdempotencyStorePayload, IdempotencyStorePortParams, IdempotencyStorePortReturn,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdReceiptParams};
use tracing::Instrument;

use crate::declaration::{
    RedbDeclarationError, RedbDeclarationScopeKind, RedbIdempotencyStoreDeclaration,
    VerifyRedbInnerDeclarationsParams,
};
use crate::error::{
    PreCustodyRedbErrorParams, RedbIdempotencyStoreError, RedbOperationErrorContext,
    RedbOperationErrorContextNewParams, RedbStageTargetContext, RedbStorageFailureKind,
    RedbTypedFailureCause, RedbTypedOperationContext,
};

use super::inner_ports::{
    emit_outcome_event, inner_call_key, lift_pre_custody_cause, pre_custody_receipt_err,
    sample_monotonic_clock, sample_wall_clock,
};
use super::intake::{
    accept_intake_forms, extract_payload_run_key, extract_unconsumed_single_use_slots,
};
use super::intake_validate::validate_envelope_and_receipts;
use super::interface::{
    REDB_ADAPTER_INVOKE_SPAN_NAME, REDB_STORE_DIRECTORY_SEGMENT, REDB_STORE_FILE_SUFFIX,
    RedbIdempotencyStoreAdapter, RedbIdempotencyStoreAdapterConstructorParams,
    RedbIdempotencyStoreAdapterReturn, StoreCoordinator,
};
use super::invoke_claim::handle_claim_single_use_outputs;
use super::invoke_maintenance::{handle_list_lapsed_records, handle_purge_expired_records};
use super::invoke_resume::{handle_renew_stage_lease, handle_resume_stage_by_key};
use super::invoke_saga::handle_checkpoint_saga_run;
use super::invoke_settle::handle_settle_stage_outcome;
use super::invoke_stage::{OpRunContext, handle_acquire_stage_lease};

fn constructor_context(namespace: Option<IdempotencyNamespace>) -> RedbOperationErrorContext {
    let target = match namespace {
        Some(ns) => RedbStageTargetContext::NamespaceOnly { namespace: ns },
        None => RedbStageTargetContext::Unscoped,
    };
    RedbOperationErrorContext::new(RedbOperationErrorContextNewParams {
        target: RedbTypedOperationContext::StageScope {
            operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
            target,
        },
    })
}

fn boxed_try_new_err(
    disposition: IdempotencyStorePreCustodyDisposition,
    namespace: Option<IdempotencyNamespace>,
    cause: RedbTypedFailureCause,
) -> Box<RedbIdempotencyStoreError> {
    Box::new(RedbIdempotencyStoreError::from_pre_custody(
        PreCustodyRedbErrorParams {
            disposition,
            operation_context: constructor_context(namespace),
            cause,
            unconsumed_single_use_slots: Vec::new(),
        },
    ))
}

impl RedbIdempotencyStoreAdapter {
    /// Validates holder-scoped declaration, holder principal receipt, inner collaborator wiring, and inner declarations, constructing an unloaded [`RedbIdempotencyStoreAdapter`] with zero host I/O.
    pub fn try_new(
        params: RedbIdempotencyStoreAdapterConstructorParams,
    ) -> RedbIdempotencyStoreAdapterReturn {
        let holder_plan = match (
            params.declaration.scope_kind(),
            params.declaration.holder_plan_params(),
        ) {
            (RedbDeclarationScopeKind::HolderScoped, Some(plan)) => plan.clone(),
            (
                RedbDeclarationScopeKind::StaticFullCapability
                | RedbDeclarationScopeKind::HolderScoped,
                _,
            ) => {
                return Err(boxed_try_new_err(
                    IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    None,
                    RedbTypedFailureCause::Declaration(Box::new(
                        RedbDeclarationError::ScopePlanParamsMismatch {
                            scope_kind: RedbDeclarationScopeKind::StaticFullCapability,
                        },
                    )),
                ));
            }
        };
        let namespace = holder_plan.namespace().clone();
        if params
            .holder_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.holder_principal.form_descriptor(),
            })
            .is_err()
        {
            return Err(boxed_try_new_err(
                IdempotencyStorePreCustodyDisposition::ValueRefusal,
                Some(namespace),
                RedbTypedFailureCause::Storage {
                    failure_kind: RedbStorageFailureKind::CustodyInvariant,
                    use_context_table: false,
                },
            ));
        }

        let Some(clock_member) = params.clock_deps.members.get(&ClockIdentifier::OsClock) else {
            let clock_err = ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                    identifier: ClockIdentifier::OsClock,
                }),
            });
            return Err(boxed_try_new_err(
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                Some(namespace),
                RedbTypedFailureCause::Clock(Box::new(clock_err)),
            ));
        };
        if !params
            .at_rest_cipher_deps
            .members
            .contains_key(&AtRestCipherIdentifier::Aes256Gcm)
        {
            let cipher_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation: AtRestCipherOperation::Seal,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::PreEffectFailure,
                    detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
                        identifier: AtRestCipherIdentifier::Aes256Gcm,
                    },
                    recoverable_input: None,
                },
            });
            return Err(boxed_try_new_err(
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                Some(namespace),
                RedbTypedFailureCause::AtRestCipher(Box::new(cipher_err)),
            ));
        }

        if let Err(decl_err) = params
            .declaration
            .inner_selections()
            .verify_inner_declarations(VerifyRedbInnerDeclarationsParams {
                clock: &clock_member.declaration,
                filesystem: &params.filesystem_declaration,
                at_rest_cipher: &params.at_rest_cipher_declaration,
            })
        {
            return Err(boxed_try_new_err(
                IdempotencyStorePreCustodyDisposition::ValueRefusal,
                Some(namespace),
                RedbTypedFailureCause::Declaration(Box::new(decl_err)),
            ));
        }

        let stores_dir_relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams {
            raw_relative_path: REDB_STORE_DIRECTORY_SEGMENT.to_owned(),
        })
        .map_err(|_| {
            boxed_try_new_err(
                IdempotencyStorePreCustodyDisposition::ValueRefusal,
                Some(namespace.clone()),
                RedbTypedFailureCause::Storage {
                    failure_kind: RedbStorageFailureKind::CustodyInvariant,
                    use_context_table: false,
                },
            )
        })?;
        let store_file_relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams {
            raw_relative_path: format!(
                "{REDB_STORE_DIRECTORY_SEGMENT}/{}{REDB_STORE_FILE_SUFFIX}",
                namespace.as_str()
            ),
        })
        .map_err(|_| {
            boxed_try_new_err(
                IdempotencyStorePreCustodyDisposition::ValueRefusal,
                Some(namespace.clone()),
                RedbTypedFailureCause::Storage {
                    failure_kind: RedbStorageFailureKind::CustodyInvariant,
                    use_context_table: false,
                },
            )
        })?;

        Ok(Self {
            declaration: params.declaration,
            holder_namespace: namespace,
            holder_principal: params.holder_principal,
            stores_dir_relative_path,
            store_file_relative_path,
            clock_deps: params.clock_deps,
            filesystem_declaration: params.filesystem_declaration,
            filesystem_port: params.filesystem_port,
            at_rest_cipher_deps: params.at_rest_cipher_deps,
            coordinator: StoreCoordinator::new(),
        })
    }

    /// Borrows the validated holder-scoped [`RedbIdempotencyStoreDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &RedbIdempotencyStoreDeclaration {
        &self.declaration
    }

    /// Borrows the validated holder [`PrincipalId`] binding at-rest cipher associated-data contexts.
    #[must_use]
    pub const fn holder_principal(&self) -> &PrincipalId {
        &self.holder_principal
    }

    pub(super) const fn holder_namespace(&self) -> &IdempotencyNamespace {
        &self.holder_namespace
    }

    async fn invoke_inner(
        &self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStorePortReturn {
        let operation_kind = payload.input_form.operation_kind();
        let table_kind = payload.input_form.target_table_kind();
        let outer_key = extract_payload_run_key(&payload.input);

        if params.plan_params.namespace() != self.holder_namespace() {
            let res = Err(pre_custody_receipt_err(
                OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
                },
                None,
                extract_unconsumed_single_use_slots(payload.input),
            ));
            emit_outcome_event(operation_kind, table_kind, 0_u64, &res);
            return res;
        }

        let output_form = match accept_intake_forms(
            &self.declaration,
            &params.plan_params,
            &payload.input_form,
        ) {
            Ok(form) => form,
            Err(target) => {
                let res = Err(pre_custody_receipt_err(
                    target,
                    None,
                    extract_unconsumed_single_use_slots(payload.input),
                ));
                emit_outcome_event(operation_kind, table_kind, 0_u64, &res);
                return res;
            }
        };

        if let Err(target) =
            validate_envelope_and_receipts(&self.declaration, &params.plan_params, &payload)
        {
            let res = Err(pre_custody_receipt_err(
                target,
                None,
                extract_unconsumed_single_use_slots(payload.input),
            ));
            emit_outcome_event(operation_kind, table_kind, 0_u64, &res);
            return res;
        }

        let _turn = self.coordinator.acquire_turn().await;
        let call_key = match inner_call_key(self, outer_key, operation_kind) {
            Ok(k) => k,
            Err(cause) => {
                let res = Err(lift_pre_custody_cause(
                    self,
                    operation_kind,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    cause,
                    extract_unconsumed_single_use_slots(payload.input),
                ));
                emit_outcome_event(operation_kind, table_kind, 0_u64, &res);
                return res;
            }
        };

        let started_monotonic = match sample_monotonic_clock(self, call_key).await {
            Ok(m) => m,
            Err(cause) => {
                let res = Err(lift_pre_custody_cause(
                    self,
                    operation_kind,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    cause,
                    extract_unconsumed_single_use_slots(payload.input),
                ));
                emit_outcome_event(operation_kind, table_kind, 0_u64, &res);
                return res;
            }
        };
        let observed_wall_now = match sample_wall_clock(self, call_key).await {
            Ok(w) => w,
            Err(cause) => {
                let res = Err(lift_pre_custody_cause(
                    self,
                    operation_kind,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    cause,
                    extract_unconsumed_single_use_slots(payload.input),
                ));
                emit_outcome_event(operation_kind, table_kind, 0_u64, &res);
                return res;
            }
        };

        let ctx = OpRunContext {
            adapter: self,
            plan_params: &params.plan_params,
            output_form,
            call_key,
            started_monotonic,
            observed_wall_now,
        };

        let result = match (payload.input_form, payload.input) {
            (
                IdempotencyStoreInputForm::AcquireStageLease { .. },
                IdempotencyStoreInput::AcquireStageLease(req),
            ) => handle_acquire_stage_lease(ctx, *req).await,
            (
                IdempotencyStoreInputForm::ResumeStageByKey {
                    custodied_input_slots,
                    expected_outcome_form,
                    ..
                },
                IdempotencyStoreInput::ResumeStageByKey(req),
            ) => {
                handle_resume_stage_by_key(
                    ctx,
                    *req,
                    &custodied_input_slots,
                    &expected_outcome_form,
                )
                .await
            }
            (
                IdempotencyStoreInputForm::RenewStageLease { .. },
                IdempotencyStoreInput::RenewStageLease(req),
            ) => handle_renew_stage_lease(ctx, req).await,
            (
                IdempotencyStoreInputForm::SettleStageOutcome { .. },
                IdempotencyStoreInput::SettleStageOutcome(req),
            ) => handle_settle_stage_outcome(ctx, *req).await,
            (
                IdempotencyStoreInputForm::ClaimSingleUseOutputs { .. },
                IdempotencyStoreInput::ClaimSingleUseOutputs(req),
            ) => handle_claim_single_use_outputs(ctx, *req).await,
            (
                IdempotencyStoreInputForm::CheckpointSagaRun { .. },
                IdempotencyStoreInput::CheckpointSagaRun(req),
            ) => handle_checkpoint_saga_run(ctx, *req).await,
            (
                IdempotencyStoreInputForm::ListLapsedRecords { .. },
                IdempotencyStoreInput::ListLapsedRecords(req),
            ) => handle_list_lapsed_records(ctx, *req).await,
            (
                IdempotencyStoreInputForm::PurgeExpiredRecords { .. },
                IdempotencyStoreInput::PurgeExpiredRecords(req),
            ) => handle_purge_expired_records(ctx, req).await,
            (
                IdempotencyStoreInputForm::AcquireStageLease { .. }
                | IdempotencyStoreInputForm::ResumeStageByKey { .. }
                | IdempotencyStoreInputForm::RenewStageLease { .. }
                | IdempotencyStoreInputForm::SettleStageOutcome { .. }
                | IdempotencyStoreInputForm::ClaimSingleUseOutputs { .. }
                | IdempotencyStoreInputForm::CheckpointSagaRun { .. }
                | IdempotencyStoreInputForm::ListLapsedRecords { .. }
                | IdempotencyStoreInputForm::PurgeExpiredRecords { .. },
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_),
            ) => Err(pre_custody_receipt_err(
                OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                },
                None,
                Vec::new(),
            )),
        };

        let end_monotonic = sample_monotonic_clock(self, call_key)
            .await
            .unwrap_or(started_monotonic);
        let duration_millis = end_monotonic.saturating_sub(started_monotonic);
        emit_outcome_event(operation_kind, table_kind, duration_millis, &result);
        result
    }
}

impl IIdempotencyStorePort for RedbIdempotencyStoreAdapter {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let operation_kind = payload.input_form.operation_kind();
        let table_kind = payload.input_form.target_table_kind();
        let run_key = extract_payload_run_key(&payload.input);
        let span = tracing::info_span!(
            REDB_ADAPTER_INVOKE_SPAN_NAME,
            run_key_scope = run_key.map_or("table_scan", |k| k.scope_kind().name()),
            run_key_issued_at_unix_millis = run_key.map_or(0_u64, |k| k.issued_at_unix_millis()),
            table_kind = table_kind.name(),
            holder_namespace = self.holder_namespace().as_str(),
            operation_kind = operation_kind.name(),
            member_identifier = IdempotencyStoreIdentifier::Redb.name(),
        );
        Box::pin(self.invoke_inner(params, payload).instrument(span))
    }
}
