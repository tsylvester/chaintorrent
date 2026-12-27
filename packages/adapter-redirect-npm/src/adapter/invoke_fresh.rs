//! `IRedirectPort::invoke` `Fresh` pre-custody validation, `AcquireStageLease`, and settlement orchestration for [`super`].

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreInputForm, InputFingerprintRecord, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    SingleSlotInputFingerprintParams, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, StageLeaseAcquisitionDecision,
};
use redirect_port::acceptance::{
    RedirectAcceptanceDeps, RedirectAcceptanceParams, accept_redirect,
};
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayload, RedirectInput,
    RedirectInputFingerprintParams, RedirectInputReceiptParams, RedirectInvocationEnvelope,
    RedirectOperationKind,
};
use redirect_port::error::{
    RedirectPostCustodyDisposition, RedirectPreEffectDisposition, RedirectReceiptSlot,
};
use redirect_port::port::{RedirectPortParams, RedirectPortPreEffectErrorParams};
use redirect_port::reconcile::{
    RedirectOutcomeSlotVersion, RedirectSettledOutput, RedirectSettledOutputCandidate,
    RedirectSettledOutputConstructorParams,
};

use crate::error::{
    NpmRedirectError, NpmRedirectErrorDetail, NpmRedirectLocalDetail,
    NpmRedirectLocalPostCustodyParams, NpmRedirectLocalPreEffectParams,
};

use super::fs_ops::{FsCallContext, fs_read_npmrc, target_binding_kind_for_parts};
use super::host_ops::{HostTransitionArgs, execute_host_operation, is_live_npmrc_drifted};
use super::interface::{
    InternalInvokeReturn, NpmRedirectAdapter, RecordedExecutionEntry, RecordedExecutionInputs,
    RecordedExecutionOutcome, lock_journal,
};
use super::setup::{attach_recovered_if_pre_effect, stash_nonce, take_stashed_nonce};
use super::store_ops::{
    SettleOutputArgs, binding_parts_from_form_and_root, build_host_resource_dedup,
    map_store_error_to_redirect_error, pre_effect_receipt_refusal,
    receipt_slot_for_acceptance_refusal, receipt_slot_for_declaration_error,
    store_settle_observed_drift, store_settle_output,
};

const ADAPTER_INPUT_FINGERPRINT_CONTEXT: &[u8] =
    b"chaintorrent.adapter-redirect-npm.input-fingerprint.v1";

pub(super) async fn execute_fresh_invoke(
    adapter: &NpmRedirectAdapter,
    params: RedirectPortParams,
    payload: RedirectExecutionPayload,
    deadline_millis: u64,
    custody_acquired: &AtomicBool,
    recoverable_nonce: &Mutex<Option<SingleUseWrapper>>,
) -> InternalInvokeReturn {
    let execution_scope = match params.validate_payload(&payload) {
        Ok(scope) => scope,
        Err(val_err) => {
            return Err(Box::new(val_err.into_redirect_error(
                RedirectPortPreEffectErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use: payload.into_unconsumed_single_use(),
                },
            )));
        }
    };

    let idempotency_key = payload.idempotency_key;
    let input: Box<RedirectInput> = match payload.envelope {
        RedirectInvocationEnvelope::Fresh(boxed) => boxed,
        RedirectInvocationEnvelope::ResumeByKey => {
            return Err(Box::new(pre_effect_receipt_refusal(
                RedirectReceiptSlot::ExecutionIdempotencyScope,
                None,
                None,
            )));
        }
    };

    let input_slot_forms = match input.input_slot_forms() {
        Ok(forms) => forms,
        Err(decl_err) => {
            let slot = receipt_slot_for_declaration_error(&decl_err);
            return Err(Box::new(pre_effect_receipt_refusal(
                slot,
                Some(decl_err),
                input.into_unconsumed_single_use(),
            )));
        }
    };

    let expected_output_forms = match accept_redirect(
        &RedirectAcceptanceDeps,
        RedirectAcceptanceParams {
            declaration: &adapter.declaration,
            plan_params: params.plan_params,
            execution_scope: Some(execution_scope),
        },
        input_slot_forms,
    ) {
        Ok(forms) => forms,
        Err(refusal) => {
            let slot = receipt_slot_for_acceptance_refusal(&refusal);
            return Err(Box::new(pre_effect_receipt_refusal(
                slot,
                None,
                input.into_unconsumed_single_use(),
            )));
        }
    };

    let (target_binding, prior_applied_root) = {
        let validated_view = match input.decode_receipt(RedirectInputReceiptParams {
            operation: params.plan_params.operation,
            expected_slot_forms: input_slot_forms,
            expected_loopback_port: params.plan_params.loopback_port,
        }) {
            Ok(view) => view,
            Err(decl_err) => {
                let slot = receipt_slot_for_declaration_error(&decl_err);
                return Err(Box::new(pre_effect_receipt_refusal(
                    slot,
                    Some(decl_err),
                    input.into_unconsumed_single_use(),
                )));
            }
        };
        let target = match binding_parts_from_form_and_root(
            input.scope_form.scoped_binding,
            validated_view.directory_root,
        ) {
            Ok(parts) => parts,
            Err(decl_err) => {
                return Err(Box::new(pre_effect_receipt_refusal(
                    RedirectReceiptSlot::InputScopeTarget,
                    Some(decl_err),
                    input.into_unconsumed_single_use(),
                )));
            }
        };
        (
            target,
            validated_view.prior_snapshot.map(|v| v.applied_config_root),
        )
    };

    let fingerprint = match input.compute_input_fingerprint(RedirectInputFingerprintParams {
        digest_key: adapter.digest_key.expose_secret_bytes(),
        context: ADAPTER_INPUT_FINGERPRINT_CONTEXT,
    }) {
        Ok(fp) => fp,
        Err(decl_err) => {
            let slot = receipt_slot_for_declaration_error(&decl_err);
            return Err(Box::new(pre_effect_receipt_refusal(
                slot,
                Some(decl_err),
                input.into_unconsumed_single_use(),
            )));
        }
    };

    let binding_kind = target_binding_kind_for_parts(target_binding);
    let settings = &adapter.settings;
    let scope = params.plan_params.scope;
    let backup_policy = params.plan_params.backup_policy;
    if !settings
        .target_bounds()
        .admits_scope_and_binding(scope, binding_kind)
        || !settings
            .loopback_port_bounds()
            .contains(params.plan_params.loopback_port)
        || !settings
            .backup_and_passthrough()
            .admits_backup_policy(backup_policy)
    {
        return Err(Box::new(
            NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                operation: params.plan_params.operation,
                scope: Some(scope),
                execution_scope: Some(execution_scope),
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                detail: NpmRedirectLocalDetail::SettingsBoundRefused {
                    scope,
                    target_binding: binding_kind,
                    backup_policy,
                },
                unconsumed_presence_nonce: input.into_unconsumed_single_use(),
            })
            .into_redirect_error(),
        ));
    }

    let RedirectInput {
        scope_form,
        authorizing_principal,
        scoped_binding,
        loopback_port,
        consent,
        prior_snapshot,
    } = *input;

    let presence_nonce = match consent {
        RedirectConsentInput::SagaGoverned => None,
        RedirectConsentInput::PresenceConfirmed { presence_nonce } => Some(presence_nonce),
    };
    stash_nonce(recoverable_nonce, presence_nonce);

    let should_pre_check_drift = match params.plan_params.operation {
        RedirectOperationKind::BackupAndApply => false,
        RedirectOperationKind::CompensateRestore => {
            backup_policy == RedirectBackupPolicy::FailClosedOnConfigDrift
        }
        RedirectOperationKind::FinalizeRedirect => true,
    };
    if should_pre_check_drift && let Some(expected_root) = prior_applied_root {
        let fs_ctx = FsCallContext {
            operation: params.plan_params.operation,
            scope,
            execution_scope: Some(execution_scope),
            binding: target_binding,
            idempotency_key,
            deadline_millis,
        };
        let live_bytes = match fs_read_npmrc(adapter, fs_ctx, false).await {
            Ok(opt) => opt,
            Err(fs_err) => {
                let recovered = take_stashed_nonce(recoverable_nonce);
                return Err(attach_recovered_if_pre_effect(fs_err, recovered));
            }
        };
        if is_live_npmrc_drifted(
            live_bytes.as_ref(),
            expected_root,
            &adapter.digest_key,
            scope_form.applied_config_root_form,
        ) {
            let recovered = take_stashed_nonce(recoverable_nonce);
            return Err(Box::new(
                NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                    operation: params.plan_params.operation,
                    scope: Some(scope),
                    execution_scope: Some(execution_scope),
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    detail: NpmRedirectLocalDetail::ConfigDriftDetected {
                        backup_policy,
                        operation: params.plan_params.operation,
                    },
                    unconsumed_presence_nonce: recovered,
                })
                .into_redirect_error(),
            ));
        }
    }

    let presence_nonce = take_stashed_nonce(recoverable_nonce);
    let (custody_slot_forms, custody_slots) = match presence_nonce {
        None => (Vec::new(), Vec::new()),
        Some(nonce) => {
            let slot_form = SingleUseCustodySlotForm::RawWrapper(nonce.form_descriptor());
            match SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                slot_index: 0_u16,
                slot_form,
                value: SingleUseCustodyValue::RawWrapper(nonce),
            }) {
                Ok(slot) => (vec![slot_form], vec![slot]),
                Err(rejected) => {
                    let recovered = match rejected.into_unconsumed() {
                        SingleUseCustodyValue::RawWrapper(w) => Some(w),
                        SingleUseCustodyValue::DeploymentAllocation(_)
                        | SingleUseCustodyValue::IssuanceSecret(_)
                        | SingleUseCustodyValue::SignedIntent(_)
                        | SingleUseCustodyValue::ClaimVoucher(_) => None,
                    };
                    return Err(Box::new(pre_effect_receipt_refusal(
                        RedirectReceiptSlot::InputConsentNonce,
                        None,
                        recovered,
                    )));
                }
            }
        }
    };

    let fp_slot = match InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 512_usize,
        },
        slot_digest: fingerprint.keyed_digest(),
    }) {
        Ok(slot) => slot,
        Err(_) => {
            let recovered = custody_slots
                .into_iter()
                .next()
                .and_then(|s| match s.into_value() {
                    SingleUseCustodyValue::RawWrapper(w) => Some(w),
                    SingleUseCustodyValue::DeploymentAllocation(_)
                    | SingleUseCustodyValue::IssuanceSecret(_)
                    | SingleUseCustodyValue::SignedIntent(_)
                    | SingleUseCustodyValue::ClaimVoucher(_) => None,
                });
            return Err(Box::new(pre_effect_receipt_refusal(
                RedirectReceiptSlot::InputScopeTarget,
                None,
                recovered,
            )));
        }
    };
    let input_fingerprint_record =
        InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint: fingerprint,
            slot: fp_slot,
        });
    let dedup_identity =
        build_host_resource_dedup(params.plan_params.operation, scope, idempotency_key);
    let dedup_form = dedup_identity
        .as_ref()
        .map(idempotency_store_port::declaration::ServiceDeduplicationIdentity::form_descriptor);
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let stage_key = idempotency_key.into_stage_idempotency_key();
    let current_ts = adapter.current_observed_unix_millis();

    let acquire_res = call_idempotency_store(
        &adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: adapter.store_member,
            plan_params: adapter.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: current_ts,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: stage_key.scope_kind(),
                fingerprint_slots: vec![fp_slot.slot_form()],
                custody_slots: custody_slot_forms.clone(),
                deduplication_form: dedup_form,
                expected_outcome_form: expected_outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::AcquireStageLease {
                    scope_kind: stage_key.scope_kind(),
                    fingerprint_slots: vec![fp_slot.slot_form()],
                    custody_slots: custody_slot_forms.clone(),
                    deduplication_form: dedup_form,
                    expected_outcome_form: expected_outcome_form.clone(),
                },
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: input_fingerprint_record,
                        single_use_custody_inputs: custody_slots,
                        deduplication_identity: dedup_identity.clone(),
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await;

    let lease_grant = match acquire_res {
        Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
            StageLeaseAcquisitionDecision::SettledReplay(settled_replay) => {
                return RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
                    expected_forms: expected_output_forms,
                    candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(
                        settled_replay.outcome_record,
                    )),
                })
                .map(RedirectSettledOutput::into_output)
                .map_err(|_| {
                    Box::new(
                        NpmRedirectError::from_local_post_custody(
                            NpmRedirectLocalPostCustodyParams {
                                operation: params.plan_params.operation,
                                scope: Some(scope),
                                execution_scope: Some(execution_scope),
                                disposition:
                                    RedirectPostCustodyDisposition::SettledPostEffectFailure,
                                detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                                    operation: params.plan_params.operation,
                                },
                            },
                        )
                        .into_redirect_error(),
                    )
                });
            }
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant,
        },
        Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => {
            return Err(Box::new(
                NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                    operation: params.plan_params.operation,
                    scope: Some(scope),
                    execution_scope: Some(execution_scope),
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                        operation: params.plan_params.operation,
                    },
                })
                .into_redirect_error(),
            ));
        }
        Err(store_err) => {
            return Err(Box::new(map_store_error_to_redirect_error(
                store_err,
                params.plan_params.operation,
                scope,
                Some(execution_scope),
            )));
        }
    };

    custody_acquired.store(true, Ordering::Release);
    let fencing_token = lease_grant.active_fencing_token;
    let settled_at = adapter.advance_observed_unix_millis(lease_grant.granted_at_unix_millis);

    let recorded_inputs = RecordedExecutionInputs {
        expected_output_forms: expected_output_forms.clone(),
        custodied_input_slots: custody_slot_forms,
        authorizing_principal: authorizing_principal.clone(),
        scoped_binding: scoped_binding.clone(),
        target_binding,
        loopback_port,
        prior_snapshot: prior_snapshot.clone(),
    };
    {
        let mut guard = lock_journal(&adapter.journal);
        let _ = guard.executions.insert(
            idempotency_key,
            RecordedExecutionEntry {
                highest_fencing_token: fencing_token,
                inputs: recorded_inputs.clone(),
                outcome: RecordedExecutionOutcome::InFlightUnapplied,
            },
        );
    }

    let host_result = execute_host_operation(
        adapter,
        HostTransitionArgs {
            operation: params.plan_params.operation,
            execution_scope,
            idempotency_key,
            fencing_token,
            expected_output_forms: expected_output_forms.clone(),
            authorizing_principal,
            scoped_binding,
            target_binding,
            loopback_port,
            prior_snapshot,
            deadline_millis,
            drift_as_value_refusal: false,
        },
    )
    .await;

    let output = match host_result {
        Ok(out) => out,
        Err(err) => {
            if let Some(npm_err) = err.downcast_member_source::<NpmRedirectError>()
                && matches!(
                    npm_err.detail(),
                    NpmRedirectErrorDetail::ConfigDriftDetected { .. }
                )
                && let Some(obs) = store_settle_observed_drift(
                    adapter,
                    idempotency_key,
                    fencing_token,
                    fingerprint,
                    dedup_identity,
                    settled_at,
                )
                .await
            {
                let mut guard = lock_journal(&adapter.journal);
                let _ = guard.executions.insert(
                    idempotency_key,
                    RecordedExecutionEntry {
                        highest_fencing_token: fencing_token,
                        inputs: recorded_inputs,
                        outcome: RecordedExecutionOutcome::ObservedServiceState(Box::new(obs)),
                    },
                );
            }
            return Err(err);
        }
    };

    let settled = store_settle_output(
        adapter,
        SettleOutputArgs {
            operation: params.plan_params.operation,
            scope,
            execution_scope: Some(execution_scope),
            idempotency_key,
            fencing_token,
            input_fingerprint: fingerprint,
            deduplication_identity: dedup_identity,
            settled_at_unix_millis: settled_at,
            expected_output_forms: &expected_output_forms,
            output,
        },
    )
    .await?;

    {
        let mut guard = lock_journal(&adapter.journal);
        let _ = guard.executions.insert(
            idempotency_key,
            RecordedExecutionEntry {
                highest_fencing_token: fencing_token,
                inputs: recorded_inputs,
                outcome: RecordedExecutionOutcome::Committed(Box::new(settled.clone())),
            },
        );
    }
    Ok(settled)
}
