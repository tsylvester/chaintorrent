//! `IRedirectPort::invoke` `Fresh` pre-custody validation and `AcquireStageLease` intake for [`super`].

use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, InputFingerprintRecord,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    SingleSlotInputFingerprintParams, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, StageLeaseAcquisitionDecision,
};

use crate::acceptance::{RedirectAcceptanceDeps, RedirectAcceptanceParams, accept_redirect};
use crate::declaration::{
    RedirectConsentInput, RedirectExecutionPayload, RedirectInput, RedirectInputFingerprintParams,
    RedirectInputReceiptParams, RedirectInvocationEnvelope,
};
use crate::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
    RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams, RedirectReceiptSlot,
};
use crate::port::{RedirectPortParams, RedirectPortPreEffectErrorParams};
use crate::reconcile::{
    RedirectOutcomeSlotVersion, RedirectSettledOutput, RedirectSettledOutputCandidate,
    RedirectSettledOutputConstructorParams,
};

use super::host_transitions::{binding_parts_from_form_and_root, is_pre_mutation_drift};
use super::identifiers_and_errors::lock_state;
use super::interface::{
    RedirectPortSubstitute, RedirectSubstituteMemberError, RedirectSubstituteState,
};
use super::interface_substitute::{InternalInvokeReturn, RecordedExecutionInputs};
use super::invoke_post_custody::{PostCustodyFreshArgs, execute_post_custody_fresh};
use super::invoke_store_helpers::{
    map_store_error_to_redirect_error, pre_effect_receipt_refusal,
    receipt_slot_for_acceptance_refusal, receipt_slot_for_declaration_error,
};
use super::telemetry::store_output_operation_kind;

const SUBSTITUTE_INPUT_FINGERPRINT_CONTEXT: &[u8] =
    b"chaintorrent.redirect-substitute.input-fingerprint.v1";

pub(super) async fn execute_fresh_invoke(
    sub: &RedirectPortSubstitute,
    params: RedirectPortParams,
    payload: RedirectExecutionPayload,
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
            declaration: &sub.declaration,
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
        digest_key: sub.digest_key.expose_secret_bytes(),
        context: SUBSTITUTE_INPUT_FINGERPRINT_CONTEXT,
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

    // Synchronous single-mutex pre-custody fault and drift inspection (guard dropped before .await).
    let current_unix_millis = {
        let guard = lock_state(&sub.shared_state);
        match guard.active_state {
            RedirectSubstituteState::PreCustodyHostUnavailable => {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::HostConfigUnavailable {
                                operation: params.plan_params.operation,
                                scope: params.plan_params.scope,
                            },
                        ),
                        unconsumed_single_use: input.into_unconsumed_single_use(),
                    },
                )));
            }
            RedirectSubstituteState::PreCustodyPermissionDenied => {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::ValueRefusal,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::ConfigPermissionDenied {
                                operation: params.plan_params.operation,
                                scope: params.plan_params.scope,
                            },
                        ),
                        unconsumed_single_use: input.into_unconsumed_single_use(),
                    },
                )));
            }
            RedirectSubstituteState::Healthy
            | RedirectSubstituteState::ConfigDriftDetected
            | RedirectSubstituteState::CrashBeforeHostMutation
            | RedirectSubstituteState::CrashAfterHostMutation
            | RedirectSubstituteState::ExternalDriftDuringInFlight
            | RedirectSubstituteState::PostSettlementNotificationLost => {}
        }
        if is_pre_mutation_drift(
            &guard,
            params.plan_params.operation,
            params.plan_params.backup_policy,
            target_binding,
            prior_applied_root,
        ) {
            return Err(Box::new(RedirectError::from_pre_effect_member(
                RedirectPreEffectMemberErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::ExternalConfigDriftDetected {
                            operation: params.plan_params.operation,
                            scope: params.plan_params.scope,
                            backup_policy: params.plan_params.backup_policy,
                        },
                    ),
                    unconsumed_single_use: input.into_unconsumed_single_use(),
                },
            )));
        }
        guard.current_unix_millis
    };

    // Destructure input to move any SingleUseWrapper into durable store custody.
    let RedirectInput {
        authorizing_principal,
        scoped_binding,
        loopback_port,
        consent,
        prior_snapshot,
        ..
    } = *input;

    let (custody_slot_forms, custody_slots) = match consent {
        RedirectConsentInput::SagaGoverned => (Vec::new(), Vec::new()),
        RedirectConsentInput::PresenceConfirmed { presence_nonce } => {
            let slot_form = SingleUseCustodySlotForm::RawWrapper(presence_nonce.form_descriptor());
            match SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                slot_index: 0_u16,
                slot_form,
                value: SingleUseCustodyValue::RawWrapper(presence_nonce),
            }) {
                Ok(slot) => (vec![slot_form], vec![slot]),
                Err(rejected) => {
                    let recovered = match rejected.into_unconsumed() {
                        SingleUseCustodyValue::RawWrapper(wrapper) => Some(wrapper),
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
        Err(decl_err) => {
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
            return Err(Box::new(RedirectError::from_pre_effect_member(
                RedirectPreEffectMemberErrorParams {
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::OutcomeRecordAssemblyFailed(Box::new(
                            decl_err,
                        )),
                    ),
                    unconsumed_single_use: recovered,
                },
            )));
        }
    };
    let input_fingerprint_record =
        InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint: fingerprint,
            slot: fp_slot,
        });
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let stage_key = idempotency_key.into_stage_idempotency_key();

    let acquire_res = call_idempotency_store(
        &sub.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: sub.store_member,
            plan_params: sub.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: current_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: stage_key.scope_kind(),
                fingerprint_slots: vec![fp_slot.slot_form()],
                custody_slots: custody_slot_forms.clone(),
                deduplication_form: None,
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
                    deduplication_form: None,
                    expected_outcome_form: expected_outcome_form.clone(),
                },
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: input_fingerprint_record,
                        single_use_custody_inputs: custody_slots,
                        deduplication_identity: None,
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
                .map_err(|decode_err| {
                    Box::new(RedirectError::from_post_custody_member(
                        RedirectPostCustodyMemberErrorParams {
                            disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                            member_source: Box::new(
                                RedirectSubstituteMemberError::SettledRecordDecodeFailed(Box::new(
                                    decode_err,
                                )),
                            ),
                        },
                    ))
                });
            }
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant,
        },
        Ok(
            other @ (IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_)),
        ) => {
            return Err(Box::new(RedirectError::from_post_custody_member(
                RedirectPostCustodyMemberErrorParams {
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::UnexpectedStoreResponseArm {
                            expected_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                            actual_operation: store_output_operation_kind(&other),
                        },
                    ),
                },
            )));
        }
        Err(store_error) => {
            return Err(Box::new(map_store_error_to_redirect_error(
                store_error,
                params.plan_params.operation,
                false,
            )));
        }
    };

    execute_post_custody_fresh(
        sub,
        PostCustodyFreshArgs {
            params,
            idempotency_key,
            fencing_token: lease_grant.active_fencing_token,
            granted_at_unix_millis: lease_grant.granted_at_unix_millis,
            fingerprint,
            recorded_inputs: RecordedExecutionInputs {
                expected_output_forms,
                custodied_input_slots: custody_slot_forms,
                authorizing_principal,
                scoped_binding,
                target_binding,
                loopback_port,
                prior_snapshot,
            },
        },
    )
    .await
}
