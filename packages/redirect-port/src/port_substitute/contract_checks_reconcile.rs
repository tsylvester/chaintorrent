//! `KeyPayloadMismatch` recovery and lapsed-lease reconciliation checks for [`super::contract_runner`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    InputFingerprint, InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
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
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStorePayload,
};

use crate::call::{RedirectCallDeps, RedirectCallParams, call_redirect};
use crate::declaration::{
    RedirectConsentInput, RedirectConsentSlotForm, RedirectExecutionPayload, RedirectInput,
    RedirectInputSlotForms, RedirectInvocationEnvelope, RedirectOperationKind,
    RedirectPresenceNonceLength, RedirectPresenceNonceLengthParams, RedirectScopeForm,
};
use crate::error::{RedirectDisposition, RedirectRefusalKind};
use crate::reconcile::{
    RedirectOutcomeSlotVersion, RedirectReconcileDeps, RedirectReconcileMember,
    RedirectReconcileOutcome, RedirectReconcileParams, RedirectReconcilePayload,
    reconcile_redirect,
};

use super::contract_helpers::{
    PortContractSample, VerifiedCallArgs, invoke_verified_fresh, make_key, make_presence_wrapper,
    make_scoped_binding, make_stage_plan, prepare_subject,
};
use super::interface::{
    AdvanceRedirectContractClockParams, AdvanceRedirectContractClockPayload,
    RedirectPortContractCheck, RedirectPortContractRunnerDeps, RedirectPortContractRunnerParams,
    RedirectPortContractViolation,
};

pub(super) async fn check_key_payload_mismatch_and_recovery(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::KeyPayloadMismatchAndRecovery;
    let mut verified = 0_u32;
    for sample in samples {
        let subject = prepare_subject(deps, params.initial_unix_millis, Vec::new(), check)?;
        let binding = make_scoped_binding(
            scope_form.scoped_binding,
            sample.directory_root.as_ref(),
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::BackupAndApply,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let apply_key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let _first = invoke_verified_fresh(VerifiedCallArgs {
            subject: &subject,
            plan_params: apply_plan,
            scope_form,
            key: apply_key,
            principal: sample.principal.clone(),
            scoped_binding: binding.clone(),
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_wrapper(
                    &sample.nonce_bytes,
                    check,
                    RedirectOperationKind::BackupAndApply,
                )?,
            },
            prior_snapshot: None,
            check,
        })
        .await?;

        let mut distinct_nonce = sample.nonce_bytes.clone();
        if let Some(first_byte) = distinct_nonce.first_mut() {
            *first_byte ^= 0x55_u8;
        }
        let sent_wrapper = make_presence_wrapper(
            &distinct_nonce,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let expected_wrapper = make_presence_wrapper(
            &distinct_nonce,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;

        let call_deps = RedirectCallDeps {
            members: BTreeMap::from([(
                subject.declaration.identifier(),
                Arc::clone(&subject.port),
            )]),
        };
        let mismatch_res = call_redirect(
            &call_deps,
            RedirectCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: apply_plan,
            },
            RedirectExecutionPayload {
                idempotency_key: apply_key,
                envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                    scope_form,
                    authorizing_principal: sample.principal.clone(),
                    scoped_binding: binding,
                    loopback_port: apply_plan.loopback_port,
                    consent: RedirectConsentInput::PresenceConfirmed {
                        presence_nonce: sent_wrapper,
                    },
                    prior_snapshot: None,
                })),
            },
        )
        .await;
        match mismatch_res {
            Ok(_) => {
                return Err(RedirectPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation: RedirectOperationKind::BackupAndApply,
                    expected_disposition: RedirectDisposition::ValueRefusal,
                });
            }
            Err(err) => {
                let actual_refusal = err.refusal_detail().map(|d| d.kind());
                if err.disposition() != RedirectDisposition::ValueRefusal
                    || actual_refusal != Some(RedirectRefusalKind::KeyPayloadMismatch)
                {
                    return Err(RedirectPortContractViolation::RefusalDispositionMismatch {
                        check,
                        operation: RedirectOperationKind::BackupAndApply,
                        expected_disposition: RedirectDisposition::ValueRefusal,
                        actual_disposition: err.disposition(),
                        actual_refusal,
                    });
                }
                let recovered = err.into_unconsumed_single_use();
                if recovered.as_ref() != Some(&expected_wrapper) {
                    return Err(RedirectPortContractViolation::SingleUseRecoveryMismatch {
                        check,
                        operation: RedirectOperationKind::BackupAndApply,
                        expected_recovered: true,
                        actual_recovered: recovered.is_some(),
                    });
                }
            }
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) async fn check_lapsed_lease_reconciliation(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    scope_form: RedirectScopeForm,
    samples: &[PortContractSample],
    key_counter: &mut u64,
) -> Result<u32, RedirectPortContractViolation> {
    let check = RedirectPortContractCheck::LapsedLeaseReconciliation;
    let mut verified = 0_u32;
    for sample in samples {
        let subject = prepare_subject(deps, params.initial_unix_millis, Vec::new(), check)?;
        let binding = make_scoped_binding(
            scope_form.scoped_binding,
            sample.directory_root.as_ref(),
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let apply_plan = make_stage_plan(
            &subject.declaration,
            RedirectOperationKind::BackupAndApply,
            scope_form,
            sample.loopback_port,
            check,
        )?;
        let key = make_key(
            params.seed,
            key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            subject.current_unix_millis,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let stage_key = key.into_stage_idempotency_key();
        let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::SagaRun,
            correlation_id: [0xA1_u8; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [0xB2_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: subject.current_unix_millis,
        })
        .map_err(
            |err| RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: format!("failed constructing run_key: {err}"),
            },
        )?;

        let presence_nonce = make_presence_wrapper(
            &sample.nonce_bytes,
            check,
            RedirectOperationKind::BackupAndApply,
        )?;
        let custody_form = SingleUseCustodySlotForm::RawWrapper(presence_nonce.form_descriptor());
        let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
            slot_index: 0_u16,
            slot_form: custody_form,
            value: SingleUseCustodyValue::RawWrapper(presence_nonce),
        })
        .map_err(
            |err| RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: format!("failed building SingleUseCustodySlot: {err}"),
            },
        )?;
        let digest = KeyedDigest {
            bytes: [0xC3_u8; KEYED_DIGEST_BYTE_LENGTH],
        };
        let fp = InputFingerprint::try_new(InputFingerprintConstructorParams { digest }).map_err(
            |err| RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: format!("failed building InputFingerprint: {err}"),
            },
        )?;
        let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
            slot_index: 0_u16,
            slot_form: InputFingerprintSlotForm::PublicProductEncoding {
                declared_max_encoded_bytes: 512,
            },
            slot_digest: digest,
        })
        .map_err(
            |err| RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: format!("failed building InputFingerprintSlot: {err}"),
            },
        )?;
        let fp_rec = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint: fp,
            slot: fp_slot,
        });
        let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();

        let _ = call_idempotency_store(
            &subject.idempotency_store,
            IdempotencyStoreCallParams {
                identifier: subject.store_member,
                plan_params: subject.store_plan_params.clone(),
            },
            IdempotencyStoreCallPayload {
                execution_context: IdempotencyCallExecutionContext {
                    run_key,
                    call_started_at_unix_millis: subject.current_unix_millis,
                },
                operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    scope_kind: stage_key.scope_kind(),
                    fingerprint_slots: vec![fp_slot.slot_form()],
                    custody_slots: vec![custody_form],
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
                        custody_slots: vec![custody_form],
                        deduplication_form: None,
                        expected_outcome_form: expected_outcome_form.clone(),
                    },
                    input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                        AcquireStageLeaseRequest {
                            stage_key,
                            input_fingerprint: fp_rec,
                            single_use_custody_inputs: vec![custody_slot],
                            deduplication_identity: None,
                            expected_outcome_form,
                        },
                    )),
                },
            },
        )
        .await
        .map_err(
            |err| RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: format!("pre-reconcile AcquireStageLease failed: {err}"),
            },
        )?;

        let lapse_delta = subject
            .store_plan_params
            .timing_policy()
            .lease_duration_millis()
            .saturating_add(1_000);
        let advanced_ts = subject
            .driver
            .advance_subject_clock(
                AdvanceRedirectContractClockParams {
                    delta_millis: lapse_delta,
                },
                AdvanceRedirectContractClockPayload,
            )
            .map_err(|source| RedirectPortContractViolation::DriverControl { check, source })?;

        let nonce_len = RedirectPresenceNonceLength::try_new(RedirectPresenceNonceLengthParams {
            declared_byte_length: sample.nonce_bytes.len(),
        })
        .map_err(|err| RedirectPortContractViolation::OutputReceiptFailure {
            check,
            operation: RedirectOperationKind::BackupAndApply,
            source: Box::new(err),
        })?;

        let recon_deps = RedirectReconcileDeps {
            redirect_members: BTreeMap::from([(
                subject.declaration.identifier(),
                RedirectReconcileMember {
                    declaration: subject.declaration.clone(),
                    port: Arc::clone(&subject.port),
                },
            )]),
            idempotency_store: subject.idempotency_store.clone(),
        };
        let recon_params = RedirectReconcileParams {
            redirect_member: subject.declaration.identifier(),
            redirect_plan_params: apply_plan,
            store_member: subject.store_member,
            store_plan_params: subject.store_plan_params.clone(),
        };
        let recon_payload = RedirectReconcilePayload {
            run_key,
            reconcile_started_at_unix_millis: advanced_ts,
            idempotency_key: key,
            expected_input_fingerprint: Some(fp),
            input_slot_forms: RedirectInputSlotForms {
                scope_target: scope_form,
                consent_nonce: RedirectConsentSlotForm::PresenceConfirmed {
                    nonce_length: nonce_len,
                },
                prior_snapshot: None,
            },
            authorizing_principal: sample.principal.clone(),
            scoped_binding: binding.clone(),
            prior_snapshot: None,
        };

        let first_recon =
            reconcile_redirect(&recon_deps, recon_params.clone(), recon_payload.clone())
                .await
                .map_err(
                    |source| RedirectPortContractViolation::UnexpectedReconcileError {
                        check,
                        operation: RedirectOperationKind::BackupAndApply,
                        source: Box::new(source),
                    },
                )?;
        let first_output = match first_recon {
            RedirectReconcileOutcome::ReExecutedHostOutput(rec) => rec.output,
            RedirectReconcileOutcome::ReplayedOutput(_)
            | RedirectReconcileOutcome::CommittedHostOutput(_)
            | RedirectReconcileOutcome::ObservedServiceSettlement(_) => {
                return Err(RedirectPortContractViolation::StateInvariantViolation {
                    check,
                    operation: RedirectOperationKind::BackupAndApply,
                    detail:
                        "first reconcile_redirect after lapsed lease did not return ReExecutedHostOutput"
                            .to_owned(),
                });
            }
        };

        let second_recon = reconcile_redirect(&recon_deps, recon_params, recon_payload)
            .await
            .map_err(
                |source| RedirectPortContractViolation::UnexpectedReconcileError {
                    check,
                    operation: RedirectOperationKind::BackupAndApply,
                    source: Box::new(source),
                },
            )?;
        match second_recon {
            RedirectReconcileOutcome::ReplayedOutput(rec) if rec.output == first_output => {}
            RedirectReconcileOutcome::ReplayedOutput(_)
            | RedirectReconcileOutcome::CommittedHostOutput(_)
            | RedirectReconcileOutcome::ReExecutedHostOutput(_)
            | RedirectReconcileOutcome::ObservedServiceSettlement(_) => {
                return Err(RedirectPortContractViolation::StateInvariantViolation {
                    check,
                    operation: RedirectOperationKind::BackupAndApply,
                    detail: "second reconcile_redirect did not replay identical settled output"
                        .to_owned(),
                });
            }
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}
