//! Backing `idempotency-store-port` stage fingerprinting, lease acquisition/reclamation, replay reconstruction, and error mapping for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, SettlementOutcomeNarrowing,
    StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use credential_store_port::declaration::{
    CredentialStoreOperationKind, CredentialStoreOperationPlan, CredentialStoreStagePlanParams,
    SlotTransitionOperationPlan, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
};
use credential_store_port::error::{
    CredentialStoreDispositionNarrowing, CredentialStoreError, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
    SettledCredentialStoreDisposition,
};
use credential_store_port::port::CredentialStoreInput;
use credential_store_port::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintRecordConstructorParams,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    SingleUseCustodySlot, SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, StageLeaseAcquisitionDecision,
    StageResumeDecision,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::error::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceBackendFailureKind,
    LinuxSecretServiceError, PostCustodyBackendFailureParams, PostCustodyInnerIdempotencyParams,
    PreEffectBackendFailureParams, PreEffectInnerIdempotencyParams,
};

use super::backend_seal::{SealedSlotMaterial, domain_digest_key_bytes};
use super::interface::{LinuxSecretServiceAdapter, STAGE_FINGERPRINT_CUSTOMIZATION};

pub(super) fn post_custody_backend_error(
    disposition: PostCustodyCredentialStoreDisposition,
    operation_kind: CredentialStoreOperationKind,
    failure_kind: LinuxSecretServiceBackendFailureKind,
    slot_id: Option<WrappingKeySlotId>,
    fencing_token: Option<FencingToken>,
) -> Box<CredentialStoreError> {
    Box::new(
        LinuxSecretServiceError::new_post_custody_backend_failure(
            PostCustodyBackendFailureParams {
                disposition,
                operation_kind,
                detail: LinuxSecretServiceBackendFailureDetail {
                    failure_kind,
                    slot_id,
                    fencing_token,
                },
            },
        )
        .into_credential_store_error(),
    )
}

fn unexpected_pre_effect_output_error(
    operation_kind: CredentialStoreOperationKind,
) -> Box<CredentialStoreError> {
    Box::new(
        LinuxSecretServiceError::new_pre_effect_backend_failure(PreEffectBackendFailureParams {
            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind,
            detail: LinuxSecretServiceBackendFailureDetail {
                failure_kind: LinuxSecretServiceBackendFailureKind::ProtocolTransportError,
                slot_id: None,
                fencing_token: None,
            },
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        })
        .into_credential_store_error(),
    )
}

pub(super) fn build_stage_input_fingerprint_record(
    adapter: &LinuxSecretServiceAdapter,
    plan_params: &CredentialStoreStagePlanParams,
    input: &CredentialStoreInput,
) -> Result<InputFingerprintRecord, LinuxSecretServiceBackendFailureKind> {
    let namespace = adapter.declaration.holder_scope().keystore_namespace();
    let digest_key = domain_digest_key_bytes();
    let principal_digest = input
        .holder_principal()
        .keyed_digest(ProductKeyedDigestParams {
            secret: adapter.backend.domain_key_secret(),
            digest_key,
            context: namespace.as_bytes(),
        })
        .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;

    let mut public_bytes = Vec::with_capacity(
        namespace
            .len()
            .saturating_add(WRAPPING_KEY_SLOT_ID_BYTE_LENGTH.saturating_mul(2))
            .saturating_add(16_usize),
    );
    public_bytes.extend_from_slice(namespace.as_bytes());
    public_bytes.push(plan_params.operation_kind().tag());
    public_bytes.push(plan_params.expected_width().tag());
    public_bytes.push(plan_params.execution_scope().into_scope_kind().tag());
    public_bytes.extend_from_slice(plan_params.primary_target_slot_id().as_bytes());
    match plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(_) => {
            public_bytes.push(1_u8);
        }
        CredentialStoreOperationPlan::SlotTransition(transition) => {
            public_bytes.push(2_u8);
            match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                    public_bytes.extend_from_slice(slot_pair.origin_slot_id().as_bytes());
                }
                SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                    public_bytes.extend_from_slice(slot_pair.target_slot_id().as_bytes());
                }
            }
        }
    }

    let mut secret_digests = vec![principal_digest];
    let mut slots = Vec::with_capacity(2_usize);
    let slot0 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 256_usize,
        },
        slot_digest: principal_digest,
    })
    .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
    slots.push(slot0);

    if let Some(wrapping_key) = input.single_use_wrapping_key() {
        let key_digest = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: STAGE_FINGERPRINT_CUSTOMIZATION,
                context: &public_bytes,
            })
            .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
        secret_digests.push(key_digest);
        let slot1 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
            slot_index: 1_u16,
            slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: wrapping_key.form_descriptor(),
            },
            slot_digest: key_digest,
        })
        .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
        slots.push(slot1);
    }

    let composite_fingerprint =
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key,
            customization: STAGE_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &public_bytes,
            secret_digests: &secret_digests,
        })
        .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;

    InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint,
        slots,
    })
    .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)
}

pub(super) fn extract_recovered_wrapping_key(
    mut recovered: RecoveredSingleUseInputs,
) -> CredentialStoreUnconsumedInputs {
    let single_use_wrapping_key = recovered.raw_wrappers.pop().map(|slot| slot.wrapper);
    drop(recovered);
    CredentialStoreUnconsumedInputs {
        single_use_wrapping_key,
        secret_material: None,
    }
}

pub(super) fn map_idempotency_store_error(
    operation_kind: CredentialStoreOperationKind,
    store_error: IdempotencyStoreError,
    force_post_custody: bool,
) -> Box<CredentialStoreError> {
    let split = store_error.split_unconsumed_single_use_inputs();
    let unconsumed_inputs = extract_recovered_wrapping_key(split.recovered_inputs);
    let err = split.error_without_inputs;

    if !force_post_custody && let Some(refusal) = err.refusal_detail() {
        match refusal {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return Box::new(CredentialStoreError::new_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                        operation_kind,
                        detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                        unconsumed_inputs,
                    },
                ));
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return Box::new(CredentialStoreError::new_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                        unconsumed_inputs,
                    },
                ));
            }
            IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {
                return Box::new(CredentialStoreError::new_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        detail:
                            PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
                        unconsumed_inputs,
                    },
                ));
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(record) => {
                let envelope = record.as_ref().clone().into_record().envelope().clone();
                if let SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome) =
                    envelope.into_narrowing()
                {
                    drop(unconsumed_inputs);
                    return Box::new(CredentialStoreError::new_replayed_failure(
                        ReplayedFailureErrorParams {
                            disposition: SettledCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            outcome: observed_outcome,
                        },
                    ));
                }
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_) => {}
        }
    }

    let mapped = LinuxSecretServiceError::map_idempotency_disposition(err.disposition());
    if force_post_custody {
        drop(unconsumed_inputs);
        let post_disposition = match mapped.into_narrowing() {
            CredentialStoreDispositionNarrowing::PostCustody(post) => post,
            CredentialStoreDispositionNarrowing::PreEffect(_) => {
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure
            }
        };
        return Box::new(
            LinuxSecretServiceError::new_post_custody_inner_idempotency(
                PostCustodyInnerIdempotencyParams {
                    disposition: post_disposition,
                    operation_kind,
                    source: err,
                },
            )
            .into_credential_store_error(),
        );
    }

    match mapped.into_narrowing() {
        CredentialStoreDispositionNarrowing::PreEffect(pre) => Box::new(
            LinuxSecretServiceError::new_pre_effect_inner_idempotency(
                PreEffectInnerIdempotencyParams {
                    disposition: pre,
                    operation_kind,
                    source: err,
                    unconsumed_inputs,
                },
            )
            .into_credential_store_error(),
        ),
        CredentialStoreDispositionNarrowing::PostCustody(post) => {
            drop(unconsumed_inputs);
            Box::new(
                LinuxSecretServiceError::new_post_custody_inner_idempotency(
                    PostCustodyInnerIdempotencyParams {
                        disposition: post,
                        operation_kind,
                        source: err,
                    },
                )
                .into_credential_store_error(),
            )
        }
    }
}

pub(super) async fn submit_acquire_stage_lease(
    adapter: &LinuxSecretServiceAdapter,
    stage_key: StageIdempotencyKey,
    operation_kind: CredentialStoreOperationKind,
    fingerprint_record: InputFingerprintRecord,
    custody_slots: Vec<SingleUseCustodySlot>,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
) -> Result<StageLeaseAcquisitionDecision, Box<CredentialStoreError>> {
    let fingerprint_slot_forms = fingerprint_record
        .slots()
        .iter()
        .map(|slot| slot.slot_form())
        .collect();
    let custody_slot_forms = custody_slots
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fingerprint_slot_forms,
        custody_slots: custody_slot_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &adapter.idempotency_store_deps,
        adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint_record,
                        single_use_custody_inputs: custody_slots,
                        deduplication_identity: None,
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| map_idempotency_store_error(operation_kind, err, false))?;

    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => Ok(resp.decision),
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(unexpected_pre_effect_output_error(operation_kind))
        }
    }
}

pub(super) async fn submit_resume_stage_by_key(
    adapter: &LinuxSecretServiceAdapter,
    stage_key: StageIdempotencyKey,
    stage_plan_params: &CredentialStoreStagePlanParams,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
) -> Result<StageResumeDecision, Box<CredentialStoreError>> {
    let operation_kind = stage_plan_params.operation_kind();
    let custodied_input_slots = if operation_kind.consumes_single_use_wrapping_key() {
        vec![SingleUseCustodySlotForm::RawWrapper(
            stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        )]
    } else {
        Vec::new()
    };
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &adapter.idempotency_store_deps,
        adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key,
                    expected_fingerprint: None,
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await
    .map_err(|err| map_idempotency_store_error(operation_kind, err, false))?;

    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(resp.decision),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(unexpected_pre_effect_output_error(operation_kind))
        }
    }
}

pub(super) fn validate_and_seal_reclaimed_custody(
    adapter: &LinuxSecretServiceAdapter,
    stage_plan_params: &CredentialStoreStagePlanParams,
    in_flight_custody_slots: Vec<SingleUseCustodySlot>,
) -> Result<Option<SealedSlotMaterial>, LinuxSecretServiceBackendFailureKind> {
    if !stage_plan_params
        .operation_kind()
        .consumes_single_use_wrapping_key()
    {
        drop(in_flight_custody_slots);
        return Ok(None);
    }
    let expected_form = stage_plan_params
        .expected_width()
        .single_use_form_descriptor();
    let mut found: Option<SealedSlotMaterial> = None;
    for slot in in_flight_custody_slots {
        if slot.slot_index() == CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX
            && let SingleUseCustodyValue::RawWrapper(wrapper) = slot.into_value()
        {
            let _ = wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: expected_form,
                })
                .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
            let bytes = wrapper
                .expose_for_custody()
                .map_err(|_| LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial)?;
            let sealed = adapter.backend.seal_material(
                stage_plan_params.holder_principal(),
                stage_plan_params.primary_target_slot_id(),
                stage_plan_params.expected_width(),
                bytes,
            )?;
            found = Some(sealed);
            drop(wrapper);
            break;
        }
    }
    if found.is_none() {
        return Err(LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial);
    }
    Ok(found)
}
