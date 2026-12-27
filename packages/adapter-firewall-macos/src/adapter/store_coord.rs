//! `idempotency-store-port/call` fresh lease acquisition, replay, resume, and error-lifting helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, SettlementOutcomeNarrowing,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPresenceNonce, FirewallRuleDigestParams,
    FirewallRuleSpec, FirewallStageEffectMode, FirewallStagePlanParams,
};
use firewall_port::error::{
    FirewallDisposition, FirewallError, FirewallPostCustodyDisposition,
    FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams,
    FirewallReplayedFailureParams,
};
use firewall_port::port::{
    FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallInput, FirewallOutput, FirewallOutputVerifyParams,
    FirewallPortInputFingerprintParams, FirewallPortReturn,
};
use firewall_port::reconcile::{
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, FirewallSettledOutcomeSlot,
    FirewallSettledRecordDecodeParams, MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    NamespacedExecutionStageKeyParams, NamespacedStageKey, OutcomeOutputSlotDeclaration,
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
    SingleOutputOutcomeFormParams, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalKind,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, StageLeaseAcquisitionDecision,
    StageResumeDecision,
};

use crate::error::{
    MacosFirewallBackendSurface, MacosFirewallDeclarationErrorParams, MacosFirewallError,
    MacosFirewallIdempotencyStoreErrorParams, MacosFirewallLocalCause,
    MacosFirewallPostCustodyCause, MacosFirewallPostCustodyFaultParams,
    MacosFirewallPreEffectFaultParams,
};

use super::identifiers::lock_state;
use super::interface::{
    MACOS_FIREWALL_EVENT_LEASE_STATE, MACOS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX,
    MACOS_FIREWALL_RULE_DIGEST_SLOT_INDEX, MACOS_FIREWALL_TELEMETRY_TARGET, MacosFirewallAdapter,
};

pub(super) struct ActiveLeaseGrant {
    pub(super) active_fencing_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) recorded_fingerprint: Option<InputFingerprint>,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) active_presence_form: FirewallActivePresenceForm,
    pub(super) is_reclaimed_lease: bool,
}

pub(super) enum StoreCoordinationOutcome {
    ReplayedOutput(Box<FirewallOutput>),
    Granted(Box<ActiveLeaseGrant>),
}

pub(super) fn outcome_slot_declaration() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

pub(super) fn expected_store_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: outcome_slot_declaration(),
    })
}

pub(super) fn post_custody_codec_error(operation: FirewallOperationKind) -> FirewallError {
    MacosFirewallError::from_post_custody_macos_fault(MacosFirewallPostCustodyFaultParams {
        disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
        cause: MacosFirewallPostCustodyCause::BackendCommandRejected {
            operation,
            surface: MacosFirewallBackendSurface::IdempotencyCustody,
            exit_code: None,
        },
    })
    .into_firewall_error()
}

pub(super) fn lift_store_error(
    store_err: IdempotencyStoreError,
    unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
) -> FirewallError {
    let split = store_err.split_unconsumed_single_use_inputs();
    let error = split.error_without_inputs;
    let can_carry_presence = error.disposition().permits_single_use_recovery()
        && error.refusal_kind() != Some(IdempotencyStoreRefusalKind::ReplayedFailure);
    if can_carry_presence {
        match MacosFirewallError::try_from_idempotency_store_error(
            MacosFirewallIdempotencyStoreErrorParams {
                error,
                unconsumed_presence_nonce,
            },
        ) {
            Ok(macos_err) => macos_err.into_firewall_error(),
            Err(_) => post_custody_codec_error(FirewallOperationKind::ApplyRule),
        }
    } else {
        if let Some(nonce) = unconsumed_presence_nonce {
            let _ = nonce.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            });
        }
        MacosFirewallError::from_idempotency_store_error_without_presence(error)
            .into_firewall_error()
    }
}

pub(super) fn map_store_error_for_standard(
    store_err: IdempotencyStoreError,
    nonce: Option<FirewallPresenceNonce>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    if let Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record)) =
        store_err.refusal_detail()
        && let SettlementOutcomeNarrowing::ObservedSettlement(outcome) = observed_record
            .clone()
            .into_record()
            .envelope()
            .clone()
            .into_narrowing()
    {
        if let Some(n) = nonce {
            let _ = n.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            });
        }
        return Err(FirewallError::from_replayed_failure(
            FirewallReplayedFailureParams {
                disposition: FirewallDisposition::ValueRefusal,
                outcome,
            },
        ));
    }
    match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
            tracing::warn!(
                target: MACOS_FIREWALL_TELEMETRY_TARGET,
                event = MACOS_FIREWALL_EVENT_LEASE_STATE,
                setting = "lease_duration_millis",
                lease_state = "live_lease_conflict",
            );
            let _ = store_err.split_unconsumed_single_use_inputs();
            Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
                    unconsumed_presence_nonce: nonce,
                },
            ))
        }
        Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
            let _ = store_err.split_unconsumed_single_use_inputs();
            Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::KeyPayloadMismatch,
                    unconsumed_presence_nonce: nonce,
                },
            ))
        }
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
            | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
        )
        | None => Err(lift_store_error(store_err, nonce)),
    }
}

fn decode_replay_for_fresh(
    outcome_record: &IdempotencyOutcomeRecord,
    rule_spec: &FirewallRuleSpec,
    effect_mode: FirewallStageEffectMode,
    operation: FirewallOperationKind,
) -> FirewallPortReturn {
    let expected_output_form =
        FirewallOutputFormDescriptor::derive_from_rule_form(rule_spec.rule_form(), effect_mode)
            .map_err(|_| post_custody_codec_error(operation))?;
    let output =
        FirewallSettledOutcomeSlot::decode_outcome_record(FirewallSettledRecordDecodeParams {
            outcome_record,
            expected_output_form,
        })
        .map_err(|_| post_custody_codec_error(operation))?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec,
            effect_mode,
        })
        .map_err(|_| post_custody_codec_error(operation))?;
    Ok(output)
}

struct PreparedAcquisition {
    fingerprint_record: InputFingerprintRecord,
    deduplication_identity: ServiceDeduplicationIdentity,
    custody_slot: SingleUseCustodySlot,
    active_presence_form: FirewallActivePresenceForm,
}

fn prepare_acquisition(
    adapter: &MacosFirewallAdapter,
    input: &FirewallInput,
    execution_key: &ExecutionStageIdempotencyKey,
) -> Result<PreparedAcquisition, FirewallDeclarationError> {
    let fp_ctx = adapter.fingerprint_context();
    let composite_fingerprint = input.input_fingerprint(FirewallPortInputFingerprintParams {
        secret: fp_ctx.secret(),
        digest_key: fp_ctx.digest_key(),
        customization: fp_ctx.customization(),
        execution_key,
    })?;
    let rule_digest = input.rule_spec().keyed_digest(FirewallRuleDigestParams {
        secret: fp_ctx.secret(),
        digest_key: fp_ctx.digest_key(),
        context: fp_ctx.customization(),
    })?;
    let Some(nonce) = input.presence_authorization() else {
        return Err(FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce);
    };
    let presence_digest = nonce.keyed_digest(fp_ctx.digest_key(), fp_ctx.customization())?;
    let nonce_bytes = nonce.inspect_for_receipt(nonce.slot_form())?.to_vec();
    let active_presence_form = nonce.active_form();
    let su_form = active_presence_form.single_use_form_descriptor();
    let slot_rule = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: MACOS_FIREWALL_RULE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        },
        slot_digest: rule_digest,
    })
    .map_err(|_| FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)?;
    let slot_presence = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: MACOS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
            single_use_form: su_form,
        },
        slot_digest: presence_digest,
    })
    .map_err(|_| FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)?;
    let fingerprint_record =
        InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
            composite_fingerprint,
            slots: vec![slot_rule, slot_presence],
        })
        .map_err(|_| FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)?;
    let deduplication_identity = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: input.rule_spec().rule_label().as_str().to_owned(),
        },
    )
    .map_err(|_| FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)?;
    let raw_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(nonce_bytes),
    })
    .map_err(FirewallDeclarationError::SingleUseWrapper)?;
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX,
        slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
        value: SingleUseCustodyValue::RawWrapper(raw_wrapper),
    })
    .map_err(|_| FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce)?;
    Ok(PreparedAcquisition {
        fingerprint_record,
        deduplication_identity,
        custody_slot,
        active_presence_form,
    })
}

pub(super) struct StandardFreshRequest<'a> {
    pub(super) adapter: &'a MacosFirewallAdapter,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) input: FirewallInput,
}

pub(super) async fn coordinate_standard_fresh(
    req: StandardFreshRequest<'_>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    let prepared = match prepare_acquisition(req.adapter, &req.input, &req.execution_key) {
        Ok(p) => p,
        Err(decl_err) => {
            return Err(MacosFirewallError::from_declaration_error(
                MacosFirewallDeclarationErrorParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    error: decl_err,
                    unconsumed_presence_nonce: req.input.into_unconsumed_presence_nonce(),
                },
            )
            .into_firewall_error());
        }
    };
    let composite_fp = prepared.fingerprint_record.composite_fingerprint();
    let dedup_clone = prepared.deduplication_identity.clone();
    let active_presence_form = prepared.active_presence_form;
    let custody_form =
        SingleUseCustodySlotForm::RawWrapper(active_presence_form.single_use_form_descriptor());
    let expected_outcome_form = expected_store_outcome_form();
    let acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: req.stage_key.scope_kind(),
        fingerprint_slots: prepared
            .fingerprint_record
            .slots()
            .iter()
            .map(InputFingerprintSlot::slot_form)
            .collect(),
        custody_slots: vec![custody_form],
        deduplication_form: Some(prepared.deduplication_identity.form_descriptor()),
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let acq_input_form = acq_slots.to_input_form();
    let acq_result = call_idempotency_store(
        req.adapter.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: req.adapter.store_identifier(),
            plan_params: req.adapter.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: req.stage_key,
                call_started_at_unix_millis: req.call_started_at_unix_millis,
            },
            operation_slots: acq_slots,
            store_payload: IdempotencyStorePayload {
                input_form: acq_input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: req.stage_key,
                        input_fingerprint: prepared.fingerprint_record,
                        single_use_custody_inputs: vec![prepared.custody_slot],
                        deduplication_identity: Some(prepared.deduplication_identity),
                        expected_outcome_form: expected_outcome_form.clone(),
                    },
                )),
            },
        },
    )
    .await;

    let parts = req.input.into_parts();
    let operation = req.plan_params.operation_kind();
    match acq_result {
        Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
            StageLeaseAcquisitionDecision::SettledReplay(replay) => {
                if let Some(nonce) = parts.presence_authorization {
                    let _ = nonce.commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    });
                }
                let output = decode_replay_for_fresh(
                    &replay.outcome_record,
                    &parts.rule_spec,
                    req.plan_params.effect_mode(),
                    operation,
                )?;
                Ok(StoreCoordinationOutcome::ReplayedOutput(Box::new(output)))
            }
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                if let Some(nonce) = parts.presence_authorization {
                    let _ = nonce.commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    });
                }
                let ns_key =
                    NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
                        namespace: req.adapter.store_plan_params().namespace().clone(),
                        execution_key: req.execution_key,
                    });
                {
                    let mut guard = lock_state(&req.adapter.shared_state);
                    let _ = guard
                        .staged_specs
                        .insert(ns_key.clone(), parts.rule_spec.clone());
                    let _ = guard
                        .staged_presence_forms
                        .insert(ns_key, active_presence_form);
                }
                Ok(StoreCoordinationOutcome::Granted(Box::new(
                    ActiveLeaseGrant {
                        active_fencing_token: grant.active_fencing_token,
                        granted_at_unix_millis: grant.granted_at_unix_millis,
                        recorded_fingerprint: Some(composite_fp),
                        recorded_deduplication: Some(dedup_clone),
                        rule_spec: parts.rule_spec,
                        active_presence_form,
                        is_reclaimed_lease: false,
                    },
                )))
            }
        },
        Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(MacosFirewallError::from_pre_effect_macos_fault(
            MacosFirewallPreEffectFaultParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                cause: MacosFirewallLocalCause::BackendCommandRejected {
                    operation,
                    surface: MacosFirewallBackendSurface::IdempotencyCustody,
                    exit_code: None,
                },
                unconsumed_presence_nonce: parts.presence_authorization,
            },
        )
        .into_firewall_error()),
        Err(store_err) => {
            if matches!(
                store_err.refusal_detail(),
                Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(_))
            ) {
                let _ = store_err.split_unconsumed_single_use_inputs();
                let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                    scope_kind: req.stage_key.scope_kind(),
                    custodied_input_slots: vec![custody_form],
                    expected_outcome_form: expected_outcome_form.clone(),
                };
                let resume_input_form = resume_slots.to_input_form();
                let res_out = call_idempotency_store(
                    req.adapter.idempotency_store(),
                    IdempotencyStoreCallParams {
                        identifier: req.adapter.store_identifier(),
                        plan_params: req.adapter.store_plan_params().clone(),
                    },
                    IdempotencyStoreCallPayload {
                        execution_context: IdempotencyCallExecutionContext {
                            run_key: req.stage_key,
                            call_started_at_unix_millis: req.call_started_at_unix_millis,
                        },
                        operation_slots: resume_slots,
                        store_payload: IdempotencyStorePayload {
                            input_form: resume_input_form,
                            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(
                                ResumeStageByKeyRequest {
                                    stage_key: req.stage_key,
                                    expected_fingerprint: Some(composite_fp),
                                    expected_outcome_form: Some(expected_outcome_form),
                                },
                            )),
                        },
                    },
                )
                .await;
                return match res_out {
                    Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision {
                        StageResumeDecision::SettledReplay(replay) => {
                            if let Some(nonce) = parts.presence_authorization {
                                let _ = nonce.commit(SingleUseCommitParams {
                                    mode: SingleUseCommitMode::DurableStoreCustody,
                                });
                            }
                            let output = decode_replay_for_fresh(
                                &replay.outcome_record,
                                &parts.rule_spec,
                                req.plan_params.effect_mode(),
                                operation,
                            )?;
                            Ok(StoreCoordinationOutcome::ReplayedOutput(Box::new(output)))
                        }
                        StageResumeDecision::ReclaimedInFlight(resumed) => {
                            if let Some(nonce) = parts.presence_authorization {
                                let _ = nonce.commit(SingleUseCommitParams {
                                    mode: SingleUseCommitMode::DurableStoreCustody,
                                });
                            }
                            Ok(StoreCoordinationOutcome::Granted(Box::new(
                                ActiveLeaseGrant {
                                    active_fencing_token: resumed.active_fencing_token,
                                    granted_at_unix_millis: resumed.granted_at_unix_millis,
                                    recorded_fingerprint: Some(
                                        resumed.recorded_fingerprint.composite_fingerprint(),
                                    ),
                                    recorded_deduplication: resumed.recorded_deduplication,
                                    rule_spec: parts.rule_spec,
                                    active_presence_form,
                                    is_reclaimed_lease: false,
                                },
                            )))
                        }
                    },
                    Ok(
                        IdempotencyStoreOutput::StageLeaseOrReplay(_)
                        | IdempotencyStoreOutput::StageLeaseRenewed(_)
                        | IdempotencyStoreOutput::StageOutcomeSettled(_)
                        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
                        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
                        | IdempotencyStoreOutput::LapsedRecordsListed(_)
                        | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
                    ) => Err(post_custody_codec_error(operation)),
                    Err(res_err) => {
                        map_store_error_for_standard(res_err, parts.presence_authorization)
                    }
                };
            }
            map_store_error_for_standard(store_err, parts.presence_authorization)
        }
    }
}
