//! `idempotency-store-port` custody, fingerprinting, and settlement helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintRecordConstructorParams,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
    SingleOutputOutcomeFormParams, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest, StageOutcomeSettledResponse,
};

use crate::declaration::{
    FirewallActivePresenceForm, FirewallFinalityMode, FirewallOperationKind, FirewallPresenceNonce,
    FirewallPresenceNonceConstructorParams, FirewallRuleAppliedStatus, FirewallRuleDigestParams,
    FirewallRuleSpec,
};
use crate::error::{
    FirewallError, FirewallPostCustodyDisposition, FirewallPostCustodyMemberParams,
    FirewallPreEffectDisposition, FirewallPreEffectMemberParams,
};
use crate::port::{
    FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallInput, FirewallOutput,
    FirewallPortInputFingerprintParams,
};
use crate::reconcile::{
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, FirewallObservedFactEncodeParams,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParams,
    MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
};

use super::interface::{
    FIREWALL_SUBSTITUTE_PRESENCE_DIGEST_SLOT_INDEX, FIREWALL_SUBSTITUTE_RULE_DIGEST_SLOT_INDEX,
    FirewallPortSubstitute, FirewallSubstituteMemberError,
};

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

pub(super) fn wrap_store_error_to_firewall(
    store_err: IdempotencyStoreError,
    unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
) -> FirewallError {
    let split = store_err.split_unconsumed_single_use_inputs();
    let disposition = split.error_without_inputs.disposition();
    let member_source: Box<dyn std::error::Error + Send + Sync + 'static> = Box::new(
        FirewallSubstituteMemberError::IdempotencyStore(Box::new(split.error_without_inputs)),
    );
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => {
            FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                member_source,
                unconsumed_presence_nonce,
            })
        }
        IdempotencyStoreDisposition::PreEffectFailure => {
            FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                member_source,
                unconsumed_presence_nonce,
            })
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            if let Some(nonce) = unconsumed_presence_nonce {
                let _ = nonce.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                });
            }
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                member_source,
            })
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            if let Some(nonce) = unconsumed_presence_nonce {
                let _ = nonce.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                });
            }
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source,
            })
        }
    }
}

pub(super) struct PreparedStoreAcquisition {
    pub(super) fingerprint_record: InputFingerprintRecord,
    pub(super) deduplication_identity: ServiceDeduplicationIdentity,
    pub(super) custody_slot: SingleUseCustodySlot,
    pub(super) active_presence_form: FirewallActivePresenceForm,
}

pub(super) fn build_store_acquisition_inputs(
    substitute: &FirewallPortSubstitute,
    input: &FirewallInput,
    execution_key: &ExecutionStageIdempotencyKey,
) -> Result<PreparedStoreAcquisition, FirewallSubstituteMemberError> {
    let fp_ctx = substitute.fingerprint_context();
    let composite_fingerprint = input
        .input_fingerprint(FirewallPortInputFingerprintParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            customization: fp_ctx.customization(),
            execution_key,
        })
        .map_err(|err| FirewallSubstituteMemberError::InvalidPresenceReceipt(Box::new(err)))?;
    let rule_digest = input
        .rule_spec()
        .keyed_digest(FirewallRuleDigestParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            context: fp_ctx.customization(),
        })
        .map_err(|err| FirewallSubstituteMemberError::InvalidPresenceReceipt(Box::new(err)))?;
    let Some(nonce) = input.presence_authorization() else {
        return Err(FirewallSubstituteMemberError::InvalidPresenceReceipt(
            Box::new(
                crate::declaration::FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce,
            ),
        ));
    };
    let presence_digest = nonce
        .keyed_digest(fp_ctx.digest_key(), fp_ctx.customization())
        .map_err(|err| FirewallSubstituteMemberError::InvalidPresenceReceipt(Box::new(err)))?;
    let nonce_bytes = nonce
        .inspect_for_receipt(nonce.slot_form())
        .map_err(|err| FirewallSubstituteMemberError::InvalidPresenceReceipt(Box::new(err)))?
        .to_vec();
    let active_presence_form = nonce.active_form();
    let su_form = active_presence_form.single_use_form_descriptor();
    let slot_rule = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: FIREWALL_SUBSTITUTE_RULE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        },
        slot_digest: rule_digest,
    })
    .map_err(|err| {
        FirewallSubstituteMemberError::OutcomeCodec(Box::new(
            crate::reconcile::FirewallOutcomeCodecError::IdempotencyStoreDeclaration(Box::new(err)),
        ))
    })?;
    let slot_presence = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: FIREWALL_SUBSTITUTE_PRESENCE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
            single_use_form: su_form,
        },
        slot_digest: presence_digest,
    })
    .map_err(|err| {
        FirewallSubstituteMemberError::OutcomeCodec(Box::new(
            crate::reconcile::FirewallOutcomeCodecError::IdempotencyStoreDeclaration(Box::new(err)),
        ))
    })?;
    let fingerprint_record =
        InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
            composite_fingerprint,
            slots: vec![slot_rule, slot_presence],
        })
        .map_err(|err| {
            FirewallSubstituteMemberError::OutcomeCodec(Box::new(
                crate::reconcile::FirewallOutcomeCodecError::IdempotencyStoreDeclaration(Box::new(
                    err,
                )),
            ))
        })?;
    let deduplication_identity = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: input.rule_spec().rule_label().as_str().to_owned(),
        },
    )
    .map_err(|err| {
        FirewallSubstituteMemberError::OutcomeCodec(Box::new(
            crate::reconcile::FirewallOutcomeCodecError::IdempotencyStoreDeclaration(Box::new(err)),
        ))
    })?;
    let raw_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(nonce_bytes),
    })
    .map_err(|err| {
        FirewallSubstituteMemberError::InvalidPresenceReceipt(Box::new(
            crate::declaration::FirewallDeclarationError::SingleUseWrapper(err),
        ))
    })?;
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX,
        slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
        value: SingleUseCustodyValue::RawWrapper(raw_wrapper),
    })
    .map_err(|rej| {
        FirewallSubstituteMemberError::OutcomeCodec(Box::new(
            crate::reconcile::FirewallOutcomeCodecError::IdempotencyStoreDeclaration(Box::new(
                rej.reason().clone(),
            )),
        ))
    })?;
    Ok(PreparedStoreAcquisition {
        fingerprint_record,
        deduplication_identity,
        custody_slot,
        active_presence_form,
    })
}

pub(super) struct SettleObservedParams<'a> {
    pub(super) substitute: &'a FirewallPortSubstitute,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) planned_operation: FirewallOperationKind,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) observed_status: FirewallRuleAppliedStatus,
    pub(super) rule_spec: &'a FirewallRuleSpec,
    pub(super) fact_kind: ObservedSettlementFactKind,
}

pub(super) async fn settle_observed_in_store(
    params: SettleObservedParams<'_>,
) -> Result<Box<StageOutcomeSettledResponse>, FirewallError> {
    let observed_fact_bytes =
        FirewallSettledOutcomeSlot::encode_observed_fact(FirewallObservedFactEncodeParams {
            planned_operation: params.planned_operation,
            finality_mode: params.finality_mode,
            observed_status: params.observed_status,
            port_range: params.rule_spec.port_range(),
            rule_label: params.rule_spec.rule_label().clone(),
        })
        .map_err(|err| {
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(err))),
            })
        })?;
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: params.fact_kind,
        observed_at_unix_millis: params.settled_at_unix_millis,
        observed_fact_bytes,
    })
    .map_err(|err| {
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(
                crate::reconcile::FirewallOutcomeCodecError::IdempotencyPrimitive(err),
            ))),
        })
    })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis: params.settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(|err| {
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(
                crate::reconcile::FirewallOutcomeCodecError::IdempotencyPrimitive(err),
            ))),
        })
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.substitute.store_plan_params().namespace().clone(),
            stage_key: params.stage_key,
            input_fingerprint: params.recorded_fingerprint,
            deduplication_identity: params.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|err| {
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(
                    crate::reconcile::FirewallOutcomeCodecError::IdempotencyStoreDeclaration(
                        Box::new(err),
                    ),
                ))),
            })
        })?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(params.fact_kind),
        },
    );
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(params.fact_kind),
    };
    let input_form = op_slots.to_input_form();
    let store_out = call_idempotency_store(
        params.substitute.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: params.substitute.store_identifier(),
            plan_params: params.substitute.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: params.stage_key,
                call_started_at_unix_millis: params.call_started_at_unix_millis,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: params.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| wrap_store_error_to_firewall(err, None))?;
    match store_out {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(
                    crate::reconcile::FirewallOutcomeCodecError::UnexpectedSlotCount {
                        actual_count: 0,
                    },
                ))),
            }),
        ),
    }
}

pub(super) struct SettleOutputParams<'a> {
    pub(super) substitute: &'a FirewallPortSubstitute,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) output: FirewallOutput,
}

pub(super) async fn settle_output_in_store(
    params: SettleOutputParams<'_>,
) -> Result<(), FirewallError> {
    let encoded =
        FirewallSettledOutcomeSlot::try_new(FirewallSettledOutcomeSlotConstructorParams {
            output: params.output,
        })
        .map_err(|err| {
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(err))),
            })
        })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis: params.settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![encoded.into_slot()],
        },
    })
    .map_err(|err| {
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(
                crate::reconcile::FirewallOutcomeCodecError::IdempotencyPrimitive(err),
            ))),
        })
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.substitute.store_plan_params().namespace().clone(),
            stage_key: params.stage_key,
            input_fingerprint: params.recorded_fingerprint,
            deduplication_identity: params.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![outcome_slot_declaration()],
        })
        .map_err(|err| {
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(
                    crate::reconcile::FirewallOutcomeCodecError::IdempotencyStoreDeclaration(
                        Box::new(err),
                    ),
                ))),
            })
        })?;
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected_store_outcome_form(),
        observed_fact_kind: None,
    };
    let input_form = op_slots.to_input_form();
    let _ = call_idempotency_store(
        params.substitute.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: params.substitute.store_identifier(),
            plan_params: params.substitute.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: params.stage_key,
                call_started_at_unix_millis: params.call_started_at_unix_millis,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: params.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| wrap_store_error_to_firewall(err, None))?;
    Ok(())
}

pub(super) fn rehydrate_released_nonce(
    released: RecoveredSingleUseInputs,
    active_form: FirewallActivePresenceForm,
) -> Option<FirewallPresenceNonce> {
    let mut raw_wrappers = released.raw_wrappers;
    if raw_wrappers.len() != 1 {
        return None;
    }
    let raw_slot = raw_wrappers.remove(0);
    if raw_slot.slot_index != FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX {
        return None;
    }
    let nonce_bytes = raw_slot.wrapper.expose_for_custody().ok()?.to_vec();
    let _ = raw_slot
        .wrapper
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .ok()?;
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: active_form.into_slot_form(),
        nonce_bytes,
    })
    .ok()
}
