//! `IdempotencyStorePortSubstitute` fixture seeders and [`AnomalyStorePort`] protocol-fault wrapper for [`super`] unit tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclaration, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsOverrides, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_store_declaration, build_idempotency_store_plan_params,
    build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePayloadOverrides, IdempotencyStorePortParams, SettleStageOutcomeRequest,
    SettledStageReplay, StageLeaseAcquisitionDecision, StageLeaseRenewedResponse,
    StageResumeDecision, StageResumedOrReplayResponse, build_acquire_stage_lease_request,
    build_idempotency_store_payload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    FirewallActivePresenceForm, FirewallInputFingerprintParams, FirewallPresenceNonce,
    FirewallPresenceNonceConstructorParams, FirewallRuleSpec,
};
use crate::port::{
    FIREWALL_RULE_OUTCOME_CUSTODY_MODE, FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallOutput,
};

use super::super::{
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, FirewallReconcileFingerprintContext,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParams,
};
use super::test_harness::block_on_ready;

pub(super) fn expected_firewall_store_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        }),
    })
}

pub(super) fn make_presence_custody_slot(
    slot_index: u16,
    active_form: FirewallActivePresenceForm,
    byte_fill: u8,
) -> SingleUseCustodySlot {
    let su_form = active_form.single_use_form_descriptor();
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(vec![byte_fill; active_form.declared_nonce_bytes()]),
    })
    .expect("test presence SingleUseWrapper builds validly");
    SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index,
        slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
        value: SingleUseCustodyValue::RawWrapper(wrapper),
    })
    .expect("test SingleUseCustodySlot builds validly")
}

pub(super) struct SeededReconcileStore {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) store_declaration: IdempotencyStoreDeclaration,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) composite_fingerprint: InputFingerprint,
    pub(super) initial_fencing_token: FencingToken,
}

pub(super) fn seed_stage_lease(
    stage_key: StageIdempotencyKey,
    rule_spec: &FirewallRuleSpec,
    active_presence: FirewallActivePresenceForm,
    nonce_fill: u8,
    fp_ctx: Option<&FirewallReconcileFingerprintContext>,
    dedup_label: Option<&str>,
    advance_past_lease: bool,
) -> SeededReconcileStore {
    let store_declaration = build_idempotency_store_declaration(Default::default());
    let store_plan_params =
        build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default());
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_declaration.clone()),
            initial_unix_millis: Some(stage_key.issued_at_unix_millis()),
            ..Default::default()
        },
    );
    let fp_record = match fp_ctx {
        Some(ctx) => {
            let execution_key = match stage_key.into_narrowing() {
                StageIdempotencyKeyNarrowing::Execution(k) => k,
                StageIdempotencyKeyNarrowing::SagaRun(_) => {
                    panic!("seed_stage_lease requires non-SagaRun stage_key")
                }
            };
            let nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
                slot_form: active_presence.into_slot_form(),
                nonce_bytes: vec![nonce_fill; active_presence.declared_nonce_bytes()],
            })
            .expect("presence nonce builds");
            let composite = rule_spec
                .input_fingerprint(FirewallInputFingerprintParams {
                    secret: ctx.secret(),
                    digest_key: ctx.digest_key(),
                    customization: ctx.customization(),
                    execution_key: &execution_key,
                    presence_nonce: Some(&nonce),
                })
                .expect("input_fingerprint computes cleanly");
            let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
                slot_index: 0,
                slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
                    single_use_form: active_presence.single_use_form_descriptor(),
                },
                slot_digest: composite.keyed_digest(),
            })
            .expect("fingerprint slot builds");
            InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
                composite_fingerprint: composite,
                slots: vec![slot],
            })
            .expect("fingerprint record builds")
        }
        None => build_input_fingerprint_record(Default::default()),
    };
    let composite_fingerprint = fp_record.composite_fingerprint();
    let dedup = dedup_label.map(|label| {
        ServiceDeduplicationIdentity::try_new(
            ServiceDeduplicationIdentityConstructorParams::HostResource {
                resource_label: label.to_owned(),
            },
        )
        .expect("dedup identity builds")
    });
    let custody_slot = make_presence_custody_slot(
        FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX,
        active_presence,
        nonce_fill,
    );
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(stage_key),
        input_fingerprint: Some(fp_record),
        single_use_custody_inputs: Some(vec![custody_slot]),
        deduplication_identity: Some(dedup),
        expected_outcome_form: Some(expected_firewall_store_outcome_form()),
    });
    let acq_out = block_on_ready(substitute.invoke(
        IdempotencyStorePortParams {
            plan_params: store_plan_params.clone(),
        },
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
        }),
    ))
    .expect("seeding in-flight stage lease succeeds");
    let initial_fencing_token = match acq_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                panic!("fresh stage unexpectedly replayed")
            }
        },
        IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => panic!("unexpected acquire output"),
    };

    if advance_past_lease {
        let delta = store_plan_params
            .timing_policy()
            .lease_duration_millis()
            .saturating_add(1_000_u64);
        let _ = substitute
            .advance_virtual_clock(
                build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                    delta_millis: Some(delta),
                }),
                build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
            )
            .expect("advancing substitute virtual clock succeeds");
    }

    let store_member = build_idempotency_store_registered_member(
        Arc::new(substitute.clone()),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_declaration.clone()),
        },
    );
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            store_member,
        )])),
    });

    SeededReconcileStore {
        substitute,
        store_declaration,
        store_plan_params,
        store_deps,
        composite_fingerprint,
        initial_fencing_token,
    }
}

pub(super) fn settle_output_on_substitute(
    seeded: &SeededReconcileStore,
    stage_key: StageIdempotencyKey,
    output: FirewallOutput,
) {
    let encoded =
        FirewallSettledOutcomeSlot::try_new(FirewallSettledOutcomeSlotConstructorParams { output })
            .expect("output encodes into V1 slot");
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: seeded.initial_fencing_token,
        settled_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(500),
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![encoded.into_slot()],
        },
    })
    .expect("envelope builds");
    let record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
        namespace: seeded.store_plan_params.namespace().clone(),
        stage_key,
        input_fingerprint: seeded.composite_fingerprint,
        deduplication_identity: None,
        envelope,
        output_slot_declarations: vec![slot_decl],
    })
    .expect("outcome record builds");
    let _ = block_on_ready(seeded.substitute.invoke(
        IdempotencyStorePortParams {
            plan_params: seeded.store_plan_params.clone(),
        },
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                SettleStageOutcomeRequest {
                    fencing_token: seeded.initial_fencing_token,
                    outcome_record: record,
                    single_use_output_custody: Vec::new(),
                },
            ))),
        }),
    ))
    .expect("settling seeded outcome succeeds");
}

pub(super) fn settle_observed_failure_on_substitute(
    seeded: &SeededReconcileStore,
    stage_key: StageIdempotencyKey,
    fact_kind: ObservedSettlementFactKind,
) {
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind,
        observed_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(500),
        observed_fact_bytes: vec![0x01, 0x02, 0x03],
    })
    .expect("observed settlement builds");
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: seeded.initial_fencing_token,
        settled_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(500),
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .expect("envelope builds");
    let record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
        namespace: seeded.store_plan_params.namespace().clone(),
        stage_key,
        input_fingerprint: seeded.composite_fingerprint,
        deduplication_identity: None,
        envelope,
        output_slot_declarations: Vec::new(),
    })
    .expect("observed outcome record builds");
    let _ = block_on_ready(seeded.substitute.invoke(
        IdempotencyStorePortParams {
            plan_params: seeded.store_plan_params.clone(),
        },
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                SettleStageOutcomeRequest {
                    fencing_token: seeded.initial_fencing_token,
                    outcome_record: record,
                    single_use_output_custody: Vec::new(),
                },
            ))),
        }),
    ))
    .expect("settling observed failure succeeds");
}

/// Fault-injecting wrapper over [`IdempotencyStorePortSubstitute`] simulating protocol anomalies.
pub(super) enum StoreAnomaly {
    WrongOutputOnResume,
    WrongOutputOnSettle,
    NonMonotonicReclaimedToken,
    EmptyCustodySlotsOnReclaim,
    WrongSlotIndexOnReclaim(u16),
    WrongSlotFormOnReclaim,
    CorruptSettledOutputSlot,
}

pub(super) struct AnomalyStorePort {
    inner: IdempotencyStorePortSubstitute,
    anomaly: StoreAnomaly,
}

impl AnomalyStorePort {
    pub(super) fn wrap(
        inner: IdempotencyStorePortSubstitute,
        declaration: IdempotencyStoreDeclaration,
        anomaly: StoreAnomaly,
    ) -> IdempotencyStoreCallDeps {
        let port: Arc<dyn IIdempotencyStorePort> = Arc::new(Self { inner, anomaly });
        let member = build_idempotency_store_registered_member(
            port,
            IdempotencyStoreRegisteredMemberOverrides {
                declaration: Some(declaration),
            },
        );
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
        })
    }
}

impl IIdempotencyStorePort for AnomalyStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let op = payload.input_form.operation_kind();
        let stage_key = match &payload.input {
            IdempotencyStoreInput::ResumeStageByKey(r) => Some(r.stage_key),
            IdempotencyStoreInput::SettleStageOutcome(r) => Some(r.outcome_record.stage_key()),
            IdempotencyStoreInput::AcquireStageLease(_)
            | IdempotencyStoreInput::RenewStageLease(_)
            | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
            | IdempotencyStoreInput::CheckpointSagaRun(_)
            | IdempotencyStoreInput::ListLapsedRecords(_)
            | IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
        };
        let inner_fut = self.inner.invoke(params.clone(), payload);
        Box::pin(async move {
            let out = inner_fut.await?;
            match (&self.anomaly, op) {
                (
                    StoreAnomaly::WrongOutputOnResume,
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                )
                | (
                    StoreAnomaly::WrongOutputOnSettle,
                    IdempotencyStoreOperationKind::SettleStageOutcome,
                ) => {
                    let key = stage_key.expect("stage key available");
                    Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
                        StageLeaseRenewedResponse {
                            output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
                                namespace: params.plan_params.namespace().clone(),
                                scope_kind: key.scope_kind(),
                            },
                            stage_key: key,
                            active_fencing_token: FencingToken::initial(),
                            renewed_at_unix_millis: key.issued_at_unix_millis().saturating_add(10),
                            lease_expires_at_unix_millis: key
                                .issued_at_unix_millis()
                                .saturating_add(5_010),
                        },
                    )))
                }
                (
                    StoreAnomaly::NonMonotonicReclaimedToken,
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                ) => {
                    if let IdempotencyStoreOutput::StageResumedOrReplay(mut resp) = out {
                        if let StageResumeDecision::ReclaimedInFlight(ref mut resumed) =
                            resp.decision
                        {
                            resumed.active_fencing_token = resumed.previous_lapsed_token;
                        }
                        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))
                    } else {
                        Ok(out)
                    }
                }
                (
                    StoreAnomaly::EmptyCustodySlotsOnReclaim,
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                ) => {
                    if let IdempotencyStoreOutput::StageResumedOrReplay(mut resp) = out {
                        if let StageResumeDecision::ReclaimedInFlight(ref mut resumed) =
                            resp.decision
                        {
                            resumed.in_flight_custody_slots.clear();
                        }
                        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))
                    } else {
                        Ok(out)
                    }
                }
                (
                    StoreAnomaly::WrongSlotIndexOnReclaim(bad_idx),
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                ) => {
                    if let IdempotencyStoreOutput::StageResumedOrReplay(mut resp) = out {
                        if let StageResumeDecision::ReclaimedInFlight(ref mut resumed) =
                            resp.decision
                        {
                            resumed.in_flight_custody_slots = vec![make_presence_custody_slot(
                                *bad_idx,
                                FirewallActivePresenceForm::SingleUsePresenceNonce32,
                                0x5A,
                            )];
                        }
                        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))
                    } else {
                        Ok(out)
                    }
                }
                (
                    StoreAnomaly::WrongSlotFormOnReclaim,
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                ) => {
                    if let IdempotencyStoreOutput::StageResumedOrReplay(mut resp) = out {
                        if let StageResumeDecision::ReclaimedInFlight(ref mut resumed) =
                            resp.decision
                        {
                            resumed.in_flight_custody_slots = vec![make_presence_custody_slot(
                                FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX,
                                FirewallActivePresenceForm::SingleUsePresenceNonce64,
                                0x5A,
                            )];
                        }
                        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))
                    } else {
                        Ok(out)
                    }
                }
                (
                    StoreAnomaly::CorruptSettledOutputSlot,
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                ) => {
                    if let IdempotencyStoreOutput::StageResumedOrReplay(resp) = out {
                        let StageResumedOrReplayResponse {
                            output_form,
                            decision,
                        } = *resp;
                        let mutated = match decision {
                            StageResumeDecision::SettledReplay(replay) => {
                                let bad_slot = SettledOutputSlot::try_new(
                                    SettledOutputSlotConstructorParams {
                                        slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
                                        custody_mode: FIREWALL_RULE_OUTCOME_CUSTODY_MODE,
                                        encoded_bytes: vec![0xFF_u8; 55],
                                    },
                                )
                                .expect("corrupt slot builds");
                                let env = SettlementOutcomeEnvelope::try_new(
                                    SettlementOutcomeEnvelopeConstructorParams {
                                        record_version: SettlementOutcomeRecordVersion::V1,
                                        fencing_token: replay.outcome_record.fencing_token(),
                                        settled_at_unix_millis: replay
                                            .outcome_record
                                            .stage_key()
                                            .issued_at_unix_millis()
                                            .saturating_add(500),
                                        payload: SettlementOutcomePayload::OutputProducts {
                                            slots: vec![bad_slot],
                                        },
                                    },
                                )
                                .expect("env builds");
                                let bad_record = IdempotencyOutcomeRecord::try_new(
                                    IdempotencyOutcomeRecordConstructorParams {
                                        namespace: replay.outcome_record.namespace().clone(),
                                        stage_key: replay.outcome_record.stage_key(),
                                        input_fingerprint: replay
                                            .outcome_record
                                            .input_fingerprint(),
                                        deduplication_identity: None,
                                        envelope: env,
                                        output_slot_declarations: replay
                                            .outcome_record
                                            .output_slot_declarations()
                                            .to_vec(),
                                    },
                                )
                                .expect("bad record builds");
                                StageResumeDecision::SettledReplay(Box::new(SettledStageReplay {
                                    outcome_record: bad_record,
                                    retention_expires_at_unix_millis: replay
                                        .retention_expires_at_unix_millis,
                                    output_slot_statuses: replay.output_slot_statuses,
                                }))
                            }
                            reclaimed @ StageResumeDecision::ReclaimedInFlight(_) => reclaimed,
                        };
                        Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                            StageResumedOrReplayResponse {
                                output_form,
                                decision: mutated,
                            },
                        )))
                    } else {
                        Ok(out)
                    }
                }
                (
                    StoreAnomaly::WrongOutputOnResume
                    | StoreAnomaly::NonMonotonicReclaimedToken
                    | StoreAnomaly::EmptyCustodySlotsOnReclaim
                    | StoreAnomaly::WrongSlotIndexOnReclaim(_)
                    | StoreAnomaly::WrongSlotFormOnReclaim
                    | StoreAnomaly::CorruptSettledOutputSlot,
                    IdempotencyStoreOperationKind::AcquireStageLease
                    | IdempotencyStoreOperationKind::RenewStageLease
                    | IdempotencyStoreOperationKind::SettleStageOutcome
                    | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                    | IdempotencyStoreOperationKind::CheckpointSagaRun
                    | IdempotencyStoreOperationKind::ListLapsedRecords
                    | IdempotencyStoreOperationKind::PurgeExpiredRecords,
                )
                | (
                    StoreAnomaly::WrongOutputOnSettle,
                    IdempotencyStoreOperationKind::AcquireStageLease
                    | IdempotencyStoreOperationKind::ResumeStageByKey
                    | IdempotencyStoreOperationKind::RenewStageLease
                    | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                    | IdempotencyStoreOperationKind::CheckpointSagaRun
                    | IdempotencyStoreOperationKind::ListLapsedRecords
                    | IdempotencyStoreOperationKind::PurgeExpiredRecords,
                ) => Ok(out),
            }
        })
    }
}
