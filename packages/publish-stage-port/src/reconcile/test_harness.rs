//! Shared zero-dependency store seeding and envelope helpers wiring `IdempotencyStorePortSubstitute` for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, FencingTokenConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_fencing_token, build_input_fingerprint,
    build_observed_service_settlement, build_observed_settlement_outcome,
    build_settled_output_slot, build_settlement_outcome_envelope,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDeps,
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    IdempotencyStoreRegisteredMember, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_registered_member,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    InputFingerprintRecordOverrides, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, ObservedSettlementOutcomeRecord,
    ObservedSettlementOutcomeRecordConstructorParams, OutcomeOutputSlotDeclaration,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_store_declaration, build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
    build_idempotency_store_port_substitute_constructor_params,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::{
    PublishStageIdentifier, PublishStageMemberDeclaration, PublishStageMemberDeclarationOverrides,
    build_publish_stage_member_declaration,
};

pub(super) use super::test_ports::{ScriptedPublishPort, WrongOutputStorePort, block_on_future};
use super::{
    PublishStageReconcileDeps, PublishStageReconcileDepsOverrides,
    PublishStageReconcileMemberOverrides, PublishStageReconcileParams,
    PublishStageReconcileParamsOverrides, PublishStageReconcilePayload,
    PublishStageReconcilePayloadOverrides, build_publish_stage_reconcile_deps,
    build_publish_stage_reconcile_member, build_publish_stage_reconcile_params,
    build_publish_stage_reconcile_payload,
};

pub(super) const INITIAL_STORE_UNIX_MILLIS: u64 = 1_700_000_005_000;
pub(super) const LAPSE_ADVANCE_MILLIS: u64 = 35_000;

pub(super) fn expected_output_form_for_mode(
    custody_mode: OutputSlotCustodyMode,
) -> (OutcomeOutputSlotDeclaration, IdempotencyOutcomeRecordForm) {
    let slot_kind = match custody_mode {
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce => {
            ValidOutcomeOutputSlotKind::IssuanceSecret(IssuanceSecretFormDescriptor::C12MpCat5Asset)
        }
        OutputSlotCustodyMode::PublicMultiUse => {
            ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical)
        }
        OutputSlotCustodyMode::EncryptedMultiUse => {
            ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::EncryptedAtRest)
        }
        OutputSlotCustodyMode::PublicSingleUseClaimOnce => {
            ValidOutcomeOutputSlotKind::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            )
        }
    };
    let slot = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind,
    });
    let form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot,
        });
    (slot, form)
}

pub(super) fn build_public_output_envelope(
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
) -> SettlementOutcomeEnvelope {
    build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
        record_version: Some(SettlementOutcomeRecordVersion::V1),
        fencing_token: Some(fencing_token),
        settled_at_unix_millis: Some(settled_at_unix_millis),
        payload: Some(SettlementOutcomePayload::OutputProducts {
            slots: vec![build_settled_output_slot(
                SettledOutputSlotConstructorParamsOverrides {
                    slot_index: Some(0_u16),
                    custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                    encoded_bytes: Some(vec![0xAB_u8; 32]),
                },
            )],
        }),
    })
}

pub(super) fn build_encrypted_single_use_output_envelope(
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
) -> SettlementOutcomeEnvelope {
    build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
        record_version: Some(SettlementOutcomeRecordVersion::V1),
        fencing_token: Some(fencing_token),
        settled_at_unix_millis: Some(settled_at_unix_millis),
        payload: Some(SettlementOutcomePayload::OutputProducts {
            slots: vec![build_settled_output_slot(
                SettledOutputSlotConstructorParamsOverrides {
                    slot_index: Some(0_u16),
                    custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                    encoded_bytes: Some(vec![0xCD_u8; 32]),
                },
            )],
        }),
    })
}

pub(super) fn build_observed_refusal_outcome(
    fencing_token: FencingToken,
    fact_kind: ObservedSettlementFactKind,
    settled_at_unix_millis: u64,
) -> ObservedSettlementOutcome {
    let observation: ObservedServiceSettlement =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(fact_kind),
            observed_at_unix_millis: Some(settled_at_unix_millis),
            observed_fact_bytes: Some(b"service_refused_fact".to_vec()),
        });
    build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
        record_version: Some(SettlementOutcomeRecordVersion::V1),
        fencing_token: Some(fencing_token),
        settled_at_unix_millis: Some(settled_at_unix_millis),
        observation: Some(observation),
    })
}

pub(super) struct SeedLeaseParams {
    pub(super) stage_key: ExecutionStageIdempotencyKey,
    pub(super) custody_mode: OutputSlotCustodyMode,
    pub(super) custody_inputs: Vec<SingleUseCustodySlot>,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) composite_fingerprint: Option<InputFingerprint>,
    pub(super) lapse_lease: bool,
}

pub(super) struct StoreHarness {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) store_params: IdempotencyStoreCallParams,
}

impl StoreHarness {
    pub(super) fn new() -> Self {
        let store_decl =
            build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
        let substitute = IdempotencyStorePortSubstitute::try_new(
            build_idempotency_store_port_substitute_constructor_params(
                IdempotencyStorePortSubstituteConstructorParamsOverrides {
                    declaration: Some(store_decl.clone()),
                    initial_state: Some(IdempotencyStoreSubstituteState::Healthy),
                    initial_unix_millis: Some(INITIAL_STORE_UNIX_MILLIS),
                    ..Default::default()
                },
            ),
        )
        .expect("default substitute constructor params are valid");
        let member: IdempotencyStoreRegisteredMember = build_idempotency_store_registered_member(
            Arc::new(substitute.clone()),
            IdempotencyStoreRegisteredMemberOverrides {
                declaration: Some(store_decl),
            },
        );
        let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
        });
        let store_params = build_idempotency_store_call_params(Default::default());
        Self {
            substitute,
            store_deps,
            store_params,
        }
    }

    pub(super) fn seed_lease(&self, seed: SeedLeaseParams) -> (FencingToken, InputFingerprint) {
        let (_, expected_outcome_form) = expected_output_form_for_mode(seed.custody_mode);
        let custody_forms: Vec<SingleUseCustodySlotForm> = seed
            .custody_inputs
            .iter()
            .map(SingleUseCustodySlot::slot_form)
            .collect();
        let composite_fingerprint = seed.composite_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        });
        let fingerprint_record = build_input_fingerprint_record(InputFingerprintRecordOverrides {
            composite_fingerprint: Some(composite_fingerprint),
            ..Default::default()
        });
        let stage_key = seed.stage_key.into_stage_idempotency_key();
        let acquire_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: fingerprint_record.slot_forms(),
            custody_slots: custody_forms,
            deduplication_form: seed
                .deduplication_identity
                .as_ref()
                .map(ServiceDeduplicationIdentity::form_descriptor),
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        };
        let input_form = acquire_slots.to_input_form();
        let payload = IdempotencyStoreCallPayload {
            execution_context: build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_STORE_UNIX_MILLIS),
                    ..Default::default()
                },
            ),
            operation_slots: acquire_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint_record,
                        single_use_custody_inputs: seed.custody_inputs,
                        deduplication_identity: seed.deduplication_identity,
                        expected_outcome_form,
                    },
                )),
            },
        };
        let out = block_on_future(call_idempotency_store(
            &self.store_deps,
            self.store_params.clone(),
            payload,
        ))
        .expect("seeding stage lease into substitute must succeed");
        let token = match out {
            IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(g) => g.active_fencing_token,
                StageLeaseAcquisitionDecision::SettledReplay(_) => {
                    panic!("fresh seed unexpectedly returned SettledReplay")
                }
            },
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
                panic!("unexpected output while seeding lease")
            }
        };
        if seed.lapse_lease {
            self.advance_clock(LAPSE_ADVANCE_MILLIS);
        }
        (token, composite_fingerprint)
    }

    pub(super) fn settle_output_directly(
        &self,
        stage_key: ExecutionStageIdempotencyKey,
        fencing_token: FencingToken,
        fingerprint: InputFingerprint,
        custody_mode: OutputSlotCustodyMode,
    ) {
        let (slot_decl, outcome_form) = expected_output_form_for_mode(custody_mode);
        let envelope = match custody_mode {
            OutputSlotCustodyMode::EncryptedSingleUseClaimOnce => {
                build_encrypted_single_use_output_envelope(
                    fencing_token,
                    INITIAL_STORE_UNIX_MILLIS + 100,
                )
            }
            OutputSlotCustodyMode::PublicMultiUse
            | OutputSlotCustodyMode::EncryptedMultiUse
            | OutputSlotCustodyMode::PublicSingleUseClaimOnce => {
                build_public_output_envelope(fencing_token, INITIAL_STORE_UNIX_MILLIS + 100)
            }
        };
        let record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: self.store_params.plan_params.namespace().clone(),
            stage_key: stage_key.into_stage_idempotency_key(),
            input_fingerprint: fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .expect("valid outcome record");
        let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form,
            observed_fact_kind: None,
        };
        let input_form = settle_slots.to_input_form();
        let payload = IdempotencyStoreCallPayload {
            execution_context: build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_STORE_UNIX_MILLIS),
                    ..Default::default()
                },
            ),
            operation_slots: settle_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record: record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        };
        let _ = block_on_future(call_idempotency_store(
            &self.store_deps,
            self.store_params.clone(),
            payload,
        ))
        .expect("seeding settled output record must succeed");
    }

    pub(super) fn settle_observed_refusal_directly(
        &self,
        stage_key: ExecutionStageIdempotencyKey,
        fencing_token: FencingToken,
        fingerprint: InputFingerprint,
        fact_kind: ObservedSettlementFactKind,
    ) -> ObservedSettlementOutcome {
        let outcome = build_observed_refusal_outcome(
            fencing_token,
            fact_kind,
            INITIAL_STORE_UNIX_MILLIS + 100,
        );
        let observed_record = ObservedSettlementOutcomeRecord::try_new(
            ObservedSettlementOutcomeRecordConstructorParams {
                namespace: self.store_params.plan_params.namespace().clone(),
                stage_key: stage_key.into_stage_idempotency_key(),
                input_fingerprint: fingerprint,
                deduplication_identity: None,
                record_version: outcome.record_version(),
                fencing_token: outcome.fencing_token(),
                settled_at_unix_millis: outcome.settled_at_unix_millis(),
                observed_settlement: outcome.observation().clone(),
            },
        )
        .expect("valid observed settlement record");
        let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: outcome.record_version(),
                allowed_fact_kind: Some(fact_kind),
            },
        );
        let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: outcome.record_version(),
            outcome_form,
            observed_fact_kind: Some(fact_kind),
        };
        let input_form = settle_slots.to_input_form();
        let payload = IdempotencyStoreCallPayload {
            execution_context: build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_STORE_UNIX_MILLIS),
                    ..Default::default()
                },
            ),
            operation_slots: settle_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record: observed_record.into_record(),
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        };
        let _ = block_on_future(call_idempotency_store(
            &self.store_deps,
            self.store_params.clone(),
            payload,
        ))
        .expect("seeding observed refusal record must succeed");
        outcome
    }

    pub(super) fn advance_clock(&self, delta_millis: u64) {
        let _ = self
            .substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams { delta_millis },
                AdvanceSubstituteClockPayload,
            )
            .expect("advancing substitute virtual clock must succeed");
    }

    pub(super) fn transition_state(&self, target_state: IdempotencyStoreSubstituteState) {
        let _ = self.substitute.transition_service_state(
            TransitionSubstituteStateParams { target_state },
            TransitionSubstituteStatePayload,
        );
    }

    pub(super) fn build_deps_with_port(
        &self,
        port: ScriptedPublishPort,
        declaration: Option<PublishStageMemberDeclaration>,
    ) -> PublishStageReconcileDeps {
        let decl =
            declaration.unwrap_or_else(|| {
                build_publish_stage_member_declaration(
                    PublishStageMemberDeclarationOverrides::default(),
                )
            });
        let member = build_publish_stage_reconcile_member(
            Box::new(port),
            PublishStageReconcileMemberOverrides {
                declaration: Some(decl),
            },
        );
        build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides {
            store_deps: Some(self.store_deps.clone()),
            members: Some(BTreeMap::from([(
                PublishStageIdentifier::ExplicitPublisher,
                member,
            )])),
        })
    }

    pub(super) fn build_params(
        &self,
        overrides: PublishStageReconcileParamsOverrides,
    ) -> PublishStageReconcileParams {
        build_publish_stage_reconcile_params(PublishStageReconcileParamsOverrides {
            store_params: Some(
                overrides
                    .store_params
                    .unwrap_or_else(|| self.store_params.clone()),
            ),
            ..overrides
        })
    }
}

pub(super) fn reclaimed_token_after_initial() -> FencingToken {
    build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    })
}

pub(super) fn build_payload_at_initial_clock(
    overrides: PublishStageReconcilePayloadOverrides,
) -> PublishStageReconcilePayload {
    let execution_context = overrides.execution_context.unwrap_or_else(|| {
        build_idempotency_call_execution_context(IdempotencyCallExecutionContextOverrides {
            call_started_at_unix_millis: Some(INITIAL_STORE_UNIX_MILLIS),
            ..Default::default()
        })
    });
    build_publish_stage_reconcile_payload(PublishStageReconcilePayloadOverrides {
        execution_context: Some(execution_context),
        ..overrides
    })
}
