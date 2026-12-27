//! Test-only idempotency-store harnesses (contract-runner compatible and real stateful `IdempotencyStorePortSubstitute`) and fully wired [`HedgedResolutionStage`] builders.

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeKind,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use consumption_stage_port::call::{
    ConsumptionStageCallDepsOverrides, build_consumption_stage_call_deps,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, RecoveredSingleUseInputs,
    ScopedReceiptFormRefusalParams,
};
use idempotency_store_port::port::{
    CustodyCommitConfirmation, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, LapsedRecordsListedResponse, SettledStageReplay,
    StageLeaseAcquisitionDecision, StageLeaseGrant, StageLeaseOrReplayResponse,
    StageOutcomeSettledResponse, StageResumeDecision, StageResumedOrReplayResponse,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use resolution_stage_port::declaration::ResolutionOperatingMode;

use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::interface::{
    HedgedResolutionConstructorParams, HedgedResolutionDeps, HedgedResolutionRemoteDeps,
    HedgedResolutionRuntimeConfig, HedgedResolutionStage,
};
use super::mock::{
    HedgedResolutionLocalRuntimeConfigOverrides, HedgedResolutionRemoteRuntimeConfigOverrides,
    HedgedResolutionRuntimeConfigOverrides, build_hedged_resolution_local_runtime_config,
    build_hedged_resolution_remote_runtime_config, build_hedged_resolution_runtime_config,
};
use super::test_harness_local::make_local_deps;
use super::test_harness_remote::{
    make_custody_deps, make_discovery_deps, make_quorum_view_deps, make_real_chain_forms_deps,
    make_seed_host_deps, make_submission_members, make_transport_deps,
};

struct ContractIdempotencyStorePort;

impl IIdempotencyStorePort for ContractIdempotencyStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let namespace = params.plan_params.namespace().clone();
        match payload.input {
            IdempotencyStoreInput::AcquireStageLease(req) => {
                let confirmations: Vec<CustodyCommitConfirmation> = req
                    .single_use_custody_inputs
                    .iter()
                    .map(|slot| CustodyCommitConfirmation {
                        slot_index: slot.slot_index(),
                        slot_form: slot.slot_form(),
                        payload_digest: KeyedDigest {
                            bytes: [0x33_u8; 64],
                        },
                        commit_receipt: build_single_use_commit_receipt(
                            SingleUseCommitReceiptOverrides::default(),
                        ),
                        encrypted_at_rest: slot.slot_form().requires_at_rest_encryption(),
                    })
                    .collect();
                let custody_slots = confirmations.iter().map(|c| c.slot_form).collect();
                let resp = StageLeaseOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageLeaseOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custody_slots,
                        expected_outcome_form: req.expected_outcome_form,
                    },
                    decision: StageLeaseAcquisitionDecision::LeaseGranted(Box::new(
                        StageLeaseGrant {
                            stage_key: req.stage_key,
                            active_fencing_token: FencingToken::initial(),
                            previous_lapsed_token: None,
                            granted_at_unix_millis: 1_700_000_000_000_u64,
                            lease_expires_at_unix_millis: 1_700_000_030_000_u64,
                            custody_confirmations: confirmations,
                        },
                    )),
                };
                Box::pin(ready(Ok(IdempotencyStoreOutput::StageLeaseOrReplay(
                    Box::new(resp),
                ))))
            }
            IdempotencyStoreInput::ResumeStageByKey(req) => {
                let slot_decl = match OutcomeOutputSlotDeclaration::try_new(
                    OutcomeOutputSlotDeclarationConstructorParams {
                        slot_index: 0_u16,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        single_use_custody_form: None,
                    },
                ) {
                    Ok(decl) => decl,
                    Err(_) => unreachable!("PublicMultiUse slot 0 is valid"),
                };
                let settled_at = req
                    .stage_key
                    .issued_at_unix_millis()
                    .max(1_700_000_000_000_u64);
                let slot = match SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                    slot_index: 0_u16,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    encoded_bytes: b"CONTRACT_SETTLED".to_vec(),
                }) {
                    Ok(s) => s,
                    Err(_) => unreachable!("non-empty PublicMultiUse slot is valid"),
                };
                let envelope = match SettlementOutcomeEnvelope::try_new(
                    SettlementOutcomeEnvelopeConstructorParams {
                        record_version: SettlementOutcomeRecordVersion::V1,
                        fencing_token: FencingToken::initial(),
                        settled_at_unix_millis: settled_at,
                        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
                    },
                ) {
                    Ok(env) => env,
                    Err(_) => unreachable!("OutputProducts envelope is valid"),
                };
                let fp = req.expected_fingerprint.unwrap_or_else(|| {
                    boundary_wrappers::idempotency_primitives::build_input_fingerprint(
                        Default::default(),
                    )
                });
                let record = match IdempotencyOutcomeRecord::try_new(
                    IdempotencyOutcomeRecordConstructorParams {
                        namespace: namespace.clone(),
                        stage_key: req.stage_key,
                        input_fingerprint: fp,
                        deduplication_identity: None,
                        envelope,
                        output_slot_declarations: vec![slot_decl],
                    },
                ) {
                    Ok(rec) => rec,
                    Err(_) => unreachable!("OutputProducts record is valid"),
                };
                let expected_outcome_form = req.expected_outcome_form.unwrap_or_else(|| {
                    match IdempotencyOutcomeRecordForm::try_new(
                        IdempotencyOutcomeRecordFormConstructorParams {
                            minimum_record_version: SettlementOutcomeRecordVersion::V1,
                            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                                output_slots: vec![slot_decl],
                            },
                        },
                    ) {
                        Ok(form) => form,
                        Err(_) => unreachable!("PublicMultiUse slot 0 outcome form is valid"),
                    }
                });
                let resp = StageResumedOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form,
                    },
                    decision: StageResumeDecision::SettledReplay(Box::new(SettledStageReplay {
                        outcome_record: record,
                        retention_expires_at_unix_millis: settled_at.saturating_add(60_000_u64),
                        output_slot_statuses: Vec::new(),
                    })),
                };
                Box::pin(ready(Ok(IdempotencyStoreOutput::StageResumedOrReplay(
                    Box::new(resp),
                ))))
            }
            IdempotencyStoreInput::SettleStageOutcome(req) => {
                let stage_key = req.outcome_record.stage_key();
                let IdempotencyStoreInputForm::SettleStageOutcome { outcome_form, .. } =
                    payload.input_form
                else {
                    unreachable!(
                        "SettleStageOutcome input always pairs with SettleStageOutcome input_form"
                    )
                };
                let resp = StageOutcomeSettledResponse {
                    output_form: IdempotencyStoreOutputForm::StageOutcomeSettled {
                        namespace,
                        scope_kind: stage_key.scope_kind(),
                        record_version: req.outcome_record.record_version(),
                        outcome_form,
                    },
                    stage_key,
                    settled_fencing_token: req.fencing_token,
                    outcome_kind: SettlementOutcomeKind::OutputProducts,
                    observed_fact_kind: None,
                    settled_at_unix_millis: req.outcome_record.settled_at_unix_millis(),
                    retention_expires_at_unix_millis: req
                        .outcome_record
                        .settled_at_unix_millis()
                        .saturating_add(60_000_u64),
                    output_custody_confirmations: Vec::new(),
                    released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(
                        Vec::new(),
                    ),
                };
                Box::pin(ready(Ok(IdempotencyStoreOutput::StageOutcomeSettled(
                    Box::new(resp),
                ))))
            }
            IdempotencyStoreInput::ListLapsedRecords(req) => {
                let resp = LapsedRecordsListedResponse {
                    output_form: IdempotencyStoreOutputForm::LapsedRecordsListed {
                        namespace,
                        table_kind: req.table_kind,
                        max_records: req.batch_limit,
                    },
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    observed_at_unix_millis: 1_700_000_000_000_u64,
                    entries: Vec::new(),
                    next_cursor: None,
                };
                Box::pin(ready(Ok(IdempotencyStoreOutput::LapsedRecordsListed(
                    Box::new(resp),
                ))))
            }
            IdempotencyStoreInput::RenewStageLease(_)
            | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
            | IdempotencyStoreInput::CheckpointSagaRun(_)
            | IdempotencyStoreInput::PurgeExpiredRecords(_) => {
                let receipt_refusal =
                    ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                        target: OperationScopedReceiptSlot::Universal {
                            operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
                            rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                        },
                        declaration_error: None,
                    });
                Box::pin(ready(Err(
                    IdempotencyStoreError::from_pre_custody_receipt_refusal(
                        PreCustodyReceiptRefusalErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            receipt_refusal,
                            unconsumed_single_use_slots: Vec::new(),
                        },
                    ),
                )))
            }
        }
    }
}

pub(super) fn make_contract_store_deps() -> IdempotencyStoreCallDeps {
    let member = build_idempotency_store_registered_member(
        Arc::new(ContractIdempotencyStorePort),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    })
}

pub(super) fn make_stateful_store_deps()
-> (IdempotencyStoreCallDeps, IdempotencyStorePortSubstitute) {
    let sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let member = build_idempotency_store_registered_member(
        Arc::new(sub.clone()),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    });
    (deps, sub)
}

pub(super) fn make_wired_remote_deps(
    idempotency_store: IdempotencyStoreCallDeps,
) -> Result<HedgedResolutionRemoteDeps, String> {
    Ok(HedgedResolutionRemoteDeps {
        idempotency_store,
        chain_forms: make_real_chain_forms_deps()?,
        quorum_view: make_quorum_view_deps()?,
        consumption_stage: build_consumption_stage_call_deps(
            ConsumptionStageCallDepsOverrides::default(),
        ),
        transport: make_transport_deps(),
        discovery: make_discovery_deps(),
        seed_host: make_seed_host_deps(),
        custody: make_custody_deps(),
        submission_members: make_submission_members(),
        cas_reconcile: None,
        seed_host_reconcile: None,
        custody_reconcile: None,
        submission_reconcile: None,
    })
}

pub(super) fn make_wired_stage(use_contract_store: bool) -> Result<HedgedResolutionStage, String> {
    let store_deps = if use_contract_store {
        make_contract_store_deps()
    } else {
        make_stateful_store_deps().0
    };
    let deps = HedgedResolutionDeps {
        local: make_local_deps()?,
        remote: Some(make_wired_remote_deps(store_deps)?),
    };
    let runtime_config =
        build_hedged_resolution_runtime_config(HedgedResolutionRuntimeConfigOverrides {
            local: Some(build_hedged_resolution_local_runtime_config(
                HedgedResolutionLocalRuntimeConfigOverrides::default(),
            )),
            remote: Some(Some(build_hedged_resolution_remote_runtime_config(
                HedgedResolutionRemoteRuntimeConfigOverrides::default(),
            ))),
        });
    HedgedResolutionStage::try_new(HedgedResolutionConstructorParams {
        settings: build_settings(SettingsConstructorParamsOverrides::default()),
        runtime_config,
        deps,
    })
    .map_err(|err| format!("stage try_new: {err}"))
}

pub(super) fn make_cache_only_stage() -> Result<HedgedResolutionStage, String> {
    let settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        automatic_grant_requests_consented: Some(false),
        ciphertext_prefetch_consented: Some(false),
        first_run_doubling_disclosed: Some(false),
        grant_batch: Some(None),
        prefetch: Some(None),
        ..SettingsConstructorParamsOverrides::default()
    });
    let runtime_config = HedgedResolutionRuntimeConfig {
        local: build_hedged_resolution_local_runtime_config(
            HedgedResolutionLocalRuntimeConfigOverrides::default(),
        ),
        remote: None,
    };
    let deps = HedgedResolutionDeps {
        local: make_local_deps()?,
        remote: None,
    };
    HedgedResolutionStage::try_new(HedgedResolutionConstructorParams {
        settings,
        runtime_config,
        deps,
    })
    .map_err(|err| format!("cache-only stage try_new: {err}"))
}
