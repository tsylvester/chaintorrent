//! Production inner-port payload builders for idempotency-store, chain-forms, and submission calls inside [`super`].

use std::collections::{BTreeSet, VecDeque};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, IdempotencyScopeKind, InputFingerprint,
    OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use chain_forms_port::call::ChainFormsCallPayload;
use chain_forms_port::error::{
    ChainFormsError, ChainFormsErrorParams, ChainFormsFailureClassification,
    ChainFormsSingleUseInput,
};
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ExtractSignedIntentTranscriptInput,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, DerivedTablePlanParams, IdempotencyOutcomeArmForm,
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, InputFingerprintRecord, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, ProtocolProductCustodySlotParams,
    SingleSlotInputFingerprintParams, SingleUseCustodySlot,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStorePayload,
    ListLapsedRecordsRequest, SettleStageOutcomeRequest,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::TlsProfileDescriptor;
use resolution_stage_port::declaration::ResolutionOperatingMode;
use submission_port::declaration::SubmissionDeduplicationKey;
use submission_port::port::{
    SubmissionInvocationEnvelope, SubmissionKeyedRequest, SubmissionPortPayload,
};

use crate::error::HedgedResolutionError;

use super::payloads_local::mode_mismatch_err;

fn default_hedged_err() -> HedgedResolutionError {
    mode_mismatch_err(ResolutionOperatingMode::DefaultHedged)
}

fn make_saga_run_key(
    stage_key: StageIdempotencyKey,
) -> Result<StageIdempotencyKey, HedgedResolutionError> {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaRun,
        correlation_id: *stage_key.correlation_id(),
        stage_identity_digest: *stage_key.stage_identity_digest(),
        issued_at_unix_millis: stage_key.issued_at_unix_millis(),
    })
    .map_err(|_| default_hedged_err())
}

/// Builds a `ChainFormsCallPayload` for `ExtractSignedIntentTranscript`.
pub(super) fn build_extract_signed_intent_payload(
    signed_intent: SignedIntentProduct,
    idempotency_key: StageIdempotencyKey,
) -> ChainFormsCallPayload {
    ChainFormsCallPayload {
        idempotency_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptInput {
                signed_intent,
            }),
        ),
    }
}

/// Derives an operation-aligned `IdempotencyStoreCallParams` preserving holder namespace and timing policy.
pub(super) fn derive_idempotency_call_params(
    base: &IdempotencyStoreCallParams,
    operation: IdempotencyStoreOperationKind,
) -> IdempotencyStoreCallParams {
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: base.plan_params.namespace().clone(),
        timing_policy: base.plan_params.timing_policy(),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: operation,
        additional_operations: BTreeSet::new(),
    });
    IdempotencyStoreCallParams {
        identifier: base.identifier,
        plan_params,
    }
}

/// Builds an `IdempotencyStoreCallPayload` for `AcquireStageLease` taking durable custody of `signed_intents`.
pub(super) fn build_acquire_lease_payload(
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    signed_intents: Vec<SignedIntentProduct>,
    call_started_at_unix_millis: u64,
) -> Result<IdempotencyStoreCallPayload, HedgedResolutionError> {
    let mut custody_slots = Vec::with_capacity(signed_intents.len());
    let mut custody_slot_forms = Vec::with_capacity(signed_intents.len());
    for (idx, intent) in signed_intents.into_iter().enumerate() {
        let slot_index = u16::try_from(idx).map_err(|_| default_hedged_err())?;
        let slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index,
            product: CustodyEligibleProtocolProduct::SignedIntent(intent),
        });
        custody_slot_forms.push(slot.slot_form());
        custody_slots.push(slot);
    }

    let fp_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 64_usize,
    };
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: fp_slot_form,
        slot_digest: KeyedDigest {
            bytes: *input_fingerprint.as_bytes(),
        },
    })
    .map_err(|_| default_hedged_err())?;
    let input_fp_record =
        InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint: input_fingerprint,
            slot: fp_slot,
        });

    let output_slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .map_err(|_| default_hedged_err())?;
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![output_slot_decl],
            },
        })
        .map_err(|_| default_hedged_err())?;

    let scope_kind = stage_key.scope_kind();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind,
        fingerprint_slots: vec![fp_slot_form],
        custody_slots: custody_slot_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let run_key = make_saga_run_key(stage_key)?;

    Ok(IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: call_started_at_unix_millis.max(1_u64),
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: input_fp_record,
                single_use_custody_inputs: custody_slots,
                deduplication_identity: None,
                expected_outcome_form,
            })),
        },
    })
}

/// Builds an `IdempotencyStoreCallPayload` for `SettleStageOutcome` with data-only `OutputProducts`.
pub(super) fn build_settle_outcome_payload(
    base_params: &IdempotencyStoreCallParams,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    settled_at_unix_millis: u64,
    encoded_outcome_bytes: Vec<u8>,
) -> Result<IdempotencyStoreCallPayload, HedgedResolutionError> {
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .map_err(|_| default_hedged_err())?;
    let outcome_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            },
        })
        .map_err(|_| default_hedged_err())?;
    let settled_at = settled_at_unix_millis
        .max(stage_key.issued_at_unix_millis())
        .max(1_u64);
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token,
        settled_at_unix_millis: settled_at,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![
                SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                    slot_index: 0_u16,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    encoded_bytes: encoded_outcome_bytes,
                })
                .map_err(|_| default_hedged_err())?,
            ],
        },
    })
    .map_err(|_| default_hedged_err())?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: base_params.plan_params.namespace().clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .map_err(|_| default_hedged_err())?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    let run_key = make_saga_run_key(stage_key)?;
    Ok(IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: settled_at,
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    })
}

/// Builds an `IdempotencyStoreCallPayload` for read-only `ListLapsedRecords` active readiness probing.
pub(super) fn build_list_lapsed_probe_payload(
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
) -> Result<IdempotencyStoreCallPayload, HedgedResolutionError> {
    let operation_slots = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: 1_u16,
    };
    let input_form: IdempotencyStoreInputForm = operation_slots.to_input_form();
    let run_key = make_saga_run_key(stage_key)?;
    Ok(IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: call_started_at_unix_millis.max(1_u64),
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: 1_u16,
                resume_after_key: None,
                filter: None,
            })),
        },
    })
}

/// Builds a `SubmissionPortPayload` submitting a custodied sponsored intent under `fencing_token`.
pub(super) fn build_submission_custody_resume_payload(
    execution_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    deduplication_key: SubmissionDeduplicationKey,
    tls_profile: TlsProfileDescriptor,
) -> SubmissionPortPayload {
    SubmissionPortPayload {
        idempotency_key: execution_key,
        fencing_token: Some(fencing_token),
        input_fingerprint: Some(input_fingerprint),
        envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
            deduplication_key,
            tls_profile,
        }),
    }
}

/// Drains `SignedIntentProduct` entries from `ChainFormsError::into_parts` while preserving the error without single-use inputs.
pub(super) fn split_chain_forms_error(
    err: ChainFormsError,
    remaining: VecDeque<SignedIntentProduct>,
    validated: Vec<SignedIntentProduct>,
) -> (ChainFormsError, Vec<SignedIntentProduct>) {
    let parts = err.into_parts();
    let mut all_intents = validated;
    for item in parts.unconsumed_inputs {
        if let ChainFormsSingleUseInput::SignedIntent(intent) = item {
            all_intents.push(intent);
        }
    }
    all_intents.extend(remaining);
    let err_without_inputs = ChainFormsError::new(ChainFormsErrorParams {
        context: parts.context,
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: parts.disposition,
            cause: parts.cause,
        },
    });
    (err_without_inputs, all_intents)
}
