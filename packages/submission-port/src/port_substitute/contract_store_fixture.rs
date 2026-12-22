//! Isolated `IdempotencyStorePortSubstitute` lapsed-lease custody fixture setup for `LapsedLeaseStoreReconciliation` (`XA-03`) in [`super::run_submission_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKey, IdempotencyScopeKind,
    InputFingerprint, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, InputFingerprintRecord, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ProtocolProductCustodySlotParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, build_idempotency_store_declaration,
    build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStoreSubstituteState,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use crate::declaration::{
    SubmissionDeclarationError, SubmissionDeduplicationKey, SubmissionOperationKind,
};

use super::contract_helpers::{
    CONTRACT_LEASE_DURATION_MILLIS, CONTRACT_LEASE_LAPSE_STEP_MILLIS,
    CONTRACT_RETENTION_DURATION_MILLIS,
};
use super::interface::{
    PORT_CONTRACT_STORE_WRAPPING_KEY_BYTES, SubmissionPortContractCheck,
    SubmissionPortContractViolation,
};

pub(super) struct StoreCustodyFixture {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) store_call_params: IdempotencyStoreCallParams,
    pub(super) input_fingerprint: InputFingerprint,
}

pub(super) async fn setup_lapsed_store_custody(
    initial_unix_millis: u64,
    stage_key: ExecutionStageIdempotencyKey,
    dedup: &SubmissionDeduplicationKey,
    signed_intent: SignedIntentProduct,
    outcome_record_version: SettlementOutcomeRecordVersion,
    check: SubmissionPortContractCheck,
) -> Result<StoreCustodyFixture, SubmissionPortContractViolation> {
    let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: PORT_CONTRACT_STORE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0x5A_u8; PORT_CONTRACT_STORE_WRAPPING_KEY_BYTES],
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::SecretWrapper(err)),
    })?;
    let store_decl: IdempotencyStoreDeclaration =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let substitute =
        IdempotencyStorePortSubstitute::try_new(IdempotencyStorePortSubstituteConstructorParams {
            declaration: store_decl.clone(),
            initial_state: IdempotencyStoreSubstituteState::Healthy,
            initial_unix_millis,
            wrapping_key,
            confined_namespace: None,
        })
        .map_err(
            |_| SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
            },
        )?;
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "submission.port.contract".to_owned(),
    })
    .map_err(
        |_| SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
    )?;
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: CONTRACT_LEASE_DURATION_MILLIS,
            retention_duration_millis: CONTRACT_RETENTION_DURATION_MILLIS,
        })
        .map_err(
            |_| SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
            },
        )?;
    let store_plan =
        IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
            namespace,
            admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
            admitted_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
            timing_policy,
        })
        .map_err(
            |_| SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
            },
        )?;
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl.clone(),
                port: Arc::new(substitute.clone()),
            },
        )]),
    };
    let store_call_params = IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params: store_plan.clone(),
    };

    let fp_record: InputFingerprintRecord = build_input_fingerprint_record(Default::default());
    let composite = fp_record.composite_fingerprint();
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: outcome_record_version,
            output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0,
                    slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                        MultiUseOutputCustodyMode::PublicCanonical,
                    ),
                },
            ),
        });
    let custody_form = SingleUseCustodySlotForm::SignedIntent(signed_intent.form_descriptor());
    let custody_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::SignedIntent(signed_intent),
        });
    let dedup_identity = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::ChainIntent {
            chain_id: dedup.chain_id().clone(),
            acting_principal: dedup.acting_identity().clone(),
            action_kind: dedup.action_kind(),
            intent_nonce: dedup.intent_nonce(),
        },
    )
    .map_err(
        |_| SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
    )?;
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fp_record.slots().iter().map(|s| s.slot_form()).collect(),
        custody_slots: vec![custody_form],
        deduplication_form: Some(dedup_identity.form_descriptor()),
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let _accepted_store_forms = accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: store_decl,
            plan_params: store_plan,
        },
        IdempotencyStoreAcceptancePayload {
            input_form: input_form.clone(),
            operation_slots: operation_slots.clone(),
        },
    )
    .map_err(
        |_| SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        },
    )?;
    let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaRun,
        correlation_id: [0x91_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x92_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: initial_unix_millis,
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::IdempotencyPrimitive(err)),
    })?;
    let acquire_out = call_idempotency_store(
        &store_deps,
        store_call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: initial_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: stage_key.into_stage_idempotency_key(),
                        input_fingerprint: fp_record,
                        single_use_custody_inputs: vec![custody_slot],
                        deduplication_identity: Some(dedup_identity),
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::IdempotencyStoreFailed {
            check,
            source: Box::new(source),
        },
    )?;
    if !matches!(acquire_out, IdempotencyStoreOutput::StageLeaseOrReplay(_)) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    }
    let _ = substitute
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: CONTRACT_LEASE_LAPSE_STEP_MILLIS,
            },
            AdvanceSubstituteClockPayload,
        )
        .map_err(
            |_| SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
            },
        )?;
    Ok(StoreCustodyFixture {
        substitute,
        store_deps,
        store_call_params,
        input_fingerprint: composite,
    })
}
