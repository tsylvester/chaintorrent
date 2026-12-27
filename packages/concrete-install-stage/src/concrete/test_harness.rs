//! Configurable in-memory `IIdempotencyStorePort` stub for `concrete` unit tests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, build_observed_service_settlement,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, build_keyed_digest};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, MultiUseOutputCustodyMode, ObservedSettlementOutcomeRecord,
    ObservedSettlementOutcomeRecordConstructorParams, OutcomeOutputSlotDeclaration,
    SingleUseCustodySlot, SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};
use idempotency_store_port::port::{
    CustodyCommitConfirmation, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePortParams,
    SettledOutputSlotClaimEntry, SettledOutputSlotStatus, SettledStageReplay,
};

use super::test_harness_store_ops::{handle_acquire, handle_resume, handle_settle};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StoreAcquireBehavior {
    GrantLease,
    SettledOutputReplay,
    SettledObservedFailureReplay,
    KeyPayloadMismatch,
    LiveLeaseConflict,
    ReplayedFailureError,
    GenericPreEffectError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StoreSettleBehavior {
    Succeed,
    AlreadySettledSameToken,
    SupersededToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StoreResumeBehavior {
    ReclaimValid,
    ReclaimNonMonotonicToken,
    SettledOutputReplay,
    SettledObservedFailureReplay,
    LiveLeaseConflict,
    KeyPayloadMismatch,
    ReplayedFailureError,
}

pub(super) struct ConfigurableStorePort {
    pub(super) acquire: StoreAcquireBehavior,
    pub(super) settle: StoreSettleBehavior,
    pub(super) resume: StoreResumeBehavior,
    pub(super) acquire_calls: Arc<AtomicUsize>,
    pub(super) settle_calls: Arc<AtomicUsize>,
    pub(super) resume_calls: Arc<AtomicUsize>,
}

impl ConfigurableStorePort {
    pub(super) fn new(
        acquire: StoreAcquireBehavior,
        settle: StoreSettleBehavior,
        resume: StoreResumeBehavior,
    ) -> Self {
        Self {
            acquire,
            settle,
            resume,
            acquire_calls: Arc::new(AtomicUsize::new(0)),
            settle_calls: Arc::new(AtomicUsize::new(0)),
            resume_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

pub(super) fn generic_store_err(
    operation_kind: IdempotencyStoreOperationKind,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
            identifier: IdempotencyStoreIdentifier::Redb,
        },
        unconsumed_single_use_slots,
    })
}

pub(super) fn build_settled_output_replay(
    namespace: IdempotencyNamespace,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    settled_at: u64,
    retention: u64,
) -> Option<SettledStageReplay> {
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: vec![0x01_u8],
    })
    .ok()?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: FencingToken::initial(),
        settled_at_unix_millis: settled_at,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .ok()?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace,
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .ok()?;
    Some(SettledStageReplay {
        outcome_record,
        retention_expires_at_unix_millis: settled_at.saturating_add(retention),
        output_slot_statuses: vec![SettledOutputSlotClaimEntry {
            declaration: slot_decl,
            status: SettledOutputSlotStatus::MultiUseAvailable,
        }],
    })
}

pub(super) fn build_observed_failure_record(
    namespace: IdempotencyNamespace,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    settled_at: u64,
) -> Option<ObservedSettlementOutcomeRecord> {
    let observed_settlement =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            ..Default::default()
        });
    ObservedSettlementOutcomeRecord::try_new(ObservedSettlementOutcomeRecordConstructorParams {
        namespace,
        stage_key,
        input_fingerprint,
        deduplication_identity: None,
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: FencingToken::initial(),
        settled_at_unix_millis: settled_at,
        observed_settlement,
    })
    .ok()
}

pub(super) fn build_commit_confirmation(
    slot_index: u16,
    slot_form: SingleUseCustodySlotForm,
) -> CustodyCommitConfirmation {
    let payload_digest: KeyedDigest = build_keyed_digest(Default::default());
    let form_descriptor = match slot_form {
        SingleUseCustodySlotForm::RawWrapper(f) => Some(f),
        SingleUseCustodySlotForm::DeploymentAllocation(_)
        | SingleUseCustodySlotForm::IssuanceSecret(_)
        | SingleUseCustodySlotForm::SignedIntent(_)
        | SingleUseCustodySlotForm::ClaimVoucher(_) => None,
    };
    CustodyCommitConfirmation {
        slot_index,
        slot_form,
        payload_digest,
        commit_receipt: build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor,
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        }),
        encrypted_at_rest: slot_form.requires_at_rest_encryption(),
    }
}

impl IIdempotencyStorePort for ConfigurableStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let acquire_mode = self.acquire;
        let settle_mode = self.settle;
        let resume_mode = self.resume;
        let acquire_calls = Arc::clone(&self.acquire_calls);
        let settle_calls = Arc::clone(&self.settle_calls);
        let resume_calls = Arc::clone(&self.resume_calls);
        Box::pin(async move {
            let namespace = params.plan_params.namespace().clone();
            let lease_ttl = params.plan_params.timing_policy().lease_duration_millis();
            let retention = params
                .plan_params
                .timing_policy()
                .retention_duration_millis();
            match payload.input {
                IdempotencyStoreInput::AcquireStageLease(req) => {
                    acquire_calls.fetch_add(1, Ordering::SeqCst);
                    handle_acquire(acquire_mode, namespace, lease_ttl, retention, *req)
                }
                IdempotencyStoreInput::ResumeStageByKey(req) => {
                    resume_calls.fetch_add(1, Ordering::SeqCst);
                    handle_resume(resume_mode, namespace, lease_ttl, retention, *req)
                }
                IdempotencyStoreInput::SettleStageOutcome(req) => {
                    settle_calls.fetch_add(1, Ordering::SeqCst);
                    handle_settle(settle_mode, namespace, retention, *req)
                }
                IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => Err(generic_store_err(
                    payload.input_form.operation_kind(),
                    Vec::new(),
                )),
            }
        })
    }
}

pub(super) fn store_deps_with(port: Arc<ConfigurableStorePort>) -> IdempotencyStoreCallDeps {
    let decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                port,
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(decl),
                },
            ),
        )]),
    }
}
