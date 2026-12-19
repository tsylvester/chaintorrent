//! Reusable `test-support` builders for stage-lease, single-use custody, and data-only outcome settlement request and response types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, SettlementOutcomePayload,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, build_keyed_digest};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, IssuanceSecretFormDescriptor,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_EVM_SIGNED_INTENT_ENCODED_BYTES, MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
    PQ_CLAIM_VOUCHER_ENCODED_BYTES, SignedIntentFormDescriptor,
};

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormOverrides, IdempotencyStoreOutputForm, InputFingerprintRecord,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm, build_idempotency_namespace, build_idempotency_outcome_record,
    build_idempotency_outcome_record_form, build_input_fingerprint_record,
    build_outcome_output_slot_declaration,
};

use super::interface::{
    AcquireStageLeaseRequest, CustodyCommitConfirmation, ResumeStageByKeyRequest,
    ResumedInFlightStage, SettledOutputSlotClaimEntry, SettledOutputSlotStatus, SettledStageReplay,
    StageLeaseAcquisitionDecision, StageLeaseGrant, StageLeaseOrReplayResponse,
    StageResumeDecision, StageResumedOrReplayResponse,
};

const DEFAULT_GRANT_OFFSET_MILLIS: u64 = 100;
pub(super) const DEFAULT_LEASE_DURATION_MILLIS: u64 = 5_000;
pub(super) const DEFAULT_RETENTION_DURATION_MILLIS: u64 = 86_400_000;

pub(super) fn build_stage_only_key(
    key_override: Option<StageIdempotencyKey>,
) -> StageIdempotencyKey {
    key_override.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            ..Default::default()
        })
    })
}

pub(super) const fn default_custody_slot_form(encrypted: bool) -> SingleUseCustodySlotForm {
    if encrypted {
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        )
    } else {
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712)
    }
}

const fn single_use_form_for_custody_slot(
    slot_form: SingleUseCustodySlotForm,
) -> SingleUseFormDescriptor {
    match slot_form {
        SingleUseCustodySlotForm::RawWrapper(form) => form,
        SingleUseCustodySlotForm::DeploymentAllocation(form) => form.single_use_form_descriptor(),
        SingleUseCustodySlotForm::IssuanceSecret(form) => {
            let declared_byte_length = match form {
                IssuanceSecretFormDescriptor::C12MpCat5Asset
                | IssuanceSecretFormDescriptor::C12MpCat3Asset => {
                    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES
                }
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
                | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
                | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
                | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
                    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES
                }
                IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
                    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES
                }
            };
            form.identity_scope().to_single_use_form_descriptor(
                SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length,
                },
            )
        }
        SingleUseCustodySlotForm::SignedIntent(form) => {
            let declared_byte_length = match form {
                SignedIntentFormDescriptor::EvmEip712 => MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
                SignedIntentFormDescriptor::PqNativeMlDsa87 => MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
            };
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length,
            }
        }
        SingleUseCustodySlotForm::ClaimVoucher(form) => {
            let declared_byte_length = match form {
                ClaimVoucherFormDescriptor::BaseDualSigned => {
                    MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES
                }
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => PQ_CLAIM_VOUCHER_ENCODED_BYTES,
            };
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length,
            }
        }
    }
}

pub(super) fn outcome_form_for_record(
    record: &IdempotencyOutcomeRecord,
) -> IdempotencyOutcomeRecordForm {
    let arm_form = match record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { .. } => {
            IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: record.output_slot_declarations().to_vec(),
            }
        }
        SettlementOutcomePayload::ObservedSettlement(observed) => {
            IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(observed.fact_kind()),
            }
        }
    };
    build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
        minimum_record_version: Some(record.record_version()),
        arm_form: Some(arm_form),
    })
}

/// Optional field overrides for [`build_custody_commit_confirmation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CustodyCommitConfirmationOverrides {
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`SingleUseCustodySlotForm`].
    pub slot_form: Option<SingleUseCustodySlotForm>,
    /// Optional replacement [`KeyedDigest`].
    pub payload_digest: Option<KeyedDigest>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `encrypted_at_rest`.
    pub encrypted_at_rest: Option<bool>,
}

/// Builds a valid [`CustodyCommitConfirmation`].
#[must_use]
pub fn build_custody_commit_confirmation(
    overrides: CustodyCommitConfirmationOverrides,
) -> CustodyCommitConfirmation {
    let slot_form = overrides
        .slot_form
        .unwrap_or_else(|| default_custody_slot_form(overrides.encrypted_at_rest.unwrap_or(true)));
    let encrypted_at_rest = overrides
        .encrypted_at_rest
        .unwrap_or_else(|| slot_form.requires_at_rest_encryption());
    let commit_receipt = overrides.commit_receipt.unwrap_or_else(|| {
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(single_use_form_for_custody_slot(slot_form)),
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        })
    });
    CustodyCommitConfirmation {
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        slot_form,
        payload_digest: overrides
            .payload_digest
            .unwrap_or_else(|| build_keyed_digest(Default::default())),
        commit_receipt,
        encrypted_at_rest,
    }
}

/// Optional field overrides for [`build_settled_output_slot_claim_entry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SettledOutputSlotClaimEntryOverrides {
    /// Optional replacement [`OutcomeOutputSlotDeclaration`].
    pub declaration: Option<OutcomeOutputSlotDeclaration>,
    /// Optional replacement [`SettledOutputSlotStatus`].
    pub status: Option<SettledOutputSlotStatus>,
}

/// Builds a valid [`SettledOutputSlotClaimEntry`].
#[must_use]
pub fn build_settled_output_slot_claim_entry(
    overrides: SettledOutputSlotClaimEntryOverrides,
) -> SettledOutputSlotClaimEntry {
    let declaration = overrides
        .declaration
        .unwrap_or_else(|| build_outcome_output_slot_declaration(Default::default()));
    let status = overrides.status.unwrap_or_else(|| {
        if declaration.custody_mode().is_single_use() {
            SettledOutputSlotStatus::SingleUseUnclaimed
        } else {
            SettledOutputSlotStatus::MultiUseAvailable
        }
    });
    SettledOutputSlotClaimEntry {
        declaration,
        status,
    }
}

/// Optional field overrides for [`build_acquire_stage_lease_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AcquireStageLeaseRequestOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`InputFingerprintRecord`].
    pub input_fingerprint: Option<InputFingerprintRecord>,
    /// Optional replacement move-only `Vec<SingleUseCustodySlot>`.
    pub single_use_custody_inputs: Option<Vec<SingleUseCustodySlot>>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>`.
    pub deduplication_identity: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional replacement [`IdempotencyOutcomeRecordForm`].
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
}

/// Builds a valid move-only [`AcquireStageLeaseRequest`].
#[must_use]
pub fn build_acquire_stage_lease_request(
    overrides: AcquireStageLeaseRequestOverrides,
) -> AcquireStageLeaseRequest {
    AcquireStageLeaseRequest {
        stage_key: build_stage_only_key(overrides.stage_key),
        input_fingerprint: overrides
            .input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint_record(Default::default())),
        single_use_custody_inputs: overrides.single_use_custody_inputs.unwrap_or_default(),
        deduplication_identity: overrides.deduplication_identity.unwrap_or(None),
        expected_outcome_form: overrides
            .expected_outcome_form
            .unwrap_or_else(|| build_idempotency_outcome_record_form(Default::default())),
    }
}

/// Optional field overrides for [`build_stage_lease_grant`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageLeaseGrantOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional explicit `Option<FencingToken>` for `previous_lapsed_token`.
    pub previous_lapsed_token: Option<Option<FencingToken>>,
    /// Optional replacement `granted_at_unix_millis`.
    pub granted_at_unix_millis: Option<u64>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `Vec<CustodyCommitConfirmation>`.
    pub custody_confirmations: Option<Vec<CustodyCommitConfirmation>>,
}

/// Builds a valid [`StageLeaseGrant`].
#[must_use]
pub fn build_stage_lease_grant(overrides: StageLeaseGrantOverrides) -> StageLeaseGrant {
    let stage_key = build_stage_only_key(overrides.stage_key);
    let previous_lapsed_token = overrides.previous_lapsed_token.unwrap_or(None);
    let active_fencing_token =
        overrides
            .active_fencing_token
            .unwrap_or_else(|| match previous_lapsed_token {
                Some(prev) => prev.advance().unwrap_or_else(|_| FencingToken::initial()),
                None => FencingToken::initial(),
            });
    let granted_at_unix_millis = overrides.granted_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_GRANT_OFFSET_MILLIS)
    });
    let lease_expires_at_unix_millis = overrides
        .lease_expires_at_unix_millis
        .unwrap_or_else(|| granted_at_unix_millis.saturating_add(DEFAULT_LEASE_DURATION_MILLIS));
    StageLeaseGrant {
        stage_key,
        active_fencing_token,
        previous_lapsed_token,
        granted_at_unix_millis,
        lease_expires_at_unix_millis,
        custody_confirmations: overrides.custody_confirmations.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_settled_stage_replay`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettledStageReplayOverrides {
    /// Optional replacement [`IdempotencyOutcomeRecord`].
    pub outcome_record: Option<IdempotencyOutcomeRecord>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `Vec<SettledOutputSlotClaimEntry>`.
    pub output_slot_statuses: Option<Vec<SettledOutputSlotClaimEntry>>,
}

/// Builds a valid [`SettledStageReplay`] with `output_slot_statuses` aligned to `outcome_record.output_slot_declarations()`.
#[must_use]
pub fn build_settled_stage_replay(overrides: SettledStageReplayOverrides) -> SettledStageReplay {
    let outcome_record = overrides
        .outcome_record
        .unwrap_or_else(|| build_idempotency_outcome_record(Default::default()));
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or_else(|| {
            outcome_record
                .settled_at_unix_millis()
                .saturating_add(DEFAULT_RETENTION_DURATION_MILLIS)
        });
    let output_slot_statuses = overrides.output_slot_statuses.unwrap_or_else(|| {
        outcome_record
            .output_slot_declarations()
            .iter()
            .copied()
            .map(|declaration| {
                build_settled_output_slot_claim_entry(SettledOutputSlotClaimEntryOverrides {
                    declaration: Some(declaration),
                    status: None,
                })
            })
            .collect()
    });
    SettledStageReplay {
        outcome_record,
        retention_expires_at_unix_millis,
        output_slot_statuses,
    }
}

/// Optional field overrides for [`build_stage_lease_acquisition_decision`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageLeaseAcquisitionDecisionOverrides {
    /// Optional explicit [`StageLeaseAcquisitionDecision`].
    pub decision: Option<StageLeaseAcquisitionDecision>,
}

/// Builds a valid [`StageLeaseAcquisitionDecision`].
#[must_use]
pub fn build_stage_lease_acquisition_decision(
    overrides: StageLeaseAcquisitionDecisionOverrides,
) -> StageLeaseAcquisitionDecision {
    overrides.decision.unwrap_or_else(|| {
        StageLeaseAcquisitionDecision::LeaseGranted(Box::new(build_stage_lease_grant(
            Default::default(),
        )))
    })
}

/// Optional field overrides for [`build_stage_lease_or_replay_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageLeaseOrReplayResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement [`StageLeaseAcquisitionDecision`].
    pub decision: Option<StageLeaseAcquisitionDecision>,
}

/// Builds a valid [`StageLeaseOrReplayResponse`].
#[must_use]
pub fn build_stage_lease_or_replay_response(
    overrides: StageLeaseOrReplayResponseOverrides,
) -> StageLeaseOrReplayResponse {
    let decision = overrides
        .decision
        .unwrap_or_else(|| build_stage_lease_acquisition_decision(Default::default()));
    let output_form = overrides.output_form.unwrap_or_else(|| match &decision {
        StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
            IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace: build_idempotency_namespace(Default::default()),
                scope_kind: grant.stage_key.scope_kind(),
                custody_slots: grant
                    .custody_confirmations
                    .iter()
                    .map(|entry| entry.slot_form)
                    .collect(),
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        StageLeaseAcquisitionDecision::SettledReplay(replay) => {
            IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace: replay.outcome_record.namespace().clone(),
                scope_kind: replay.outcome_record.stage_key().scope_kind(),
                custody_slots: Vec::new(),
                expected_outcome_form: outcome_form_for_record(&replay.outcome_record),
            }
        }
    });
    StageLeaseOrReplayResponse {
        output_form,
        decision,
    }
}

/// Optional field overrides for [`build_resume_stage_by_key_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResumeStageByKeyRequestOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional explicit `Option<InputFingerprint>`.
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional explicit `Option<IdempotencyOutcomeRecordForm>`.
    pub expected_outcome_form: Option<Option<IdempotencyOutcomeRecordForm>>,
}

/// Builds a valid [`ResumeStageByKeyRequest`].
#[must_use]
pub fn build_resume_stage_by_key_request(
    overrides: ResumeStageByKeyRequestOverrides,
) -> ResumeStageByKeyRequest {
    ResumeStageByKeyRequest {
        stage_key: build_stage_only_key(overrides.stage_key),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        expected_outcome_form: overrides.expected_outcome_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_resumed_in_flight_stage`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResumedInFlightStageOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `granted_at_unix_millis`.
    pub granted_at_unix_millis: Option<u64>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement [`InputFingerprintRecord`].
    pub recorded_fingerprint: Option<InputFingerprintRecord>,
    /// Optional explicit `Option<ServiceDeduplicationIdentity>`.
    pub recorded_deduplication: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional replacement move-only `Vec<SingleUseCustodySlot>`.
    pub in_flight_custody_slots: Option<Vec<SingleUseCustodySlot>>,
}

/// Builds a valid move-only [`ResumedInFlightStage`] with a monotonically advanced [`FencingToken`].
#[must_use]
pub fn build_resumed_in_flight_stage(
    overrides: ResumedInFlightStageOverrides,
) -> ResumedInFlightStage {
    let stage_key = build_stage_only_key(overrides.stage_key);
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let active_fencing_token = overrides.active_fencing_token.unwrap_or_else(|| {
        previous_lapsed_token
            .advance()
            .expect("default initial FencingToken advances monotonically to sequence 2")
    });
    let granted_at_unix_millis = overrides.granted_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_GRANT_OFFSET_MILLIS)
            .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
    });
    let lease_expires_at_unix_millis = overrides
        .lease_expires_at_unix_millis
        .unwrap_or_else(|| granted_at_unix_millis.saturating_add(DEFAULT_LEASE_DURATION_MILLIS));
    ResumedInFlightStage {
        stage_key,
        active_fencing_token,
        previous_lapsed_token,
        granted_at_unix_millis,
        lease_expires_at_unix_millis,
        recorded_fingerprint: overrides
            .recorded_fingerprint
            .unwrap_or_else(|| build_input_fingerprint_record(Default::default())),
        recorded_deduplication: overrides.recorded_deduplication.unwrap_or(None),
        in_flight_custody_slots: overrides.in_flight_custody_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_stage_resume_decision`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StageResumeDecisionOverrides {
    /// Optional explicit move-only [`StageResumeDecision`].
    pub decision: Option<StageResumeDecision>,
}

/// Builds a valid move-only [`StageResumeDecision`].
#[must_use]
pub fn build_stage_resume_decision(overrides: StageResumeDecisionOverrides) -> StageResumeDecision {
    overrides.decision.unwrap_or_else(|| {
        StageResumeDecision::ReclaimedInFlight(Box::new(build_resumed_in_flight_stage(
            Default::default(),
        )))
    })
}

/// Optional field overrides for [`build_stage_resumed_or_replay_response`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StageResumedOrReplayResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement move-only [`StageResumeDecision`].
    pub decision: Option<StageResumeDecision>,
}

/// Builds a valid move-only [`StageResumedOrReplayResponse`].
#[must_use]
pub fn build_stage_resumed_or_replay_response(
    overrides: StageResumedOrReplayResponseOverrides,
) -> StageResumedOrReplayResponse {
    let decision = overrides
        .decision
        .unwrap_or_else(|| build_stage_resume_decision(Default::default()));
    let output_form = overrides.output_form.unwrap_or_else(|| match &decision {
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: build_idempotency_namespace(Default::default()),
                scope_kind: resumed.stage_key.scope_kind(),
                custodied_input_slots: resumed
                    .in_flight_custody_slots
                    .iter()
                    .map(SingleUseCustodySlot::slot_form)
                    .collect(),
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        StageResumeDecision::SettledReplay(replay) => {
            IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: replay.outcome_record.namespace().clone(),
                scope_kind: replay.outcome_record.stage_key().scope_kind(),
                custodied_input_slots: Vec::new(),
                expected_outcome_form: outcome_form_for_record(&replay.outcome_record),
            }
        }
    });
    StageResumedOrReplayResponse {
        output_form,
        decision,
    }
}
