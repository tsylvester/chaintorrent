//! Lease-fenced `idempotency-store-port/call` (`AcquireStageLease`, `ResumeStageByKey`,
//! `SettleStageOutcome`) and `IdempotencyStoreError` -> `SeedHostError` mapping for [`super`] (`XA-03@v2`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, InputFingerprint,
    OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, InputFingerprintRecord,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
    SingleOutputOutcomeFormParams, SingleSlotInputFingerprintParams, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, IdempotencyStoreRefusalDetail,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
    StageLeaseAcquisitionDecision, StageResumeDecision,
};
use protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES;
use protocol_products::merkle_commitment::MerkleRoot;
use seed_host_port::declaration::{
    SeedHostIdentifier, SeedHostOperationKind, SeedHostSingleUseTicket,
};
use seed_host_port::error::{
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostKeyPayloadMismatch,
    SeedHostLeaseTokenFailurePhase, SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
    SeedHostRecoverableValueRefusal, SeedHostReplayDisposition,
};
use tracing::Span;

use crate::error::{OwnedIdempotencyStoreDependencyErrorParams, OwnedSeedHostError};

use super::interface::{
    OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION, OWNED_SEED_HOST_OUTCOME_SLOT_INDEX,
    OwnedSeedHostAdapter,
};
use super::invoke_helpers::build_custodied_ticket_slot;
use super::telemetry::emit_lease_conflict;

pub(super) struct AcquireStageLeaseParams {
    pub(super) operation: SeedHostOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) wall_unix_millis: u64,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) target_root: Option<MerkleRoot>,
    pub(super) ticket_form: Option<SingleUseFormDescriptor>,
    pub(super) ticket_digest: Option<KeyedDigest>,
}

pub(super) struct SettleStageOutcomeParams {
    pub(super) operation: SeedHostOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) wall_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) target_root: Option<MerkleRoot>,
    pub(super) total_held_bytes: u64,
}

pub(super) enum StoreLeaseDecision {
    LeaseGranted { fencing_token: FencingToken },
    SettledReplay,
}

pub(super) enum StoreResumeDecision {
    Reclaimed { fencing_token: FencingToken },
    SettledReplay,
}

pub(super) fn build_public_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: OWNED_SEED_HOST_OUTCOME_SLOT_INDEX,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        }),
    })
}

impl OwnedSeedHostAdapter {
    fn build_store_plan_params(&self) -> IdempotencyStorePlanParams {
        IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: self.store_namespace.clone(),
            timing_policy: self.store_timing_policy,
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::RenewStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        })
    }

    fn build_store_execution_context(
        stage_key: &StageIdempotencyKey,
        wall_unix_millis: u64,
    ) -> IdempotencyCallExecutionContext {
        let effective_now = wall_unix_millis
            .max(stage_key.issued_at_unix_millis())
            .max(1_u64);
        let mut run_digest = [0xA1_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
        run_digest[..CORRELATION_ID_BYTE_LENGTH].copy_from_slice(stage_key.correlation_id());
        let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::SagaRun,
            correlation_id: *stage_key.correlation_id(),
            stage_identity_digest: run_digest,
            issued_at_unix_millis: effective_now,
        })
        .unwrap_or(*stage_key);
        IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: effective_now,
        }
    }

    pub(super) fn map_store_error(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        owned_err: OwnedSeedHostError,
        unconsumed_ticket: Option<SeedHostSingleUseTicket>,
        is_post_or_in_flight: bool,
    ) -> SeedHostError {
        if let Some(store_err) = owned_err.idempotency_store_error()
            && let Some(refusal) = store_err.refusal_detail()
        {
            match refusal {
                IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx) => {
                    emit_lease_conflict(invoke_span, "live_lease_conflict");
                    return SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::PreEffectRefusal {
                            disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                            member_id: Some(SeedHostIdentifier::Owned),
                            refusal: SeedHostPreEffectRefusal::LiveLeaseConflict {
                                stage_key,
                                active_fencing_token: ctx.active_fencing_token(),
                            },
                            unconsumed_single_use_ticket: unconsumed_ticket,
                        },
                    });
                }
                IdempotencyStoreRefusalDetail::KeyPayloadMismatch(ctx) => {
                    emit_lease_conflict(invoke_span, "key_payload_mismatch");
                    return SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                            member_id: Some(SeedHostIdentifier::Owned),
                            refusal: SeedHostRecoverableValueRefusal::KeyPayloadMismatch(Box::new(
                                SeedHostKeyPayloadMismatch {
                                    stage_key,
                                    recorded_fingerprint: ctx.recorded_fingerprint(),
                                    presented_fingerprint: ctx.presented_fingerprint(),
                                },
                            )),
                            unconsumed_single_use_ticket: unconsumed_ticket,
                        },
                    });
                }
                IdempotencyStoreRefusalDetail::SupersededFencingToken(ctx) => {
                    emit_lease_conflict(invoke_span, "superseded_fencing_token");
                    return SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::SupersededLeaseToken {
                            member_id: Some(SeedHostIdentifier::Owned),
                            stage_key,
                            presented_token: ctx.presented_token(),
                            current_grant: ctx.current_grant(),
                            phase: if is_post_or_in_flight {
                                SeedHostLeaseTokenFailurePhase::AmbiguousInFlight
                            } else {
                                SeedHostLeaseTokenFailurePhase::PreEffect {
                                    unconsumed_single_use_ticket: unconsumed_ticket,
                                }
                            },
                        },
                    });
                }
                IdempotencyStoreRefusalDetail::RecordNotFound(_) => {
                    emit_lease_conflict(invoke_span, "record_not_found");
                    return SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::PreEffectRefusal {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            member_id: Some(SeedHostIdentifier::Owned),
                            refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
                            unconsumed_single_use_ticket: unconsumed_ticket,
                        },
                    });
                }
                IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {
                    emit_lease_conflict(invoke_span, "already_claimed_single_use_output");
                    return SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::AlreadyClaimedSingleUseOutput {
                            member_id: Some(SeedHostIdentifier::Owned),
                            stage_key,
                            ticket_form: SingleUseFormDescriptor::PublicUnscoped {
                                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                                declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                            },
                        },
                    });
                }
                IdempotencyStoreRefusalDetail::ReplayedFailure(observed) => {
                    emit_lease_conflict(invoke_span, "replayed_failure");
                    return SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::ReplayedFailure {
                            member_id: Some(SeedHostIdentifier::Owned),
                            stage_key,
                            outcome: Box::new(observed.record().envelope().clone()),
                            disposition: SeedHostReplayDisposition::SettledPostEffect,
                        },
                    });
                }
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_) => {}
            }
        }
        let attached = match unconsumed_ticket {
            Some(t) if !is_post_or_in_flight => match owned_err.try_with_unconsumed_ticket(t) {
                Ok(e) => e,
                Err(attach_err) => attach_err.into_parts().error,
            },
            _ => owned_err,
        };
        attached.into_seed_host_error()
    }

    pub(super) async fn acquire_stage_lease(
        &self,
        invoke_span: &Span,
        params: AcquireStageLeaseParams,
    ) -> Result<StoreLeaseDecision, OwnedSeedHostError> {
        let AcquireStageLeaseParams {
            operation,
            stage_key,
            wall_unix_millis,
            input_fingerprint,
            target_root,
            ticket_form,
            ticket_digest,
        } = params;
        let store_plan_params = self.build_store_plan_params();
        let execution_context = Self::build_store_execution_context(&stage_key, wall_unix_millis);
        let expected_outcome_form = build_public_outcome_form();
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
        .map_err(|decl_err| {
            let refusal =
                ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    declaration_error: Some(decl_err),
                });
            let src = IdempotencyStoreError::from_pre_custody_receipt_refusal(
                PreCustodyReceiptRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    receipt_refusal: refusal,
                    unconsumed_single_use_slots: Vec::new(),
                },
            );
            OwnedSeedHostError::from_idempotency_store_error(
                OwnedIdempotencyStoreDependencyErrorParams {
                    operation: Some(operation),
                    store_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                    source: src,
                },
            )
        })?;
        let fp_record =
            InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
                composite_fingerprint: input_fingerprint,
                slot: fp_slot,
            });
        let dedup_id = target_root.map(|artifact_root| {
            ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::MerkleArtifact { artifact_root },
                },
            )
        });
        let deduplication_form = dedup_id
            .as_ref()
            .map(ServiceDeduplicationIdentity::form_descriptor);

        let mut custodied_slot_forms = Vec::new();
        let mut custodied_slots = Vec::new();
        if let (Some(tf), Some(td)) = (ticket_form, ticket_digest)
            && let Some(slot) = build_custodied_ticket_slot(tf, td)
        {
            custodied_slot_forms.push(slot.slot_form());
            custodied_slots.push(slot);
        }

        let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: vec![fp_slot_form],
            custody_slots: custodied_slot_forms,
            deduplication_form,
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: target_root.map(|r| r.scheme_id()),
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        };
        let store_payload = IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_record,
                single_use_custody_inputs: custodied_slots,
                deduplication_identity: dedup_id,
                expected_outcome_form,
            })),
        };
        let out = self
            .invoke_idempotency_store(
                invoke_span,
                operation,
                IdempotencyStoreCallParams {
                    identifier: IdempotencyStoreIdentifier::Redb,
                    plan_params: store_plan_params,
                },
                IdempotencyStoreCallPayload {
                    execution_context,
                    operation_slots,
                    store_payload,
                },
            )
            .await?;
        match out {
            IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(lease) => {
                    Ok(StoreLeaseDecision::LeaseGranted {
                        fencing_token: lease.active_fencing_token,
                    })
                }
                StageLeaseAcquisitionDecision::SettledReplay(_) => {
                    Ok(StoreLeaseDecision::SettledReplay)
                }
            },
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
                Ok(StoreLeaseDecision::SettledReplay)
            }
        }
    }

    pub(super) async fn resume_stage_by_key(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        wall_unix_millis: u64,
    ) -> Result<StoreResumeDecision, OwnedSeedHostError> {
        let store_plan_params = self.build_store_plan_params();
        let execution_context = Self::build_store_execution_context(&stage_key, wall_unix_millis);
        let expected_outcome_form = build_public_outcome_form();
        let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: stage_key.scope_kind(),
            custodied_input_slots: Vec::new(),
            expected_outcome_form: expected_outcome_form.clone(),
        };
        let store_payload = IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: None,
                expected_outcome_form: Some(expected_outcome_form),
            })),
        };
        let out = self
            .invoke_idempotency_store(
                invoke_span,
                operation,
                IdempotencyStoreCallParams {
                    identifier: IdempotencyStoreIdentifier::Redb,
                    plan_params: store_plan_params,
                },
                IdempotencyStoreCallPayload {
                    execution_context,
                    operation_slots,
                    store_payload,
                },
            )
            .await?;
        match out {
            IdempotencyStoreOutput::StageResumedOrReplay(resp) => match resp.decision {
                StageResumeDecision::ReclaimedInFlight(resumed) => {
                    Ok(StoreResumeDecision::Reclaimed {
                        fencing_token: resumed.active_fencing_token,
                    })
                }
                StageResumeDecision::SettledReplay(_) => Ok(StoreResumeDecision::SettledReplay),
            },
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
                Ok(StoreResumeDecision::SettledReplay)
            }
        }
    }

    pub(super) async fn settle_stage_outcome(
        &self,
        invoke_span: &Span,
        params: SettleStageOutcomeParams,
    ) -> Result<(), OwnedSeedHostError> {
        let SettleStageOutcomeParams {
            operation,
            stage_key,
            wall_unix_millis,
            fencing_token,
            input_fingerprint,
            target_root,
            total_held_bytes,
        } = params;
        let store_plan_params = self.build_store_plan_params();
        let settled_at = wall_unix_millis
            .max(stage_key.issued_at_unix_millis())
            .max(1_u64);
        let execution_context = Self::build_store_execution_context(&stage_key, settled_at);
        let mut ctx_bytes = Vec::with_capacity(80);
        ctx_bytes.extend_from_slice(stage_key.stage_identity_digest());
        ctx_bytes.push(operation.wire_code());
        ctx_bytes.extend_from_slice(&total_held_bytes.to_le_bytes());
        let digest = self
            .digest_secret
            .keyed_digest(KeyedDigestParams {
                digest_key: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                customization: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                context: &ctx_bytes,
            })
            .map(|d| d.bytes)
            .unwrap_or([0x5A_u8; 64]);

        let slot_decl =
            OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
                slot_index: OWNED_SEED_HOST_OUTCOME_SLOT_INDEX,
                slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                    MultiUseOutputCustodyMode::PublicCanonical,
                ),
            });
        let settled_slot = match SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: OWNED_SEED_HOST_OUTCOME_SLOT_INDEX,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: digest.to_vec(),
        }) {
            Ok(s) => s,
            Err(_) => return Ok(()),
        };
        let envelope =
            match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token,
                settled_at_unix_millis: settled_at,
                payload: SettlementOutcomePayload::OutputProducts {
                    slots: vec![settled_slot],
                },
            }) {
                Ok(e) => e,
                Err(_) => return Ok(()),
            };
        let outcome_form = build_public_outcome_form();
        let dedup_id = target_root.map(|artifact_root| {
            ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::MerkleArtifact { artifact_root },
                },
            )
        });
        let outcome_record =
            match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                namespace: self.store_namespace.clone(),
                stage_key,
                input_fingerprint,
                deduplication_identity: dedup_id,
                envelope,
                output_slot_declarations: vec![slot_decl],
            }) {
                Ok(r) => r,
                Err(_) => return Ok(()),
            };
        let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form,
            observed_fact_kind: None,
        };
        let store_payload = IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        };
        let _ = self
            .invoke_idempotency_store(
                invoke_span,
                operation,
                IdempotencyStoreCallParams {
                    identifier: IdempotencyStoreIdentifier::Redb,
                    plan_params: store_plan_params,
                },
                IdempotencyStoreCallPayload {
                    execution_context,
                    operation_slots,
                    store_payload,
                },
            )
            .await?;
        Ok(())
    }
}
