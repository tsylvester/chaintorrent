//! Durable `idempotency-store-port` renewal, resume, and `OutputProducts`/`ObservedSettlement` settlement helpers for [`super::SeedHostPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, SettleStageOutcomeRequest, StageResumeDecision,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::SeedHostOperationKind;

use super::interface::{SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX, SeedHostPortSubstitute};
use super::invoke_crypto::compute_settled_output_digest;
use super::invoke_store::{StoreResumeDecision, single_use_descriptor_to_custody_slot_form};

fn settlement_record_error(
    member_identifier: IdempotencyStoreIdentifier,
    decl_err: IdempotencyStoreDeclarationError,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_receipt_refusal(PreCustodyReceiptRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        member_identifier: Some(member_identifier),
        receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
            ScopedReceiptFormRefusalParams {
                target: OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                    rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                },
                declaration_error: Some(decl_err),
            },
        ),
        unconsumed_single_use_slots: Vec::new(),
    })
}

impl SeedHostPortSubstitute {
    pub(super) async fn renew_stage_lease(
        &self,
        stage_key: StageIdempotencyKey,
        fencing_token: FencingToken,
    ) -> Result<(), IdempotencyStoreError> {
        let now = self.current_store_unix_millis();
        let execution_context = self.build_store_execution_context(&stage_key, now);
        let operation_slots = IdempotencyStoreOperationSlotForms::RenewStageLease {
            scope_kind: stage_key.scope_kind(),
        };
        let store_payload = IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
                stage_key,
                fencing_token,
            }),
        };
        let deps = self.build_store_call_deps();
        let _ = call_idempotency_store(
            &deps,
            IdempotencyStoreCallParams {
                identifier: self.store_declaration.identifier(),
                plan_params: self.store_plan_params.clone(),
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

    pub(super) async fn resume_stage_by_key(
        &self,
        stage_key: StageIdempotencyKey,
        ticket_form: Option<SingleUseFormDescriptor>,
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    ) -> Result<StoreResumeDecision, IdempotencyStoreError> {
        let now = self.current_store_unix_millis();
        let execution_context = self.build_store_execution_context(&stage_key, now);
        let custodied_input_slots = ticket_form
            .map(single_use_descriptor_to_custody_slot_form)
            .into_iter()
            .collect();
        let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: stage_key.scope_kind(),
            custodied_input_slots,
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
        let deps = self.build_store_call_deps();
        let out = call_idempotency_store(
            &deps,
            IdempotencyStoreCallParams {
                identifier: self.store_declaration.identifier(),
                plan_params: self.store_plan_params.clone(),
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
                        input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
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

    pub(super) async fn settle_output_products_outcome(
        &self,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        fencing_token: FencingToken,
        input_fingerprint: InputFingerprint,
        target_root: Option<MerkleRoot>,
        total_held_bytes: u64,
    ) -> Result<(), IdempotencyStoreError> {
        let now = self.current_store_unix_millis();
        let settled_at = now.max(stage_key.issued_at_unix_millis()).max(1_u64);
        let execution_context = self.build_store_execution_context(&stage_key, settled_at);
        let digest = compute_settled_output_digest(
            &self.digest_secret,
            &stage_key,
            operation,
            total_held_bytes,
        )
        .unwrap_or(KeyedDigest {
            bytes: [0x5A_u8; 64],
        });
        let slot_decl =
            OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
                slot_index: SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX,
                slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                    MultiUseOutputCustodyMode::PublicCanonical,
                ),
            });
        let store_id = self.store_declaration.identifier();
        let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: digest.bytes.to_vec(),
        })
        .map_err(|err| {
            settlement_record_error(
                store_id,
                IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
            )
        })?;
        let envelope =
            SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token,
                settled_at_unix_millis: settled_at,
                payload: SettlementOutcomePayload::OutputProducts {
                    slots: vec![settled_slot],
                },
            })
            .map_err(|err| {
                settlement_record_error(
                    store_id,
                    IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
                )
            })?;
        let deduplication_identity = target_root.map(|artifact_root| {
            ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::MerkleArtifact { artifact_root },
                },
            )
        });
        let outcome_record =
            IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                namespace: self.store_plan_params.namespace().clone(),
                stage_key,
                input_fingerprint,
                deduplication_identity,
                envelope,
                output_slot_declarations: vec![slot_decl],
            })
            .map_err(|err| settlement_record_error(store_id, err))?;
        let outcome_form =
            IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                output_slot: slot_decl,
            });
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
        let deps = self.build_store_call_deps();
        let _ = call_idempotency_store(
            &deps,
            IdempotencyStoreCallParams {
                identifier: self.store_declaration.identifier(),
                plan_params: self.store_plan_params.clone(),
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

    pub(super) async fn settle_observed_no_effect_outcome(
        &self,
        stage_key: StageIdempotencyKey,
        fencing_token: FencingToken,
        input_fingerprint: InputFingerprint,
        target_root: Option<MerkleRoot>,
    ) -> Result<IdempotencyOutcomeRecordForm, IdempotencyStoreError> {
        let now = self.current_store_unix_millis();
        let settled_at = now.max(stage_key.issued_at_unix_millis()).max(1_u64);
        let execution_context = self.build_store_execution_context(&stage_key, settled_at);
        let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            },
        );
        let store_id = self.store_declaration.identifier();
        let observed =
            ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                observed_at_unix_millis: settled_at,
                observed_fact_bytes: Vec::new(),
            })
            .map_err(|err| {
                settlement_record_error(
                    store_id,
                    IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
                )
            })?;
        let envelope =
            SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token,
                settled_at_unix_millis: settled_at,
                payload: SettlementOutcomePayload::ObservedSettlement(observed),
            })
            .map_err(|err| {
                settlement_record_error(
                    store_id,
                    IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
                )
            })?;
        let deduplication_identity = target_root.map(|artifact_root| {
            ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::MerkleArtifact { artifact_root },
                },
            )
        });
        let outcome_record =
            IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                namespace: self.store_plan_params.namespace().clone(),
                stage_key,
                input_fingerprint,
                deduplication_identity,
                envelope,
                output_slot_declarations: Vec::new(),
            })
            .map_err(|err| settlement_record_error(store_id, err))?;
        let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: outcome_form.clone(),
            observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        };
        let store_payload = IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        };
        let deps = self.build_store_call_deps();
        let _ = call_idempotency_store(
            &deps,
            IdempotencyStoreCallParams {
                identifier: self.store_declaration.identifier(),
                plan_params: self.store_plan_params.clone(),
            },
            IdempotencyStoreCallPayload {
                execution_context,
                operation_slots,
                store_payload,
            },
        )
        .await?;
        Ok(outcome_form)
    }
}
