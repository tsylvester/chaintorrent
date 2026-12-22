//! Canonical `custodied_input_slots` and `expected_outcome_form` derivation, signature-byte-free deduplication parity checks, and data-only `SettledOutputSlot` / `SingleUseCustodySlot` outcome encoding for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyStoreOperationKind,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, ServiceDeduplicationIdentity,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageOutcomeSettledResponse, StageResumedOrReplayResponse,
};
use protocol_products::deployment_identity::{ParameterSetDigest, ParameterSetDigestReceiptParams};

use crate::acceptance::{ClaimStageInputForms, ClaimStageOutputForms};
use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageOperation, ClaimStageOutputSlot,
};
use crate::port::{
    ClaimHandoverAcceptanceOutput, ClaimStageDeduplicationIdentity, ClaimStageOutput,
};

use super::interface_error::ClaimStageReconcileError;
use super::interface_identifiers::{
    CLAIM_HANDOVER_OUTCOME_RECORD_BYTES, CLAIM_RECONCILE_OUTCOME_ENCODING_VERSION_V1,
};

pub(super) struct DerivedExpectedOutcomeForm {
    pub(super) declarations: Vec<OutcomeOutputSlotDeclaration>,
    pub(super) record_form: IdempotencyOutcomeRecordForm,
}

pub(super) struct EncodedClaimStageOutput {
    pub(super) settled_slots: Vec<SettledOutputSlot>,
    pub(super) single_use_output_custody: Vec<SingleUseCustodySlot>,
}

pub(super) const fn handover_single_use_slot_form() -> SingleUseCustodySlotForm {
    SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: CLAIM_HANDOVER_OUTCOME_RECORD_BYTES,
        },
    })
}

pub(super) fn derive_custodied_input_slots(
    execution_scope: ExecutionIdempotencyScopeKind,
    input_forms: &ClaimStageInputForms,
) -> Vec<SingleUseCustodySlotForm> {
    match execution_scope {
        ExecutionIdempotencyScopeKind::SagaFinalizer
        | ExecutionIdempotencyScopeKind::SagaCompensation => Vec::new(),
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => {
            let mut custody = Vec::new();
            for descriptor in input_forms.slots.values() {
                match descriptor {
                    ClaimStageInputFormDescriptor::Voucher { voucher_form, .. } => {
                        custody.push(SingleUseCustodySlotForm::ClaimVoucher(*voucher_form));
                    }
                    ClaimStageInputFormDescriptor::Intent { intent_form, .. } => {
                        custody.push(SingleUseCustodySlotForm::SignedIntent(*intent_form));
                    }
                    ClaimStageInputFormDescriptor::HandoverSecret {
                        issuance_secret_form,
                        secret_custody_class,
                        ..
                    } => {
                        if *secret_custody_class == SecretCustodyClass::CustodyProtected {
                            custody.push(SingleUseCustodySlotForm::IssuanceSecret(
                                *issuance_secret_form,
                            ));
                        }
                    }
                    ClaimStageInputFormDescriptor::SuccessorDeployment {
                        deployment_id_form,
                        ..
                    } => {
                        custody.push(SingleUseCustodySlotForm::DeploymentAllocation(
                            *deployment_id_form,
                        ));
                    }
                    ClaimStageInputFormDescriptor::ClaimantParameterSet { .. }
                    | ClaimStageInputFormDescriptor::ClaimantPqAnchor { .. }
                    | ClaimStageInputFormDescriptor::VerifierKey { .. }
                    | ClaimStageInputFormDescriptor::EscrowHashCard { .. }
                    | ClaimStageInputFormDescriptor::HandoverProof { .. }
                    | ClaimStageInputFormDescriptor::SidecarBundle { .. }
                    | ClaimStageInputFormDescriptor::ReplacementDelivery { .. } => {}
                }
            }
            custody
        }
    }
}

fn encoding_invalid(
    stage_key: ExecutionStageIdempotencyKey,
    operation: ClaimStageOperation,
) -> ClaimStageReconcileError {
    ClaimStageReconcileError::ObservedOutputEncodingInvalid {
        stage_key: Box::new(stage_key),
        operation,
    }
}

pub(super) fn derive_expected_outcome_form(
    stage_key: ExecutionStageIdempotencyKey,
    admitted_output_forms: &ClaimStageOutputForms,
) -> Result<DerivedExpectedOutcomeForm, ClaimStageReconcileError> {
    let mut declarations = vec![OutcomeOutputSlotDeclaration::from_valid_slot(
        ValidOutcomeOutputSlotParams {
            slot_index: 0,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        },
    )];
    if admitted_output_forms
        .output_slots
        .contains_key(&ClaimStageOutputSlot::HandoverAcceptance)
    {
        let handover_decl =
            OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
                slot_index: 1,
                custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                single_use_custody_form: Some(handover_single_use_slot_form()),
            })
            .map_err(|_| encoding_invalid(stage_key, admitted_output_forms.operation))?;
        declarations.push(handover_decl);
    }
    let record_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: admitted_output_forms.outcome_record_version,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: declarations.clone(),
            },
        })
        .map_err(|_| encoding_invalid(stage_key, admitted_output_forms.operation))?;
    Ok(DerivedExpectedOutcomeForm {
        declarations,
        record_form,
    })
}

pub(super) fn deduplication_matches_recorded(
    operation: ClaimStageOperation,
    expected: &ClaimStageDeduplicationIdentity,
    recorded: &ServiceDeduplicationIdentity,
) -> bool {
    match operation {
        ClaimStageOperation::ClaimEscrow => match recorded {
            ServiceDeduplicationIdentity::ClaimVoucher {
                chain_id,
                verifier_key_id,
                voucher_nonce,
            } => {
                if let Some(spend) = expected.voucher_spend() {
                    chain_id == expected.caip2_chain_id()
                        && verifier_key_id == spend.verifier_key_id()
                        && *voucher_nonce == spend.voucher_nonce()
                } else {
                    false
                }
            }
            ServiceDeduplicationIdentity::ChainIntent {
                chain_id,
                acting_principal,
                action_kind,
                intent_nonce,
            } => {
                chain_id == expected.caip2_chain_id()
                    && acting_principal == expected.acting_identity()
                    && *action_kind == operation.primary_intent_action()
                    && *intent_nonce == expected.intent_nonce()
            }
            ServiceDeduplicationIdentity::KeyRotation { .. }
            | ServiceDeduplicationIdentity::RegistryDeployment { .. }
            | ServiceDeduplicationIdentity::MerkleArtifact { .. }
            | ServiceDeduplicationIdentity::HostResource { .. } => false,
        },
        ClaimStageOperation::AddSidecar
        | ClaimStageOperation::PublishSuccessor
        | ClaimStageOperation::ReplaceCredential
        | ClaimStageOperation::RetireParameterSet => match recorded {
            ServiceDeduplicationIdentity::ChainIntent {
                chain_id,
                acting_principal,
                action_kind,
                intent_nonce,
            } => {
                chain_id == expected.caip2_chain_id()
                    && acting_principal == expected.acting_identity()
                    && *action_kind == operation.primary_intent_action()
                    && *intent_nonce == expected.intent_nonce()
            }
            ServiceDeduplicationIdentity::ClaimVoucher { .. }
            | ServiceDeduplicationIdentity::KeyRotation { .. }
            | ServiceDeduplicationIdentity::RegistryDeployment { .. }
            | ServiceDeduplicationIdentity::MerkleArtifact { .. }
            | ServiceDeduplicationIdentity::HostResource { .. } => false,
        },
    }
}

pub(super) const fn output_settled_at_unix_millis(output: &ClaimStageOutput) -> u64 {
    match output {
        ClaimStageOutput::ClaimEscrow(escrow) => escrow.authority_receipt.settled_at_unix_millis(),
        ClaimStageOutput::AddSidecar(added) => added.settled_at_unix_millis(),
        ClaimStageOutput::PublishSuccessor(successor) => successor.settled_at_unix_millis(),
        ClaimStageOutput::ReplaceCredential(migrated) => migrated.settled_at_unix_millis(),
        ClaimStageOutput::RetireParameterSet(retired) => retired.settled_at_unix_millis(),
    }
}

pub(super) fn expect_stage_resumed_or_replay(
    output: IdempotencyStoreOutput,
) -> Result<StageResumedOrReplayResponse, ClaimStageReconcileError> {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(*resp),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(ClaimStageReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation_kind(&output),
            })
        }
    }
}

pub(super) fn expect_stage_outcome_settled(
    output: IdempotencyStoreOutput,
) -> Result<StageOutcomeSettledResponse, ClaimStageReconcileError> {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => Ok(*resp),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(ClaimStageReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation_kind(&output),
            })
        }
    }
}

const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

fn decode_parameter_set_digest_bytes(
    stage_key: ExecutionStageIdempotencyKey,
    operation: ClaimStageOperation,
    digest: &ParameterSetDigest,
) -> Result<
    [u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
    ClaimStageReconcileError,
> {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: digest.form_descriptor(),
        })
        .map(|view| view.bytes)
        .map_err(|_| encoding_invalid(stage_key, operation))
}

fn encode_handover_acceptance(
    stage_key: ExecutionStageIdempotencyKey,
    handover: &ClaimHandoverAcceptanceOutput,
) -> Result<(SettledOutputSlot, SingleUseCustodySlot), ClaimStageReconcileError> {
    let operation = ClaimStageOperation::ClaimEscrow;
    let digest_bytes =
        decode_parameter_set_digest_bytes(stage_key, operation, handover.parameter_set_digest())?;
    let mut record = Vec::with_capacity(CLAIM_HANDOVER_OUTCOME_RECORD_BYTES);
    record.push(CLAIM_RECONCILE_OUTCOME_ENCODING_VERSION_V1);
    record.push(ClaimStageOutputSlot::HandoverAcceptance.wire_code());
    record.push(handover.issuance_secret_form().wire_code());
    record.push(handover.handover_policy().wire_code());
    record.push(handover.envelope_algebra().wire_code());
    record.push(handover.custody_mode().tag());
    record.extend_from_slice(&digest_bytes);
    record.push(
        handover
            .encrypted_handover_envelope()
            .form_descriptor()
            .wire_code(),
    );
    record.push(
        handover
            .verified_compatibility_statement()
            .form_descriptor()
            .wire_code(),
    );
    record.push(
        handover
            .verified_compatibility_proof()
            .form_descriptor()
            .wire_code(),
    );
    if record.len() != CLAIM_HANDOVER_OUTCOME_RECORD_BYTES {
        return Err(encoding_invalid(stage_key, operation));
    }
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 1,
        custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        encoded_bytes: record.clone(),
    })
    .map_err(|_| encoding_invalid(stage_key, operation))?;
    let secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: CLAIM_HANDOVER_OUTCOME_RECORD_BYTES,
    };
    let secret_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: record,
    })
    .map_err(|_| encoding_invalid(stage_key, operation))?;
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let single_use_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Secret(secret_wrapper),
    })
    .map_err(|_| encoding_invalid(stage_key, operation))?;
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 1,
        slot_form: handover_single_use_slot_form(),
        value: SingleUseCustodyValue::RawWrapper(single_use_wrapper),
    })
    .map_err(|_| encoding_invalid(stage_key, operation))?;
    Ok((settled_slot, custody_slot))
}

pub(super) fn encode_claim_stage_output_for_settlement(
    stage_key: ExecutionStageIdempotencyKey,
    output: &ClaimStageOutput,
) -> Result<EncodedClaimStageOutput, ClaimStageReconcileError> {
    let operation = output.operation();
    let mut primary = Vec::new();
    primary.push(CLAIM_RECONCILE_OUTCOME_ENCODING_VERSION_V1);

    let mut settled_slots = Vec::new();
    let mut single_use_output_custody = Vec::new();

    match output {
        ClaimStageOutput::ClaimEscrow(escrow) => {
            let receipt = &escrow.authority_receipt;
            let digest_bytes = decode_parameter_set_digest_bytes(
                stage_key,
                operation,
                receipt.claimant_parameter_set_digest(),
            )?;
            primary.push(ClaimStageOutputSlot::AuthorityReceipt.wire_code());
            primary.push(receipt.voucher_form().wire_code());
            primary.extend_from_slice(&receipt.spent_voucher_nonce().nonce().to_be_bytes());
            primary.extend_from_slice(receipt.verifier_key_id());
            primary.push(receipt.claimant_parameter_set_form().wire_code());
            primary.extend_from_slice(&digest_bytes);
            primary.extend_from_slice(&receipt.live_parameter_set_count().to_be_bytes());
            primary.push(receipt.execution_scope().into_scope_kind().tag());
            primary.push(receipt.custody_mode().tag());
            primary.push(receipt.outcome_record_version().tag());
            primary.extend_from_slice(&receipt.fencing_token().sequence().to_be_bytes());
            primary.extend_from_slice(&receipt.settled_at_unix_millis().to_be_bytes());

            let primary_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                slot_index: 0,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                encoded_bytes: primary,
            })
            .map_err(|_| encoding_invalid(stage_key, operation))?;
            settled_slots.push(primary_slot);

            if let Some(handover) = &escrow.handover_acceptance {
                let (handover_slot, custody_slot) =
                    encode_handover_acceptance(stage_key, handover)?;
                settled_slots.push(handover_slot);
                single_use_output_custody.push(custody_slot);
            }
        }
        ClaimStageOutput::AddSidecar(added) => {
            let digest_bytes = decode_parameter_set_digest_bytes(
                stage_key,
                operation,
                added.parameter_set_digest(),
            )?;
            primary.push(ClaimStageOutputSlot::AddedSidecar.wire_code());
            primary.extend_from_slice(&digest_bytes);
            primary.push(added.sidecar_entry_form().wire_code());
            primary.push(added.mutation_policy().wire_code());
            primary.extend_from_slice(&added.fencing_token().sequence().to_be_bytes());
            primary.extend_from_slice(&added.settled_at_unix_millis().to_be_bytes());

            let primary_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                slot_index: 0,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                encoded_bytes: primary,
            })
            .map_err(|_| encoding_invalid(stage_key, operation))?;
            settled_slots.push(primary_slot);
        }
        ClaimStageOutput::PublishSuccessor(successor) => {
            let covered_count = u16::try_from(successor.covered_parameter_set_digests().len())
                .map_err(|_| encoding_invalid(stage_key, operation))?;
            primary.push(ClaimStageOutputSlot::SuccessorHashCard.wire_code());
            primary.push(successor.hash_card().form_descriptor().wire_code());
            primary.push(successor.sidecar_entry_form().wire_code());
            primary.extend_from_slice(&covered_count.to_be_bytes());
            for digest in successor.covered_parameter_set_digests() {
                let digest_bytes = decode_parameter_set_digest_bytes(stage_key, operation, digest)?;
                primary.extend_from_slice(&digest_bytes);
            }
            primary.extend_from_slice(&successor.fencing_token().sequence().to_be_bytes());
            primary.extend_from_slice(&successor.settled_at_unix_millis().to_be_bytes());

            let primary_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                slot_index: 0,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                encoded_bytes: primary,
            })
            .map_err(|_| encoding_invalid(stage_key, operation))?;
            settled_slots.push(primary_slot);
        }
        ClaimStageOutput::ReplaceCredential(migrated) => {
            let digest_bytes = decode_parameter_set_digest_bytes(
                stage_key,
                operation,
                migrated.claimant_parameter_set_digest(),
            )?;
            primary.push(ClaimStageOutputSlot::MigratedCredential.wire_code());
            primary.extend_from_slice(&digest_bytes);
            primary.push(migrated.delivery_statement().form_descriptor().wire_code());
            primary.push(migrated.delivery_proof().form_descriptor().wire_code());
            primary.push(
                migrated
                    .wrapped_credential_envelope()
                    .form_descriptor()
                    .wire_code(),
            );
            primary.extend_from_slice(&migrated.purpose().wire_code().to_be_bytes());
            primary.extend_from_slice(&migrated.fencing_token().sequence().to_be_bytes());
            primary.extend_from_slice(&migrated.settled_at_unix_millis().to_be_bytes());

            let primary_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                slot_index: 0,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                encoded_bytes: primary,
            })
            .map_err(|_| encoding_invalid(stage_key, operation))?;
            settled_slots.push(primary_slot);
        }
        ClaimStageOutput::RetireParameterSet(retired) => {
            let digest_bytes = decode_parameter_set_digest_bytes(
                stage_key,
                operation,
                retired.retired_parameter_set_digest(),
            )?;
            primary.push(ClaimStageOutputSlot::RetiredParameterSet.wire_code());
            primary.extend_from_slice(&digest_bytes);
            primary.push(retired.lifecycle_action().wire_code());
            primary.extend_from_slice(&retired.remaining_live_entitlement_count().to_be_bytes());
            primary.push(retired.execution_scope().into_scope_kind().tag());
            primary.push(retired.custody_mode().tag());
            primary.push(retired.outcome_record_version().tag());
            primary.extend_from_slice(&retired.fencing_token().sequence().to_be_bytes());
            primary.extend_from_slice(&retired.settled_at_unix_millis().to_be_bytes());

            let primary_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                slot_index: 0,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                encoded_bytes: primary,
            })
            .map_err(|_| encoding_invalid(stage_key, operation))?;
            settled_slots.push(primary_slot);
        }
    }

    Ok(EncodedClaimStageOutput {
        settled_slots,
        single_use_output_custody,
    })
}
