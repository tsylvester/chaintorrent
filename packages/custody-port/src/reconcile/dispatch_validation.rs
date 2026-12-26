//! Pre-dispatch validation and custodied input-slot eligibility/parity checks for [`super::dispatch`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyStoreOperationKind, MAX_SINGLE_USE_CUSTODY_SLOTS,
    OutcomeOutputSlotDeclaration, SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageOutcomeSettledResponse, StageResumedOrReplayResponse,
};

use crate::acceptance::{
    CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload, accept_custody,
};
use crate::declaration::{
    CustodyInputFormDescriptor, CustodyOperationEffectProfile, CustodyOperationKind,
    CustodyOutputFormDescriptor,
};

use super::interface::{
    CustodyReconcileDeps, CustodyReconcileError, CustodyReconcileMember, CustodyReconcileParams,
    CustodyReconcilePayload, CustodyReconcileSlotRefusal, CustodyReconcileVerificationExpectation,
};

pub(super) struct ValidatedPreDispatch<'a> {
    pub(super) member: &'a CustodyReconcileMember,
    pub(super) expected_custody_output_form: CustodyOutputFormDescriptor,
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) expected_output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>,
}

pub(super) const fn store_output_operation(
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

pub(super) fn expect_stage_resumed_or_replay(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageResumedOrReplayResponse>, CustodyReconcileError> {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(CustodyReconcileError::UnexpectedStoreOutputVariant {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation(&other),
            })
        }
    }
}

pub(super) fn expect_stage_outcome_settled(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageOutcomeSettledResponse>, CustodyReconcileError> {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(CustodyReconcileError::UnexpectedStoreOutputVariant {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation(&other),
            })
        }
    }
}

const fn is_presence_confirmation_nonce(slot_form: SingleUseCustodySlotForm) -> bool {
    matches!(
        slot_form,
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            ..
        })
    )
}

fn validate_custodied_input_slots(
    operation_kind: CustodyOperationKind,
    expected_input_form: &CustodyInputFormDescriptor,
    custodied_input_slots: &[SingleUseCustodySlotForm],
) -> Result<(), CustodyReconcileError> {
    if custodied_input_slots.len() > MAX_SINGLE_USE_CUSTODY_SLOTS {
        return Err(CustodyReconcileError::IneligibleCustodiedSlot {
            slot_index: MAX_SINGLE_USE_CUSTODY_SLOTS,
            reason: Box::new(CustodyReconcileSlotRefusal::SlotCountExceedsMaximum {
                actual_count: custodied_input_slots.len(),
                max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
            }),
        });
    }
    for (slot_index, &slot_form) in custodied_input_slots.iter().enumerate() {
        if let Err(decl_err) = slot_form.validate_custody_eligibility() {
            return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                slot_index,
                reason: Box::new(CustodyReconcileSlotRefusal::IdempotencyDeclaration(
                    Box::new(decl_err),
                )),
            });
        }
    }

    match operation_kind {
        CustodyOperationKind::ProvisionRootAuthority
        | CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets
        | CustodyOperationKind::RecoverRootFromHolderSeed => {
            if let Some(&first_slot) = custodied_input_slots.first() {
                return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                    slot_index: 0,
                    reason: Box::new(CustodyReconcileSlotRefusal::ForbiddenForOperation {
                        operation: operation_kind,
                        slot_form: first_slot,
                    }),
                });
            }
        }
        CustodyOperationKind::PersistEntitlementEnvelope
        | CustodyOperationKind::VerifyAndStageInPlaceUpgrade
        | CustodyOperationKind::FinalizeVerifiedUpgrade
        | CustodyOperationKind::PurgeRevokedDeviceCustody => {
            let mut seen_presence_nonce = false;
            for (slot_index, &slot_form) in custodied_input_slots.iter().enumerate() {
                if !is_presence_confirmation_nonce(slot_form) {
                    return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                        slot_index,
                        reason: Box::new(CustodyReconcileSlotRefusal::ForbiddenForOperation {
                            operation: operation_kind,
                            slot_form,
                        }),
                    });
                }
                if seen_presence_nonce {
                    return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                        slot_index,
                        reason: Box::new(CustodyReconcileSlotRefusal::DuplicatePresenceNonceSlot),
                    });
                }
                seen_presence_nonce = true;
            }
        }
        CustodyOperationKind::StoreErasedRzIssuanceSecret => {
            let expected_issuance_form = match expected_input_form {
                CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
                    issuance_secret_form,
                    ..
                } => *issuance_secret_form,
                CustodyInputFormDescriptor::ProvisionRootAuthority { .. }
                | CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets { .. }
                | CustodyInputFormDescriptor::PersistEntitlementEnvelope { .. }
                | CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(_)
                | CustodyInputFormDescriptor::FinalizeVerifiedUpgrade { .. }
                | CustodyInputFormDescriptor::RecoverRootFromHolderSeed { .. }
                | CustodyInputFormDescriptor::PurgeRevokedDeviceCustody { .. }
                | CustodyInputFormDescriptor::ReadCustodiedMaterial { .. } => {
                    return Err(CustodyReconcileError::ReadOnlyOperationUnsupported {
                        operation: operation_kind,
                    });
                }
            };
            let Some(&first_slot) = custodied_input_slots.first() else {
                return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                    slot_index: 0,
                    reason: Box::new(CustodyReconcileSlotRefusal::ForbiddenForOperation {
                        operation: operation_kind,
                        slot_form: SingleUseCustodySlotForm::IssuanceSecret(expected_issuance_form),
                    }),
                });
            };
            match first_slot {
                SingleUseCustodySlotForm::IssuanceSecret(actual_form) => {
                    if actual_form != expected_issuance_form {
                        return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                            slot_index: 0,
                            reason: Box::new(CustodyReconcileSlotRefusal::IssuanceFormMismatch {
                                expected_form: expected_issuance_form,
                                actual_form,
                            }),
                        });
                    }
                }
                SingleUseCustodySlotForm::RawWrapper(_)
                | SingleUseCustodySlotForm::DeploymentAllocation(_)
                | SingleUseCustodySlotForm::SignedIntent(_)
                | SingleUseCustodySlotForm::ClaimVoucher(_) => {
                    return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                        slot_index: 0,
                        reason: Box::new(CustodyReconcileSlotRefusal::ForbiddenForOperation {
                            operation: operation_kind,
                            slot_form: first_slot,
                        }),
                    });
                }
            }
            let mut seen_presence_nonce = false;
            for (slot_index, &slot_form) in custodied_input_slots.iter().enumerate().skip(1) {
                if is_presence_confirmation_nonce(slot_form) {
                    if seen_presence_nonce {
                        return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                            slot_index,
                            reason: Box::new(
                                CustodyReconcileSlotRefusal::DuplicatePresenceNonceSlot,
                            ),
                        });
                    }
                    seen_presence_nonce = true;
                } else {
                    return Err(CustodyReconcileError::IneligibleCustodiedSlot {
                        slot_index,
                        reason: Box::new(CustodyReconcileSlotRefusal::ForbiddenForOperation {
                            operation: operation_kind,
                            slot_form,
                        }),
                    });
                }
            }
        }
        CustodyOperationKind::ReadCustodiedMaterial => {
            return Err(CustodyReconcileError::ReadOnlyOperationUnsupported {
                operation: operation_kind,
            });
        }
    }
    Ok(())
}

pub(super) fn validate_pre_dispatch<'a>(
    deps: &'a CustodyReconcileDeps,
    params: &CustodyReconcileParams,
    payload: &CustodyReconcilePayload,
) -> Result<ValidatedPreDispatch<'a>, CustodyReconcileError> {
    if payload.reconcile_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(CustodyReconcileError::ZeroStartTimestamp);
    }

    let member = match deps.custody_members.get(&params.custody_identifier) {
        Some(m) if m.declaration.identifier() == params.custody_identifier => m,
        Some(_) | None => {
            return Err(CustodyReconcileError::UnselectedCustodyMember {
                identifier: params.custody_identifier,
            });
        }
    };

    let operation_kind = params.custody_plan_params.operation_kind();
    let expected_scope: ExecutionIdempotencyScopeKind = match (
        operation_kind.effect_profile(),
        params.custody_plan_params.execution_scope(),
    ) {
        (CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect, _) | (_, None) => {
            return Err(CustodyReconcileError::ReadOnlyOperationUnsupported {
                operation: operation_kind,
            });
        }
        (
            CustodyOperationEffectProfile::IrreversibleCompensable { .. }
            | CustodyOperationEffectProfile::IrreversibleResumable,
            Some(scope),
        ) => scope,
    };

    let actual_scope = payload.stage_key.scope_kind();
    if actual_scope != expected_scope.into_scope_kind() {
        return Err(CustodyReconcileError::ExecutionKeyScopeMismatch {
            expected_scope,
            actual_scope,
        });
    }

    let expectation_matches_op = match &payload.verification_expectation {
        CustodyReconcileVerificationExpectation::Unconstrained => true,
        CustodyReconcileVerificationExpectation::InPlaceUpgrade(_) => {
            operation_kind == CustodyOperationKind::VerifyAndStageInPlaceUpgrade
        }
        CustodyReconcileVerificationExpectation::FinalizeUpgrade(_) => {
            operation_kind == CustodyOperationKind::FinalizeVerifiedUpgrade
        }
        CustodyReconcileVerificationExpectation::RootRecovery(_) => {
            operation_kind == CustodyOperationKind::RecoverRootFromHolderSeed
        }
    };
    if !expectation_matches_op {
        return Err(
            CustodyReconcileError::VerificationExpectationOperationMismatch {
                operation: operation_kind,
            },
        );
    }

    let expected_custody_output_form = accept_custody(
        &CustodyAcceptanceDeps,
        CustodyAcceptanceParams {
            declaration: member.declaration.clone(),
            plan_params: params.custody_plan_params,
        },
        CustodyAcceptancePayload {
            input_form: payload.expected_input_form.clone(),
            observed_key_scope: Some(actual_scope),
            secret_slot_forms: BTreeSet::new(),
            single_use_issuance_form: None,
            envelope_secret_key_forms: BTreeSet::new(),
        },
    )
    .map_err(|refusal| CustodyReconcileError::CustodyAcceptance(Box::new(refusal)))?;

    validate_custodied_input_slots(
        operation_kind,
        &payload.expected_input_form,
        &payload.custodied_input_slots,
    )?;

    let record_version = payload.expected_outcome_form.minimum_record_version();
    if !member
        .declaration
        .outcome_record_versions()
        .contains(&record_version)
    {
        return Err(CustodyReconcileError::UnsupportedOutcomeRecordVersion {
            record_version,
            identifier: params.custody_identifier,
        });
    }

    let expected_output_slot_declarations = match payload.expected_outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
            return Err(CustodyReconcileError::IncompatibleExpectedOutcomeForm {
                stage_key: Box::new(payload.stage_key),
            });
        }
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
            if output_slots
                .iter()
                .any(|slot| slot.custody_mode() != OutputSlotCustodyMode::PublicMultiUse)
            {
                return Err(CustodyReconcileError::IncompatibleExpectedOutcomeForm {
                    stage_key: Box::new(payload.stage_key),
                });
            }
            output_slots.clone()
        }
    };

    Ok(ValidatedPreDispatch {
        member,
        expected_custody_output_form,
        record_version,
        expected_output_slot_declarations,
    })
}
