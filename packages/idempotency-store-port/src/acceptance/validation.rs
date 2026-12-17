//! Member capability, timing-bound, descriptor-alignment, holder least-authority, slot-bound, custody-eligibility, and cross-slot protocol relation validators for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, ObservedSettlementFactKind,
    OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    InputFingerprintSlotForm, MAX_INPUT_FINGERPRINT_SLOTS, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    MAX_SCAN_BATCH_RECORDS, ServiceDeduplicationForm, SingleUseCustodySlotForm,
};

use super::interface::{
    IdempotencyStoreAcceptanceParams, IdempotencyStoreAcceptancePayload,
    IdempotencyStoreCompositionRefusal, InternalValidationReturn,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChainPrincipalSlot {
    slot_index: usize,
    principal_form: PrincipalIdFormDescriptor,
}

pub(super) fn validate_member_and_holder_capabilities(
    params: &IdempotencyStoreAcceptanceParams,
) -> InternalValidationReturn {
    let member = params.declaration.identifier();
    for &table_kind in params.plan_params.admitted_tables() {
        if !params.declaration.supported_tables().contains(&table_kind) {
            return Err(
                IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder {
                    member,
                    table_kind,
                },
            );
        }
    }
    for &operation_kind in params.plan_params.admitted_operations() {
        if !params
            .declaration
            .supported_operations()
            .contains(&operation_kind)
        {
            return Err(
                IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder {
                    member,
                    operation_kind,
                },
            );
        }
    }
    let timing_policy = params.plan_params.timing_policy();
    let lease_bounds = params.declaration.lease_duration_bounds();
    let requested_lease = timing_policy.lease_duration_millis();
    if !lease_bounds.admits(requested_lease) {
        return Err(
            IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds {
                member,
                bounds: lease_bounds,
                requested_millis: requested_lease,
            },
        );
    }
    let retention_bounds = params.declaration.retention_bounds();
    let requested_retention = timing_policy.retention_duration_millis();
    if !retention_bounds.admits(requested_retention) {
        return Err(
            IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds {
                member,
                bounds: retention_bounds,
                requested_millis: requested_retention,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_payload_and_holder_authority(
    params: &IdempotencyStoreAcceptanceParams,
    payload: &IdempotencyStoreAcceptancePayload,
) -> InternalValidationReturn {
    let input_operation = payload.input_form.operation_kind();
    let slot_operation = payload.operation_slots.operation_kind();
    if input_operation != slot_operation {
        return Err(
            IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch {
                input_operation,
                slot_operation,
            },
        );
    }
    let input_table = payload.input_form.target_table_kind();
    let slot_table = payload.operation_slots.target_table_kind();
    if input_table != slot_table {
        return Err(
            IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch {
                input_table,
                slot_table,
            },
        );
    }
    let slot_input_form = payload.operation_slots.to_input_form();
    if payload.input_form != slot_input_form {
        return Err(
            IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch {
                input_form: Box::new(payload.input_form.clone()),
                slot_input_form: Box::new(slot_input_form),
            },
        );
    }
    if !params
        .plan_params
        .admitted_operations()
        .contains(&slot_operation)
    {
        return Err(
            IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder {
                namespace: params.plan_params.namespace().clone(),
                operation_kind: slot_operation,
            },
        );
    }
    if !params.plan_params.admitted_tables().contains(&slot_table) {
        return Err(
            IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder {
                namespace: params.plan_params.namespace().clone(),
                table_kind: slot_table,
            },
        );
    }
    Ok(())
}

pub(super) const fn validate_table_scope_kind(
    table_kind: IdempotencyRecordTableKind,
    scope_kind: IdempotencyScopeKind,
) -> InternalValidationReturn {
    if !table_kind.admits_scope_kind(scope_kind) {
        return Err(
            IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable {
                table_kind,
                scope_kind,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_fingerprint_slots(
    fingerprint_slots: &[InputFingerprintSlotForm],
    member_max_fingerprint_slots: usize,
) -> InternalValidationReturn {
    let max_count = member_max_fingerprint_slots.min(MAX_INPUT_FINGERPRINT_SLOTS);
    if fingerprint_slots.is_empty() || fingerprint_slots.len() > max_count {
        return Err(
            IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds {
                actual_count: fingerprint_slots.len(),
                max_count,
            },
        );
    }
    for (slot_index, &slot_form) in fingerprint_slots.iter().enumerate() {
        if slot_form.validate_bounds().is_err() {
            return match slot_form {
                InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes,
                } => Err(
                    IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds {
                        slot_index,
                        actual_bytes: declared_max_encoded_bytes,
                        max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
                    },
                ),
                InputFingerprintSlotForm::SecretWrapperDigest { secret_form } => Err(
                    IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds {
                        slot_index,
                        secret_form,
                        min_bytes: MIN_SECRET_BYTE_LENGTH,
                        max_bytes: MAX_SECRET_BYTE_LENGTH,
                    },
                ),
                InputFingerprintSlotForm::SingleUseWrapperDigest { single_use_form } => Err(
                    IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds {
                        slot_index,
                        single_use_form,
                        min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                        max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                    },
                ),
            };
        }
    }
    Ok(())
}

pub(super) fn count_claim_once_output_slots(outcome_form: &IdempotencyOutcomeRecordForm) -> usize {
    match outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => output_slots
            .iter()
            .filter(|decl| match decl.custody_mode() {
                OutputSlotCustodyMode::PublicSingleUseClaimOnce
                | OutputSlotCustodyMode::EncryptedSingleUseClaimOnce => true,
                OutputSlotCustodyMode::PublicMultiUse
                | OutputSlotCustodyMode::EncryptedMultiUse => false,
            })
            .count(),
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => 0,
    }
}

pub(super) const fn validate_custody_count(
    min_count: usize,
    max_count: usize,
    actual_count: usize,
) -> InternalValidationReturn {
    if actual_count < min_count || actual_count > max_count {
        return Err(
            IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds {
                min_count,
                max_count,
                actual_count,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_custody_slot_eligibility(
    slots: &[SingleUseCustodySlotForm],
) -> InternalValidationReturn {
    for (slot_index, &slot_form) in slots.iter().enumerate() {
        if slot_form.validate_custody_eligibility().is_err()
            && let SingleUseCustodySlotForm::RawWrapper(single_use_form) = slot_form
        {
            if let (Some(SecretCustodyClass::MemoryOnly), Some(material_kind)) = (
                single_use_form.custody_class(),
                single_use_form.material_kind(),
            ) {
                return Err(
                    IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden {
                        slot_index,
                        material_kind,
                        custody_class: SecretCustodyClass::MemoryOnly,
                    },
                );
            }
            let actual_bytes = single_use_form.declared_byte_length();
            if !(MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH).contains(&actual_bytes) {
                return Err(
                    IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds {
                        slot_index,
                        single_use_form,
                        min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                        max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                    },
                );
            }
        }
    }
    Ok(())
}

pub(super) fn collect_combined_custody_slots(
    leading_slots: &[SingleUseCustodySlotForm],
    outcome_form: Option<&IdempotencyOutcomeRecordForm>,
) -> Vec<SingleUseCustodySlotForm> {
    let mut combined = leading_slots.to_vec();
    if let Some(form) = outcome_form
        && let IdempotencyOutcomeArmForm::OutputProducts { output_slots } = form.arm_form()
    {
        for decl in output_slots {
            if let Some(custody_form) = decl.single_use_custody_form() {
                combined.push(custody_form);
            }
        }
    }
    combined
}

pub(super) fn validate_deduplication_authority(
    deduplication_form: Option<ServiceDeduplicationForm>,
) -> InternalValidationReturn {
    if let Some(dedup) = deduplication_form
        && dedup.validate_authority().is_err()
        && let ServiceDeduplicationForm::KeyRotationCounter {
            signer_scheme,
            pq_commitment_form,
            ..
        } = dedup
    {
        return Err(
            IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
                signer_scheme,
                pq_commitment_form,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_artifact_commitment_scheme(
    expected_scheme: Option<CommitmentSchemeId>,
    deduplication_form: Option<ServiceDeduplicationForm>,
) -> InternalValidationReturn {
    let Some(expected_scheme) = expected_scheme else {
        return Ok(());
    };
    let actual_scheme = match deduplication_form {
        Some(ServiceDeduplicationForm::MerkleArtifactRoot { commitment_scheme }) => {
            Some(commitment_scheme)
        }
        Some(
            ServiceDeduplicationForm::ChainIntentNonce { .. }
            | ServiceDeduplicationForm::ClaimVoucherIdentifier
            | ServiceDeduplicationForm::KeyRotationCounter { .. }
            | ServiceDeduplicationForm::RegistryDeploymentAllocation { .. }
            | ServiceDeduplicationForm::HostScopedLabel,
        )
        | None => None,
    };
    if actual_scheme != Some(expected_scheme) {
        return Err(
            IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch {
                expected_scheme,
                actual_scheme,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_replay_keying_mode(
    expected_mode: Option<ReplayKeyingModeIdentifier>,
    deduplication_form: Option<ServiceDeduplicationForm>,
) -> InternalValidationReturn {
    let Some(expected_mode) = expected_mode else {
        return Ok(());
    };
    let actual_mode = match deduplication_form {
        Some(ServiceDeduplicationForm::ChainIntentNonce { .. }) => {
            Some(ReplayKeyingModeIdentifier::IntentCounter)
        }
        Some(ServiceDeduplicationForm::ClaimVoucherIdentifier) => {
            Some(ReplayKeyingModeIdentifier::VoucherIdentifier)
        }
        Some(ServiceDeduplicationForm::KeyRotationCounter { .. }) => {
            Some(ReplayKeyingModeIdentifier::RotationCounter)
        }
        Some(
            ServiceDeduplicationForm::RegistryDeploymentAllocation { .. }
            | ServiceDeduplicationForm::MerkleArtifactRoot { .. }
            | ServiceDeduplicationForm::HostScopedLabel,
        )
        | None => None,
    };
    if actual_mode != Some(expected_mode) {
        return Err(
            IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch {
                expected_mode,
                actual_mode,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_issuance_and_raw_scopes(
    expected_scope: Option<IdentityScope>,
    combined_custody_slots: &[SingleUseCustodySlotForm],
) -> InternalValidationReturn {
    let Some(expected_scope) = expected_scope else {
        return Ok(());
    };
    let expected_single_use_scope = expected_scope.to_single_use_scope();
    for (slot_index, &slot_form) in combined_custody_slots.iter().enumerate() {
        match slot_form {
            SingleUseCustodySlotForm::IssuanceSecret(actual_form) => {
                if actual_form.identity_scope() != expected_scope {
                    return Err(
                        IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch {
                            slot_index,
                            expected_scope,
                            actual_form,
                        },
                    );
                }
            }
            SingleUseCustodySlotForm::RawWrapper(single_use_form) => {
                let actual_scope = single_use_form.scope();
                if single_use_form.payload_kind() == SingleUsePayloadKind::Secret
                    && actual_scope != SingleUseScope::Unscoped
                    && actual_scope != expected_single_use_scope
                {
                    return Err(
                        IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch {
                            slot_index,
                            expected_scope: expected_single_use_scope,
                            actual_scope,
                        },
                    );
                }
            }
            SingleUseCustodySlotForm::DeploymentAllocation(_)
            | SingleUseCustodySlotForm::SignedIntent(_)
            | SingleUseCustodySlotForm::ClaimVoucher(_) => {}
        }
    }
    Ok(())
}

pub(super) fn validate_cross_chain_custody_principals(
    combined_custody_slots: &[SingleUseCustodySlotForm],
) -> InternalValidationReturn {
    let mut initial_slot: Option<ChainPrincipalSlot> = None;
    for (slot_index, &slot_form) in combined_custody_slots.iter().enumerate() {
        let maybe_principal = match slot_form {
            SingleUseCustodySlotForm::SignedIntent(intent_form) => {
                Some(intent_form.principal_form())
            }
            SingleUseCustodySlotForm::ClaimVoucher(voucher_form) => {
                Some(voucher_form.principal_form())
            }
            SingleUseCustodySlotForm::RawWrapper(_)
            | SingleUseCustodySlotForm::DeploymentAllocation(_)
            | SingleUseCustodySlotForm::IssuanceSecret(_) => None,
        };
        if let Some(principal_form) = maybe_principal {
            if let Some(first) = initial_slot {
                if principal_form != first.principal_form {
                    return Err(
                        IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch {
                            first_slot_index: first.slot_index,
                            first_principal_form: first.principal_form,
                            offending_slot_index: slot_index,
                            offending_principal_form: principal_form,
                        },
                    );
                }
            } else {
                initial_slot = Some(ChainPrincipalSlot {
                    slot_index,
                    principal_form,
                });
            }
        }
    }
    Ok(())
}

pub(super) fn validate_deduplication_principals(
    deduplication_form: Option<ServiceDeduplicationForm>,
    combined_custody_slots: &[SingleUseCustodySlotForm],
) -> InternalValidationReturn {
    let deduplication_principal_form = match deduplication_form {
        Some(
            ServiceDeduplicationForm::ChainIntentNonce { principal_form }
            | ServiceDeduplicationForm::KeyRotationCounter { principal_form, .. },
        ) => principal_form,
        Some(
            ServiceDeduplicationForm::ClaimVoucherIdentifier
            | ServiceDeduplicationForm::RegistryDeploymentAllocation { .. }
            | ServiceDeduplicationForm::MerkleArtifactRoot { .. }
            | ServiceDeduplicationForm::HostScopedLabel,
        )
        | None => return Ok(()),
    };
    for (slot_index, &slot_form) in combined_custody_slots.iter().enumerate() {
        match slot_form {
            SingleUseCustodySlotForm::SignedIntent(intent_form) => {
                let custody_principal_form = intent_form.principal_form();
                if custody_principal_form != deduplication_principal_form {
                    return Err(
                        IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch {
                            slot_index,
                            custody_principal_form,
                            deduplication_principal_form,
                            caip2_namespace: Some(intent_form.caip2_namespace()),
                        },
                    );
                }
            }
            SingleUseCustodySlotForm::ClaimVoucher(voucher_form) => {
                let custody_principal_form = voucher_form.principal_form();
                if custody_principal_form != deduplication_principal_form {
                    return Err(
                        IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch {
                            slot_index,
                            custody_principal_form,
                            deduplication_principal_form,
                            caip2_namespace: None,
                        },
                    );
                }
            }
            SingleUseCustodySlotForm::RawWrapper(_)
            | SingleUseCustodySlotForm::DeploymentAllocation(_)
            | SingleUseCustodySlotForm::IssuanceSecret(_) => {}
        }
    }
    Ok(())
}

pub(super) const fn validate_settlement_tier(
    required_minimum_tier: Option<SettlementTierIdentifier>,
    deduplication_form: Option<ServiceDeduplicationForm>,
) -> InternalValidationReturn {
    let Some(required_minimum_tier) = required_minimum_tier else {
        return Ok(());
    };
    match deduplication_form {
        Some(ServiceDeduplicationForm::RegistryDeploymentAllocation {
            deployment_id_form,
            minimum_tier,
        }) => {
            if !minimum_tier.satisfies_minimum(required_minimum_tier) {
                return Err(
                    IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient {
                        deployment_id_form,
                        required_minimum_tier,
                        declared_minimum_tier: Some(minimum_tier),
                    },
                );
            }
            Ok(())
        }
        Some(
            ServiceDeduplicationForm::ChainIntentNonce { .. }
            | ServiceDeduplicationForm::ClaimVoucherIdentifier
            | ServiceDeduplicationForm::KeyRotationCounter { .. }
            | ServiceDeduplicationForm::MerkleArtifactRoot { .. }
            | ServiceDeduplicationForm::HostScopedLabel,
        )
        | None => Err(
            IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                required_minimum_tier,
                declared_minimum_tier: None,
            },
        ),
    }
}

pub(super) fn validate_observed_settlement_fact(
    outcome_form: &IdempotencyOutcomeRecordForm,
    observed_fact_kind: Option<ObservedSettlementFactKind>,
) -> InternalValidationReturn {
    match outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { .. } => {
            if observed_fact_kind.is_some() {
                return Err(
                    IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed {
                        allowed_fact_kind: None,
                        actual_fact_kind: observed_fact_kind,
                    },
                );
            }
            Ok(())
        }
        IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind } => {
            match (*allowed_fact_kind, observed_fact_kind) {
                (_, None) => Err(
                    IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed {
                        allowed_fact_kind: *allowed_fact_kind,
                        actual_fact_kind: None,
                    },
                ),
                (Some(allowed), Some(actual)) if allowed != actual => Err(
                    IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed {
                        allowed_fact_kind: Some(allowed),
                        actual_fact_kind: Some(actual),
                    },
                ),
                (None, Some(_)) | (Some(_), Some(_)) => Ok(()),
            }
        }
    }
}

pub(super) fn validate_saga_stage_ceiling(
    compensable_stage_count: u16,
    member_max_stages: u16,
) -> InternalValidationReturn {
    let global_max = u16::try_from(MAX_SAGA_STAGE_PROGRESS_ENTRIES).unwrap_or(u16::MAX);
    let max_stages = member_max_stages.min(global_max);
    if usize::from(compensable_stage_count) > usize::from(max_stages) {
        return Err(
            IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling {
                actual_stages: compensable_stage_count,
                max_stages,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_scan_batch_count(
    max_records: u16,
    member_max_records: u16,
) -> InternalValidationReturn {
    let max_ceiling = member_max_records.min(MAX_SCAN_BATCH_RECORDS);
    if max_records == 0 || max_records > max_ceiling {
        return Err(
            IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds {
                actual_records: max_records,
                max_records: max_ceiling,
            },
        );
    }
    Ok(())
}
