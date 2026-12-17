//! Operation-slot projection methods and secret-free `Display` / `Error` implementations for [`IdempotencyStoreCompositionRefusal`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyRecordTableKind, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind,
};

use super::interface::{IdempotencyStoreCompositionRefusal, IdempotencyStoreOperationSlotForms};

impl IdempotencyStoreOperationSlotForms {
    /// Projects the [`IdempotencyStoreOperationKind`] classified by this slot-form schema.
    #[must_use]
    pub const fn operation_kind(&self) -> IdempotencyStoreOperationKind {
        match self {
            Self::AcquireStageLease { .. } => IdempotencyStoreOperationKind::AcquireStageLease,
            Self::ResumeStageByKey { .. } => IdempotencyStoreOperationKind::ResumeStageByKey,
            Self::RenewStageLease { .. } => IdempotencyStoreOperationKind::RenewStageLease,
            Self::SettleStageOutcome { .. } => IdempotencyStoreOperationKind::SettleStageOutcome,
            Self::ClaimSingleUseOutputs { .. } => {
                IdempotencyStoreOperationKind::ClaimSingleUseOutputs
            }
            Self::CheckpointSagaRun { .. } => IdempotencyStoreOperationKind::CheckpointSagaRun,
            Self::ListLapsedRecords { .. } => IdempotencyStoreOperationKind::ListLapsedRecords,
            Self::PurgeExpiredRecords { .. } => IdempotencyStoreOperationKind::PurgeExpiredRecords,
        }
    }

    /// Projects the target [`IdempotencyRecordTableKind`] governed by this slot-form schema.
    #[must_use]
    pub const fn target_table_kind(&self) -> IdempotencyRecordTableKind {
        match self {
            Self::AcquireStageLease { .. }
            | Self::ResumeStageByKey { .. }
            | Self::RenewStageLease { .. }
            | Self::SettleStageOutcome { .. }
            | Self::ClaimSingleUseOutputs { .. } => {
                IdempotencyRecordTableKind::StageLeasesAndOutcomes
            }
            Self::CheckpointSagaRun { .. } => IdempotencyRecordTableKind::SagaRuns,
            Self::ListLapsedRecords { table_kind, .. }
            | Self::PurgeExpiredRecords { table_kind, .. } => *table_kind,
        }
    }

    /// Projects this slot-form schema's shared operation and slot descriptors into [`IdempotencyStoreInputForm`].
    #[must_use]
    pub fn to_input_form(&self) -> IdempotencyStoreInputForm {
        match self {
            Self::AcquireStageLease {
                scope_kind,
                fingerprint_slots,
                custody_slots,
                deduplication_form,
                expected_outcome_form,
                ..
            } => IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind: *scope_kind,
                fingerprint_slots: fingerprint_slots.clone(),
                custody_slots: custody_slots.clone(),
                deduplication_form: *deduplication_form,
                expected_outcome_form: expected_outcome_form.clone(),
            },
            Self::ResumeStageByKey {
                scope_kind,
                custodied_input_slots,
                expected_outcome_form,
            } => IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: *scope_kind,
                custodied_input_slots: custodied_input_slots.clone(),
                expected_outcome_form: expected_outcome_form.clone(),
            },
            Self::RenewStageLease { scope_kind } => IdempotencyStoreInputForm::RenewStageLease {
                scope_kind: *scope_kind,
            },
            Self::SettleStageOutcome {
                scope_kind,
                record_version,
                outcome_form,
                observed_fact_kind,
            } => IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: *scope_kind,
                record_version: *record_version,
                outcome_form: outcome_form.clone(),
                observed_fact_kind: *observed_fact_kind,
            },
            Self::ClaimSingleUseOutputs {
                scope_kind,
                claimed_output_slots,
            } => IdempotencyStoreInputForm::ClaimSingleUseOutputs {
                scope_kind: *scope_kind,
                claimed_output_slots: claimed_output_slots.clone(),
            },
            Self::CheckpointSagaRun {
                scope_kind,
                record_version,
                compensable_stage_count,
            } => IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: *scope_kind,
                record_version: *record_version,
                compensable_stage_count: *compensable_stage_count,
            },
            Self::ListLapsedRecords {
                table_kind,
                max_records,
            } => IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: *table_kind,
                max_records: *max_records,
            },
            Self::PurgeExpiredRecords {
                table_kind,
                max_records,
            } => IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind: *table_kind,
                max_records: *max_records,
            },
        }
    }
}

fn outcome_arm_summary(arm: &IdempotencyOutcomeArmForm) -> &'static str {
    match arm {
        IdempotencyOutcomeArmForm::OutputProducts { .. } => "output_products",
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => "observed_settlement",
    }
}

fn write_input_form_summary(
    f: &mut Formatter<'_>,
    input_form: &IdempotencyStoreInputForm,
) -> std::fmt::Result {
    match input_form {
        IdempotencyStoreInputForm::AcquireStageLease {
            scope_kind,
            fingerprint_slots,
            custody_slots,
            expected_outcome_form,
            ..
        } => write!(
            f,
            "{}(scope={}, fingerprints={}, custody={}, outcome={})",
            input_form.operation_kind().name(),
            scope_kind.name(),
            fingerprint_slots.len(),
            custody_slots.len(),
            outcome_arm_summary(expected_outcome_form.arm_form())
        ),
        IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind,
            custodied_input_slots,
            expected_outcome_form,
        } => write!(
            f,
            "{}(scope={}, custody={}, outcome={})",
            input_form.operation_kind().name(),
            scope_kind.name(),
            custodied_input_slots.len(),
            outcome_arm_summary(expected_outcome_form.arm_form())
        ),
        IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
            write!(
                f,
                "{}(scope={})",
                input_form.operation_kind().name(),
                scope_kind.name()
            )
        }
        IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind,
            record_version,
            outcome_form,
            observed_fact_kind,
        } => {
            let fact_name = match observed_fact_kind {
                Some(fact) => fact.name(),
                None => "none",
            };
            write!(
                f,
                "{}(scope={}, version={}, outcome={}, fact={})",
                input_form.operation_kind().name(),
                scope_kind.name(),
                record_version.name(),
                outcome_arm_summary(outcome_form.arm_form()),
                fact_name
            )
        }
        IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            scope_kind,
            claimed_output_slots,
        } => write!(
            f,
            "{}(scope={}, claimed={})",
            input_form.operation_kind().name(),
            scope_kind.name(),
            claimed_output_slots.len()
        ),
        IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind,
            record_version,
            compensable_stage_count,
        } => write!(
            f,
            "{}(scope={}, version={}, stages={})",
            input_form.operation_kind().name(),
            scope_kind.name(),
            record_version.name(),
            compensable_stage_count
        ),
        IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind,
            max_records,
        }
        | IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind,
            max_records,
        } => write!(
            f,
            "{}(table={}, max_records={})",
            input_form.operation_kind().name(),
            table_kind.name(),
            max_records
        ),
    }
}

impl Display for IdempotencyStoreCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedTableForHolder { member, table_kind } => write!(
                f,
                "idempotency store member '{}' does not support durable table '{}'",
                member.name(),
                table_kind.name()
            ),
            Self::UnsupportedOperationForHolder {
                member,
                operation_kind,
            } => write!(
                f,
                "idempotency store member '{}' does not support operation '{}'",
                member.name(),
                operation_kind.name()
            ),
            Self::LeaseDurationOutsideMemberBounds {
                member,
                bounds,
                requested_millis,
            } => write!(
                f,
                "holder lease duration {} ms lies outside member '{}' bounds {}..={} ms",
                requested_millis,
                member.name(),
                bounds.min_millis(),
                bounds.max_millis()
            ),
            Self::RetentionDurationOutsideMemberBounds {
                member,
                bounds,
                requested_millis,
            } => write!(
                f,
                "holder retention duration {} ms lies outside member '{}' bounds {}..={} ms",
                requested_millis,
                member.name(),
                bounds.min_millis(),
                bounds.max_millis()
            ),
            Self::OperationFormSlotMismatch {
                input_operation,
                slot_operation,
            } => write!(
                f,
                "input form operation '{}' disagrees with operation slots '{}'",
                input_operation.name(),
                slot_operation.name()
            ),
            Self::TargetTableSlotMismatch {
                input_table,
                slot_table,
            } => write!(
                f,
                "input form target table '{}' disagrees with operation slots table '{}'",
                input_table.name(),
                slot_table.name()
            ),
            Self::InputFormSlotDescriptorMismatch {
                input_form,
                slot_input_form,
            } => {
                f.write_str("input form descriptor ")?;
                write_input_form_summary(f, input_form)?;
                f.write_str(" diverges from projected slot descriptors ")?;
                write_input_form_summary(f, slot_input_form)
            }
            Self::OperationNotAdmittedForHolder {
                namespace,
                operation_kind,
            } => write!(
                f,
                "operation '{}' is not admitted for holder namespace '{}'",
                operation_kind.name(),
                namespace.as_str()
            ),
            Self::TableNotAdmittedForHolder {
                namespace,
                table_kind,
            } => write!(
                f,
                "durable table '{}' is not admitted for holder namespace '{}'",
                table_kind.name(),
                namespace.as_str()
            ),
            Self::ScopeKindNotAdmittedByTable {
                table_kind,
                scope_kind,
            } => write!(
                f,
                "durable table '{}' does not admit key scope '{}'",
                table_kind.name(),
                scope_kind.name()
            ),
            Self::FingerprintSlotCountOutOfBounds {
                actual_count,
                max_count,
            } => write!(
                f,
                "fingerprint slot count {} lies outside 1..={}",
                actual_count, max_count
            ),
            Self::PublicFingerprintCeilingOutOfBounds {
                slot_index,
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "public fingerprint ceiling {} B at slot {} lies outside 1..={} B",
                actual_bytes, slot_index, max_bytes
            ),
            Self::SecretSlotByteLengthOutOfBounds {
                slot_index,
                secret_form,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "secret fingerprint form '{}' at slot {} lies outside {}..={} B",
                secret_form, slot_index, min_bytes, max_bytes
            ),
            Self::SingleUseSlotByteLengthOutOfBounds {
                slot_index,
                single_use_form,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "single-use form '{}' at slot {} lies outside {}..={} B",
                single_use_form, slot_index, min_bytes, max_bytes
            ),
            Self::CustodySlotCountOutOfBounds {
                min_count,
                max_count,
                actual_count,
            } => write!(
                f,
                "single-use custody slot count {} lies outside {}..={}",
                actual_count, min_count, max_count
            ),
            Self::MemoryOnlySecretCustodyForbidden {
                slot_index,
                material_kind,
                custody_class,
            } => write!(
                f,
                "secret material '{}' ({}) at custody slot {} is forbidden in durable store custody",
                material_kind.name(),
                custody_class.name(),
                slot_index
            ),
            Self::NonAuthoritativeRotationDeduplicationScheme {
                signer_scheme,
                pq_commitment_form,
            } => write!(
                f,
                "signature scheme '{}' lacks post-quantum rotation authority for '{}'",
                signer_scheme.name(),
                pq_commitment_form.name()
            ),
            Self::ArtifactCommitmentSchemeMismatch {
                expected_scheme,
                actual_scheme,
            } => {
                let actual_name = match actual_scheme {
                    Some(scheme) => scheme.name(),
                    None => "none",
                };
                write!(
                    f,
                    "artifact commitment scheme mismatch: expected '{}', got '{}'",
                    expected_scheme.name(),
                    actual_name
                )
            }
            Self::DeduplicationReplayKeyingModeMismatch {
                expected_mode,
                actual_mode,
            } => {
                let actual_name = match actual_mode {
                    Some(mode) => mode.name(),
                    None => "none",
                };
                write!(
                    f,
                    "deduplication replay-keying mode mismatch: expected '{}', got '{}'",
                    expected_mode.name(),
                    actual_name
                )
            }
            Self::IssuanceCustodyIdentityScopeMismatch {
                slot_index,
                expected_scope,
                actual_form,
            } => write!(
                f,
                "issuance secret '{}' at combined custody slot {} disagrees with expected scope '{}'",
                actual_form.name(),
                slot_index,
                expected_scope.name()
            ),
            Self::RawCustodySingleUseScopeMismatch {
                slot_index,
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "raw secret single-use scope '{}' at combined custody slot {} disagrees with expected scope '{}'",
                actual_scope.name(),
                slot_index,
                expected_scope.name()
            ),
            Self::CrossChainCustodyPrincipalMismatch {
                first_slot_index,
                first_principal_form,
                offending_slot_index,
                offending_principal_form,
            } => write!(
                f,
                "cross-chain principal mismatch between custody slot {} ('{}') and slot {} ('{}')",
                first_slot_index,
                first_principal_form.name(),
                offending_slot_index,
                offending_principal_form.name()
            ),
            Self::DeduplicationPrincipalFormMismatch {
                slot_index,
                custody_principal_form,
                deduplication_principal_form,
                caip2_namespace,
            } => {
                let namespace_name = match caip2_namespace {
                    Some(ns) => ns.name(),
                    None => "none",
                };
                write!(
                    f,
                    "custody principal '{}' (caip2 '{}') at slot {} disagrees with deduplication principal '{}'",
                    custody_principal_form.name(),
                    namespace_name,
                    slot_index,
                    deduplication_principal_form.name()
                )
            }
            Self::DeploymentSettlementTierInsufficient {
                deployment_id_form,
                required_minimum_tier,
                declared_minimum_tier,
            } => {
                let declared_name = match declared_minimum_tier {
                    Some(tier) => tier.name(),
                    None => "none",
                };
                write!(
                    f,
                    "deployment '{}' settlement tier '{}' does not satisfy required minimum '{}'",
                    deployment_id_form.name(),
                    declared_name,
                    required_minimum_tier.name()
                )
            }
            Self::ObservedSettlementFactDisallowed {
                allowed_fact_kind,
                actual_fact_kind,
            } => {
                let allowed_name = match allowed_fact_kind {
                    Some(kind) => kind.name(),
                    None => "none",
                };
                let actual_name = match actual_fact_kind {
                    Some(kind) => kind.name(),
                    None => "none",
                };
                write!(
                    f,
                    "observed settlement fact '{}' is disallowed (allowed '{}')",
                    actual_name, allowed_name
                )
            }
            Self::SagaStageCountExceedsMemberCeiling {
                actual_stages,
                max_stages,
            } => write!(
                f,
                "saga compensable stage count {} exceeds member ceiling {}",
                actual_stages, max_stages
            ),
            Self::ScanBatchCountOutOfBounds {
                actual_records,
                max_records,
            } => write!(
                f,
                "scan batch record count {} lies outside 1..={}",
                actual_records, max_records
            ),
        }
    }
}

impl Error for IdempotencyStoreCompositionRefusal {}
