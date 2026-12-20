//! Directive and success-return projections, secret-free metadata-only formatting, and [`FilesystemReconcileContextError`] diagnostics for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{FilesystemOperationKind, StagingTempKeyDescriptor};
use crate::port::FilesystemResumeOperationDirective;

use super::interface::{
    FilesystemReconcileContextError, FilesystemReconcileDirective, FilesystemReconcileOutcomeKind,
    FilesystemReconcileRegisteredMember, FilesystemReconciledCommitOutcome,
    FilesystemSettledNoEffectOutcome, FilesystemTargetProbeState,
    ReconcileFilesystemStageSuccessReturn,
};

impl FilesystemReconcileDirective {
    /// Projects this directive onto its closed mutating [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        match self {
            Self::EnsureDirectory => FilesystemOperationKind::EnsureScopedDirectory,
            Self::AtomicWrite { .. } => FilesystemOperationKind::AtomicTempThenRenameWrite,
            Self::FinalizeProvisional { .. } => FilesystemOperationKind::FinalizeProvisionalWrite,
            Self::CompensateProvisional { .. } => {
                FilesystemOperationKind::CompensateProvisionalWrite
            }
            Self::RemoveEntry => FilesystemOperationKind::RemoveScopedEntry,
        }
    }

    /// Consumes this directive into [`FilesystemResumeOperationDirective`], selecting `optional_override_staging_key` when `Some` and `derived_prior_staging_key` when `None` on `AtomicWrite`.
    #[must_use]
    pub fn into_resume_directive(
        self,
        derived_prior_staging_key: StagingTempKeyDescriptor,
    ) -> FilesystemResumeOperationDirective {
        match self {
            Self::EnsureDirectory => FilesystemResumeOperationDirective::EnsureDirectory,
            Self::AtomicWrite {
                replacement_policy,
                settled_output_custody,
                optional_expected_byte_length,
                optional_override_staging_key,
            } => FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key: optional_override_staging_key
                    .unwrap_or(derived_prior_staging_key),
                replacement_policy,
                settled_output_custody,
                optional_expected_byte_length,
            },
            Self::FinalizeProvisional {
                provisional_staging_key,
            } => FilesystemResumeOperationDirective::FinalizeProvisional {
                provisional_staging_key,
            },
            Self::CompensateProvisional {
                provisional_staging_key,
                rollback_mode,
            } => FilesystemResumeOperationDirective::CompensateProvisional {
                provisional_staging_key,
                rollback_mode,
            },
            Self::RemoveEntry => FilesystemResumeOperationDirective::RemoveEntry,
        }
    }
}

impl ReconcileFilesystemStageSuccessReturn {
    /// Classifies this settled outcome onto [`FilesystemReconcileOutcomeKind`].
    #[must_use]
    pub const fn outcome_kind(&self) -> FilesystemReconcileOutcomeKind {
        match self {
            Self::AlreadySettledReplay(_) => FilesystemReconcileOutcomeKind::AlreadySettledReplay,
            Self::ReconciledCommitted(_) => FilesystemReconcileOutcomeKind::ReconciledCommitted,
            Self::SettledNoEffect(_) => FilesystemReconcileOutcomeKind::SettledNoEffect,
        }
    }

    /// Copies the reconciled stage [`StageIdempotencyKey`].
    #[must_use]
    pub fn stage_key(&self) -> StageIdempotencyKey {
        match self {
            Self::AlreadySettledReplay(outcome) => outcome.stage_key,
            Self::ReconciledCommitted(outcome) => outcome.stage_key,
            Self::SettledNoEffect(outcome) => outcome.stage_key,
        }
    }

    /// Projects the observed [`FilesystemTargetProbeState`] (`NotProbed` on `AlreadySettledReplay`).
    #[must_use]
    pub const fn target_probe_state(&self) -> FilesystemTargetProbeState {
        match self {
            Self::AlreadySettledReplay(_) => FilesystemTargetProbeState::NotProbed,
            Self::ReconciledCommitted(outcome) => outcome.target_probe.probe_state,
            Self::SettledNoEffect(outcome) => outcome.target_probe.probe_state,
        }
    }
}

impl Debug for FilesystemReconcileRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemReconcileRegisteredMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for FilesystemReconciledCommitOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemReconciledCommitOutcome")
            .field("stage_key_scope", &self.stage_key.scope_kind().name())
            .field("reclaimed_fencing_token", &self.reclaimed_fencing_token)
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field("target_probe", &self.target_probe)
            .field(
                "superseded_staging_temp_removed",
                &self.superseded_staging_temp_removed,
            )
            .field("filesystem_output", &self.filesystem_output)
            .field("outcome_kind", &self.outcome_record.outcome_kind().name())
            .field("settled_at_unix_millis", &self.settled_at_unix_millis)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field(
                "output_custody_confirmations_count",
                &self.output_custody_confirmations.len(),
            )
            .finish()
    }
}

impl Debug for FilesystemSettledNoEffectOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemSettledNoEffectOutcome")
            .field("stage_key_scope", &self.stage_key.scope_kind().name())
            .field("reclaimed_fencing_token", &self.reclaimed_fencing_token)
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field("target_probe", &self.target_probe)
            .field(
                "superseded_staging_temp_removed",
                &self.superseded_staging_temp_removed,
            )
            .field(
                "fact_kind",
                &self.observed_outcome_record.fact_kind().name(),
            )
            .field("settled_at_unix_millis", &self.settled_at_unix_millis)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field(
                "released_unconsumed_inputs",
                &self.released_unconsumed_inputs,
            )
            .finish()
    }
}

impl Display for FilesystemSettledNoEffectOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemSettledNoEffectOutcome(scope={}, reclaimed_token={}, previous_lapsed_token={}, probe_state={}, staging_cleaned={}, fact_kind={}, released_slots={})",
            self.stage_key.scope_kind().name(),
            self.reclaimed_fencing_token.sequence(),
            self.previous_lapsed_token.sequence(),
            self.target_probe.probe_state.name(),
            self.superseded_staging_temp_removed,
            self.observed_outcome_record.fact_kind().name(),
            self.released_unconsumed_inputs.total_slot_count(),
        )
    }
}

impl Debug for ReconcileFilesystemStageSuccessReturn {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadySettledReplay(outcome) => f
                .debug_tuple("AlreadySettledReplay")
                .field(outcome)
                .finish(),
            Self::ReconciledCommitted(outcome) => {
                f.debug_tuple("ReconciledCommitted").field(outcome).finish()
            }
            Self::SettledNoEffect(outcome) => {
                f.debug_tuple("SettledNoEffect").field(outcome).finish()
            }
        }
    }
}

impl Display for FilesystemReconcileContextError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown filesystem reconcile identifier {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown filesystem reconcile wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::ZeroReconcileStartTimestamp => {
                f.write_str("reconcile_started_at_unix_millis must be nonzero")
            }
            Self::SagaRunKeyDisallowed => f.write_str(
                "top-level saga_run idempotency keys cannot reconcile filesystem stages",
            ),
            Self::ReadOnlyStageNotReconcilable { operation_kind } => write!(
                f,
                "read-only filesystem operation {} is not reconcilable",
                operation_kind.name()
            ),
            Self::DirectiveOperationMismatch {
                plan_operation,
                directive_operation,
            } => write!(
                f,
                "reconcile directive operation {} disagrees with stage plan operation {}",
                directive_operation.name(),
                plan_operation.name()
            ),
            Self::TargetHolderScopeMismatch {
                plan_scope,
                target_scope,
            } => write!(
                f,
                "target path holder scope {} disagrees with stage plan scope {}",
                target_scope.name(),
                plan_scope.name()
            ),
            Self::NoEffectSettlementForbiddenOnSagaLeg { execution_scope } => write!(
                f,
                "no-effect settlement policy is forbidden on saga leg scope {}",
                execution_scope.name()
            ),
            Self::AtomicWriteDirectivePlanMismatch { plan_write_form } => write!(
                f,
                "atomic write reconcile directive disagrees with plan write form ({}, {}, max_payload_bytes={})",
                plan_write_form.holder_scope().name(),
                plan_write_form.replacement_policy().name(),
                plan_write_form.max_payload_bytes()
            ),
            Self::ExpectedLapsedTokenMismatch {
                expected_token,
                actual_lapsed_token,
            } => write!(
                f,
                "expected lapsed fencing token {} disagreed with actual superseded token {}",
                expected_token.sequence(),
                actual_lapsed_token.sequence()
            ),
            Self::InvalidTargetProbePlan {
                actual_operation,
                actual_scope,
            } => write!(
                f,
                "optional target probe plan ({}, {}) must be read_committed_entry on matching scope and target path form",
                actual_operation.name(),
                actual_scope.name()
            ),
            Self::InvalidStagingCleanupPlan {
                actual_operation,
                actual_scope,
            } => write!(
                f,
                "optional staging cleanup plan ({}, {}) must be remove_scoped_entry targeting same_volume_staging_temp on matching scope",
                actual_operation.name(),
                actual_scope.name()
            ),
            Self::UnsupportedFilesystemCustodySlotForm {
                slot_index,
                slot_form,
            } => write!(
                f,
                "unsupported filesystem custody slot form {slot_form:?} at index {slot_index}"
            ),
            Self::OutcomeFormVersionOrArmInvalid {
                expected_version,
                actual_version,
            } => write!(
                f,
                "expected_outcome_form version {} or single-slot output_products schema disagreed with expected version {}",
                actual_version.name(),
                expected_version.name()
            ),
            Self::SingleUseCustodySlotMismatch {
                expected_single_use_slots,
                actual_custody_slots,
            } => write!(
                f,
                "custodied_input_slots length {actual_custody_slots} disagreed with stage plan single-use slot count {expected_single_use_slots}"
            ),
        }
    }
}

impl Error for FilesystemReconcileContextError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
