//! Disposition classification, single-use recovery extractors, secret-free `Debug`/`Display`, `Error::source`, and total `PartialEq`/`Eq` for [`super::FilesystemReconcileError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreRefusalKind, RecoveredSingleUseInputs,
};

use crate::error::{FilesystemDisposition, FilesystemRecoveredInputs};

use super::interface::{FilesystemReconcileDisposition, FilesystemReconcileError};

impl FilesystemReconcileError {
    /// Classifies this reconciliation error onto [`FilesystemReconcileDisposition`] for retry vs operator escalation routing.
    #[must_use]
    pub fn reconcile_disposition(&self) -> FilesystemReconcileDisposition {
        match self {
            Self::UnselectedFilesystemIdentifier { .. }
            | Self::ExecutionContext(_)
            | Self::Declaration(_)
            | Self::FilesystemPortConstruction(_)
            | Self::DeploymentIdentityReceipt(_)
            | Self::MerkleCommitmentReceipt(_)
            | Self::IdempotencyPrimitive(_)
            | Self::IdempotencyDeclaration(_)
            | Self::StageAcceptance(_)
            | Self::TargetProbeAcceptance(_)
            | Self::StagingCleanupAcceptance(_) => {
                FilesystemReconcileDisposition::PreReclamationRefusal
            }
            Self::IdempotencyStore(store_err) => match store_err.refusal_kind() {
                Some(IdempotencyStoreRefusalKind::LiveLeaseConflict) => {
                    FilesystemReconcileDisposition::ActiveLeaseConflict
                }
                Some(
                    IdempotencyStoreRefusalKind::ReceiptFormRefusal
                    | IdempotencyStoreRefusalKind::UnselectedIdentifier
                    | IdempotencyStoreRefusalKind::SupersededFencingToken
                    | IdempotencyStoreRefusalKind::LeaseLapsed
                    | IdempotencyStoreRefusalKind::KeyPayloadMismatch
                    | IdempotencyStoreRefusalKind::RecordNotFound
                    | IdempotencyStoreRefusalKind::RecordNotSettled
                    | IdempotencyStoreRefusalKind::RecordAlreadySettled
                    | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput
                    | IdempotencyStoreRefusalKind::ReplayedFailure,
                )
                | None => match store_err.disposition() {
                    IdempotencyStoreDisposition::ValueRefusal => {
                        FilesystemReconcileDisposition::PreReclamationRefusal
                    }
                    IdempotencyStoreDisposition::PreEffectFailure
                    | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                        FilesystemReconcileDisposition::RetryableTransient
                    }
                    IdempotencyStoreDisposition::SettledPostEffectFailure => {
                        FilesystemReconcileDisposition::UnresolvableEscalationRequired
                    }
                },
            },
            Self::TargetProbePort(fs_err) | Self::FilesystemPort(fs_err) => {
                match fs_err.disposition() {
                    FilesystemDisposition::PreEffectFailure => {
                        FilesystemReconcileDisposition::RetryableTransient
                    }
                    FilesystemDisposition::ValueRefusal
                    | FilesystemDisposition::SettledPostEffectFailure
                    | FilesystemDisposition::AmbiguousInFlightFailure => {
                        FilesystemReconcileDisposition::UnresolvableEscalationRequired
                    }
                }
            }
            Self::SupersededStagingCleanupPort(_)
            | Self::SingleUseWrapperCommit(_)
            | Self::SingleUseDeploymentCommit(_)
            | Self::UnexpectedStoreOutput { .. }
            | Self::TargetStateConflict { .. }
            | Self::EmittedFilesystemOutputMismatch { .. } => {
                FilesystemReconcileDisposition::UnresolvableEscalationRequired
            }
        }
    }

    /// Returns `true` when this error requires operator escalation.
    #[must_use]
    pub fn requires_operator_escalation(&self) -> bool {
        self.reconcile_disposition().requires_operator_escalation()
    }

    /// Consumes `self`, returning any non-empty recovered store single-use inputs by move.
    #[must_use]
    pub fn into_recovered_store_inputs(self) -> Option<RecoveredSingleUseInputs> {
        match self {
            Self::IdempotencyStore(store_err) => {
                let recovered = store_err.into_partitioned_single_use_inputs();
                if recovered.is_empty() {
                    None
                } else {
                    Some(recovered)
                }
            }
            Self::UnselectedFilesystemIdentifier { .. }
            | Self::ExecutionContext(_)
            | Self::Declaration(_)
            | Self::FilesystemPortConstruction(_)
            | Self::DeploymentIdentityReceipt(_)
            | Self::MerkleCommitmentReceipt(_)
            | Self::IdempotencyPrimitive(_)
            | Self::IdempotencyDeclaration(_)
            | Self::StageAcceptance(_)
            | Self::TargetProbeAcceptance(_)
            | Self::StagingCleanupAcceptance(_)
            | Self::TargetProbePort(_)
            | Self::FilesystemPort(_)
            | Self::SupersededStagingCleanupPort(_)
            | Self::SingleUseWrapperCommit(_)
            | Self::SingleUseDeploymentCommit(_)
            | Self::UnexpectedStoreOutput { .. }
            | Self::TargetStateConflict { .. }
            | Self::EmittedFilesystemOutputMismatch { .. } => None,
        }
    }

    /// Consumes `self`, returning any recovered filesystem single-use or secret inputs by move.
    #[must_use]
    pub fn into_recovered_filesystem_inputs(self) -> Option<FilesystemRecoveredInputs> {
        match self {
            Self::TargetProbePort(fs_err)
            | Self::FilesystemPort(fs_err)
            | Self::SupersededStagingCleanupPort(fs_err) => fs_err.into_recovered_inputs(),
            Self::UnselectedFilesystemIdentifier { .. }
            | Self::ExecutionContext(_)
            | Self::Declaration(_)
            | Self::FilesystemPortConstruction(_)
            | Self::DeploymentIdentityReceipt(_)
            | Self::MerkleCommitmentReceipt(_)
            | Self::IdempotencyPrimitive(_)
            | Self::IdempotencyDeclaration(_)
            | Self::StageAcceptance(_)
            | Self::TargetProbeAcceptance(_)
            | Self::StagingCleanupAcceptance(_)
            | Self::IdempotencyStore(_)
            | Self::SingleUseWrapperCommit(_)
            | Self::SingleUseDeploymentCommit(_)
            | Self::UnexpectedStoreOutput { .. }
            | Self::TargetStateConflict { .. }
            | Self::EmittedFilesystemOutputMismatch { .. } => None,
        }
    }
}

impl Debug for FilesystemReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedFilesystemIdentifier { identifier } => f
                .debug_struct("UnselectedFilesystemIdentifier")
                .field("identifier", &identifier.name())
                .finish(),
            Self::ExecutionContext(err) => f.debug_tuple("ExecutionContext").field(err).finish(),
            Self::Declaration(err) => f.debug_tuple("Declaration").field(err).finish(),
            Self::FilesystemPortConstruction(err) => f
                .debug_tuple("FilesystemPortConstruction")
                .field(err)
                .finish(),
            Self::DeploymentIdentityReceipt(err) => f
                .debug_tuple("DeploymentIdentityReceipt")
                .field(err)
                .finish(),
            Self::MerkleCommitmentReceipt(err) => {
                f.debug_tuple("MerkleCommitmentReceipt").field(err).finish()
            }
            Self::IdempotencyPrimitive(err) => {
                f.debug_tuple("IdempotencyPrimitive").field(err).finish()
            }
            Self::IdempotencyDeclaration(err) => {
                f.debug_tuple("IdempotencyDeclaration").field(err).finish()
            }
            Self::StageAcceptance(err) => f.debug_tuple("StageAcceptance").field(err).finish(),
            Self::TargetProbeAcceptance(err) => {
                f.debug_tuple("TargetProbeAcceptance").field(err).finish()
            }
            Self::StagingCleanupAcceptance(err) => f
                .debug_tuple("StagingCleanupAcceptance")
                .field(err)
                .finish(),
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::TargetProbePort(err) => f.debug_tuple("TargetProbePort").field(err).finish(),
            Self::FilesystemPort(err) => f.debug_tuple("FilesystemPort").field(err).finish(),
            Self::SupersededStagingCleanupPort(err) => f
                .debug_tuple("SupersededStagingCleanupPort")
                .field(err)
                .finish(),
            Self::SingleUseWrapperCommit(err) => {
                f.debug_tuple("SingleUseWrapperCommit").field(err).finish()
            }
            Self::SingleUseDeploymentCommit(err) => f
                .debug_tuple("SingleUseDeploymentCommit")
                .field(err)
                .finish(),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => f
                .debug_struct("UnexpectedStoreOutput")
                .field("expected_operation", &expected_operation.name())
                .field("actual_operation", &actual_operation.name())
                .finish(),
            Self::TargetStateConflict {
                holder_scope,
                operation_kind,
            } => f
                .debug_struct("TargetStateConflict")
                .field("holder_scope", &holder_scope.name())
                .field("operation_kind", &operation_kind.name())
                .finish(),
            Self::EmittedFilesystemOutputMismatch {
                expected_form,
                actual_form,
            } => f
                .debug_struct("EmittedFilesystemOutputMismatch")
                .field("expected_form", expected_form)
                .field("actual_form", actual_form)
                .finish(),
        }
    }
}

impl Display for FilesystemReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnselectedFilesystemIdentifier { identifier } => {
                write!(f, "unselected filesystem identifier {}", identifier.name())
            }
            Self::ExecutionContext(err) => write!(f, "reconcile execution context: {err}"),
            Self::Declaration(err) => write!(f, "filesystem declaration: {err}"),
            Self::FilesystemPortConstruction(err) => {
                write!(f, "filesystem port construction: {err}")
            }
            Self::DeploymentIdentityReceipt(err) => {
                write!(f, "deployment identity receipt: {err}")
            }
            Self::MerkleCommitmentReceipt(err) => write!(f, "merkle commitment receipt: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive: {err}"),
            Self::IdempotencyDeclaration(err) => write!(f, "idempotency declaration: {err}"),
            Self::StageAcceptance(err) => write!(f, "stage acceptance refused: {err}"),
            Self::TargetProbeAcceptance(err) => write!(f, "target probe acceptance refused: {err}"),
            Self::StagingCleanupAcceptance(err) => {
                write!(f, "staging cleanup acceptance refused: {err}")
            }
            Self::IdempotencyStore(err) => write!(f, "idempotency store: {err}"),
            Self::TargetProbePort(err) => write!(f, "target probe port: {err}"),
            Self::FilesystemPort(err) => write!(f, "filesystem port: {err}"),
            Self::SupersededStagingCleanupPort(err) => {
                write!(f, "superseded staging cleanup port: {err}")
            }
            Self::SingleUseWrapperCommit(err) => write!(f, "single-use wrapper commit: {err}"),
            Self::SingleUseDeploymentCommit(err) => {
                write!(f, "single-use deployment commit: {err}")
            }
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "unexpected idempotency store output {} for expected operation {}",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::TargetStateConflict {
                holder_scope,
                operation_kind,
            } => write!(
                f,
                "committed target state conflict in scope {} for operation {}",
                holder_scope.name(),
                operation_kind.name()
            ),
            Self::EmittedFilesystemOutputMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "emitted filesystem output form ({}, {}) disagreed with expected ({}, {})",
                actual_form.holder_scope().name(),
                actual_form.operation_kind().name(),
                expected_form.holder_scope().name(),
                expected_form.operation_kind().name()
            ),
        }
    }
}

impl Error for FilesystemReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ExecutionContext(err) => Some(err),
            Self::Declaration(err) => Some(err),
            Self::FilesystemPortConstruction(err) => Some(err),
            Self::DeploymentIdentityReceipt(err) => Some(err),
            Self::MerkleCommitmentReceipt(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IdempotencyDeclaration(err) => Some(err),
            Self::StageAcceptance(err)
            | Self::TargetProbeAcceptance(err)
            | Self::StagingCleanupAcceptance(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::TargetProbePort(err)
            | Self::FilesystemPort(err)
            | Self::SupersededStagingCleanupPort(err) => Some(err.as_ref()),
            Self::SingleUseWrapperCommit(err) => Some(err.as_ref()),
            Self::SingleUseDeploymentCommit(err) => Some(err.as_ref()),
            Self::UnselectedFilesystemIdentifier { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::TargetStateConflict { .. }
            | Self::EmittedFilesystemOutputMismatch { .. } => None,
        }
    }
}

impl PartialEq for FilesystemReconcileError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::UnselectedFilesystemIdentifier { identifier: lhs },
                Self::UnselectedFilesystemIdentifier { identifier: rhs },
            ) => lhs == rhs,
            (Self::ExecutionContext(lhs), Self::ExecutionContext(rhs)) => lhs == rhs,
            (Self::Declaration(lhs), Self::Declaration(rhs)) => lhs == rhs,
            (Self::FilesystemPortConstruction(lhs), Self::FilesystemPortConstruction(rhs)) => {
                lhs == rhs
            }
            (Self::DeploymentIdentityReceipt(lhs), Self::DeploymentIdentityReceipt(rhs)) => {
                lhs == rhs
            }
            (Self::MerkleCommitmentReceipt(lhs), Self::MerkleCommitmentReceipt(rhs)) => lhs == rhs,
            (Self::IdempotencyPrimitive(lhs), Self::IdempotencyPrimitive(rhs)) => lhs == rhs,
            (Self::IdempotencyDeclaration(lhs), Self::IdempotencyDeclaration(rhs)) => lhs == rhs,
            (Self::StageAcceptance(lhs), Self::StageAcceptance(rhs)) => lhs == rhs,
            (Self::TargetProbeAcceptance(lhs), Self::TargetProbeAcceptance(rhs)) => lhs == rhs,
            (Self::StagingCleanupAcceptance(lhs), Self::StagingCleanupAcceptance(rhs)) => {
                lhs == rhs
            }
            (Self::IdempotencyStore(lhs), Self::IdempotencyStore(rhs)) => lhs == rhs,
            (Self::TargetProbePort(lhs), Self::TargetProbePort(rhs)) => lhs == rhs,
            (Self::FilesystemPort(lhs), Self::FilesystemPort(rhs)) => lhs == rhs,
            (Self::SupersededStagingCleanupPort(lhs), Self::SupersededStagingCleanupPort(rhs)) => {
                lhs == rhs
            }
            (Self::SingleUseWrapperCommit(lhs), Self::SingleUseWrapperCommit(rhs)) => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    lhs == rhs
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    lhs.reason == rhs.reason
                }
            }
            (Self::SingleUseDeploymentCommit(lhs), Self::SingleUseDeploymentCommit(rhs)) => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    lhs == rhs
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    lhs.reason() == rhs.reason()
                }
            }
            (
                Self::UnexpectedStoreOutput {
                    expected_operation: l_exp,
                    actual_operation: l_act,
                },
                Self::UnexpectedStoreOutput {
                    expected_operation: r_exp,
                    actual_operation: r_act,
                },
            ) => l_exp == r_exp && l_act == r_act,
            (
                Self::TargetStateConflict {
                    holder_scope: l_scope,
                    operation_kind: l_op,
                },
                Self::TargetStateConflict {
                    holder_scope: r_scope,
                    operation_kind: r_op,
                },
            ) => l_scope == r_scope && l_op == r_op,
            (
                Self::EmittedFilesystemOutputMismatch {
                    expected_form: l_exp,
                    actual_form: l_act,
                },
                Self::EmittedFilesystemOutputMismatch {
                    expected_form: r_exp,
                    actual_form: r_act,
                },
            ) => l_exp == r_exp && l_act == r_act,
            (
                Self::UnselectedFilesystemIdentifier { .. }
                | Self::ExecutionContext(_)
                | Self::Declaration(_)
                | Self::FilesystemPortConstruction(_)
                | Self::DeploymentIdentityReceipt(_)
                | Self::MerkleCommitmentReceipt(_)
                | Self::IdempotencyPrimitive(_)
                | Self::IdempotencyDeclaration(_)
                | Self::StageAcceptance(_)
                | Self::TargetProbeAcceptance(_)
                | Self::StagingCleanupAcceptance(_)
                | Self::IdempotencyStore(_)
                | Self::TargetProbePort(_)
                | Self::FilesystemPort(_)
                | Self::SupersededStagingCleanupPort(_)
                | Self::SingleUseWrapperCommit(_)
                | Self::SingleUseDeploymentCommit(_)
                | Self::UnexpectedStoreOutput { .. }
                | Self::TargetStateConflict { .. }
                | Self::EmittedFilesystemOutputMismatch { .. },
                Self::UnselectedFilesystemIdentifier { .. }
                | Self::ExecutionContext(_)
                | Self::Declaration(_)
                | Self::FilesystemPortConstruction(_)
                | Self::DeploymentIdentityReceipt(_)
                | Self::MerkleCommitmentReceipt(_)
                | Self::IdempotencyPrimitive(_)
                | Self::IdempotencyDeclaration(_)
                | Self::StageAcceptance(_)
                | Self::TargetProbeAcceptance(_)
                | Self::StagingCleanupAcceptance(_)
                | Self::IdempotencyStore(_)
                | Self::TargetProbePort(_)
                | Self::FilesystemPort(_)
                | Self::SupersededStagingCleanupPort(_)
                | Self::SingleUseWrapperCommit(_)
                | Self::SingleUseDeploymentCommit(_)
                | Self::UnexpectedStoreOutput { .. }
                | Self::TargetStateConflict { .. }
                | Self::EmittedFilesystemOutputMismatch { .. },
            ) => false,
        }
    }
}

impl Eq for FilesystemReconcileError {}
