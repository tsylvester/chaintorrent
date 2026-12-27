//! Constructors, non-consuming inspectors, `recovery_action`, single-use recovery extractors, and `CasError` lifting for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use cas_port::declaration::{
    CasIdentifier, CasOperationKind, CasPrimaryIrreversibleOperationKind, CasReadOnlyOperationKind,
};
use cas_port::error::{
    CasDisposition, CasDispositionNarrowing, CasError, CasIrreversibleOperationTarget,
    CasPostCustodyMemberErrorParams, CasPreEffectMemberErrorParams, CasRecoveryAction,
};
use cas_port::port::CasPortValidationError;
use filesystem_port::error::FilesystemError;
use hashing_port::error::HashingError;
use idempotency_store_port::error::IdempotencyStoreError;
use storage_port::error::StorageError;

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::interface::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasErrorCauseKind, FilesystemCasErrorConstructorError,
    FilesystemCasErrorConstructorParams, FilesystemCasErrorInvariantViolation,
    FilesystemCasErrorRecoverySplit, FilesystemCasErrorState, FilesystemCasErrorTryNewReturn,
    FilesystemCasPostCustodyErrorParams, FilesystemCasPreEffectErrorParams,
};

enum OperationPartition {
    ReadOnly(CasReadOnlyOperationKind),
    Irreversible(CasIrreversibleOperationTarget),
}

const fn partition_operation(operation: CasOperationKind) -> OperationPartition {
    match operation {
        CasOperationKind::ServeHit => {
            OperationPartition::ReadOnly(CasReadOnlyOperationKind::ServeHit)
        }
        CasOperationKind::InspectCachePolicy => {
            OperationPartition::ReadOnly(CasReadOnlyOperationKind::InspectCachePolicy)
        }
        CasOperationKind::CommitArtifact => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            ))
        }
        CasOperationKind::PinProject => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::PinProject,
            ))
        }
        CasOperationKind::UnpinProject => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::UnpinProject,
            ))
        }
        CasOperationKind::FinalizeCommit => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::FinalizeCommit)
        }
        CasOperationKind::CompensateCommit => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::CompensateCommit)
        }
        CasOperationKind::EnforceQuotaEviction => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::EnforceQuotaEviction)
        }
    }
}

const fn disposition_aligned_recovery_action(disposition: CasDisposition) -> CasRecoveryAction {
    match disposition {
        CasDisposition::ValueRefusal | CasDisposition::PreEffectFailure => {
            CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect
        }
        CasDisposition::SettledPostEffectFailure => {
            CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
        }
        CasDisposition::AmbiguousInFlightFailure => {
            CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey
        }
    }
}

impl FilesystemCasErrorConstructorError {
    /// Returns the closed [`FilesystemCasErrorInvariantViolation`] explaining why [`FilesystemCasError::try_new`] refused construction.
    #[must_use]
    pub const fn reason(&self) -> FilesystemCasErrorInvariantViolation {
        self.reason
    }

    /// Borrows any preserved unconsumed [`SingleUseWrapper`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_single_use_ticket.as_ref()
    }

    /// Consumes this construction refusal and returns any preserved [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_single_use_ticket
    }
}

impl FilesystemCasError {
    /// Infallibly constructs a pre-effect [`FilesystemCasError`] preserving any inner family error and unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn from_pre_effect(params: FilesystemCasPreEffectErrorParams) -> Self {
        Self {
            state: FilesystemCasErrorState::PreEffect {
                disposition: params.disposition,
                operation: params.operation,
                unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
            },
            cause: params.cause,
        }
    }

    /// Infallibly constructs a ticketless post-custody [`FilesystemCasError`] on a mutating [`CasIrreversibleOperationTarget`].
    #[must_use]
    pub fn from_post_custody(params: FilesystemCasPostCustodyErrorParams) -> Self {
        Self {
            state: FilesystemCasErrorState::PostCustody {
                disposition: params.disposition,
                operation: params.operation,
            },
            cause: params.cause,
        }
    }

    /// Validates disposition, operation, and single-use-ticket invariants at a boundary and constructs [`FilesystemCasError`], preserving any supplied [`SingleUseWrapper`] intact inside [`FilesystemCasErrorConstructorError`] on rejection.
    pub fn try_new(params: FilesystemCasErrorConstructorParams) -> FilesystemCasErrorTryNewReturn {
        let FilesystemCasErrorConstructorParams {
            disposition,
            operation,
            cause,
            unconsumed_single_use_ticket,
        } = params;

        match disposition.into_narrowing() {
            CasDispositionNarrowing::PreEffect(pre_effect) => {
                Ok(Self::from_pre_effect(FilesystemCasPreEffectErrorParams {
                    disposition: pre_effect,
                    operation,
                    cause,
                    unconsumed_single_use_ticket,
                }))
            }
            CasDispositionNarrowing::PostCustody(post_custody) => {
                match partition_operation(operation) {
                    OperationPartition::ReadOnly(read_only) => {
                        Err(FilesystemCasErrorConstructorError {
                            reason:
                                FilesystemCasErrorInvariantViolation::PostCustodyOnReadOnlyOperation {
                                    disposition: post_custody,
                                    operation: read_only,
                                },
                            unconsumed_single_use_ticket,
                        })
                    }
                    OperationPartition::Irreversible(irreversible) => {
                        if unconsumed_single_use_ticket.is_some() {
                            return Err(FilesystemCasErrorConstructorError {
                                reason:
                                    FilesystemCasErrorInvariantViolation::SingleUseTicketOnPostCustody {
                                        disposition: post_custody,
                                    },
                                unconsumed_single_use_ticket,
                            });
                        }
                        Ok(Self::from_post_custody(
                            FilesystemCasPostCustodyErrorParams {
                                disposition: post_custody,
                                operation: irreversible,
                                cause,
                            },
                        ))
                    }
                }
            }
        }
    }

    /// Returns the fixed [`CasIdentifier`] (`CasIdentifier::Filesystem`) for this adapter error.
    #[must_use]
    pub const fn member_identifier(&self) -> CasIdentifier {
        FILESYSTEM_CAS_IDENTIFIER
    }

    /// Returns the widened [`CasOperationKind`] on which this error occurred.
    #[must_use]
    pub const fn operation(&self) -> CasOperationKind {
        match &self.state {
            FilesystemCasErrorState::PreEffect { operation, .. } => *operation,
            FilesystemCasErrorState::PostCustody { operation, .. } => {
                operation.into_operation_kind()
            }
        }
    }

    /// Returns the widened concrete-independent [`CasDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CasDisposition {
        match &self.state {
            FilesystemCasErrorState::PreEffect { disposition, .. } => {
                disposition.into_disposition()
            }
            FilesystemCasErrorState::PostCustody { disposition, .. } => {
                disposition.into_disposition()
            }
        }
    }

    /// Borrows the closed [`FilesystemCasErrorCause`] without consuming `self`.
    #[must_use]
    pub const fn cause(&self) -> &FilesystemCasErrorCause {
        &self.cause
    }

    /// Projects the closed [`FilesystemCasErrorCauseKind`] for this error.
    #[must_use]
    pub const fn cause_kind(&self) -> FilesystemCasErrorCauseKind {
        self.cause.cause_kind()
    }

    /// Borrows the preserved inner [`FilesystemError`] when present.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match &self.cause {
            FilesystemCasErrorCause::Filesystem(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::IdempotencyStore(_)
            | FilesystemCasErrorCause::Hashing(_)
            | FilesystemCasErrorCause::Storage(_)
            | FilesystemCasErrorCause::PortValidation(_)
            | FilesystemCasErrorCause::SecretMaterialForbidden { .. }
            | FilesystemCasErrorCause::BoundaryFailure { .. } => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] when present.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.cause {
            FilesystemCasErrorCause::IdempotencyStore(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::Filesystem(_)
            | FilesystemCasErrorCause::Hashing(_)
            | FilesystemCasErrorCause::Storage(_)
            | FilesystemCasErrorCause::PortValidation(_)
            | FilesystemCasErrorCause::SecretMaterialForbidden { .. }
            | FilesystemCasErrorCause::BoundaryFailure { .. } => None,
        }
    }

    /// Borrows the preserved inner [`HashingError`] when present.
    #[must_use]
    pub fn hashing_error(&self) -> Option<&HashingError> {
        match &self.cause {
            FilesystemCasErrorCause::Hashing(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::Filesystem(_)
            | FilesystemCasErrorCause::IdempotencyStore(_)
            | FilesystemCasErrorCause::Storage(_)
            | FilesystemCasErrorCause::PortValidation(_)
            | FilesystemCasErrorCause::SecretMaterialForbidden { .. }
            | FilesystemCasErrorCause::BoundaryFailure { .. } => None,
        }
    }

    /// Borrows the preserved inner [`StorageError`] when present.
    #[must_use]
    pub fn storage_error(&self) -> Option<&StorageError> {
        match &self.cause {
            FilesystemCasErrorCause::Storage(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::Filesystem(_)
            | FilesystemCasErrorCause::IdempotencyStore(_)
            | FilesystemCasErrorCause::Hashing(_)
            | FilesystemCasErrorCause::PortValidation(_)
            | FilesystemCasErrorCause::SecretMaterialForbidden { .. }
            | FilesystemCasErrorCause::BoundaryFailure { .. } => None,
        }
    }

    /// Borrows the preserved inner [`CasPortValidationError`] when present.
    #[must_use]
    pub fn port_validation_error(&self) -> Option<&CasPortValidationError> {
        match &self.cause {
            FilesystemCasErrorCause::PortValidation(err) => Some(err.as_ref()),
            FilesystemCasErrorCause::Filesystem(_)
            | FilesystemCasErrorCause::IdempotencyStore(_)
            | FilesystemCasErrorCause::Hashing(_)
            | FilesystemCasErrorCause::Storage(_)
            | FilesystemCasErrorCause::SecretMaterialForbidden { .. }
            | FilesystemCasErrorCause::BoundaryFailure { .. } => None,
        }
    }

    /// Returns the refused [`SecretFormDescriptor`] when this error is `SecretMaterialForbidden`.
    #[must_use]
    pub const fn secret_material_form(&self) -> Option<SecretFormDescriptor> {
        match &self.cause {
            FilesystemCasErrorCause::SecretMaterialForbidden { secret_form } => Some(*secret_form),
            FilesystemCasErrorCause::Filesystem(_)
            | FilesystemCasErrorCause::IdempotencyStore(_)
            | FilesystemCasErrorCause::Hashing(_)
            | FilesystemCasErrorCause::Storage(_)
            | FilesystemCasErrorCause::PortValidation(_)
            | FilesystemCasErrorCause::BoundaryFailure { .. } => None,
        }
    }

    /// Returns the closed [`FilesystemCasBoundaryFailureKind`] when this error is `BoundaryFailure`.
    #[must_use]
    pub const fn boundary_failure_kind(&self) -> Option<FilesystemCasBoundaryFailureKind> {
        match &self.cause {
            FilesystemCasErrorCause::BoundaryFailure { kind } => Some(*kind),
            FilesystemCasErrorCause::Filesystem(_)
            | FilesystemCasErrorCause::IdempotencyStore(_)
            | FilesystemCasErrorCause::Hashing(_)
            | FilesystemCasErrorCause::Storage(_)
            | FilesystemCasErrorCause::PortValidation(_)
            | FilesystemCasErrorCause::SecretMaterialForbidden { .. } => None,
        }
    }

    /// Projects the deterministic safe [`CasRecoveryAction`] for this error (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> CasRecoveryAction {
        match &self.cause {
            FilesystemCasErrorCause::BoundaryFailure { kind } => match kind {
                FilesystemCasBoundaryFailureKind::SymlinkDetected
                | FilesystemCasBoundaryFailureKind::IncompleteStagedStream
                | FilesystemCasBoundaryFailureKind::TarballCeilingExceeded
                | FilesystemCasBoundaryFailureKind::MerkleRootMismatch
                | FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized => {
                    CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource
                }
                FilesystemCasBoundaryFailureKind::PlaintextQuotaExhausted
                | FilesystemCasBoundaryFailureKind::NonReauthorizableEvictionBlocked
                | FilesystemCasBoundaryFailureKind::LiveProjectPinViolation => {
                    CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects
                }
                FilesystemCasBoundaryFailureKind::LocalArtifactAbsent => {
                    CasRecoveryAction::AdvanceToNextResolutionSource
                }
                FilesystemCasBoundaryFailureKind::CallDeadlineExpired => {
                    disposition_aligned_recovery_action(self.disposition())
                }
            },
            FilesystemCasErrorCause::PortValidation(_)
            | FilesystemCasErrorCause::SecretMaterialForbidden { .. } => {
                CasRecoveryAction::VerifyPlanAndMemberWiring
            }
            FilesystemCasErrorCause::Filesystem(_)
            | FilesystemCasErrorCause::IdempotencyStore(_)
            | FilesystemCasErrorCause::Hashing(_)
            | FilesystemCasErrorCause::Storage(_) => {
                disposition_aligned_recovery_action(self.disposition())
            }
        }
    }

    /// Borrows any unconsumed [`SingleUseWrapper`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        match &self.state {
            FilesystemCasErrorState::PreEffect {
                unconsumed_single_use_ticket,
                ..
            } => unconsumed_single_use_ticket.as_ref(),
            FilesystemCasErrorState::PostCustody { .. } => None,
        }
    }

    /// Projects the secret-free [`SingleUseFormDescriptor`] of any carried unconsumed ticket without exposing payload bytes.
    #[must_use]
    pub const fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        match self.unconsumed_single_use_ticket() {
            Some(ticket) => Some(ticket.form_descriptor()),
            None => None,
        }
    }

    /// Consumes this error and returns any carried unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        match self.state {
            FilesystemCasErrorState::PreEffect {
                unconsumed_single_use_ticket,
                ..
            } => unconsumed_single_use_ticket,
            FilesystemCasErrorState::PostCustody { .. } => None,
        }
    }

    /// Consumes this error and moves any unconsumed [`SingleUseWrapper`] into [`FilesystemCasErrorRecoverySplit`] while retaining the ticket-free error and its intact inner family error.
    #[must_use]
    pub fn into_recovery_split(self) -> FilesystemCasErrorRecoverySplit {
        let Self { state, cause } = self;
        match state {
            FilesystemCasErrorState::PreEffect {
                disposition,
                operation,
                unconsumed_single_use_ticket,
            } => FilesystemCasErrorRecoverySplit {
                error: Self {
                    state: FilesystemCasErrorState::PreEffect {
                        disposition,
                        operation,
                        unconsumed_single_use_ticket: None,
                    },
                    cause,
                },
                unconsumed_single_use_ticket,
            },
            FilesystemCasErrorState::PostCustody {
                disposition,
                operation,
            } => FilesystemCasErrorRecoverySplit {
                error: Self {
                    state: FilesystemCasErrorState::PostCustody {
                        disposition,
                        operation,
                    },
                    cause,
                },
                unconsumed_single_use_ticket: None,
            },
        }
    }

    /// Infallibly lifts `self` into [`CasError`] under [`FILESYSTEM_CAS_IDENTIFIER`], moving any pre-effect [`SingleUseWrapper`] to [`CasError`] while boxing the ticket-free [`FilesystemCasError`] for typed downcasting.
    #[must_use]
    pub fn into_cas_error(self) -> CasError {
        match self.state {
            FilesystemCasErrorState::PreEffect {
                disposition,
                operation,
                ..
            } => {
                let FilesystemCasErrorRecoverySplit {
                    error,
                    unconsumed_single_use_ticket,
                } = self.into_recovery_split();
                CasError::from_pre_effect_member(CasPreEffectMemberErrorParams {
                    disposition,
                    operation,
                    member: FILESYSTEM_CAS_IDENTIFIER,
                    source: Box::new(error),
                    unconsumed_single_use_ticket,
                })
            }
            FilesystemCasErrorState::PostCustody {
                disposition,
                operation,
            } => CasError::from_post_custody_member(CasPostCustodyMemberErrorParams {
                disposition,
                operation,
                member: FILESYSTEM_CAS_IDENTIFIER,
                source: Box::new(self),
            }),
        }
    }
}
