//! Read-only core metadata, inner-dependency, leaf-reason, and ticket-form accessors for [`super::OwnedSeedHostError`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;
use filesystem_port::declaration::FilesystemOperationKind;
use filesystem_port::error::FilesystemError;
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::HashingError;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreError;
use seed_host_port::declaration::{
    SeedHostIdentifier, SeedHostOperationKind, SeedHostSingleUseTicket,
};
use storage_port::declaration::StorageTableId;
use storage_port::error::StorageError;
use transport_port::declaration::TransportOperationKind;
use transport_port::error::TransportError;

use crate::declaration::OwnedSeedHostDeclarationError;

use super::interface::{
    OwnedHoldingPolicyConflictReason, OwnedOutboardFailureReason, OwnedPauseReason,
    OwnedSeedHostError, OwnedSeedHostErrorDetail, OwnedSeedHostFailureKind,
};

impl OwnedSeedHostError {
    /// Returns the owning member identifier (`SeedHostIdentifier::Owned`).
    #[must_use]
    pub const fn member(&self) -> SeedHostIdentifier {
        SeedHostIdentifier::Owned
    }

    /// Returns the optional stage operation context.
    #[must_use]
    pub const fn operation(&self) -> Option<SeedHostOperationKind> {
        self.repr.operation
    }

    /// Returns the closed failure-kind identifier classifying `self`.
    #[must_use]
    pub const fn kind(&self) -> OwnedSeedHostFailureKind {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. } => {
                OwnedSeedHostFailureKind::DeclarationInvariant
            }
            OwnedSeedHostErrorDetail::ClockDependency { .. } => {
                OwnedSeedHostFailureKind::ClockDependency
            }
            OwnedSeedHostErrorDetail::FilesystemDependency { .. } => {
                OwnedSeedHostFailureKind::FilesystemDependency
            }
            OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. } => {
                OwnedSeedHostFailureKind::IdempotencyStoreDependency
            }
            OwnedSeedHostErrorDetail::StorageDependency { .. } => {
                OwnedSeedHostFailureKind::StorageDependency
            }
            OwnedSeedHostErrorDetail::TransportDependency { .. } => {
                OwnedSeedHostFailureKind::TransportDependency
            }
            OwnedSeedHostErrorDetail::HashingDependency { .. } => {
                OwnedSeedHostFailureKind::HashingDependency
            }
            OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. } => {
                OwnedSeedHostFailureKind::LocalOutboardIntegrity
            }
            OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. } => {
                OwnedSeedHostFailureKind::HoldingPolicyConflict
            }
            OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. } => {
                OwnedSeedHostFailureKind::ScheduleOrPowerPaused
            }
            OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => {
                OwnedSeedHostFailureKind::CallDeadlineExpired
            }
        }
    }

    /// Borrows the preserved [`OwnedSeedHostDeclarationError`] on `DeclarationInvariant`.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&OwnedSeedHostDeclarationError> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::DeclarationInvariant { source } => Some(source),
            OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the failed [`ClockOperationKind`] on `ClockDependency`.
    #[must_use]
    pub const fn clock_operation(&self) -> Option<ClockOperationKind> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::ClockDependency {
                clock_operation, ..
            } => Some(*clock_operation),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Borrows the preserved [`ClockError`] on `ClockDependency`.
    #[must_use]
    pub const fn clock_error(&self) -> Option<&ClockError> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::ClockDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the failed [`FilesystemOperationKind`] on `FilesystemDependency`.
    #[must_use]
    pub const fn filesystem_operation(&self) -> Option<FilesystemOperationKind> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::FilesystemDependency {
                filesystem_operation,
                ..
            } => Some(*filesystem_operation),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Borrows the preserved [`FilesystemError`] on `FilesystemDependency`.
    #[must_use]
    pub const fn filesystem_error(&self) -> Option<&FilesystemError> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::FilesystemDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the failed [`IdempotencyStoreOperationKind`] on `IdempotencyStoreDependency`.
    #[must_use]
    pub const fn idempotency_store_operation(&self) -> Option<IdempotencyStoreOperationKind> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::IdempotencyStoreDependency {
                store_operation, ..
            } => Some(*store_operation),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Borrows the preserved [`IdempotencyStoreError`] on `IdempotencyStoreDependency`.
    #[must_use]
    pub const fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::IdempotencyStoreDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the failed [`StorageTableId`] on `StorageDependency`.
    #[must_use]
    pub const fn storage_table(&self) -> Option<StorageTableId> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::StorageDependency { storage_table, .. } => {
                Some(*storage_table)
            }
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Borrows the preserved [`StorageError`] on `StorageDependency`.
    #[must_use]
    pub const fn storage_error(&self) -> Option<&StorageError> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::StorageDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the failed [`TransportOperationKind`] on `TransportDependency`.
    #[must_use]
    pub const fn transport_operation(&self) -> Option<TransportOperationKind> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::TransportDependency {
                transport_operation,
                ..
            } => Some(*transport_operation),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Borrows the preserved [`TransportError`] on `TransportDependency`.
    #[must_use]
    pub const fn transport_error(&self) -> Option<&TransportError> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::TransportDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the failed [`HashingOperationKind`] on `HashingDependency`.
    #[must_use]
    pub const fn hashing_operation(&self) -> Option<HashingOperationKind> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::HashingDependency {
                hashing_operation, ..
            } => Some(*hashing_operation),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Borrows the preserved [`HashingError`] on `HashingDependency`.
    #[must_use]
    pub const fn hashing_error(&self) -> Option<&HashingError> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::HashingDependency { source, .. } => Some(source),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the closed [`OwnedOutboardFailureReason`] on `LocalOutboardIntegrity`.
    #[must_use]
    pub const fn outboard_failure_reason(&self) -> Option<OwnedOutboardFailureReason> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::LocalOutboardIntegrity { reason } => Some(*reason),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the closed [`OwnedHoldingPolicyConflictReason`] on `HoldingPolicyConflict`.
    #[must_use]
    pub const fn holding_policy_conflict_reason(&self) -> Option<OwnedHoldingPolicyConflictReason> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::HoldingPolicyConflict { reason } => Some(*reason),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the closed [`OwnedPauseReason`] on `ScheduleOrPowerPaused`.
    #[must_use]
    pub const fn pause_reason(&self) -> Option<OwnedPauseReason> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { reason } => Some(*reason),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::CallDeadlineExpired { .. } => None,
        }
    }

    /// Returns the configured call deadline ceiling in milliseconds on `CallDeadlineExpired`.
    #[must_use]
    pub const fn deadline_millis(&self) -> Option<u64> {
        match &self.repr.detail {
            OwnedSeedHostErrorDetail::CallDeadlineExpired {
                deadline_millis, ..
            } => Some(*deadline_millis),
            OwnedSeedHostErrorDetail::DeclarationInvariant { .. }
            | OwnedSeedHostErrorDetail::ClockDependency { .. }
            | OwnedSeedHostErrorDetail::FilesystemDependency { .. }
            | OwnedSeedHostErrorDetail::IdempotencyStoreDependency { .. }
            | OwnedSeedHostErrorDetail::StorageDependency { .. }
            | OwnedSeedHostErrorDetail::TransportDependency { .. }
            | OwnedSeedHostErrorDetail::HashingDependency { .. }
            | OwnedSeedHostErrorDetail::LocalOutboardIntegrity { .. }
            | OwnedSeedHostErrorDetail::HoldingPolicyConflict { .. }
            | OwnedSeedHostErrorDetail::ScheduleOrPowerPaused { .. } => None,
        }
    }

    /// Returns `true` when an unconsumed move-only [`SeedHostSingleUseTicket`] is held.
    #[must_use]
    pub const fn has_unconsumed_single_use_ticket(&self) -> bool {
        self.repr.unconsumed_single_use_ticket.is_some()
    }

    /// Projects the closed [`SingleUseFormDescriptor`] of any held ticket without exposing payload bytes.
    #[must_use]
    pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.repr
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor)
    }
}
