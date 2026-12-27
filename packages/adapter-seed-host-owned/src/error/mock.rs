//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};
use filesystem_port::declaration::FilesystemOperationKind;
use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, build_hashing_error,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use seed_host_port::declaration::{
    SeedHostDeclarationError, SeedHostOperationKind, SeedHostSingleUseTicket,
    SeedHostSingleUseTicketOverrides, build_seed_host_single_use_ticket,
};
use seed_host_port::error::SeedHostDisposition;
use storage_port::declaration::StorageTableId;
use storage_port::error::{StorageError, StorageErrorOverrides, build_storage_error};
use transport_port::declaration::TransportOperationKind;
use transport_port::error::{
    TransportError, TransportErrorConstructorParamsOverrides, build_transport_error,
};

use crate::declaration::OwnedSeedHostDeclarationError;

use super::interface::{
    OwnedCallDeadlineExpiredErrorParams, OwnedClockDependencyErrorParams, OwnedDeadlinePhase,
    OwnedDeclarationInvariantErrorParams, OwnedFilesystemDependencyErrorParams,
    OwnedHashingDependencyErrorParams, OwnedHoldingPolicyConflictErrorParams,
    OwnedHoldingPolicyConflictReason, OwnedIdempotencyStoreDependencyErrorParams,
    OwnedLocalOutboardIntegrityErrorParams, OwnedOutboardFailureReason, OwnedPauseReason,
    OwnedScheduleOrPowerPausedErrorParams, OwnedSeedHostError, OwnedSeedHostErrorSplit,
    OwnedSeedHostTicketAttachError, OwnedSeedHostTicketAttachErrorRepr,
    OwnedSeedHostTicketAttachReason, OwnedStorageDependencyErrorParams,
    OwnedTransportDependencyErrorParams,
};

const DEFAULT_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Optional field overrides for [`build_owned_declaration_invariant_error_params`].
#[derive(Debug, Default)]
pub struct OwnedDeclarationInvariantErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`OwnedSeedHostDeclarationError`].
    pub source: Option<OwnedSeedHostDeclarationError>,
    /// Optional replacement unconsumed [`SeedHostSingleUseTicket`].
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`OwnedDeclarationInvariantErrorParams`] backed by [`OwnedSeedHostDeclarationError::SeedHostDeclaration`].
#[must_use]
pub fn build_owned_declaration_invariant_error_params(
    overrides: OwnedDeclarationInvariantErrorParamsOverrides,
) -> OwnedDeclarationInvariantErrorParams {
    OwnedDeclarationInvariantErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        source: overrides
            .source
            .unwrap_or(OwnedSeedHostDeclarationError::SeedHostDeclaration(
                SeedHostDeclarationError::EmptyAdmittedOperations,
            )),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_owned_clock_dependency_error_params`].
#[derive(Debug, Default)]
pub struct OwnedClockDependencyErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`ClockOperationKind`].
    pub clock_operation: Option<ClockOperationKind>,
    /// Optional replacement [`ClockError`].
    pub source: Option<ClockError>,
}

/// Builds valid [`OwnedClockDependencyErrorParams`] composing [`build_clock_error`].
#[must_use]
pub fn build_owned_clock_dependency_error_params(
    overrides: OwnedClockDependencyErrorParamsOverrides,
) -> OwnedClockDependencyErrorParams {
    OwnedClockDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        clock_operation: overrides
            .clock_operation
            .unwrap_or(ClockOperationKind::WallClockSample),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_owned_filesystem_dependency_error_params`].
#[derive(Debug, Default)]
pub struct OwnedFilesystemDependencyErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`FilesystemOperationKind`].
    pub filesystem_operation: Option<FilesystemOperationKind>,
    /// Optional replacement [`FilesystemError`].
    pub source: Option<FilesystemError>,
}

/// Builds valid [`OwnedFilesystemDependencyErrorParams`] composing [`build_filesystem_error`].
#[must_use]
pub fn build_owned_filesystem_dependency_error_params(
    overrides: OwnedFilesystemDependencyErrorParamsOverrides,
) -> OwnedFilesystemDependencyErrorParams {
    OwnedFilesystemDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        filesystem_operation: overrides
            .filesystem_operation
            .unwrap_or(FilesystemOperationKind::AtomicTempThenRenameWrite),
        source: overrides
            .source
            .unwrap_or_else(|| build_filesystem_error(FilesystemErrorOverrides::default())),
    }
}

/// Optional field overrides for [`build_owned_idempotency_store_dependency_error_params`].
#[derive(Debug, Default)]
pub struct OwnedIdempotencyStoreDependencyErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub store_operation: Option<IdempotencyStoreOperationKind>,
    /// Optional replacement [`IdempotencyStoreError`].
    pub source: Option<IdempotencyStoreError>,
}

/// Builds valid [`OwnedIdempotencyStoreDependencyErrorParams`] composing [`build_idempotency_store_error`].
#[must_use]
pub fn build_owned_idempotency_store_dependency_error_params(
    overrides: OwnedIdempotencyStoreDependencyErrorParamsOverrides,
) -> OwnedIdempotencyStoreDependencyErrorParams {
    OwnedIdempotencyStoreDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        store_operation: overrides
            .store_operation
            .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease),
        source: overrides.source.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_owned_storage_dependency_error_params`].
#[derive(Debug, Default)]
pub struct OwnedStorageDependencyErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`StorageTableId`].
    pub storage_table: Option<StorageTableId>,
    /// Optional replacement [`StorageError`].
    pub source: Option<StorageError>,
}

/// Builds valid [`OwnedStorageDependencyErrorParams`] composing [`build_storage_error`].
#[must_use]
pub fn build_owned_storage_dependency_error_params(
    overrides: OwnedStorageDependencyErrorParamsOverrides,
) -> OwnedStorageDependencyErrorParams {
    OwnedStorageDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        storage_table: overrides
            .storage_table
            .unwrap_or(StorageTableId::CiphertextIndex),
        source: overrides
            .source
            .unwrap_or_else(|| build_storage_error(StorageErrorOverrides::default())),
    }
}

/// Optional field overrides for [`build_owned_transport_dependency_error_params`].
#[derive(Debug, Default)]
pub struct OwnedTransportDependencyErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`TransportOperationKind`].
    pub transport_operation: Option<TransportOperationKind>,
    /// Optional replacement [`TransportError`].
    pub source: Option<TransportError>,
}

/// Builds valid [`OwnedTransportDependencyErrorParams`] composing [`build_transport_error`].
#[must_use]
pub fn build_owned_transport_dependency_error_params(
    overrides: OwnedTransportDependencyErrorParamsOverrides,
) -> OwnedTransportDependencyErrorParams {
    OwnedTransportDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        transport_operation: overrides
            .transport_operation
            .unwrap_or(TransportOperationKind::AcquireVerifiedPieces),
        source: overrides.source.unwrap_or_else(|| {
            build_transport_error(TransportErrorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_owned_hashing_dependency_error_params`].
#[derive(Debug, Default)]
pub struct OwnedHashingDependencyErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`HashingOperationKind`].
    pub hashing_operation: Option<HashingOperationKind>,
    /// Optional replacement [`HashingError`].
    pub source: Option<HashingError>,
}

/// Builds valid [`OwnedHashingDependencyErrorParams`] composing [`build_hashing_error`].
#[must_use]
pub fn build_owned_hashing_dependency_error_params(
    overrides: OwnedHashingDependencyErrorParamsOverrides,
) -> OwnedHashingDependencyErrorParams {
    OwnedHashingDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        hashing_operation: overrides
            .hashing_operation
            .unwrap_or(HashingOperationKind::CommitMerkle),
        source: overrides.source.unwrap_or_else(|| {
            build_hashing_error(HashingErrorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_owned_local_outboard_integrity_error_params`].
#[derive(Debug, Default)]
pub struct OwnedLocalOutboardIntegrityErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`OwnedOutboardFailureReason`].
    pub reason: Option<OwnedOutboardFailureReason>,
    /// Optional replacement unconsumed [`SeedHostSingleUseTicket`].
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`OwnedLocalOutboardIntegrityErrorParams`].
#[must_use]
pub fn build_owned_local_outboard_integrity_error_params(
    overrides: OwnedLocalOutboardIntegrityErrorParamsOverrides,
) -> OwnedLocalOutboardIntegrityErrorParams {
    OwnedLocalOutboardIntegrityErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        reason: overrides
            .reason
            .unwrap_or(OwnedOutboardFailureReason::RootDigestMismatch),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_owned_holding_policy_conflict_error_params`].
#[derive(Debug, Default)]
pub struct OwnedHoldingPolicyConflictErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`OwnedHoldingPolicyConflictReason`].
    pub reason: Option<OwnedHoldingPolicyConflictReason>,
    /// Optional replacement unconsumed [`SeedHostSingleUseTicket`].
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`OwnedHoldingPolicyConflictErrorParams`].
#[must_use]
pub fn build_owned_holding_policy_conflict_error_params(
    overrides: OwnedHoldingPolicyConflictErrorParamsOverrides,
) -> OwnedHoldingPolicyConflictErrorParams {
    OwnedHoldingPolicyConflictErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::EvictVoluntary)),
        reason: overrides
            .reason
            .unwrap_or(OwnedHoldingPolicyConflictReason::ObligatedNonEvictable),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_owned_schedule_or_power_paused_error_params`].
#[derive(Debug, Default)]
pub struct OwnedScheduleOrPowerPausedErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`OwnedPauseReason`].
    pub reason: Option<OwnedPauseReason>,
    /// Optional replacement unconsumed [`SeedHostSingleUseTicket`].
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds valid [`OwnedScheduleOrPowerPausedErrorParams`].
#[must_use]
pub fn build_owned_schedule_or_power_paused_error_params(
    overrides: OwnedScheduleOrPowerPausedErrorParamsOverrides,
) -> OwnedScheduleOrPowerPausedErrorParams {
    OwnedScheduleOrPowerPausedErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        reason: overrides
            .reason
            .unwrap_or(OwnedPauseReason::OutsideScheduleWindow),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_owned_call_deadline_expired_error_params`].
#[derive(Debug, Default)]
pub struct OwnedCallDeadlineExpiredErrorParamsOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement configured deadline ceiling in milliseconds.
    pub deadline_millis: Option<u64>,
    /// Optional replacement [`OwnedDeadlinePhase`].
    pub phase: Option<OwnedDeadlinePhase>,
}

/// Builds valid [`OwnedCallDeadlineExpiredErrorParams`].
#[must_use]
pub fn build_owned_call_deadline_expired_error_params(
    overrides: OwnedCallDeadlineExpiredErrorParamsOverrides,
) -> OwnedCallDeadlineExpiredErrorParams {
    OwnedCallDeadlineExpiredErrorParams {
        operation: overrides
            .operation
            .unwrap_or(Some(SeedHostOperationKind::PinCustody)),
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
        phase: overrides.phase.unwrap_or(OwnedDeadlinePhase::PreEffect {
            unconsumed_single_use_ticket: None,
        }),
    }
}

/// Optional field overrides for [`build_owned_seed_host_error`].
#[derive(Debug, Default)]
pub struct OwnedSeedHostErrorOverrides {
    /// Optional replacement stage operation context.
    pub operation: Option<Option<SeedHostOperationKind>>,
    /// Optional replacement [`OwnedOutboardFailureReason`].
    pub reason: Option<OwnedOutboardFailureReason>,
    /// Optional replacement unconsumed [`SeedHostSingleUseTicket`].
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid [`OwnedSeedHostError`] via [`OwnedSeedHostError::from_local_outboard_integrity`].
#[must_use]
pub fn build_owned_seed_host_error(overrides: OwnedSeedHostErrorOverrides) -> OwnedSeedHostError {
    OwnedSeedHostError::from_local_outboard_integrity(
        build_owned_local_outboard_integrity_error_params(
            OwnedLocalOutboardIntegrityErrorParamsOverrides {
                operation: overrides.operation,
                reason: overrides.reason,
                unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket,
            },
        ),
    )
}

/// Optional field overrides for [`build_owned_seed_host_error_split`].
#[derive(Debug, Default)]
pub struct OwnedSeedHostErrorSplitOverrides {
    /// Optional replacement outer [`OwnedSeedHostError`] (normalized to omit any carried ticket).
    pub error_without_ticket: Option<OwnedSeedHostError>,
    /// Optional replacement extracted [`SeedHostSingleUseTicket`].
    pub unconsumed_single_use_ticket: Option<Option<SeedHostSingleUseTicket>>,
}

/// Builds a valid [`OwnedSeedHostErrorSplit`] pairing a ticket-free [`OwnedSeedHostError`] with an optional ticket.
#[must_use]
pub fn build_owned_seed_host_error_split(
    overrides: OwnedSeedHostErrorSplitOverrides,
) -> OwnedSeedHostErrorSplit {
    let error_without_ticket = overrides
        .error_without_ticket
        .unwrap_or_else(|| build_owned_seed_host_error(OwnedSeedHostErrorOverrides::default()))
        .split_unconsumed_single_use_ticket()
        .error_without_ticket;
    let unconsumed_single_use_ticket =
        overrides.unconsumed_single_use_ticket.unwrap_or_else(|| {
            Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))
        });
    OwnedSeedHostErrorSplit {
        error_without_ticket,
        unconsumed_single_use_ticket,
    }
}

/// Optional field overrides for [`build_owned_seed_host_ticket_attach_error`].
#[derive(Debug, Default)]
pub struct OwnedSeedHostTicketAttachErrorOverrides {
    /// Optional replacement [`OwnedSeedHostTicketAttachReason`].
    pub reason: Option<OwnedSeedHostTicketAttachReason>,
    /// Optional replacement original [`OwnedSeedHostError`].
    pub error: Option<OwnedSeedHostError>,
    /// Optional replacement incoming [`SeedHostSingleUseTicket`].
    pub unconsumed_ticket: Option<SeedHostSingleUseTicket>,
}

/// Builds a valid [`OwnedSeedHostTicketAttachError`] preserving both `error` and `unconsumed_ticket` by move.
#[must_use]
pub fn build_owned_seed_host_ticket_attach_error(
    overrides: OwnedSeedHostTicketAttachErrorOverrides,
) -> OwnedSeedHostTicketAttachError {
    let reason = overrides.reason.unwrap_or(
        OwnedSeedHostTicketAttachReason::DispositionForbidsSingleUseRecovery {
            disposition: SeedHostDisposition::AmbiguousInFlightFailure,
        },
    );
    let error = overrides.error.unwrap_or_else(|| {
        OwnedSeedHostError::from_call_deadline_expired(
            build_owned_call_deadline_expired_error_params(
                OwnedCallDeadlineExpiredErrorParamsOverrides {
                    phase: Some(OwnedDeadlinePhase::AmbiguousInFlight),
                    ..Default::default()
                },
            ),
        )
    });
    let unconsumed_ticket = overrides.unconsumed_ticket.unwrap_or_else(|| {
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default())
    });
    OwnedSeedHostTicketAttachError {
        repr: Box::new(OwnedSeedHostTicketAttachErrorRepr {
            reason,
            error,
            unconsumed_ticket,
        }),
    }
}
