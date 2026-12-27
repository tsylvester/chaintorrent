//! Unit tests covering ticket attachment, disposition mapping, and recovery guidance.

use std::error::Error;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use filesystem_port::declaration::FilesystemOperationKind;
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingPostCustodyDisposition,
    HashingRecoverableDisposition, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParams,
};
use seed_host_port::declaration::{
    SeedHostSingleUseTicket, SeedHostSingleUseTicketConstructorParams,
    SeedHostSingleUseTicketPayload,
};
use seed_host_port::error::SeedHostDisposition;
use storage_port::declaration::StorageTableId;
use storage_port::error::{StorageDisposition, StorageErrorOverrides, build_storage_error};
use transport_port::declaration::TransportOperationKind;
use transport_port::error::{
    TransportDisposition, TransportErrorConstructorParamsOverrides, build_transport_error,
};

use super::{
    OwnedCallDeadlineExpiredErrorParams, OwnedCallDeadlineExpiredErrorParamsOverrides,
    OwnedClockDependencyErrorParams, OwnedDeadlinePhase,
    OwnedDeclarationInvariantErrorParamsOverrides, OwnedFilesystemDependencyErrorParams,
    OwnedHashingDependencyErrorParams, OwnedHoldingPolicyConflictErrorParamsOverrides,
    OwnedIdempotencyStoreDependencyErrorParams, OwnedLocalOutboardIntegrityErrorParamsOverrides,
    OwnedScheduleOrPowerPausedErrorParamsOverrides, OwnedSeedHostError,
    OwnedSeedHostErrorOverrides, OwnedSeedHostRecoveryAction,
    OwnedSeedHostTicketAttachErrorOverrides, OwnedSeedHostTicketAttachReason,
    OwnedStorageDependencyErrorParams, OwnedTransportDependencyErrorParams,
    build_owned_call_deadline_expired_error_params, build_owned_declaration_invariant_error_params,
    build_owned_holding_policy_conflict_error_params,
    build_owned_local_outboard_integrity_error_params,
    build_owned_schedule_or_power_paused_error_params, build_owned_seed_host_error,
    build_owned_seed_host_ticket_attach_error,
};

fn build_distinct_ticket(fill_byte: u8) -> SeedHostSingleUseTicket {
    let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [fill_byte; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .unwrap_or_else(|err| panic!("unexpected deployment id error: {err}"));
    SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
        payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation),
    })
    .unwrap_or_else(|err| panic!("unexpected ticket error: {}", err.reason()))
}

/// Covers: SW-03@v2, BRANCH-ATTACH-TICKET-ADMITTED, BRANCH-ATTACH-TICKET-FORBIDDEN-DISPOSITION, BRANCH-ATTACH-TICKET-ALREADY-ATTACHED, BRANCH-ERROR-SOURCE-DEPENDENCY, BRANCH-ERROR-SOURCE-LEAF-NONE
/// Contract: `try_with_unconsumed_ticket` attaches on pre-effect dispositions with no ticket, refuses settled/in-flight dispositions, refuses overwriting an existing ticket, and always returns both error and ticket intact by move.
/// Arrange: a pre-effect `OwnedSeedHostError`, an `AmbiguousInFlight` deadline error, three distinct tickets, and expected refusal errors.
/// Act: attach the first ticket, attempt a duplicate attachment with the second ticket, and attempt attachment on the in-flight error with the third ticket.
/// Assert: both refusals equal the expected whole `OwnedSeedHostTicketAttachError` values, `Error::source` delegates to `reason` whose own `source` is `None`, and `into_parts()` recovers both errors and tickets intact.
#[test]
fn try_with_unconsumed_ticket_enforces_disposition_and_single_attachment() {
    // Arrange
    let base_pre_effect = build_owned_seed_host_error(OwnedSeedHostErrorOverrides::default());
    let first_ticket = build_distinct_ticket(0x11_u8);
    let second_ticket = build_distinct_ticket(0x22_u8);
    let third_ticket = build_distinct_ticket(0x33_u8);
    let in_flight = OwnedSeedHostError::from_call_deadline_expired(
        build_owned_call_deadline_expired_error_params(
            OwnedCallDeadlineExpiredErrorParamsOverrides {
                phase: Some(OwnedDeadlinePhase::AmbiguousInFlight),
                ..Default::default()
            },
        ),
    );
    let expected_duplicate_refusal =
        build_owned_seed_host_ticket_attach_error(OwnedSeedHostTicketAttachErrorOverrides {
            reason: Some(OwnedSeedHostTicketAttachReason::TicketAlreadyAttached),
            error: Some(build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
                unconsumed_single_use_ticket: Some(Some(build_distinct_ticket(0x11_u8))),
                ..Default::default()
            })),
            unconsumed_ticket: Some(build_distinct_ticket(0x22_u8)),
        });
    let expected_forbidden_refusal =
        build_owned_seed_host_ticket_attach_error(OwnedSeedHostTicketAttachErrorOverrides {
            reason: Some(
                OwnedSeedHostTicketAttachReason::DispositionForbidsSingleUseRecovery {
                    disposition: SeedHostDisposition::AmbiguousInFlightFailure,
                },
            ),
            error: Some(OwnedSeedHostError::from_call_deadline_expired(
                build_owned_call_deadline_expired_error_params(
                    OwnedCallDeadlineExpiredErrorParamsOverrides {
                        phase: Some(OwnedDeadlinePhase::AmbiguousInFlight),
                        ..Default::default()
                    },
                ),
            )),
            unconsumed_ticket: Some(build_distinct_ticket(0x33_u8)),
        });

    // Act
    let attached = base_pre_effect
        .try_with_unconsumed_ticket(first_ticket)
        .unwrap_or_else(|err| panic!("pre-effect attachment should succeed: {err}"));
    let duplicate_refusal = attached
        .try_with_unconsumed_ticket(second_ticket)
        .expect_err("second attachment must be refused");
    let forbidden_refusal = in_flight
        .try_with_unconsumed_ticket(third_ticket)
        .expect_err("in-flight disposition must forbid attachment");

    // Assert
    assert_eq!(duplicate_refusal, expected_duplicate_refusal);
    assert_eq!(forbidden_refusal, expected_forbidden_refusal);
    assert_eq!(
        duplicate_refusal.reason(),
        OwnedSeedHostTicketAttachReason::TicketAlreadyAttached
    );
    assert!(duplicate_refusal.error().has_unconsumed_single_use_ticket());
    assert!(duplicate_refusal.source().is_some());
    assert!(duplicate_refusal.reason().source().is_none());
    let duplicate_parts = duplicate_refusal.into_parts();
    assert_eq!(
        duplicate_parts.reason,
        OwnedSeedHostTicketAttachReason::TicketAlreadyAttached
    );
    assert_eq!(
        duplicate_parts.unconsumed_ticket,
        build_distinct_ticket(0x22_u8)
    );
    assert_eq!(
        duplicate_parts.error.into_unconsumed_single_use_ticket(),
        Some(build_distinct_ticket(0x11_u8))
    );

    assert_eq!(
        forbidden_refusal.reason(),
        OwnedSeedHostTicketAttachReason::DispositionForbidsSingleUseRecovery {
            disposition: SeedHostDisposition::AmbiguousInFlightFailure,
        }
    );
    let forbidden_parts = forbidden_refusal.into_parts();
    assert_eq!(
        forbidden_parts.error.disposition(),
        SeedHostDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        forbidden_parts.unconsumed_ticket,
        build_distinct_ticket(0x33_u8)
    );
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-DISPOSITION-FROM-INNER-PORT-ERROR, BRANCH-DISPOSITION-VALUE-REFUSAL, BRANCH-DISPOSITION-PRE-EFFECT-OR-AMBIGUOUS-LEAF
/// Contract: inner port dispositions map one-to-one onto `SeedHostDisposition` across all 6 inner ports, declaration/outboard/holding map to `ValueRefusal`, pause and pre-effect deadline map to `PreEffectFailure`, and in-flight deadline maps to `AmbiguousInFlightFailure`.
/// Arrange: inner-port errors covering all four dispositions across all six inner ports plus declaration, outboard, holding, pause, and both call-deadline leaf variants.
/// Act: evaluate `disposition()` on every constructed `OwnedSeedHostError`.
/// Assert: every variant projects onto its exact expected `SeedHostDisposition`.
#[test]
fn disposition_preserves_inner_port_dispositions_and_classifies_leaves() {
    // Arrange
    let mut cases: Vec<(OwnedSeedHostError, SeedHostDisposition)> = Vec::new();
    for (clock_disp, expected) in [
        (
            ClockDisposition::ValueRefusal,
            SeedHostDisposition::ValueRefusal,
        ),
        (
            ClockDisposition::PreEffectFailure,
            SeedHostDisposition::PreEffectFailure,
        ),
        (
            ClockDisposition::SettledPostEffectFailure,
            SeedHostDisposition::SettledPostEffectFailure,
        ),
        (
            ClockDisposition::AmbiguousInFlightFailure,
            SeedHostDisposition::AmbiguousInFlightFailure,
        ),
    ] {
        cases.push((
            OwnedSeedHostError::from_clock_error(OwnedClockDependencyErrorParams {
                operation: None,
                clock_operation: ClockOperationKind::WallClockSample,
                source: build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(clock_disp),
                    cause: None,
                }),
            }),
            expected,
        ));
    }

    for (fs_disp, expected) in [
        (
            FilesystemDisposition::ValueRefusal,
            SeedHostDisposition::ValueRefusal,
        ),
        (
            FilesystemDisposition::PreEffectFailure,
            SeedHostDisposition::PreEffectFailure,
        ),
        (
            FilesystemDisposition::SettledPostEffectFailure,
            SeedHostDisposition::SettledPostEffectFailure,
        ),
        (
            FilesystemDisposition::AmbiguousInFlightFailure,
            SeedHostDisposition::AmbiguousInFlightFailure,
        ),
    ] {
        cases.push((
            OwnedSeedHostError::from_filesystem_error(OwnedFilesystemDependencyErrorParams {
                operation: None,
                filesystem_operation: FilesystemOperationKind::ReadCommittedEntry,
                source: build_filesystem_error(FilesystemErrorOverrides {
                    disposition: Some(fs_disp),
                    ..Default::default()
                }),
            }),
            expected,
        ));
    }

    for (idem_disp, expected) in [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            SeedHostDisposition::ValueRefusal,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            SeedHostDisposition::PreEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            SeedHostDisposition::SettledPostEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            SeedHostDisposition::AmbiguousInFlightFailure,
        ),
    ] {
        cases.push((
            OwnedSeedHostError::from_idempotency_store_error(
                OwnedIdempotencyStoreDependencyErrorParams {
                    operation: None,
                    store_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                    source: build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                        disposition: Some(idem_disp),
                        ..Default::default()
                    }),
                },
            ),
            expected,
        ));
    }

    for (storage_disp, expected) in [
        (
            StorageDisposition::ValueRefusal,
            SeedHostDisposition::ValueRefusal,
        ),
        (
            StorageDisposition::PreEffectFailure,
            SeedHostDisposition::PreEffectFailure,
        ),
        (
            StorageDisposition::SettledPostEffectFailure,
            SeedHostDisposition::SettledPostEffectFailure,
        ),
        (
            StorageDisposition::AmbiguousInFlightFailure,
            SeedHostDisposition::AmbiguousInFlightFailure,
        ),
    ] {
        cases.push((
            OwnedSeedHostError::from_storage_error(OwnedStorageDependencyErrorParams {
                operation: None,
                storage_table: StorageTableId::CiphertextIndex,
                source: build_storage_error(StorageErrorOverrides {
                    disposition: Some(storage_disp),
                    ..Default::default()
                }),
            }),
            expected,
        ));
    }

    for (transport_disp, expected) in [
        (
            TransportDisposition::ValueRefusal,
            SeedHostDisposition::ValueRefusal,
        ),
        (
            TransportDisposition::PreEffectFailure,
            SeedHostDisposition::PreEffectFailure,
        ),
        (
            TransportDisposition::SettledPostEffectFailure,
            SeedHostDisposition::SettledPostEffectFailure,
        ),
        (
            TransportDisposition::AmbiguousInFlightFailure,
            SeedHostDisposition::AmbiguousInFlightFailure,
        ),
    ] {
        cases.push((
            OwnedSeedHostError::from_transport_error(OwnedTransportDependencyErrorParams {
                operation: None,
                transport_operation: TransportOperationKind::AcquireVerifiedPieces,
                source: build_transport_error(TransportErrorConstructorParamsOverrides {
                    disposition: Some(transport_disp),
                    ..Default::default()
                }),
            }),
            expected,
        ));
    }

    let hashing_origins = [
        (
            HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
                unconsumed_single_use_inputs: Vec::new(),
            },
            SeedHostDisposition::ValueRefusal,
        ),
        (
            HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
                unconsumed_single_use_inputs: Vec::new(),
            },
            SeedHostDisposition::PreEffectFailure,
        ),
        (
            HashingErrorOrigin::PostCustodyMember {
                disposition: HashingPostCustodyDisposition::SettledPostEffect,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
            },
            SeedHostDisposition::SettledPostEffectFailure,
        ),
        (
            HashingErrorOrigin::PostCustodyMember {
                disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
            },
            SeedHostDisposition::AmbiguousInFlightFailure,
        ),
    ];
    for (origin, expected) in hashing_origins {
        cases.push((
            OwnedSeedHostError::from_hashing_error(OwnedHashingDependencyErrorParams {
                operation: None,
                hashing_operation: HashingOperationKind::CommitMerkle,
                source: build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(origin),
                }),
            }),
            expected,
        ));
    }

    cases.push((
        OwnedSeedHostError::from_declaration_error(build_owned_declaration_invariant_error_params(
            OwnedDeclarationInvariantErrorParamsOverrides::default(),
        )),
        SeedHostDisposition::ValueRefusal,
    ));
    cases.push((
        OwnedSeedHostError::from_local_outboard_integrity(
            build_owned_local_outboard_integrity_error_params(
                OwnedLocalOutboardIntegrityErrorParamsOverrides::default(),
            ),
        ),
        SeedHostDisposition::ValueRefusal,
    ));
    cases.push((
        OwnedSeedHostError::from_holding_policy_conflict(
            build_owned_holding_policy_conflict_error_params(
                OwnedHoldingPolicyConflictErrorParamsOverrides::default(),
            ),
        ),
        SeedHostDisposition::ValueRefusal,
    ));
    cases.push((
        OwnedSeedHostError::from_schedule_or_power_paused(
            build_owned_schedule_or_power_paused_error_params(
                OwnedScheduleOrPowerPausedErrorParamsOverrides::default(),
            ),
        ),
        SeedHostDisposition::PreEffectFailure,
    ));
    cases.push((
        OwnedSeedHostError::from_call_deadline_expired(
            build_owned_call_deadline_expired_error_params(
                OwnedCallDeadlineExpiredErrorParamsOverrides {
                    phase: Some(OwnedDeadlinePhase::PreEffect {
                        unconsumed_single_use_ticket: None,
                    }),
                    ..Default::default()
                },
            ),
        ),
        SeedHostDisposition::PreEffectFailure,
    ));
    cases.push((
        OwnedSeedHostError::from_call_deadline_expired(
            build_owned_call_deadline_expired_error_params(
                OwnedCallDeadlineExpiredErrorParamsOverrides {
                    phase: Some(OwnedDeadlinePhase::AmbiguousInFlight),
                    ..Default::default()
                },
            ),
        ),
        SeedHostDisposition::AmbiguousInFlightFailure,
    ));

    // Act
    let actual_and_expected: Vec<(SeedHostDisposition, SeedHostDisposition)> = cases
        .iter()
        .map(|(err, expected)| (err.disposition(), *expected))
        .collect();

    // Assert
    for (actual, expected) in actual_and_expected {
        assert_eq!(actual, expected);
    }
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-RECOVERY-RECONCILE-IN-FLIGHT, BRANCH-RECOVERY-INSPECT-SETTLED, BRANCH-RECOVERY-LOCAL-LEAF-AND-HASHING, BRANCH-RECOVERY-DECLARATION-OR-RETRY
/// Contract: `recovery_action` maps `AmbiguousInFlightFailure` to `ReconcileInFlightCustody`, `SettledPostEffectFailure` to `InspectSettledCustodyState`, outboard/hashing `ValueRefusal` to `InspectLocalOutboardAndRefetch`, holding conflict to `InspectCiphertextQuotaAndRetention`, pause to `WaitForScheduleOrPowerWindow`, declaration/non-hashing `ValueRefusal` to `CheckDeclarationOrAuthorityScope`, and other `PreEffectFailure` to `RetryWithBoundedBackoff`.
/// Arrange: representative `OwnedSeedHostError` instances spanning all seven recovery-action branches.
/// Act: evaluate `recovery_action()` on each instance.
/// Assert: each instance maps to its exact expected `OwnedSeedHostRecoveryAction`.
#[test]
fn recovery_action_maps_all_dispositions_and_leaf_categories() {
    // Arrange
    let in_flight =
        OwnedSeedHostError::from_call_deadline_expired(OwnedCallDeadlineExpiredErrorParams {
            operation: None,
            deadline_millis: 1_000_u64,
            phase: OwnedDeadlinePhase::AmbiguousInFlight,
        });
    let settled = OwnedSeedHostError::from_storage_error(OwnedStorageDependencyErrorParams {
        operation: None,
        storage_table: StorageTableId::CiphertextIndex,
        source: build_storage_error(StorageErrorOverrides {
            disposition: Some(StorageDisposition::SettledPostEffectFailure),
            ..Default::default()
        }),
    });
    let outboard = build_owned_seed_host_error(OwnedSeedHostErrorOverrides::default());
    let hashing_value_refusal =
        OwnedSeedHostError::from_hashing_error(OwnedHashingDependencyErrorParams {
            operation: None,
            hashing_operation: HashingOperationKind::CommitMerkle,
            source: build_hashing_error(HashingErrorConstructorParamsOverrides::default()),
        });
    let holding = OwnedSeedHostError::from_holding_policy_conflict(
        build_owned_holding_policy_conflict_error_params(
            OwnedHoldingPolicyConflictErrorParamsOverrides::default(),
        ),
    );
    let paused = OwnedSeedHostError::from_schedule_or_power_paused(
        build_owned_schedule_or_power_paused_error_params(
            OwnedScheduleOrPowerPausedErrorParamsOverrides::default(),
        ),
    );
    let decl =
        OwnedSeedHostError::from_declaration_error(build_owned_declaration_invariant_error_params(
            OwnedDeclarationInvariantErrorParamsOverrides::default(),
        ));
    let clock_value_refusal =
        OwnedSeedHostError::from_clock_error(OwnedClockDependencyErrorParams {
            operation: None,
            clock_operation: ClockOperationKind::WallClockSample,
            source: build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: None,
            }),
        });
    let pre_deadline = OwnedSeedHostError::from_call_deadline_expired(
        build_owned_call_deadline_expired_error_params(
            OwnedCallDeadlineExpiredErrorParamsOverrides::default(),
        ),
    );

    // Act
    let actual_actions = [
        in_flight.recovery_action(),
        settled.recovery_action(),
        outboard.recovery_action(),
        hashing_value_refusal.recovery_action(),
        holding.recovery_action(),
        paused.recovery_action(),
        decl.recovery_action(),
        clock_value_refusal.recovery_action(),
        pre_deadline.recovery_action(),
    ];

    // Assert
    assert_eq!(
        actual_actions,
        [
            OwnedSeedHostRecoveryAction::ReconcileInFlightCustody,
            OwnedSeedHostRecoveryAction::InspectSettledCustodyState,
            OwnedSeedHostRecoveryAction::InspectLocalOutboardAndRefetch,
            OwnedSeedHostRecoveryAction::InspectLocalOutboardAndRefetch,
            OwnedSeedHostRecoveryAction::InspectCiphertextQuotaAndRetention,
            OwnedSeedHostRecoveryAction::WaitForScheduleOrPowerWindow,
            OwnedSeedHostRecoveryAction::CheckDeclarationOrAuthorityScope,
            OwnedSeedHostRecoveryAction::CheckDeclarationOrAuthorityScope,
            OwnedSeedHostRecoveryAction::RetryWithBoundedBackoff,
        ]
    );
}
