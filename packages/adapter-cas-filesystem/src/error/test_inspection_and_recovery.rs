//! Unit tests for `FilesystemCasError` inspectors, `Error::source`, and `recovery_action` in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use cas_port::declaration::CasOperationKind;
use cas_port::error::{CasDisposition, CasRecoveryAction};
use cas_port::port::CasPortValidationError;
use filesystem_port::error::{FilesystemErrorOverrides, build_filesystem_error};
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use storage_port::error::{StorageErrorOverrides, build_storage_error};

use super::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasErrorCauseKind, FilesystemCasErrorConstructorParamsOverrides,
    FilesystemCasErrorOverrides, build_filesystem_cas_error,
    build_filesystem_cas_error_constructor_params,
};

fn assert_only_matching_accessor(err: &FilesystemCasError, expected: FilesystemCasErrorCauseKind) {
    assert_eq!(err.cause_kind(), expected);
    assert_eq!(
        err.filesystem_error().is_some(),
        expected == FilesystemCasErrorCauseKind::Filesystem
    );
    assert_eq!(
        err.idempotency_store_error().is_some(),
        expected == FilesystemCasErrorCauseKind::IdempotencyStore
    );
    assert_eq!(
        err.hashing_error().is_some(),
        expected == FilesystemCasErrorCauseKind::Hashing
    );
    assert_eq!(
        err.storage_error().is_some(),
        expected == FilesystemCasErrorCauseKind::Storage
    );
    assert_eq!(
        err.port_validation_error().is_some(),
        expected == FilesystemCasErrorCauseKind::PortValidation
    );
    assert_eq!(
        err.secret_material_form().is_some(),
        expected == FilesystemCasErrorCauseKind::SecretMaterialForbidden
    );
    assert_eq!(
        err.boundary_failure_kind().is_some(),
        expected == FilesystemCasErrorCauseKind::BoundaryFailure
    );
}

/// Covers: PR-04, XA-04, BRANCH-ERROR-INSPECT-INNER-FAMILY-AND-PORT-VALIDATION, BRANCH-ERROR-INSPECT-SECRET-AND-BOUNDARY-LEAF
/// Contract: `FilesystemCasError` inspectors expose the exact inner family/port error reference and `Some` from `Error::source` on the five inner-error variants while returning `None` on every other cause-specific accessor, and expose `secret_material_form`/`boundary_failure_kind` with `None` from `Error::source` on the two leaf variants.
/// Arrange: seven `FilesystemCasError` values covering every `FilesystemCasErrorCause` variant.
/// Act: query every inspector and `std::error::Error::source` on each error.
/// Assert: only the matching cause-specific accessor is `Some`, `Error::source` downcasts to the exact inner error type on the five inner variants and returns `None` on the two leaf variants.
#[test]
fn inspectors_and_error_source_match_each_cause_variant() {
    // Arrange
    let fs_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides::default()),
        ))),
        ..Default::default()
    });
    let idem_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
        ))),
        ..Default::default()
    });
    let hash_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::Hashing(Box::new(
            build_hashing_error(HashingErrorConstructorParamsOverrides::default()),
        ))),
        ..Default::default()
    });
    let storage_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::Storage(Box::new(
            build_storage_error(StorageErrorOverrides::default()),
        ))),
        ..Default::default()
    });
    let port_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::PortValidation(Box::new(
            CasPortValidationError::EmptyServedSliceStream,
        ))),
        ..Default::default()
    });
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let secret_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::SecretMaterialForbidden { secret_form }),
        ..Default::default()
    });
    let boundary_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::BoundaryFailure {
            kind: FilesystemCasBoundaryFailureKind::MerkleRootMismatch,
        }),
        ..Default::default()
    });

    // Act
    let fs_downcast_ok = fs_err
        .source()
        .and_then(|s| s.downcast_ref::<filesystem_port::error::FilesystemError>())
        .is_some();
    let idem_downcast_ok = idem_err
        .source()
        .and_then(|s| s.downcast_ref::<idempotency_store_port::error::IdempotencyStoreError>())
        .is_some();
    let hash_downcast_ok = hash_err
        .source()
        .and_then(|s| s.downcast_ref::<hashing_port::error::HashingError>())
        .is_some();
    let storage_downcast_ok = storage_err
        .source()
        .and_then(|s| s.downcast_ref::<storage_port::error::StorageError>())
        .is_some();
    let port_downcast = port_err
        .source()
        .and_then(|s| s.downcast_ref::<CasPortValidationError>());

    // Assert
    assert_only_matching_accessor(&fs_err, FilesystemCasErrorCauseKind::Filesystem);
    assert!(fs_downcast_ok);

    assert_only_matching_accessor(&idem_err, FilesystemCasErrorCauseKind::IdempotencyStore);
    assert!(idem_downcast_ok);

    assert_only_matching_accessor(&hash_err, FilesystemCasErrorCauseKind::Hashing);
    assert!(hash_downcast_ok);

    assert_only_matching_accessor(&storage_err, FilesystemCasErrorCauseKind::Storage);
    assert!(storage_downcast_ok);

    assert_only_matching_accessor(&port_err, FilesystemCasErrorCauseKind::PortValidation);
    assert_eq!(
        port_err.port_validation_error(),
        Some(&CasPortValidationError::EmptyServedSliceStream)
    );
    assert_eq!(
        port_downcast,
        Some(&CasPortValidationError::EmptyServedSliceStream)
    );

    assert_only_matching_accessor(
        &secret_err,
        FilesystemCasErrorCauseKind::SecretMaterialForbidden,
    );
    assert_eq!(secret_err.secret_material_form(), Some(secret_form));
    assert!(secret_err.source().is_none());

    assert_only_matching_accessor(&boundary_err, FilesystemCasErrorCauseKind::BoundaryFailure);
    assert_eq!(
        boundary_err.boundary_failure_kind(),
        Some(FilesystemCasBoundaryFailureKind::MerkleRootMismatch)
    );
    assert!(boundary_err.source().is_none());
    assert_eq!(
        boundary_err.cause(),
        &FilesystemCasErrorCause::BoundaryFailure {
            kind: FilesystemCasBoundaryFailureKind::MerkleRootMismatch,
        }
    );
}

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-RECOVERY-ACTION-BOUNDARY-DISCARD-AND-REFETCH, BRANCH-RECOVERY-ACTION-BOUNDARY-QUOTA-AND-PINNING, BRANCH-RECOVERY-ACTION-BOUNDARY-LOCAL-MISS, BRANCH-RECOVERY-ACTION-WIRING-AND-SECRET-EXCLUSION, BRANCH-RECOVERY-ACTION-INNER-FAMILY-AND-DEADLINE
/// Contract: `FilesystemCasError::recovery_action` maps every boundary failure kind, port-validation/secret-exclusion cause, and inner-family/deadline cause across all four dispositions to its deterministic safe `CasRecoveryAction`.
/// Arrange: errors covering all 10 `FilesystemCasBoundaryFailureKind` variants, `PortValidation`, `SecretMaterialForbidden`, and inner-family / `CallDeadlineExpired` errors across all four dispositions.
/// Act: evaluate `recovery_action()` on every constructed error.
/// Assert: every error returns the exact `CasRecoveryAction` specified by the branch contract.
#[test]
fn recovery_action_maps_all_boundary_wiring_and_disposition_branches() {
    // Arrange
    let discard_kinds = [
        FilesystemCasBoundaryFailureKind::SymlinkDetected,
        FilesystemCasBoundaryFailureKind::IncompleteStagedStream,
        FilesystemCasBoundaryFailureKind::TarballCeilingExceeded,
        FilesystemCasBoundaryFailureKind::MerkleRootMismatch,
        FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
    ];
    let quota_kinds = [
        FilesystemCasBoundaryFailureKind::PlaintextQuotaExhausted,
        FilesystemCasBoundaryFailureKind::NonReauthorizableEvictionBlocked,
        FilesystemCasBoundaryFailureKind::LiveProjectPinViolation,
    ];
    let wiring_causes = [
        FilesystemCasErrorCause::PortValidation(Box::new(
            CasPortValidationError::FinalizedCommitRemainsProvisional,
        )),
        FilesystemCasErrorCause::SecretMaterialForbidden {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 32,
            },
        },
    ];
    let disposition_cases = [
        (
            CasDisposition::ValueRefusal,
            CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect,
        ),
        (
            CasDisposition::PreEffectFailure,
            CasRecoveryAction::InspectMemberAdapterDiagnosticsAndRetryPreEffect,
        ),
        (
            CasDisposition::SettledPostEffectFailure,
            CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate,
        ),
        (
            CasDisposition::AmbiguousInFlightFailure,
            CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey,
        ),
    ];

    // Act
    let discard_actions: Vec<CasRecoveryAction> = discard_kinds
        .into_iter()
        .map(|kind| {
            build_filesystem_cas_error(FilesystemCasErrorOverrides {
                cause: Some(FilesystemCasErrorCause::BoundaryFailure { kind }),
                ..Default::default()
            })
            .recovery_action()
        })
        .collect();
    let quota_actions: Vec<CasRecoveryAction> = quota_kinds
        .into_iter()
        .map(|kind| {
            build_filesystem_cas_error(FilesystemCasErrorOverrides {
                cause: Some(FilesystemCasErrorCause::BoundaryFailure { kind }),
                ..Default::default()
            })
            .recovery_action()
        })
        .collect();
    let miss_action = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::BoundaryFailure {
            kind: FilesystemCasBoundaryFailureKind::LocalArtifactAbsent,
        }),
        ..Default::default()
    })
    .recovery_action();
    let wiring_actions: Vec<CasRecoveryAction> = wiring_causes
        .into_iter()
        .map(|cause| {
            build_filesystem_cas_error(FilesystemCasErrorOverrides {
                cause: Some(cause),
                ..Default::default()
            })
            .recovery_action()
        })
        .collect();
    let mut disposition_results = Vec::with_capacity(disposition_cases.len());
    for (disposition, expected_action) in disposition_cases {
        let deadline_action =
            FilesystemCasError::try_new(build_filesystem_cas_error_constructor_params(
                FilesystemCasErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    operation: Some(CasOperationKind::CommitArtifact),
                    cause: Some(FilesystemCasErrorCause::BoundaryFailure {
                        kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
                    }),
                    unconsumed_single_use_ticket: Some(None),
                },
            ))
            .expect("mutating ticketless deadline error must succeed")
            .recovery_action();
        let fs_action = FilesystemCasError::try_new(build_filesystem_cas_error_constructor_params(
            FilesystemCasErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                operation: Some(CasOperationKind::CommitArtifact),
                cause: Some(FilesystemCasErrorCause::Filesystem(Box::new(
                    build_filesystem_error(FilesystemErrorOverrides::default()),
                ))),
                unconsumed_single_use_ticket: Some(None),
            },
        ))
        .expect("mutating ticketless inner filesystem error must succeed")
        .recovery_action();
        disposition_results.push((deadline_action, fs_action, expected_action));
    }

    // Assert
    assert!(
        discard_actions
            .iter()
            .all(|action| *action == CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource)
    );
    assert!(quota_actions.iter().all(|action| {
        *action == CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects
    }));
    assert_eq!(
        miss_action,
        CasRecoveryAction::AdvanceToNextResolutionSource
    );
    assert!(
        wiring_actions
            .iter()
            .all(|action| *action == CasRecoveryAction::VerifyPlanAndMemberWiring)
    );
    for (deadline_action, fs_action, expected_action) in disposition_results {
        assert_eq!(deadline_action, expected_action);
        assert_eq!(fs_action, expected_action);
    }
}
