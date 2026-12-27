//! Unit tests for closed-set ordering/spellings, disposition mapping, cause projection, and constructors in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use cas_port::declaration::{CasDeclarationError, CasOperationKind, CasReadOnlyOperationKind};
use cas_port::error::{
    CasDisposition, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPreEffectDisposition,
};
use cas_port::port::CasPortValidationError;
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use hashing_port::error::{
    HashingDisposition, HashingErrorConstructorParamsOverrides, build_hashing_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use storage_port::error::{StorageDisposition, StorageErrorOverrides, build_storage_error};

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasErrorCauseKind, FilesystemCasErrorConstructorParamsOverrides,
    FilesystemCasErrorInvariantViolation, FilesystemCasPostCustodyErrorParamsOverrides,
    FilesystemCasPreEffectErrorParamsOverrides, build_filesystem_cas_error_constructor_params,
    build_filesystem_cas_post_custody_error_params, build_filesystem_cas_pre_effect_error_params,
    map_filesystem_disposition, map_hashing_disposition, map_idempotency_store_disposition,
    map_storage_disposition,
};

fn make_public_ticket(bytes: &[u8]) -> SingleUseWrapper {
    let form_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: bytes.len(),
    };
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        material: Some(SingleUseMaterial::Public(bytes.to_vec())),
    })
}

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-DISPLAY
/// Contract: `FilesystemCasErrorCauseKind::ALL` (7 variants) and `FilesystemCasBoundaryFailureKind::ALL` (10 variants) are strictly ascending in `Ord`, match `BTreeSet` iteration order, and map every variant to its distinct canonical lowercase snake-case `name()` and `Display` output.
/// Arrange: `FilesystemCasErrorCauseKind::ALL` and `FilesystemCasBoundaryFailureKind::ALL` alongside their expected canonical spellings.
/// Act: insert each slice into a `BTreeSet`, compare adjacent pairs, and collect `name()` and `to_string()` for every variant.
/// Assert: `BTreeSet` iteration order equals `ALL`, every adjacent pair is strictly ascending, all names are distinct, and `Display` matches `name()`.
#[test]
fn closed_set_identifiers_have_ascending_ord_and_canonical_spellings() {
    // Arrange
    let expected_cause_names = [
        "filesystem",
        "idempotency_store",
        "hashing",
        "storage",
        "port_validation",
        "secret_material_forbidden",
        "boundary_failure",
    ];
    let expected_boundary_names = [
        "symlink_detected",
        "incomplete_staged_stream",
        "tarball_ceiling_exceeded",
        "merkle_root_mismatch",
        "plaintext_quota_exhausted",
        "non_reauthorizable_eviction_blocked",
        "live_project_pin_violation",
        "local_artifact_absent",
        "call_deadline_expired",
        "provisional_commit_not_finalized",
    ];

    // Act
    let cause_set: Vec<FilesystemCasErrorCauseKind> =
        BTreeSet::from(FilesystemCasErrorCauseKind::ALL)
            .into_iter()
            .collect();
    let boundary_set: Vec<FilesystemCasBoundaryFailureKind> =
        BTreeSet::from(FilesystemCasBoundaryFailureKind::ALL)
            .into_iter()
            .collect();
    let cause_names: Vec<&'static str> = FilesystemCasErrorCauseKind::ALL
        .iter()
        .map(|k| k.name())
        .collect();
    let cause_displayed: Vec<String> = FilesystemCasErrorCauseKind::ALL
        .iter()
        .map(ToString::to_string)
        .collect();
    let boundary_names: Vec<&'static str> = FilesystemCasBoundaryFailureKind::ALL
        .iter()
        .map(|k| k.name())
        .collect();
    let boundary_displayed: Vec<String> = FilesystemCasBoundaryFailureKind::ALL
        .iter()
        .map(ToString::to_string)
        .collect();

    // Assert
    assert_eq!(cause_set, FilesystemCasErrorCauseKind::ALL);
    assert_eq!(boundary_set, FilesystemCasBoundaryFailureKind::ALL);
    for pair in FilesystemCasErrorCauseKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in FilesystemCasBoundaryFailureKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(cause_names, expected_cause_names);
    assert_eq!(cause_displayed, expected_cause_names);
    assert_eq!(boundary_names, expected_boundary_names);
    assert_eq!(boundary_displayed, expected_boundary_names);
    assert_eq!(
        BTreeSet::from(expected_cause_names).len(),
        FilesystemCasErrorCauseKind::ALL.len()
    );
    assert_eq!(
        BTreeSet::from(expected_boundary_names).len(),
        FilesystemCasBoundaryFailureKind::ALL.len()
    );
}

/// Covers: XA-04, BRANCH-MAP-FILESYSTEM-DISPOSITION, BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION, BRANCH-MAP-HASHING-DISPOSITION, BRANCH-MAP-STORAGE-DISPOSITION
/// Contract: all four inner-family disposition mappers map `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` one-to-one onto `CasDisposition`.
/// Arrange: all four variants of `FilesystemDisposition`, `IdempotencyStoreDisposition`, `HashingDisposition`, and `StorageDisposition`.
/// Act: apply each mapper to all four variants of its inner disposition type.
/// Assert: every mapped vector equals `[ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure]`.
#[test]
fn disposition_mappers_project_all_four_inner_families_one_to_one() {
    // Arrange
    let expected = [
        CasDisposition::ValueRefusal,
        CasDisposition::PreEffectFailure,
        CasDisposition::SettledPostEffectFailure,
        CasDisposition::AmbiguousInFlightFailure,
    ];
    let fs_inputs = [
        FilesystemDisposition::ValueRefusal,
        FilesystemDisposition::PreEffectFailure,
        FilesystemDisposition::SettledPostEffectFailure,
        FilesystemDisposition::AmbiguousInFlightFailure,
    ];
    let idem_inputs = [
        IdempotencyStoreDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure,
        IdempotencyStoreDisposition::AmbiguousInFlightFailure,
    ];
    let hash_inputs = [
        HashingDisposition::ValueRefusal,
        HashingDisposition::PreEffectFailure,
        HashingDisposition::SettledPostEffectFailure,
        HashingDisposition::AmbiguousInFlightFailure,
    ];
    let storage_inputs = [
        StorageDisposition::ValueRefusal,
        StorageDisposition::PreEffectFailure,
        StorageDisposition::SettledPostEffectFailure,
        StorageDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let fs_mapped: Vec<CasDisposition> = fs_inputs
        .into_iter()
        .map(map_filesystem_disposition)
        .collect();
    let idem_mapped: Vec<CasDisposition> = idem_inputs
        .into_iter()
        .map(map_idempotency_store_disposition)
        .collect();
    let hash_mapped: Vec<CasDisposition> = hash_inputs
        .into_iter()
        .map(map_hashing_disposition)
        .collect();
    let storage_mapped: Vec<CasDisposition> = storage_inputs
        .into_iter()
        .map(map_storage_disposition)
        .collect();

    // Assert
    assert_eq!(fs_mapped, expected);
    assert_eq!(idem_mapped, expected);
    assert_eq!(hash_mapped, expected);
    assert_eq!(storage_mapped, expected);
}

/// Covers: PR-04, XA-04, BRANCH-CAUSE-KIND-PROJECTION
/// Contract: `FilesystemCasErrorCause::cause_kind` projects each of the seven cause variants onto its exact `FilesystemCasErrorCauseKind`.
/// Arrange: one instance of each of the seven `FilesystemCasErrorCause` variants.
/// Act: invoke `cause_kind()` on each variant.
/// Assert: the projected kinds match `FilesystemCasErrorCauseKind::ALL` in order.
#[test]
fn cause_kind_projects_all_seven_cause_variants() {
    // Arrange
    let causes = [
        FilesystemCasErrorCause::Filesystem(Box::new(build_filesystem_error(
            FilesystemErrorOverrides::default(),
        ))),
        FilesystemCasErrorCause::IdempotencyStore(Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides::default(),
        ))),
        FilesystemCasErrorCause::Hashing(Box::new(build_hashing_error(
            HashingErrorConstructorParamsOverrides::default(),
        ))),
        FilesystemCasErrorCause::Storage(Box::new(build_storage_error(
            StorageErrorOverrides::default(),
        ))),
        FilesystemCasErrorCause::PortValidation(Box::new(CasPortValidationError::Declaration(
            CasDeclarationError::AllZeroProjectPinId,
        ))),
        FilesystemCasErrorCause::SecretMaterialForbidden {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        FilesystemCasErrorCause::BoundaryFailure {
            kind: FilesystemCasBoundaryFailureKind::SymlinkDetected,
        },
    ];

    // Act
    let projected: Vec<FilesystemCasErrorCauseKind> = causes
        .iter()
        .map(FilesystemCasErrorCause::cause_kind)
        .collect();

    // Assert
    assert_eq!(projected, FilesystemCasErrorCauseKind::ALL);
}

/// Covers: PR-04, XA-04, BRANCH-ERROR-FROM-PRE-EFFECT, BRANCH-ERROR-FROM-POST-CUSTODY
/// Contract: `from_pre_effect` stores pre-effect disposition, operation, cause, and optional ticket directly, while `from_post_custody` stores post-custody disposition, mutating operation target, cause, and `None` ticket.
/// Arrange: pre-effect params with a `SingleUseWrapper` ticket and post-custody params on `FinalizeCommit`.
/// Act: construct both errors via `from_pre_effect` and `from_post_custody`.
/// Assert: all metadata accessors match the inputs and `from_post_custody` carries `None` ticket.
#[test]
fn infallible_constructors_preserve_pre_effect_and_post_custody_state() {
    // Arrange
    let ticket = make_public_ticket(b"pre-effect-ticket");
    let expected_form = ticket.form_descriptor();
    let pre_params =
        build_filesystem_cas_pre_effect_error_params(FilesystemCasPreEffectErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::ServeHit),
            cause: Some(FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::LocalArtifactAbsent,
            }),
            unconsumed_single_use_ticket: Some(Some(ticket)),
        });
    let post_params = build_filesystem_cas_post_custody_error_params(
        FilesystemCasPostCustodyErrorParamsOverrides {
            disposition: Some(CasPostCustodyDisposition::AmbiguousInFlightFailure),
            operation: Some(CasIrreversibleOperationTarget::FinalizeCommit),
            cause: Some(FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
            }),
        },
    );

    // Act
    let pre_err = FilesystemCasError::from_pre_effect(pre_params);
    let post_err = FilesystemCasError::from_post_custody(post_params);

    // Assert
    assert_eq!(pre_err.member_identifier(), FILESYSTEM_CAS_IDENTIFIER);
    assert_eq!(pre_err.disposition(), CasDisposition::PreEffectFailure);
    assert_eq!(pre_err.operation(), CasOperationKind::ServeHit);
    assert_eq!(
        pre_err.unconsumed_single_use_ticket_form(),
        Some(expected_form)
    );
    assert!(pre_err.unconsumed_single_use_ticket().is_some());

    assert_eq!(post_err.member_identifier(), FILESYSTEM_CAS_IDENTIFIER);
    assert_eq!(
        post_err.disposition(),
        CasDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(post_err.operation(), CasOperationKind::FinalizeCommit);
    assert_eq!(post_err.unconsumed_single_use_ticket_form(), None);
    assert!(post_err.unconsumed_single_use_ticket().is_none());
}

/// Covers: PR-06, XA-04, BRANCH-ERROR-TRY-NEW-READ-ONLY-POST-CUSTODY
/// Contract: `FilesystemCasError::try_new` refuses post-custody dispositions on read-only CAS operations (`ServeHit`, `InspectCachePolicy`) and preserves any supplied `SingleUseWrapper` intact inside `FilesystemCasErrorConstructorError`.
/// Arrange: combinations of both post-custody dispositions and both read-only operations with a `SingleUseWrapper` ticket.
/// Act: invoke `FilesystemCasError::try_new` for each invalid pair.
/// Assert: each call returns `Err` with `PostCustodyOnReadOnlyOperation` and moves the intact `SingleUseWrapper` out via `into_unconsumed_single_use_ticket`.
#[test]
fn try_new_refuses_post_custody_on_read_only_operations_and_preserves_ticket() {
    // Arrange
    let cases = [
        (
            CasPostCustodyDisposition::SettledPostEffectFailure,
            CasOperationKind::ServeHit,
            CasReadOnlyOperationKind::ServeHit,
        ),
        (
            CasPostCustodyDisposition::AmbiguousInFlightFailure,
            CasOperationKind::InspectCachePolicy,
            CasReadOnlyOperationKind::InspectCachePolicy,
        ),
    ];

    for (post_disp, op_kind, expected_ro) in cases {
        let ticket = make_public_ticket(b"ro-preserved-ticket");
        let expected_ticket = make_public_ticket(b"ro-preserved-ticket");
        let params = build_filesystem_cas_error_constructor_params(
            FilesystemCasErrorConstructorParamsOverrides {
                disposition: Some(post_disp.into_disposition()),
                operation: Some(op_kind),
                unconsumed_single_use_ticket: Some(Some(ticket)),
                ..Default::default()
            },
        );

        // Act
        let result = FilesystemCasError::try_new(params);

        // Assert
        let err = result.expect_err("post-custody on read-only operation must be rejected");
        assert_eq!(
            err.reason(),
            FilesystemCasErrorInvariantViolation::PostCustodyOnReadOnlyOperation {
                disposition: post_disp,
                operation: expected_ro,
            }
        );
        assert_eq!(err.unconsumed_single_use_ticket(), Some(&expected_ticket));
        assert_eq!(
            err.into_unconsumed_single_use_ticket(),
            Some(expected_ticket)
        );
    }
}

/// Covers: XA-04, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-TICKET
/// Contract: `FilesystemCasError::try_new` refuses an unconsumed single-use ticket on a mutating post-custody failure and returns the ticket intact inside `FilesystemCasErrorConstructorError`.
/// Arrange: mutating `CommitArtifact` with `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, each carrying a `SingleUseWrapper`.
/// Act: invoke `FilesystemCasError::try_new`.
/// Assert: each call returns `Err` with `SingleUseTicketOnPostCustody { disposition }` and returns the exact ticket.
#[test]
fn try_new_refuses_single_use_ticket_on_post_custody_and_preserves_ticket() {
    // Arrange
    let dispositions = [
        CasPostCustodyDisposition::SettledPostEffectFailure,
        CasPostCustodyDisposition::AmbiguousInFlightFailure,
    ];

    for post_disp in dispositions {
        let ticket = make_public_ticket(b"post-custody-ticket");
        let expected_ticket = make_public_ticket(b"post-custody-ticket");
        let params = build_filesystem_cas_error_constructor_params(
            FilesystemCasErrorConstructorParamsOverrides {
                disposition: Some(post_disp.into_disposition()),
                operation: Some(CasOperationKind::CommitArtifact),
                unconsumed_single_use_ticket: Some(Some(ticket)),
                ..Default::default()
            },
        );

        // Act
        let result = FilesystemCasError::try_new(params);

        // Assert
        let err = result.expect_err("ticket on post-custody failure must be rejected");
        assert_eq!(
            err.reason(),
            FilesystemCasErrorInvariantViolation::SingleUseTicketOnPostCustody {
                disposition: post_disp,
            }
        );
        assert_eq!(
            err.into_unconsumed_single_use_ticket(),
            Some(expected_ticket)
        );
    }
}

/// Covers: PR-04, PR-05, XA-04, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: `FilesystemCasError::try_new` admits pre-effect inputs (with or without ticket across all operations) and ticketless post-custody inputs across all six mutating operations.
/// Arrange: one pre-effect input carrying a ticket on `ServeHit`, plus all six mutating operations paired with ticketless post-custody dispositions.
/// Act: construct each error via `FilesystemCasError::try_new`.
/// Assert: every call returns `Ok(FilesystemCasError)` matching the requested disposition, operation, and ticket presence.
#[test]
fn try_new_admits_valid_pre_effect_and_ticketless_mutating_post_custody() {
    // Arrange
    let pre_ticket = make_public_ticket(b"valid-pre-ticket");
    let pre_form = pre_ticket.form_descriptor();
    let pre_params = build_filesystem_cas_error_constructor_params(
        FilesystemCasErrorConstructorParamsOverrides {
            disposition: Some(CasDisposition::ValueRefusal),
            operation: Some(CasOperationKind::ServeHit),
            unconsumed_single_use_ticket: Some(Some(pre_ticket)),
            ..Default::default()
        },
    );
    let mutating_ops = [
        CasOperationKind::CommitArtifact,
        CasOperationKind::FinalizeCommit,
        CasOperationKind::CompensateCommit,
        CasOperationKind::PinProject,
        CasOperationKind::UnpinProject,
        CasOperationKind::EnforceQuotaEviction,
    ];

    // Act
    let pre_ok = FilesystemCasError::try_new(pre_params).expect("pre-effect input must succeed");
    let mut post_results = Vec::with_capacity(mutating_ops.len());
    for op in mutating_ops {
        let params = build_filesystem_cas_error_constructor_params(
            FilesystemCasErrorConstructorParamsOverrides {
                disposition: Some(CasDisposition::SettledPostEffectFailure),
                operation: Some(op),
                unconsumed_single_use_ticket: Some(None),
                ..Default::default()
            },
        );
        post_results.push(
            FilesystemCasError::try_new(params)
                .expect("ticketless mutating post-custody must succeed"),
        );
    }

    // Assert
    assert_eq!(pre_ok.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(pre_ok.operation(), CasOperationKind::ServeHit);
    assert_eq!(pre_ok.unconsumed_single_use_ticket_form(), Some(pre_form));
    for (err, expected_op) in post_results.iter().zip(mutating_ops) {
        assert_eq!(err.disposition(), CasDisposition::SettledPostEffectFailure);
        assert_eq!(err.operation(), expected_op);
        assert!(err.unconsumed_single_use_ticket().is_none());
    }
}
