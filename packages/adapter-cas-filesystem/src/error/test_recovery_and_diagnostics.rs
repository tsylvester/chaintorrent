//! Unit tests for single-use recovery extraction, `CasError` lifting/downcasting, constructor-error inspection, secret-free diagnostics, and outer equality in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use cas_port::declaration::{CasOperationKind, CasReadOnlyOperationKind};
use cas_port::error::{
    CasDisposition, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPreEffectDisposition,
};
use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;

use super::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasErrorConstructorError, FilesystemCasErrorConstructorErrorOverrides,
    FilesystemCasErrorInvariantViolation, FilesystemCasErrorOverrides,
    FilesystemCasErrorRecoverySplit, FilesystemCasErrorRecoverySplitOverrides,
    FilesystemCasPostCustodyErrorParams, FilesystemCasPostCustodyErrorParamsOverrides,
    FilesystemCasPreEffectErrorParams, build_filesystem_cas_error,
    build_filesystem_cas_error_constructor_error, build_filesystem_cas_error_recovery_split,
    build_filesystem_cas_post_custody_error_params,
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

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PR-04, XA-04, BRANCH-EXTRACT-SINGLE-USE-DIRECT
/// Contract: `FilesystemCasError::into_unconsumed_single_use_ticket` moves the `SingleUseWrapper` out on `PreEffect` (allowing subsequent `commit`) and returns `None` on `PostCustody`.
/// Arrange: one pre-effect error carrying a `SingleUseWrapper` and one post-custody error.
/// Act: consume both errors via `into_unconsumed_single_use_ticket()` and commit the extracted wrapper.
/// Assert: pre-effect extraction yields `Some` whose `commit` succeeds with the expected form descriptor, while post-custody extraction yields `None`.
#[test]
fn into_unconsumed_single_use_ticket_extracts_pre_effect_and_returns_none_post_custody() {
    // Arrange
    assert_send_sync_static::<FilesystemCasError>();
    assert_send_sync_static::<FilesystemCasErrorCause>();
    assert_send_sync_static::<FilesystemCasErrorConstructorError>();
    assert_send_sync_static::<FilesystemCasErrorRecoverySplit>();
    assert_send_sync_static::<FilesystemCasPreEffectErrorParams>();
    assert_send_sync_static::<FilesystemCasPostCustodyErrorParams>();

    let ticket = make_public_ticket(b"direct-extract-1");
    let expected_form = ticket.form_descriptor();
    let pre_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        unconsumed_single_use_ticket: Some(Some(ticket)),
        ..Default::default()
    });
    let post_err =
        FilesystemCasError::from_post_custody(build_filesystem_cas_post_custody_error_params(
            FilesystemCasPostCustodyErrorParamsOverrides::default(),
        ));

    // Act
    let extracted_pre = pre_err.into_unconsumed_single_use_ticket();
    let extracted_post = post_err.into_unconsumed_single_use_ticket();

    // Assert
    let recovered = extracted_pre.expect("pre-effect error must yield its SingleUseWrapper");
    let receipt = recovered
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered SingleUseWrapper must remain committable");
    assert_eq!(receipt.form_descriptor, expected_form);
    assert!(extracted_post.is_none());
}

/// Covers: PR-04, XA-04, BRANCH-EXTRACT-RECOVERY-SPLIT
/// Contract: `FilesystemCasError::into_recovery_split` moves `Option<SingleUseWrapper>` into `split.unconsumed_single_use_ticket` while preserving `operation`, `disposition`, and intact inner family errors on `split.error` with `None` residual ticket.
/// Arrange: one pre-effect error wrapping an inner `FilesystemError` and a `SingleUseWrapper`, plus one post-custody error wrapping an inner `FilesystemError`.
/// Act: split both via `into_recovery_split()`.
/// Assert: pre-effect split moves `Some(ticket)` out and leaves `split.error` ticket-free with intact `FilesystemError`; post-custody split yields `None` ticket with intact `FilesystemError`.
#[test]
fn into_recovery_split_preserves_inner_error_and_moves_ticket() {
    // Arrange
    let ticket = make_public_ticket(b"split-ticket-001");
    let expected_ticket = make_public_ticket(b"split-ticket-001");
    let pre_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        disposition: Some(CasPreEffectDisposition::PreEffectFailure),
        operation: Some(CasOperationKind::PinProject),
        cause: Some(FilesystemCasErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides::default()),
        ))),
        unconsumed_single_use_ticket: Some(Some(ticket)),
    });
    let post_err =
        FilesystemCasError::from_post_custody(build_filesystem_cas_post_custody_error_params(
            FilesystemCasPostCustodyErrorParamsOverrides {
                disposition: Some(CasPostCustodyDisposition::SettledPostEffectFailure),
                operation: Some(CasIrreversibleOperationTarget::EnforceQuotaEviction),
                cause: Some(FilesystemCasErrorCause::Filesystem(Box::new(
                    build_filesystem_error(FilesystemErrorOverrides::default()),
                ))),
            },
        ));

    // Act
    let pre_split = pre_err.into_recovery_split();
    let post_split = post_err.into_recovery_split();

    // Assert
    assert_eq!(
        pre_split.error.disposition(),
        CasDisposition::PreEffectFailure
    );
    assert_eq!(pre_split.error.operation(), CasOperationKind::PinProject);
    assert!(pre_split.error.filesystem_error().is_some());
    assert!(pre_split.error.unconsumed_single_use_ticket().is_none());
    assert_eq!(
        pre_split.unconsumed_single_use_ticket,
        Some(expected_ticket)
    );

    assert_eq!(
        post_split.error.disposition(),
        CasDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_split.error.operation(),
        CasOperationKind::EnforceQuotaEviction
    );
    assert!(post_split.error.filesystem_error().is_some());
    assert!(post_split.error.unconsumed_single_use_ticket().is_none());
    assert!(post_split.unconsumed_single_use_ticket.is_none());
}

/// Covers: PR-04, XA-04, BRANCH-LIFT-INTO-CAS-ERROR-PRE-EFFECT, BRANCH-LIFT-INTO-CAS-ERROR-POST-CUSTODY
/// Contract: `FilesystemCasError::into_cas_error` lifts pre-effect errors into `CasError::from_pre_effect_member` (moving `SingleUseWrapper` to `CasError` and boxing the ticket-free `FilesystemCasError`) and lifts post-custody errors into `CasError::from_post_custody_member`, preserving `CasError::downcast_member_source::<FilesystemCasError>()` and inner-error inspection on both paths.
/// Arrange: one pre-effect `FilesystemCasError` with inner `FilesystemError` and a `SingleUseWrapper`, and one post-custody `FilesystemCasError` with inner `FilesystemError`.
/// Act: lift both via `into_cas_error()`, downcast `&FilesystemCasError`, inspect inner `FilesystemError`, and extract tickets from `CasError`.
/// Assert: both `CasError` values attribute `Some(FILESYSTEM_CAS_IDENTIFIER)`, downcast to `&FilesystemCasError` with intact `FilesystemError`, and move the pre-effect ticket while keeping post-custody ticketless.
#[test]
fn into_cas_error_preserves_downcasting_and_single_use_recovery() {
    // Arrange
    let ticket = make_public_ticket(b"lift-cas-ticket!");
    let expected_ticket = make_public_ticket(b"lift-cas-ticket!");
    let pre_err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        disposition: Some(CasPreEffectDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(FilesystemCasErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides::default()),
        ))),
        unconsumed_single_use_ticket: Some(Some(ticket)),
    });
    let post_err =
        FilesystemCasError::from_post_custody(build_filesystem_cas_post_custody_error_params(
            FilesystemCasPostCustodyErrorParamsOverrides {
                disposition: Some(CasPostCustodyDisposition::AmbiguousInFlightFailure),
                operation: Some(CasIrreversibleOperationTarget::CompensateCommit),
                cause: Some(FilesystemCasErrorCause::Filesystem(Box::new(
                    build_filesystem_error(FilesystemErrorOverrides::default()),
                ))),
            },
        ));

    // Act
    let pre_cas = pre_err.into_cas_error();
    let post_cas = post_err.into_cas_error();

    // Assert
    assert_eq!(pre_cas.member_identifier(), Some(FILESYSTEM_CAS_IDENTIFIER));
    assert_eq!(pre_cas.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(pre_cas.operation(), CasOperationKind::CommitArtifact);
    let pre_downcast = pre_cas
        .downcast_member_source::<FilesystemCasError>()
        .expect("pre-effect CasError must downcast to &FilesystemCasError");
    assert!(pre_downcast.unconsumed_single_use_ticket().is_none());
    assert!(pre_downcast.filesystem_error().is_some());
    assert!(
        pre_downcast
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>())
            .is_some()
    );
    assert_eq!(
        pre_cas.into_unconsumed_single_use_ticket(),
        Some(expected_ticket)
    );

    assert_eq!(
        post_cas.member_identifier(),
        Some(FILESYSTEM_CAS_IDENTIFIER)
    );
    assert_eq!(
        post_cas.disposition(),
        CasDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(post_cas.operation(), CasOperationKind::CompensateCommit);
    let post_downcast = post_cas
        .downcast_member_source::<FilesystemCasError>()
        .expect("post-custody CasError must downcast to &FilesystemCasError");
    assert!(post_downcast.filesystem_error().is_some());
    assert!(post_cas.into_unconsumed_single_use_ticket().is_none());
}

/// Covers: XA-04, BRANCH-CONSTRUCTOR-ERROR-INSPECT-AND-EXTRACT
/// Contract: `FilesystemCasErrorConstructorError` exposes `reason()`, `unconsumed_single_use_ticket()`, `Error::source()` returning `Some(&self.reason)`, and consuming `into_unconsumed_single_use_ticket()`.
/// Arrange: a `FilesystemCasErrorConstructorError` built via `build_filesystem_cas_error_constructor_error` carrying `SingleUseTicketOnPostCustody` and a `SingleUseWrapper`.
/// Act: inspect `reason()`, `unconsumed_single_use_ticket()`, `source()`, and consume via `into_unconsumed_single_use_ticket()`.
/// Assert: `reason()` matches, `source()` downcasts to the exact `FilesystemCasErrorInvariantViolation`, and both borrowed and moved ticket equal the expected wrapper.
#[test]
fn constructor_error_exposes_reason_source_and_ticket_extraction() {
    // Arrange
    let expected_reason = FilesystemCasErrorInvariantViolation::SingleUseTicketOnPostCustody {
        disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
    };
    let ticket = make_public_ticket(b"ctor-err-ticket!");
    let expected_ticket = make_public_ticket(b"ctor-err-ticket!");
    let ctor_err =
        build_filesystem_cas_error_constructor_error(FilesystemCasErrorConstructorErrorOverrides {
            reason: Some(expected_reason),
            unconsumed_single_use_ticket: Some(Some(ticket)),
        });

    // Act
    let observed_reason = ctor_err.reason();
    let borrowed_matches = ctor_err.unconsumed_single_use_ticket() == Some(&expected_ticket);
    let source_reason = ctor_err
        .source()
        .and_then(|s| s.downcast_ref::<FilesystemCasErrorInvariantViolation>())
        .copied();
    let moved_ticket = ctor_err.into_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(observed_reason, expected_reason);
    assert!(borrowed_matches);
    assert_eq!(source_reason, Some(expected_reason));
    assert_eq!(moved_ticket, Some(expected_ticket));
}

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-DIAGNOSTICS-SECRET-FREE
/// Contract: `Debug` and `Display` across `FilesystemCasErrorInvariantViolation`, `FilesystemCasErrorConstructorError`, `FilesystemCasErrorCause`, `FilesystemCasError`, and `FilesystemCasErrorRecoverySplit` render canonical capability/member/operation/disposition/cause/form-descriptor/recovery metadata with zero raw ticket bytes, and `FilesystemCasErrorInvariantViolation::source` returns `None`.
/// Arrange: a secret-form refusal error carrying a `SingleUseWrapper` with marker bytes `"DO_NOT_LEAK_MARKER"`, a recovery split carrying the marker ticket, and a constructor error carrying the marker ticket.
/// Act: format `Debug` and `Display` on every diagnostic type and query `Error::source()` on `FilesystemCasErrorInvariantViolation`.
/// Assert: every formatted string omits `"DO_NOT_LEAK_MARKER"`, names `"cas"`, `"filesystem"`, the operation, disposition, cause/form descriptor, and recovery action, and `FilesystemCasErrorInvariantViolation::source()` is `None`.
#[test]
fn diagnostics_are_secret_free_and_actionable() {
    // Arrange
    let marker = "DO_NOT_LEAK_MARKER";
    let ticket = make_public_ticket(marker.as_bytes());
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let err = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        disposition: Some(CasPreEffectDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(FilesystemCasErrorCause::SecretMaterialForbidden { secret_form }),
        unconsumed_single_use_ticket: Some(Some(ticket)),
    });
    let split =
        build_filesystem_cas_error_recovery_split(FilesystemCasErrorRecoverySplitOverrides {
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(marker.as_bytes()))),
            ..Default::default()
        });
    let violation = FilesystemCasErrorInvariantViolation::PostCustodyOnReadOnlyOperation {
        disposition: CasPostCustodyDisposition::AmbiguousInFlightFailure,
        operation: CasReadOnlyOperationKind::ServeHit,
    };
    let ctor_err =
        build_filesystem_cas_error_constructor_error(FilesystemCasErrorConstructorErrorOverrides {
            reason: Some(violation),
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(marker.as_bytes()))),
        });

    // Act
    let err_display = err.to_string();
    let err_debug = format!("{err:?}");
    let cause_display = err.cause().to_string();
    let split_debug = format!("{split:?}");
    let violation_display = violation.to_string();
    let violation_source = violation.source();
    let ctor_display = ctor_err.to_string();
    let ctor_debug = format!("{ctor_err:?}");

    // Assert
    for text in [
        &err_display,
        &err_debug,
        &cause_display,
        &split_debug,
        &violation_display,
        &ctor_display,
        &ctor_debug,
    ] {
        assert!(!text.contains(marker));
    }
    assert!(err_display.contains("cas"));
    assert!(err_display.contains("filesystem"));
    assert!(err_display.contains("commit_artifact"));
    assert!(err_display.contains("value_refusal"));
    assert!(err_display.contains("secret_material_forbidden"));
    assert!(err_display.contains(err.recovery_action().name()));
    assert!(cause_display.contains("decrypted_credential"));
    assert!(violation_display.contains("ambiguous_in_flight_failure"));
    assert!(violation_display.contains("serve_hit"));
    assert!(violation_source.is_none());
    assert!(ctor_display.contains("serve_hit"));
}

/// Covers: XA-04, BRANCH-OUTER-EQ-MATCH, BRANCH-OUTER-EQ-MISMATCH
/// Contract: `PartialEq` and `Eq` on `FilesystemCasError`, `FilesystemCasErrorRecoverySplit`, and `FilesystemCasErrorConstructorError` return `true` when all outer fields and constant-time ticket bytes match, and `false` when operation, disposition, cause, ticket presence, or ticket payload bytes differ.
/// Arrange: matching and diverging pairs of `FilesystemCasError`, `FilesystemCasErrorRecoverySplit`, and `FilesystemCasErrorConstructorError`.
/// Act: evaluate `==` and `!=` across every pair.
/// Assert: matching pairs compare equal and every diverging dimension compares unequal.
#[test]
fn outer_equality_distinguishes_matching_and_diverging_errors_splits_and_ctor_errors() {
    // Arrange
    let err_a = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ticket-bytes-aaa"))),
        ..Default::default()
    });
    let err_same = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ticket-bytes-aaa"))),
        ..Default::default()
    });
    let err_diff_ticket_presence = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        unconsumed_single_use_ticket: Some(None),
        ..Default::default()
    });
    let err_diff_ticket_bytes = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ticket-bytes-bbb"))),
        ..Default::default()
    });
    let err_diff_op = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        operation: Some(CasOperationKind::ServeHit),
        unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ticket-bytes-aaa"))),
        ..Default::default()
    });
    let err_diff_disp = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        disposition: Some(CasPreEffectDisposition::PreEffectFailure),
        unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ticket-bytes-aaa"))),
        ..Default::default()
    });
    let err_diff_cause = build_filesystem_cas_error(FilesystemCasErrorOverrides {
        cause: Some(FilesystemCasErrorCause::BoundaryFailure {
            kind: FilesystemCasBoundaryFailureKind::TarballCeilingExceeded,
        }),
        unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ticket-bytes-aaa"))),
        ..Default::default()
    });

    let split_a =
        build_filesystem_cas_error_recovery_split(FilesystemCasErrorRecoverySplitOverrides {
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"split-eq-1"))),
            ..Default::default()
        });
    let split_same =
        build_filesystem_cas_error_recovery_split(FilesystemCasErrorRecoverySplitOverrides {
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"split-eq-1"))),
            ..Default::default()
        });
    let split_diff =
        build_filesystem_cas_error_recovery_split(FilesystemCasErrorRecoverySplitOverrides {
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"split-eq-2"))),
            ..Default::default()
        });

    let ctor_a =
        build_filesystem_cas_error_constructor_error(FilesystemCasErrorConstructorErrorOverrides {
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ctor-eq-1"))),
            ..Default::default()
        });
    let ctor_same =
        build_filesystem_cas_error_constructor_error(FilesystemCasErrorConstructorErrorOverrides {
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ctor-eq-1"))),
            ..Default::default()
        });
    let ctor_diff =
        build_filesystem_cas_error_constructor_error(FilesystemCasErrorConstructorErrorOverrides {
            unconsumed_single_use_ticket: Some(Some(make_public_ticket(b"ctor-eq-2"))),
            ..Default::default()
        });

    // Act
    let eq_err = err_a == err_same;
    let eq_split = split_a == split_same;
    let eq_ctor = ctor_a == ctor_same;

    // Assert
    assert!(eq_err);
    assert_ne!(err_a, err_diff_ticket_presence);
    assert_ne!(err_a, err_diff_ticket_bytes);
    assert_ne!(err_a, err_diff_op);
    assert_ne!(err_a, err_diff_disp);
    assert_ne!(err_a, err_diff_cause);

    assert!(eq_split);
    assert_ne!(split_a, split_diff);

    assert!(eq_ctor);
    assert_ne!(ctor_a, ctor_diff);
}
