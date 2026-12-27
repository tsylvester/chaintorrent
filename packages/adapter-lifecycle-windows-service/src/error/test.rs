//! Unit tests for closed error identifiers, disposition mappings, cause projections, [`WindowsServiceLifecycleError::new`], [`WindowsServiceLifecycleError::try_new`], and [`WindowsServiceLifecycleErrorConstructionError`].

use std::collections::BTreeSet;
use std::error::Error;

use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationViewOverrides,
    LifecycleOperationKind, SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_authorization_view,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use super::{
    WindowsServiceErrorCause, WindowsServiceErrorCauseKind, WindowsServiceErrorCauseRef,
    WindowsServiceErrorConstructionReason, WindowsServiceErrorDomain,
    WindowsServiceErrorIdentifierError, WindowsServiceLifecycleError,
    WindowsServiceLifecycleErrorConstructionError, WindowsServiceLifecycleErrorConstructionParts,
    WindowsServiceLifecycleErrorConstructorParams, WindowsServiceLifecycleErrorSpec,
    WindowsServiceLifecycleErrorSplit, WindowsServiceLifecycleErrorVerifiedParams,
    WindowsServiceSupervisorFailureKind, map_filesystem_disposition,
    map_idempotency_store_disposition,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_auth_with_nonce(byte: u8) -> SingleUseLifecycleAuthorizationProduct {
    let view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
        confirmation_nonce: Some([byte; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
        ..Default::default()
    });
    build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            form_descriptor: Some(view.form_descriptor()),
            view: Some(view),
        },
    )
}

/// Covers: SI-06@v2, IC-03@v2, XA-04
/// Contract: every owned error, cause, spec, parameter, construction-refusal, and split type in error implements Send + Sync + 'static.
/// Arrange: generic Send + Sync + 'static compile-time bound helper assert_send_sync_static.
/// Act: instantiate assert_send_sync_static for all eight owned types in super.
/// Assert: all eight owned types satisfy Send + Sync + 'static at compile time.
#[test]
fn thread_safety_bounds_hold_for_all_owned_error_types() {
    // Arrange
    // Act
    // Assert
    assert_send_sync_static::<WindowsServiceErrorIdentifierError>();
    assert_send_sync_static::<WindowsServiceErrorCause>();
    assert_send_sync_static::<WindowsServiceLifecycleErrorSpec>();
    assert_send_sync_static::<WindowsServiceLifecycleErrorConstructorParams>();
    assert_send_sync_static::<WindowsServiceLifecycleErrorConstructionParts>();
    assert_send_sync_static::<WindowsServiceLifecycleErrorConstructionError>();
    assert_send_sync_static::<WindowsServiceLifecycleErrorSplit>();
    assert_send_sync_static::<WindowsServiceLifecycleError>();
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set identifier ALL slices and parameterized WindowsServiceErrorConstructionReason values sort in strictly ascending derived Ord order.
/// Arrange: ALL slices for WindowsServiceErrorDomain, WindowsServiceSupervisorFailureKind, WindowsServiceErrorCauseKind, and four ordered WindowsServiceErrorConstructionReason values.
/// Act: collect each reversed sequence into a BTreeSet and iterate back into a Vec.
/// Assert: every BTreeSet round-trip reproduces the original strictly ascending declaration order.
#[test]
fn closed_set_identifiers_and_construction_reason_have_strict_canonical_order() {
    // Arrange
    let reasons = [
        WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
        },
        WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
        },
        WindowsServiceErrorConstructionReason::InnerFilesystemDispositionMismatch {
            expected: LifecycleDisposition::ValueRefusal,
            actual: LifecycleDisposition::PreEffectFailure,
        },
        WindowsServiceErrorConstructionReason::InnerIdempotencyDispositionMismatch {
            expected: LifecycleDisposition::ValueRefusal,
            actual: LifecycleDisposition::PreEffectFailure,
        },
    ];

    // Act
    let domains: Vec<WindowsServiceErrorDomain> = WindowsServiceErrorDomain::ALL
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let failures: Vec<WindowsServiceSupervisorFailureKind> =
        WindowsServiceSupervisorFailureKind::ALL
            .iter()
            .copied()
            .rev()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    let cause_kinds: Vec<WindowsServiceErrorCauseKind> = WindowsServiceErrorCauseKind::ALL
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_reasons: Vec<WindowsServiceErrorConstructionReason> = reasons
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        domains.as_slice(),
        WindowsServiceErrorDomain::ALL.as_slice()
    );
    assert_eq!(
        failures.as_slice(),
        WindowsServiceSupervisorFailureKind::ALL.as_slice()
    );
    assert_eq!(
        cause_kinds.as_slice(),
        WindowsServiceErrorCauseKind::ALL.as_slice()
    );
    assert_eq!(ordered_reasons.as_slice(), reasons.as_slice());
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every closed identifier variant maps to a distinct lowercase snake-case spelling matching Display, round-trips through try_from_name/TryFrom<&str>, and refuses unknown spellings with typed domain and secret-free Display/None source.
/// Arrange: ALL variants of WindowsServiceErrorDomain, WindowsServiceSupervisorFailureKind, and WindowsServiceErrorCauseKind plus unknown names "not_a_domain", "win32_raw", and "socket".
/// Act: invoke name(), Display, try_from_name(), and TryFrom<&str> for all known variants and try_from_name() for unknown spellings.
/// Assert: all names are unique and equal Display, every known spelling round-trips to Ok(variant), and unknown spellings return UnknownIdentifierName with matching domain, secret-free Display, and None source.
#[test]
fn closed_set_identifiers_round_trip_spelling_display_and_refuse_unknown_names() {
    // Arrange
    let mut domain_names = BTreeSet::new();
    let mut failure_names = BTreeSet::new();
    let mut cause_names = BTreeSet::new();

    // Act & Assert
    for variant in WindowsServiceErrorDomain::ALL {
        let name = variant.name();
        assert!(domain_names.insert(name));
        assert_eq!(variant.to_string(), name);
        assert_eq!(WindowsServiceErrorDomain::try_from_name(name), Ok(variant));
        assert_eq!(WindowsServiceErrorDomain::try_from(name), Ok(variant));
    }
    let bad_domain = WindowsServiceErrorDomain::try_from_name("not_a_domain");
    assert_eq!(
        bad_domain,
        Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName {
            domain: WindowsServiceErrorDomain::Domain,
            unrecognized_name: "not_a_domain".to_owned(),
        })
    );
    if let Err(err) = bad_domain {
        assert!(err.to_string().contains("domain"));
        assert!(err.to_string().contains("not_a_domain"));
        assert!(err.source().is_none());
    }

    for variant in WindowsServiceSupervisorFailureKind::ALL {
        let name = variant.name();
        assert!(failure_names.insert(name));
        assert_eq!(variant.to_string(), name);
        assert_eq!(
            WindowsServiceSupervisorFailureKind::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(
            WindowsServiceSupervisorFailureKind::try_from(name),
            Ok(variant)
        );
    }
    assert_eq!(
        WindowsServiceSupervisorFailureKind::try_from_name("win32_raw"),
        Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName {
            domain: WindowsServiceErrorDomain::SupervisorFailure,
            unrecognized_name: "win32_raw".to_owned(),
        })
    );

    for variant in WindowsServiceErrorCauseKind::ALL {
        let name = variant.name();
        assert!(cause_names.insert(name));
        assert_eq!(variant.to_string(), name);
        assert_eq!(
            WindowsServiceErrorCauseKind::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(WindowsServiceErrorCauseKind::try_from(name), Ok(variant));
    }
    assert_eq!(
        WindowsServiceErrorCauseKind::try_from_name("socket"),
        Err(WindowsServiceErrorIdentifierError::UnknownIdentifierName {
            domain: WindowsServiceErrorDomain::CauseCategory,
            unrecognized_name: "socket".to_owned(),
        })
    );
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-MAP-INNER-DISPOSITIONS
/// Contract: map_filesystem_disposition and map_idempotency_store_disposition map all four inner disposition variants bijectively onto LifecycleDisposition.
/// Arrange: exhaustive tables pairing all four FilesystemDisposition and IdempotencyStoreDisposition variants with expected LifecycleDisposition values.
/// Act: invoke map_filesystem_disposition and map_idempotency_store_disposition for each table entry.
/// Assert: every mapped disposition equals its matching LifecycleDisposition variant.
#[test]
fn inner_disposition_mappers_map_all_four_variants_bijectively() {
    // Arrange
    let fs_cases = [
        (
            FilesystemDisposition::ValueRefusal,
            LifecycleDisposition::ValueRefusal,
        ),
        (
            FilesystemDisposition::PreEffectFailure,
            LifecycleDisposition::PreEffectFailure,
        ),
        (
            FilesystemDisposition::SettledPostEffectFailure,
            LifecycleDisposition::SettledPostEffectFailure,
        ),
        (
            FilesystemDisposition::AmbiguousInFlightFailure,
            LifecycleDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let store_cases = [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            LifecycleDisposition::ValueRefusal,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            LifecycleDisposition::PreEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            LifecycleDisposition::SettledPostEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            LifecycleDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act & Assert
    for (fs_disp, expected) in fs_cases {
        assert_eq!(map_filesystem_disposition(fs_disp), expected);
    }
    for (store_disp, expected) in store_cases {
        assert_eq!(map_idempotency_store_disposition(store_disp), expected);
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CAUSE-KIND-AND-BORROW
/// Contract: WindowsServiceErrorCause::kind, WindowsServiceErrorCause::as_ref, and WindowsServiceErrorCauseRef::kind classify and borrow all three cause arms unchanged.
/// Arrange: Supervisor, Filesystem, and IdempotencyStore variants of WindowsServiceErrorCause.
/// Act: call kind() and as_ref() on each cause and kind() on each borrowed WindowsServiceErrorCauseRef.
/// Assert: Supervisor borrows failure_kind and win32_status_code intact, and all three arms report matching WindowsServiceErrorCauseKind values.
#[test]
fn cause_kind_and_borrow_preserve_all_three_variants_unchanged() {
    // Arrange
    let sup = WindowsServiceErrorCause::Supervisor {
        failure_kind: WindowsServiceSupervisorFailureKind::ScmDatabaseLocked,
        win32_status_code: Some(1055),
    };
    let fs_err = build_filesystem_error(FilesystemErrorOverrides::default());
    let fs_cause = WindowsServiceErrorCause::Filesystem(Box::new(fs_err));
    let store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());
    let store_cause = WindowsServiceErrorCause::IdempotencyStore(Box::new(store_err));

    // Act
    let sup_ref = sup.as_ref();
    let fs_ref = fs_cause.as_ref();
    let store_ref = store_cause.as_ref();

    // Assert
    assert_eq!(sup.kind(), WindowsServiceErrorCauseKind::Supervisor);
    match sup_ref {
        WindowsServiceErrorCauseRef::Supervisor {
            failure_kind,
            win32_status_code,
        } => {
            assert_eq!(
                failure_kind,
                WindowsServiceSupervisorFailureKind::ScmDatabaseLocked
            );
            assert_eq!(win32_status_code, Some(1055));
            assert_eq!(sup_ref.kind(), WindowsServiceErrorCauseKind::Supervisor);
        }
        WindowsServiceErrorCauseRef::Filesystem(_)
        | WindowsServiceErrorCauseRef::IdempotencyStore(_) => {
            panic!("expected Supervisor cause ref");
        }
    }

    assert_eq!(fs_cause.kind(), WindowsServiceErrorCauseKind::Filesystem);
    assert_eq!(fs_ref.kind(), WindowsServiceErrorCauseKind::Filesystem);

    assert_eq!(
        store_cause.kind(),
        WindowsServiceErrorCauseKind::IdempotencyStore
    );
    assert_eq!(
        store_ref.kind(),
        WindowsServiceErrorCauseKind::IdempotencyStore
    );
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-NEW-PRE-CUSTODY-SUPERVISOR, BRANCH-ERROR-NEW-POST-CUSTODY-SUPERVISOR, BRANCH-ERROR-NEW-INNER-FILESYSTEM, BRANCH-ERROR-NEW-INNER-IDEMPOTENCY-STORE
/// Contract: WindowsServiceLifecycleError::new seals all four verified WindowsServiceLifecycleErrorSpec arms with derived dispositions and compile-time authorization invariants.
/// Arrange: PreCustodySupervisor, PostCustodySupervisor, InnerFilesystem, and InnerIdempotencyStore verified specifications.
/// Act: construct WindowsServiceLifecycleError::new for each specification.
/// Assert: each error exposes the expected disposition, operation, cause kind, inner error or supervisor metadata, and unconsumed_authorization presence.
#[test]
fn new_covers_all_four_verified_specs() {
    // Arrange
    let pre_params = WindowsServiceLifecycleErrorVerifiedParams {
        spec: WindowsServiceLifecycleErrorSpec::PreCustodySupervisor {
            operation: LifecycleOperationKind::InstallService,
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            failure_kind: WindowsServiceSupervisorFailureKind::BinaryPathPolicyViolation,
            win32_status_code: None,
            unconsumed_authorization: Some(build_auth_with_nonce(0x11)),
        },
    };
    let post_params = WindowsServiceLifecycleErrorVerifiedParams {
        spec: WindowsServiceLifecycleErrorSpec::PostCustodySupervisor {
            operation: LifecycleOperationKind::StopService,
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
            failure_kind: WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut,
            win32_status_code: Some(1053),
        },
    };
    let fs_inner = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let fs_params = WindowsServiceLifecycleErrorVerifiedParams {
        spec: WindowsServiceLifecycleErrorSpec::InnerFilesystem {
            operation: LifecycleOperationKind::AcquireLock,
            source: Box::new(fs_inner),
        },
    };
    let store_inner = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        ..Default::default()
    });
    let store_params = WindowsServiceLifecycleErrorVerifiedParams {
        spec: WindowsServiceLifecycleErrorSpec::InnerIdempotencyStore {
            operation: LifecycleOperationKind::EnableService,
            source: Box::new(store_inner),
        },
    };

    // Act
    let pre = WindowsServiceLifecycleError::new(pre_params);
    let post = WindowsServiceLifecycleError::new(post_params);
    let fs_err = WindowsServiceLifecycleError::new(fs_params);
    let store_err = WindowsServiceLifecycleError::new(store_params);

    // Assert
    assert_eq!(pre.disposition(), LifecycleDisposition::ValueRefusal);
    assert_eq!(pre.operation(), LifecycleOperationKind::InstallService);
    assert_eq!(
        pre.supervisor_failure_kind(),
        Some(WindowsServiceSupervisorFailureKind::BinaryPathPolicyViolation)
    );
    assert_eq!(pre.win32_status_code(), None);
    assert!(pre.has_unconsumed_authorization());

    assert_eq!(
        post.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!post.has_unconsumed_authorization());
    assert_eq!(post.win32_status_code(), Some(1053));

    assert_eq!(
        fs_err.disposition(),
        LifecycleDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        fs_err.cause_kind(),
        WindowsServiceErrorCauseKind::Filesystem
    );
    assert!(fs_err.filesystem_error().is_some());
    assert!(!fs_err.has_unconsumed_authorization());

    assert_eq!(
        store_err.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert_eq!(
        store_err.cause_kind(),
        WindowsServiceErrorCauseKind::IdempotencyStore
    );
    assert!(store_err.idempotency_store_error().is_some());
    assert!(!store_err.has_unconsumed_authorization());
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-TRY-NEW-INNER-FILESYSTEM-DISPOSITION-MISMATCH, BRANCH-ERROR-TRY-NEW-INNER-IDEMPOTENCY-DISPOSITION-MISMATCH, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS
/// Contract: WindowsServiceLifecycleError::try_new refuses inner filesystem/idempotency disposition mismatches and post-custody authorization attachment while preserving move-only inputs and secret-free diagnostics, and admits valid pre-custody assemblies.
/// Arrange: four WindowsServiceLifecycleErrorConstructorParams cases covering filesystem mismatch, idempotency mismatch, post-custody authorization refusal, and valid pre-custody filesystem error with authorization.
/// Act: invoke WindowsServiceLifecycleError::try_new on all four parameter sets and inspect refusal metadata, diagnostics, and move-only recovery.
/// Assert: invalid cases fail with exact WindowsServiceErrorConstructionReason, secret-free Debug/Display, None source, and intact recovered inputs; the valid case succeeds with intact inner error and authorization.
#[test]
fn try_new_validates_inner_dispositions_post_custody_auth_and_preserves_move_inputs() {
    // Arrange
    let fs_mismatch_params = WindowsServiceLifecycleErrorConstructorParams {
        operation: LifecycleOperationKind::AcquireLock,
        disposition: LifecycleDisposition::PreEffectFailure,
        cause: WindowsServiceErrorCause::Filesystem(Box::new(build_filesystem_error(
            FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::ValueRefusal),
                ..Default::default()
            },
        ))),
        unconsumed_authorization: Some(build_auth_with_nonce(0x21)),
    };
    let store_mismatch_params = WindowsServiceLifecycleErrorConstructorParams {
        operation: LifecycleOperationKind::InstallService,
        disposition: LifecycleDisposition::SettledPostEffectFailure,
        cause: WindowsServiceErrorCause::IdempotencyStore(Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                ..Default::default()
            },
        ))),
        unconsumed_authorization: Some(build_auth_with_nonce(0x22)),
    };
    let post_auth_params = WindowsServiceLifecycleErrorConstructorParams {
        operation: LifecycleOperationKind::StartService,
        disposition: LifecycleDisposition::SettledPostEffectFailure,
        cause: WindowsServiceErrorCause::Supervisor {
            failure_kind: WindowsServiceSupervisorFailureKind::ServiceTransitionFailed,
            win32_status_code: Some(1067),
        },
        unconsumed_authorization: Some(build_auth_with_nonce(0x23)),
    };
    let valid_inner_params = WindowsServiceLifecycleErrorConstructorParams {
        operation: LifecycleOperationKind::AcquireLock,
        disposition: LifecycleDisposition::PreEffectFailure,
        cause: WindowsServiceErrorCause::Filesystem(Box::new(build_filesystem_error(
            FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::PreEffectFailure),
                ..Default::default()
            },
        ))),
        unconsumed_authorization: Some(build_auth_with_nonce(0x24)),
    };

    // Act
    let fs_mismatch = WindowsServiceLifecycleError::try_new(fs_mismatch_params);
    let store_mismatch = WindowsServiceLifecycleError::try_new(store_mismatch_params);
    let post_auth = WindowsServiceLifecycleError::try_new(post_auth_params);
    let valid_inner_with_auth = WindowsServiceLifecycleError::try_new(valid_inner_params);

    // Assert
    match fs_mismatch {
        Err(refused) => {
            assert_eq!(
                refused.reason(),
                WindowsServiceErrorConstructionReason::InnerFilesystemDispositionMismatch {
                    expected: LifecycleDisposition::ValueRefusal,
                    actual: LifecycleDisposition::PreEffectFailure,
                }
            );
            assert_eq!(
                refused.cause_kind(),
                WindowsServiceErrorCauseKind::Filesystem
            );
            assert!(refused.unconsumed_authorization_form().is_some());
            assert!(refused.source().is_none());
            let debug_text = format!("{refused:?}");
            let display_text = refused.to_string();
            assert!(!debug_text.contains("33, 33, 33"));
            assert!(display_text.contains("value_refusal"));
            assert!(display_text.contains("pre_effect_failure"));
            let recovered = refused.into_parts();
            assert_eq!(
                recovered.cause.kind(),
                WindowsServiceErrorCauseKind::Filesystem
            );
            assert_eq!(
                recovered.unconsumed_authorization,
                Some(build_auth_with_nonce(0x21))
            );
        }
        Ok(_) => panic!("mismatched filesystem disposition must fail"),
    }

    match store_mismatch {
        Err(refused) => {
            assert_eq!(
                refused.reason(),
                WindowsServiceErrorConstructionReason::InnerIdempotencyDispositionMismatch {
                    expected: LifecycleDisposition::ValueRefusal,
                    actual: LifecycleDisposition::SettledPostEffectFailure,
                }
            );
            assert_eq!(
                refused.cause_kind(),
                WindowsServiceErrorCauseKind::IdempotencyStore
            );
            assert_eq!(
                refused.into_unconsumed_authorization(),
                Some(build_auth_with_nonce(0x22))
            );
        }
        Ok(_) => panic!("mismatched idempotency disposition must fail"),
    }

    match post_auth {
        Err(refused) => {
            assert_eq!(
                refused.reason(),
                WindowsServiceErrorConstructionReason::PostCustodyAuthorizationForbidden {
                    disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                }
            );
            assert_eq!(
                refused.cause_kind(),
                WindowsServiceErrorCauseKind::Supervisor
            );
            assert!(refused.to_string().contains("settled_post_effect_failure"));
            assert_eq!(
                refused.into_unconsumed_authorization(),
                Some(build_auth_with_nonce(0x23))
            );
        }
        Ok(_) => panic!("post-custody authorization attachment must fail"),
    }

    match valid_inner_with_auth {
        Ok(error) => {
            assert_eq!(error.disposition(), LifecycleDisposition::PreEffectFailure);
            assert_eq!(error.cause_kind(), WindowsServiceErrorCauseKind::Filesystem);
            assert_eq!(
                error.unconsumed_authorization(),
                Some(&build_auth_with_nonce(0x24))
            );
        }
        Err(err) => {
            panic!("matching pre-custody inner filesystem error with auth must succeed: {err}")
        }
    }
}
