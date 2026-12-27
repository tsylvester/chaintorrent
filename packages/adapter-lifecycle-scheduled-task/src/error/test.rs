//! Unit tests for closed-set error identifiers, [`ScheduledTaskErrorCause`], `Send + Sync + 'static` bounds, and `test-support` builders in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use filesystem_port::error::{FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationViewOverrides,
    LifecycleOperationKind, SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    build_lifecycle_authorization_view, build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{LifecycleDisposition, LifecyclePostCustodyDisposition};

use super::{
    ScheduledTaskErrorCause, ScheduledTaskErrorConstructionError,
    ScheduledTaskErrorConstructionErrorParts, ScheduledTaskErrorConstructionErrorPartsOverrides,
    ScheduledTaskErrorConstructorParams, ScheduledTaskErrorConstructorParamsOverrides,
    ScheduledTaskErrorDomain, ScheduledTaskErrorIdentifierError, ScheduledTaskErrorSpec,
    ScheduledTaskErrorVerifiedParams, ScheduledTaskErrorVerifiedParamsOverrides,
    ScheduledTaskFailureSourceKind, ScheduledTaskInnerPortKind, ScheduledTaskLifecycleError,
    ScheduledTaskLifecycleErrorParts, ScheduledTaskLifecycleErrorPartsOverrides,
    ScheduledTaskLifecycleErrorSplit, ScheduledTaskLifecycleErrorSplitOverrides,
    ScheduledTaskSupervisorFailureKind, build_scheduled_task_error_construction_error,
    build_scheduled_task_error_construction_error_parts,
    build_scheduled_task_error_constructor_params, build_scheduled_task_error_verified_params,
    build_scheduled_task_lifecycle_error, build_scheduled_task_lifecycle_error_parts,
    build_scheduled_task_lifecycle_error_split,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-06@v2, IC-03@v2, XA-04
/// Contract: every public error, identifier, specification, parameter, decomposition, and refusal type in this module implements `Send + Sync + 'static`.
/// Arrange: the 14 public error-module types checked against a `Send + Sync + 'static` generic bound.
/// Act: instantiate `assert_send_sync_static` for each public type.
/// Assert: all 14 types satisfy `Send + Sync + 'static` at compile time.
#[test]
fn all_public_error_types_are_send_sync_static() {
    // Arrange
    // Act
    assert_send_sync_static::<ScheduledTaskErrorDomain>();
    assert_send_sync_static::<ScheduledTaskSupervisorFailureKind>();
    assert_send_sync_static::<ScheduledTaskFailureSourceKind>();
    assert_send_sync_static::<ScheduledTaskInnerPortKind>();
    assert_send_sync_static::<ScheduledTaskErrorIdentifierError>();
    assert_send_sync_static::<ScheduledTaskErrorCause>();
    assert_send_sync_static::<ScheduledTaskErrorSpec>();
    assert_send_sync_static::<ScheduledTaskErrorVerifiedParams>();
    assert_send_sync_static::<ScheduledTaskErrorConstructorParams>();
    assert_send_sync_static::<ScheduledTaskLifecycleErrorParts>();
    assert_send_sync_static::<ScheduledTaskLifecycleErrorSplit>();
    assert_send_sync_static::<ScheduledTaskErrorConstructionErrorParts>();
    assert_send_sync_static::<ScheduledTaskErrorConstructionError>();
    assert_send_sync_static::<ScheduledTaskLifecycleError>();
    // Assert
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set identifier's `ALL` slice is strictly ascending under derived `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
/// Arrange: `ALL` slices for `ScheduledTaskErrorDomain`, `ScheduledTaskSupervisorFailureKind`, `ScheduledTaskFailureSourceKind`, and `ScheduledTaskInnerPortKind`.
/// Act: compare adjacent pairs under `<` and collect each reversed `ALL` slice into `BTreeSet`.
/// Assert: every adjacent pair satisfies `pair[0] < pair[1]` and the `BTreeSet` iteration order matches `ALL`.
#[test]
fn closed_set_identifiers_order_strictly_ascending_matching_all() {
    // Arrange
    fn verify_order<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        for pair in all.windows(2) {
            assert!(
                pair[0] < pair[1],
                "{:?} must precede {:?}",
                pair[0],
                pair[1]
            );
        }
        let reversed: Vec<T> = all.iter().copied().rev().collect();
        let ordered: Vec<T> = reversed
            .into_iter()
            .collect::<BTreeSet<T>>()
            .into_iter()
            .collect();
        assert_eq!(ordered.as_slice(), all);
    }

    // Act & Assert
    verify_order(&ScheduledTaskErrorDomain::ALL);
    verify_order(&ScheduledTaskSupervisorFailureKind::ALL);
    verify_order(&ScheduledTaskFailureSourceKind::ALL);
    verify_order(&ScheduledTaskInnerPortKind::ALL);
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed-set identifier emits its distinct canonical lowercase snake-case `name()`, formats identically in `Display`, and round-trips via `try_from_name` and `TryFrom<&str>`.
/// Arrange: `ALL` slices for all four closed-set error identifiers.
/// Act: map `name()`, format `to_string()`, and parse each spelling via `try_from_name` and `TryFrom<&str>`.
/// Assert: exact canonical spelling lists match, `Display` equals `name()`, and both parsers return `Ok(variant)`.
#[test]
fn identifiers_emit_distinct_snake_case_spellings_and_round_trip() {
    // Arrange & Act
    let domain_names: Vec<&'static str> = ScheduledTaskErrorDomain::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    // Assert
    assert_eq!(
        domain_names,
        vec![
            "domain",
            "supervisor_failure_kind",
            "failure_source_kind",
            "inner_port_kind",
        ]
    );
    for variant in ScheduledTaskErrorDomain::ALL {
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            ScheduledTaskErrorDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            ScheduledTaskErrorDomain::try_from(variant.name()),
            Ok(variant)
        );
    }

    let supervisor_names: Vec<&'static str> = ScheduledTaskSupervisorFailureKind::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    assert_eq!(
        supervisor_names,
        vec![
            "task_definition_rejected",
            "privilege_scope_denied",
            "lock_contention",
            "task_not_registered",
            "supervisor_unavailable",
            "supervisor_deadline_elapsed",
            "supervisor_protocol_fault",
            "post_effect_state_divergence",
        ]
    );
    for variant in ScheduledTaskSupervisorFailureKind::ALL {
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            ScheduledTaskSupervisorFailureKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            ScheduledTaskSupervisorFailureKind::try_from(variant.name()),
            Ok(variant)
        );
    }

    let source_names: Vec<&'static str> = ScheduledTaskFailureSourceKind::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    assert_eq!(
        source_names,
        vec!["supervisor", "filesystem", "idempotency_store"]
    );
    for variant in ScheduledTaskFailureSourceKind::ALL {
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            ScheduledTaskFailureSourceKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            ScheduledTaskFailureSourceKind::try_from(variant.name()),
            Ok(variant)
        );
    }

    let inner_names: Vec<&'static str> = ScheduledTaskInnerPortKind::ALL
        .iter()
        .map(|v| v.name())
        .collect();
    assert_eq!(inner_names, vec!["filesystem", "idempotency_store"]);
    for variant in ScheduledTaskInnerPortKind::ALL {
        assert_eq!(variant.to_string(), variant.name());
        assert_eq!(
            ScheduledTaskInnerPortKind::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            ScheduledTaskInnerPortKind::try_from(variant.name()),
            Ok(variant)
        );
    }
}

/// Covers: SI-06@v2, XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: unrecognized spellings fail closed with `ScheduledTaskErrorIdentifierError::UnknownIdentifierName` carrying the owning domain, secret-free `Display`, and `Error::source() == None`.
/// Arrange: one unrecognized spelling per identifier domain (`"nope"`, `"bad_sup"`, `"bad_src"`, `"bad_port"`).
/// Act: invoke `try_from_name` on all four identifier types and inspect `source()` and `to_string()`.
/// Assert: each returns `UnknownIdentifierName` with its owning `ScheduledTaskErrorDomain` and unrecognized spelling, `source()` is `None`, and `Display` includes both domain name and unrecognized name.
#[test]
fn identifiers_refuse_unknown_names_with_secret_free_error_and_none_source() {
    // Arrange & Act
    let results = [
        (
            ScheduledTaskErrorDomain::try_from_name("nope").err(),
            ScheduledTaskErrorDomain::Domain,
            "nope",
        ),
        (
            ScheduledTaskSupervisorFailureKind::try_from_name("bad_sup").err(),
            ScheduledTaskErrorDomain::SupervisorFailureKind,
            "bad_sup",
        ),
        (
            ScheduledTaskFailureSourceKind::try_from_name("bad_src").err(),
            ScheduledTaskErrorDomain::FailureSourceKind,
            "bad_src",
        ),
        (
            ScheduledTaskInnerPortKind::try_from_name("bad_port").err(),
            ScheduledTaskErrorDomain::InnerPortKind,
            "bad_port",
        ),
    ];

    // Assert
    for (maybe_err, expected_domain, expected_name) in results {
        assert_eq!(
            maybe_err,
            Some(ScheduledTaskErrorIdentifierError::UnknownIdentifierName {
                domain: expected_domain,
                unrecognized_name: expected_name.to_owned(),
            })
        );
        if let Some(err) = maybe_err {
            assert!(err.source().is_none());
            let rendered = err.to_string();
            assert!(rendered.contains(expected_domain.name()));
            assert!(rendered.contains(expected_name));
        }
    }
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CAUSE-PROJECTIONS-AND-DIAGNOSTICS
/// Contract: `ScheduledTaskErrorCause` projects exact closed `source_kind` and typed references for `Supervisor`, `Filesystem`, and `IdempotencyStore`, compares structurally, and formats secret-free `Debug` and `Display`.
/// Arrange: `Supervisor`, `Filesystem`, and `IdempotencyStore` causes built from closed variants and inner-port error builders.
/// Act: project accessors, compare same-arm and cross-arm pairs via `==`/`!=`, and format `Display` and `Debug`.
/// Assert: every projection matches its arm, structural equality distinguishes differing variants and payloads, and `Display`/`Debug` render canonical secret-free text.
#[test]
fn cause_projects_all_variants_compares_structurally_and_formats_secret_free() {
    // Arrange
    let sup_a = ScheduledTaskErrorCause::Supervisor {
        failure_kind: ScheduledTaskSupervisorFailureKind::PrivilegeScopeDenied,
    };
    let sup_b = ScheduledTaskErrorCause::Supervisor {
        failure_kind: ScheduledTaskSupervisorFailureKind::PrivilegeScopeDenied,
    };
    let sup_c = ScheduledTaskErrorCause::Supervisor {
        failure_kind: ScheduledTaskSupervisorFailureKind::TaskNotRegistered,
    };

    // Act & Assert
    assert_eq!(
        sup_a.source_kind(),
        ScheduledTaskFailureSourceKind::Supervisor
    );
    assert_eq!(
        sup_a.supervisor_failure_kind(),
        Some(ScheduledTaskSupervisorFailureKind::PrivilegeScopeDenied)
    );
    assert!(sup_a.filesystem_error().is_none());
    assert!(sup_a.idempotency_store_error().is_none());
    assert_eq!(sup_a, sup_b);
    assert_ne!(sup_a, sup_c);
    assert_eq!(sup_a.to_string(), "privilege_scope_denied");
    assert!(format!("{sup_a:?}").contains("PrivilegeScopeDenied"));

    let fs_err = build_filesystem_error(FilesystemErrorOverrides::default());
    let fs_display = fs_err.to_string();
    let fs_cause = ScheduledTaskErrorCause::Filesystem(Box::new(fs_err));
    let fs_cause_same = ScheduledTaskErrorCause::Filesystem(Box::new(build_filesystem_error(
        FilesystemErrorOverrides::default(),
    )));
    assert_eq!(
        fs_cause.source_kind(),
        ScheduledTaskFailureSourceKind::Filesystem
    );
    assert!(fs_cause.supervisor_failure_kind().is_none());
    assert!(fs_cause.filesystem_error().is_some());
    assert!(fs_cause.idempotency_store_error().is_none());
    assert_eq!(fs_cause, fs_cause_same);
    assert_ne!(fs_cause, sup_a);
    assert_eq!(fs_cause.to_string(), fs_display);

    let idem_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());
    let idem_display = idem_err.to_string();
    let idem_cause = ScheduledTaskErrorCause::IdempotencyStore(Box::new(idem_err));
    let idem_cause_same = ScheduledTaskErrorCause::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    ));
    assert_eq!(
        idem_cause.source_kind(),
        ScheduledTaskFailureSourceKind::IdempotencyStore
    );
    assert!(idem_cause.supervisor_failure_kind().is_none());
    assert!(idem_cause.filesystem_error().is_none());
    assert!(idem_cause.idempotency_store_error().is_some());
    assert_eq!(idem_cause, idem_cause_same);
    assert_ne!(idem_cause, fs_cause);
    assert_eq!(idem_cause.to_string(), idem_display);
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-TEST-SUPPORT-BUILDERS
/// Contract: all seven `test-support` builders supply valid defaults aligned with pre-custody vs post-custody authorization admission and honor explicit field overrides.
/// Arrange: default and overridden `*Overrides` structs for all seven builders plus a custom single-use authorization fixture.
/// Act: invoke each `build_*` builder and construct a `ScheduledTaskLifecycleError` from the verified params fixture.
/// Assert: each built fixture and validated error carries the expected disposition, operation, cause source kind, and authorization presence.
#[test]
fn test_support_builders_align_authorization_defaults_and_support_overrides() {
    // Arrange & Act
    let verified = build_scheduled_task_error_verified_params(
        ScheduledTaskErrorVerifiedParamsOverrides::default(),
    );
    let from_verified = ScheduledTaskLifecycleError::new(verified);
    // Assert
    assert_eq!(
        from_verified.source_kind(),
        ScheduledTaskFailureSourceKind::Filesystem
    );
    assert!(from_verified.has_unconsumed_authorization());

    let pre_params = build_scheduled_task_error_constructor_params(
        ScheduledTaskErrorConstructorParamsOverrides::default(),
    );
    assert_eq!(
        pre_params.disposition,
        LifecycleDisposition::PreEffectFailure
    );
    assert!(pre_params.unconsumed_authorization.is_some());

    let post_params = build_scheduled_task_error_constructor_params(
        ScheduledTaskErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::SettledPostEffectFailure),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        },
    );
    assert_eq!(
        post_params.disposition,
        LifecycleDisposition::SettledPostEffectFailure
    );
    assert!(post_params.unconsumed_authorization.is_none());

    let built_err =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            operation: Some(LifecycleOperationKind::RestartService),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        });
    assert_eq!(
        built_err.operation(),
        LifecycleOperationKind::RestartService
    );
    assert!(built_err.has_unconsumed_authorization());

    let built_parts =
        build_scheduled_task_lifecycle_error_parts(ScheduledTaskLifecycleErrorPartsOverrides {
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            ..ScheduledTaskLifecycleErrorPartsOverrides::default()
        });
    assert_eq!(
        built_parts.disposition,
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(built_parts.unconsumed_authorization.is_none());

    let built_split = build_scheduled_task_lifecycle_error_split(
        ScheduledTaskLifecycleErrorSplitOverrides::default(),
    );
    assert!(
        !built_split
            .error_without_authorization
            .has_unconsumed_authorization()
    );
    assert!(built_split.unconsumed_authorization.is_some());

    let built_construction_parts = build_scheduled_task_error_construction_error_parts(
        ScheduledTaskErrorConstructionErrorPartsOverrides::default(),
    );
    assert_eq!(
        built_construction_parts.post_custody_disposition,
        LifecyclePostCustodyDisposition::AmbiguousInFlight
    );
    assert_eq!(
        built_construction_parts.cause.source_kind(),
        ScheduledTaskFailureSourceKind::IdempotencyStore
    );

    let custom_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    confirmation_nonce: Some([0x5A_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                    ..LifecycleAuthorizationViewOverrides::default()
                },
            )),
            ..SingleUseLifecycleAuthorizationConstructorParamsOverrides::default()
        },
    );
    let built_construction_err = build_scheduled_task_error_construction_error(
        ScheduledTaskErrorConstructionErrorPartsOverrides {
            post_custody_disposition: Some(LifecyclePostCustodyDisposition::SettledPostEffect),
            unconsumed_authorization: Some(custom_auth),
            ..ScheduledTaskErrorConstructionErrorPartsOverrides::default()
        },
    );
    assert_eq!(
        built_construction_err.post_custody_disposition(),
        LifecyclePostCustodyDisposition::SettledPostEffect
    );
    assert_eq!(
        built_construction_err.cause().source_kind(),
        ScheduledTaskFailureSourceKind::IdempotencyStore
    );
}
