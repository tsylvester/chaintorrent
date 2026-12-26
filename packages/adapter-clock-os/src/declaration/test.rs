//! Unit tests proving static constants, `declare_os_clock` branches, lattice-join minimum scope computation, and `OsClockDeclaration` read-only accessors for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockDeclarationOverrides, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, FreshnessWindowBoundsOverrides, MAX_DECLARED_CLOCK_FORMS,
    MAX_REPRESENTABLE_CLOCK_MILLIS, MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffBoundsOverrides,
    build_clock_declaration, build_freshness_window_bounds, build_retry_backoff_bounds,
};

use crate::settings::{OsClockSettingsOverrides, build_os_clock_settings};

use super::declare_os_clock;
use super::interface::{
    DeclareOsClockFn, OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE,
    OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS, OS_CLOCK_IDENTIFIER, OS_CLOCK_MAX_REPRESENTABLE_MILLIS,
    OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS, OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT,
    OsClockDeclarationError,
};
use super::mock::{
    DeclareOsClockDepsOverrides, DeclareOsClockParamsOverrides, DeclareOsClockPayloadOverrides,
    OsClockDeclarationOverrides, build_declare_os_clock_deps, build_declare_os_clock_params,
    build_declare_os_clock_payload, build_os_clock_declaration, mock_declare_os_clock,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE
/// Contract: named adapter identity, timestamp-bound, and static behavioral constants match their anchored boundary-wrappers and clock-port constants, and DeclareOsClockFn binds declare_os_clock and mock_declare_os_clock identically.
/// Arrange: the declared adapter constants, production declare_os_clock function pointer, and mock_declare_os_clock function pointer.
/// Act: inspect every constant and invoke both function pointers with built default arguments.
/// Assert: every constant equals its anchored value and both function pointers return identical default OsClockDeclaration instances.
#[test]
fn static_constants_and_four_slot_function_signature_match_declared_invariants() {
    // Arrange
    let prod_fn: DeclareOsClockFn = declare_os_clock;
    let mock_fn: DeclareOsClockFn = mock_declare_os_clock;
    let deps = build_declare_os_clock_deps(DeclareOsClockDepsOverrides::default());
    let params = build_declare_os_clock_params(DeclareOsClockParamsOverrides::default());
    let payload = build_declare_os_clock_payload(DeclareOsClockPayloadOverrides::default());

    // Act
    let prod_result = prod_fn(&deps, params, payload.clone());
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(OS_CLOCK_IDENTIFIER, ClockIdentifier::OsClock);
    assert_eq!(
        OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS,
        MIN_ISSUED_AT_UNIX_MILLIS
    );
    assert_eq!(
        OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS,
        MIN_WALL_CLOCK_UNIX_MILLIS
    );
    assert_eq!(OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS, 1_u64);
    assert_eq!(
        OS_CLOCK_MAX_REPRESENTABLE_MILLIS,
        MAX_REPRESENTABLE_CLOCK_MILLIS
    );
    assert_eq!(
        OS_CLOCK_MAX_REPRESENTABLE_MILLIS,
        9_223_372_036_854_775_807_u64
    );
    const {
        assert!(!OS_CLOCK_PERFORMS_IRREVERSIBLE_EFFECT);
        assert!(!OS_CLOCK_HAS_INNER_FAMILY_SELECTIONS);
        assert!(OS_CLOCK_CAN_RAISE_POST_ADMISSION_FAILURE);
    }
    assert_eq!(prod_result, mock_result);
} // static_constants_and_four_slot_function_signature_match_declared_invariants

/// Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED
/// Contract: declare_os_clock refuses any narrowed_authority_scope not permitted by params.settings.authority_scope() before constructing ClockDeclaration, including cross-domain jumps and empty-form payloads.
/// Arrange: table of (settings_scope, requested_scope, payload) pairs covering vertical widenings, incomparable cross-domain jumps, and an empty-form payload.
/// Act: invoke declare_os_clock on each row.
/// Assert: every row returns Err(OsClockDeclarationError::AuthorityScopeWideningRefused { current_scope: settings_scope, requested_scope }).
#[test]
fn declare_os_clock_refuses_authority_scope_widening_and_cross_domain_jumps() {
    // Arrange
    let deps = build_declare_os_clock_deps(DeclareOsClockDepsOverrides::default());
    let cases = [
        (
            "BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED:wall-to-monotonic-cross-domain",
            ClockAuthorityScope::WallClockReadOnly,
            ClockAuthorityScope::MonotonicReadOnly,
            build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
                accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::MonotonicSample])),
            }),
        ),
        (
            "BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED:wall-to-wall-and-monotonic",
            ClockAuthorityScope::WallClockReadOnly,
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            build_declare_os_clock_payload(DeclareOsClockPayloadOverrides::default()),
        ),
        (
            "BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED:monotonic-to-wait-widening",
            ClockAuthorityScope::MonotonicReadOnly,
            ClockAuthorityScope::MonotonicReadAndWait,
            build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
                accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::MonotonicSample])),
            }),
        ),
        (
            "BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED:read-only-to-monotonic-wait-cross-domain",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::MonotonicReadAndWait,
            build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
                accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::MonotonicSample])),
            }),
        ),
        (
            "BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED:monotonic-wait-to-wall-cross-domain",
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::WallClockReadOnly,
            build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
                accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
            }),
        ),
        (
            "BRANCH-DECLARE-AUTHORITY-WIDENING-REFUSED:widening-checked-ahead-of-empty-forms",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
                accepted_request_forms: Some(BTreeSet::new()),
            }),
        ),
    ];

    for (case_name, settings_scope, requested_scope, payload) in cases {
        let params = build_declare_os_clock_params(DeclareOsClockParamsOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(settings_scope),
                ..Default::default()
            })),
            narrowed_authority_scope: Some(Some(requested_scope)),
        });

        // Act
        let result = declare_os_clock(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(OsClockDeclarationError::AuthorityScopeWideningRefused {
                current_scope: settings_scope,
                requested_scope,
            }),
            "{case_name}"
        );
    }
} // declare_os_clock_refuses_authority_scope_widening_and_cross_domain_jumps

/// Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARE-CLOCK-DECLARATION-INVALID
/// Contract: declare_os_clock propagates ClockDeclaration::try_new refusals unchanged when accepted_request_forms is empty, exceeds MAX_DECLARED_CLOCK_FORMS, or contains an operation outside the effective authority scope.
/// Arrange: table of invalid accepted_request_forms payloads paired with permitted settings/narrowed scopes and expected ClockDeclarationError variants.
/// Act: invoke declare_os_clock on each row.
/// Assert: every row returns Err(OsClockDeclarationError::ClockDeclaration(expected_source)).
#[test]
fn declare_os_clock_propagates_clock_declaration_validation_refusals_unchanged() {
    // Arrange
    let deps = build_declare_os_clock_deps(DeclareOsClockDepsOverrides::default());
    let seventeen_forms: BTreeSet<ClockRequestForm> = (1_u64..=17_u64)
        .map(|window_millis| {
            ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides {
                    declared_window_millis: Some(window_millis),
                    stricter_local_cap_millis: Some(None),
                },
            ))
        })
        .collect();
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-DECLARE-CLOCK-DECLARATION-INVALID:empty-forms-with-settings-scope",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            None,
            BTreeSet::new(),
            ClockDeclarationError::EmptyAcceptedRequestForms,
        ),
        (
            "BRANCH-DECLARE-CLOCK-DECLARATION-INVALID:empty-forms-with-narrowed-scope",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            Some(ClockAuthorityScope::WallClockReadOnly),
            BTreeSet::new(),
            ClockDeclarationError::EmptyAcceptedRequestForms,
        ),
        (
            "BRANCH-DECLARE-CLOCK-DECLARATION-INVALID:exceeds-max-declared-forms",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            None,
            seventeen_forms,
            ClockDeclarationError::AcceptedRequestFormsExceedMaximum {
                actual_count: 17_usize,
                max_count: MAX_DECLARED_CLOCK_FORMS,
            },
        ),
        (
            "BRANCH-DECLARE-CLOCK-DECLARATION-INVALID:retry-exceeds-settings-read-only-scope",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            None,
            BTreeSet::from([ClockRequestForm::WallClockSample, retry_form]),
            ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
                granted_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                offending_operation: ClockOperationKind::RetryBackoffWait,
            },
        ),
        (
            "BRANCH-DECLARE-CLOCK-DECLARATION-INVALID:monotonic-exceeds-narrowed-wall-scope",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            Some(ClockAuthorityScope::WallClockReadOnly),
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
            ]),
            ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                offending_operation: ClockOperationKind::MonotonicSample,
            },
        ),
    ];

    for (case_name, settings_scope, narrowed_scope, forms, expected_source) in cases {
        let params = build_declare_os_clock_params(DeclareOsClockParamsOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(settings_scope),
                ..Default::default()
            })),
            narrowed_authority_scope: Some(narrowed_scope),
        });
        let payload = build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
            accepted_request_forms: Some(forms),
        });

        // Act
        let result = declare_os_clock(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(OsClockDeclarationError::ClockDeclaration(expected_source)),
            "{case_name}"
        );
    }
} // declare_os_clock_propagates_clock_declaration_validation_refusals_unchanged

/// Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE
/// Contract: declare_os_clock with narrowed_authority_scope = None admits ClockIdentifier::OsClock at params.settings.authority_scope() and computes the exact join-semilattice minimum_required_authority_scope over every combination of accepted request forms.
/// Arrange: table covering all distinct join-semilattice operation combinations under WallAndMonotonicReadAndWait and narrower settings scopes with narrowed_authority_scope = None.
/// Act: invoke declare_os_clock on each row.
/// Assert: each row returns Ok(OsClockDeclaration) with identifier OsClock, granted_authority_scope equal to settings_scope, exact minimum_required_authority_scope, granted_authority_scope.permits_scope(minimum), and exact accepted_request_forms.
#[test]
fn declare_os_clock_admits_settings_scope_and_computes_exact_lattice_minimum_scope() {
    // Arrange
    let deps = build_declare_os_clock_deps(DeclareOsClockDepsOverrides::default());
    let freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:wall-only",
            ClockAuthorityScope::WallClockReadOnly,
            BTreeSet::from([ClockRequestForm::WallClockSample]),
            ClockAuthorityScope::WallClockReadOnly,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:monotonic-only",
            ClockAuthorityScope::MonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
            ClockAuthorityScope::MonotonicReadOnly,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:wall-plus-monotonic-joins-to-wall-and-monotonic-read-only",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
            ]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:freshness-only-joins-to-wall-and-monotonic-read-only",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([freshness]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:retry-only-joins-to-monotonic-read-and-wait",
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([retry]),
            ClockAuthorityScope::MonotonicReadAndWait,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:monotonic-plus-retry-joins-to-monotonic-read-and-wait",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([ClockRequestForm::MonotonicSample, retry]),
            ClockAuthorityScope::MonotonicReadAndWait,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:wall-plus-retry-joins-to-full-scope",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([ClockRequestForm::WallClockSample, retry]),
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:freshness-plus-retry-joins-to-full-scope",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([freshness, retry]),
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
        ),
        (
            "BRANCH-DECLARE-ADMITTED-SETTINGS-SCOPE:all-four-forms-join-to-full-scope",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
                freshness,
                retry,
            ]),
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
        ),
    ];

    for (case_name, settings_scope, forms, expected_min_scope) in cases {
        let params = build_declare_os_clock_params(DeclareOsClockParamsOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(settings_scope),
                ..Default::default()
            })),
            narrowed_authority_scope: Some(None),
        });
        let payload = build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
            accepted_request_forms: Some(forms.clone()),
        });

        // Act
        let declaration =
            declare_os_clock(&deps, params, payload).expect("admitted settings scope succeeds");

        // Assert
        assert_eq!(
            declaration.identifier(),
            ClockIdentifier::OsClock,
            "{case_name}"
        );
        assert_eq!(
            declaration.granted_authority_scope(),
            settings_scope,
            "{case_name}"
        );
        assert_eq!(
            declaration.minimum_required_authority_scope(),
            expected_min_scope,
            "{case_name}"
        );
        assert!(
            declaration
                .granted_authority_scope()
                .permits_scope(declaration.minimum_required_authority_scope()),
            "{case_name}"
        );
        assert_eq!(declaration.accepted_request_forms(), &forms, "{case_name}");
    }
} // declare_os_clock_admits_settings_scope_and_computes_exact_lattice_minimum_scope

/// Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARE-NARROWED-SCOPE
/// Contract: declare_os_clock with Some(requested_scope) permitted by params.settings.authority_scope() seals ClockDeclaration at requested_scope and computes the join-semilattice minimum_required_authority_scope.
/// Arrange: table of permitted (settings_scope, requested_scope, forms, expected_min_scope) narrowings including strict narrowings and equal-scope narrowing.
/// Act: invoke declare_os_clock on each row.
/// Assert: each row returns Ok(OsClockDeclaration) with identifier OsClock, granted_authority_scope == requested_scope, expected minimum_required_authority_scope, and permits_scope invariant.
#[test]
fn declare_os_clock_admits_permitted_narrowed_scope() {
    // Arrange
    let deps = build_declare_os_clock_deps(DeclareOsClockDepsOverrides::default());
    let freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-DECLARE-NARROWED-SCOPE:full-to-wall-and-monotonic-read-only",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::WallClockSample, freshness]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
        ),
        (
            "BRANCH-DECLARE-NARROWED-SCOPE:full-to-monotonic-read-and-wait",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([retry]),
            ClockAuthorityScope::MonotonicReadAndWait,
        ),
        (
            "BRANCH-DECLARE-NARROWED-SCOPE:read-only-to-wall-only",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::WallClockReadOnly,
            BTreeSet::from([ClockRequestForm::WallClockSample]),
            ClockAuthorityScope::WallClockReadOnly,
        ),
        (
            "BRANCH-DECLARE-NARROWED-SCOPE:monotonic-wait-to-monotonic-only",
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
            ClockAuthorityScope::MonotonicReadOnly,
        ),
        (
            "BRANCH-DECLARE-NARROWED-SCOPE:equal-scope-with-strictly-smaller-minimum",
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
            ClockAuthorityScope::MonotonicReadOnly,
        ),
    ];

    for (case_name, settings_scope, requested_scope, forms, expected_min_scope) in cases {
        let params = build_declare_os_clock_params(DeclareOsClockParamsOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(settings_scope),
                ..Default::default()
            })),
            narrowed_authority_scope: Some(Some(requested_scope)),
        });
        let payload = build_declare_os_clock_payload(DeclareOsClockPayloadOverrides {
            accepted_request_forms: Some(forms.clone()),
        });

        // Act
        let declaration =
            declare_os_clock(&deps, params, payload).expect("permitted narrowed scope succeeds");

        // Assert
        assert_eq!(
            declaration.identifier(),
            ClockIdentifier::OsClock,
            "{case_name}"
        );
        assert_eq!(
            declaration.granted_authority_scope(),
            requested_scope,
            "{case_name}"
        );
        assert_eq!(
            declaration.minimum_required_authority_scope(),
            expected_min_scope,
            "{case_name}"
        );
        assert!(
            declaration
                .granted_authority_scope()
                .permits_scope(declaration.minimum_required_authority_scope()),
            "{case_name}"
        );
        assert_eq!(declaration.accepted_request_forms(), &forms, "{case_name}");
    }
} // declare_os_clock_admits_permitted_narrowed_scope

/// Covers: XA-06@v3, XA-10@v3, BRANCH-OS-DECL-INSPECT-CLOCK-DECLARATION, BRANCH-OS-DECL-INTO-CLOCK-DECLARATION, BRANCH-OS-DECL-INSPECT-IDENTIFIER, BRANCH-OS-DECL-INSPECT-AUTHORITY-SCOPE, BRANCH-OS-DECL-INSPECT-ACCEPTED-FORMS, BRANCH-OS-DECL-ACCEPTS-FORM-TRUE, BRANCH-OS-DECL-ACCEPTS-FORM-FALSE, BRANCH-OS-DECL-INSPECT-MINIMUM-SCOPE, BRANCH-OS-DECL-NO-IRREVERSIBLE-EFFECT, BRANCH-OS-DECL-NO-INNER-SELECTIONS, BRANCH-OS-DECL-POST-ADMISSION-FAILURE
/// Contract: OsClockDeclaration exposes borrowed and owned ClockDeclaration extraction, identifier, granted and minimum scopes, accepted forms, form membership true/false, and static non-irreversible leaf post-admission-failure invariants.
/// Arrange: built OsClockDeclaration under WallAndMonotonicReadOnly accepting WallClockSample and FreshnessWindowCheck, plus an unaccepted RetryBackoffWait form and the expected ClockDeclaration.
/// Act: invoke every read-only accessor on OsClockDeclaration and move out the inner ClockDeclaration via into_clock_declaration().
/// Assert: every accessor matches the sealed ClockDeclaration and expected flags, accepts_request_form returns true for accepted forms and false for unaccepted forms, and clock_declaration() equals into_clock_declaration().
#[test]
fn os_clock_declaration_accessors_expose_exact_sealed_clock_declaration_and_flags() {
    // Arrange
    let freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let unaccepted_retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let accepted_forms = BTreeSet::from([ClockRequestForm::WallClockSample, freshness]);
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
            authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
            ..Default::default()
        })),
        accepted_request_forms: Some(accepted_forms.clone()),
        ..Default::default()
    });
    let expected_inner = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(accepted_forms.clone()),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });

    // Act
    let borrowed = declaration.clock_declaration().clone();
    let identifier = declaration.identifier();
    let granted = declaration.granted_authority_scope();
    let forms = declaration.accepted_request_forms().clone();
    let accepts_wall = declaration.accepts_request_form(ClockRequestForm::WallClockSample);
    let accepts_freshness = declaration.accepts_request_form(freshness);
    let accepts_monotonic = declaration.accepts_request_form(ClockRequestForm::MonotonicSample);
    let accepts_retry = declaration.accepts_request_form(unaccepted_retry);
    let minimum = declaration.minimum_required_authority_scope();
    let irreversible = declaration.performs_irreversible_effect();
    let inner_selections = declaration.has_inner_family_selections();
    let post_admission = declaration.can_raise_post_admission_refusal_or_failure();
    let moved = declaration.into_clock_declaration();

    // Assert
    assert_eq!(borrowed, expected_inner);
    assert_eq!(moved, expected_inner);
    assert_eq!(identifier, ClockIdentifier::OsClock);
    assert_eq!(granted, ClockAuthorityScope::WallAndMonotonicReadOnly);
    assert_eq!(forms, accepted_forms);
    assert!(accepts_wall);
    assert!(accepts_freshness);
    assert!(!accepts_monotonic);
    assert!(!accepts_retry);
    assert_eq!(minimum, ClockAuthorityScope::WallAndMonotonicReadOnly);
    assert!(!irreversible);
    assert!(!inner_selections);
    assert!(post_admission);
} // os_clock_declaration_accessors_expose_exact_sealed_clock_declaration_and_flags
