//! Unit tests proving `OsClockDeclaration::narrow_authority_scope` branches and `OsClockDeclarationError` `Display`, `Error::source`, and thread-safety invariants for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};

use crate::settings::{OsClockSettingsOverrides, build_os_clock_settings};

use super::interface::OsClockDeclarationError;
use super::mock::{
    NarrowOsClockAuthorityScopeParamsOverrides, OsClockDeclarationOverrides,
    build_narrow_os_clock_authority_scope_params, build_os_clock_declaration,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED
/// Contract: OsClockDeclaration::narrow_authority_scope refuses scope widening or incomparable cross-domain scope changes fail-closed before inspecting accepted_request_forms.
/// Arrange: table of parent declarations and widening/cross-domain narrowing targets paired with None, Some(empty), and Some(unaccepted) request-form overrides.
/// Act: invoke narrow_authority_scope on each row.
/// Assert: every row returns Err(OsClockDeclarationError::AuthorityScopeWideningRefused { current_scope, requested_scope }).
#[test]
fn narrow_authority_scope_refuses_widening_and_cross_domain_jumps_before_form_inspection() {
    // Arrange
    let cases = [
        (
            "BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED:wall-to-monotonic-retaining-forms",
            ClockAuthorityScope::WallClockReadOnly,
            ClockAuthorityScope::MonotonicReadOnly,
            None,
        ),
        (
            "BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED:wall-to-read-only-widening-with-empty-forms",
            ClockAuthorityScope::WallClockReadOnly,
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            Some(BTreeSet::new()),
        ),
        (
            "BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED:read-only-to-monotonic-wait-cross-domain",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::MonotonicReadAndWait,
            Some(BTreeSet::from([ClockRequestForm::MonotonicSample])),
        ),
        (
            "BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED:monotonic-wait-to-wall-with-unaccepted-form",
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::WallClockReadOnly,
            Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
        ),
        (
            "BRANCH-NARROW-AUTHORITY-WIDENING-REFUSED:monotonic-only-to-full-scope",
            ClockAuthorityScope::MonotonicReadOnly,
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            None,
        ),
    ];

    for (case_name, parent_scope, target_scope, forms_override) in cases {
        let parent = build_os_clock_declaration(OsClockDeclarationOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(parent_scope),
                ..Default::default()
            })),
            ..Default::default()
        });
        let params = build_narrow_os_clock_authority_scope_params(
            NarrowOsClockAuthorityScopeParamsOverrides {
                target_authority_scope: Some(target_scope),
                accepted_request_forms: Some(forms_override),
            },
        );

        // Act
        let result = parent.narrow_authority_scope(params);

        // Assert
        assert_eq!(
            result,
            Err(OsClockDeclarationError::AuthorityScopeWideningRefused {
                current_scope: parent_scope,
                requested_scope: target_scope,
            }),
            "{case_name}"
        );
    }
} // narrow_authority_scope_refuses_widening_and_cross_domain_jumps_before_form_inspection

/// Covers: XA-06@v3, XA-10@v3, BRANCH-NARROW-FORM-NOT-IN-PARENT
/// Contract: OsClockDeclaration::narrow_authority_scope scans requested_forms in ascending canonical BTreeSet order and rejects the least offending_form absent from the parent declaration.
/// Arrange: table covering single absent form, multiple absent forms verifying canonical least selection, and distinct parameterized FreshnessWindowBounds absent from parent.
/// Act: invoke narrow_authority_scope on each row.
/// Assert: every row returns Err(OsClockDeclarationError::NarrowedFormNotAcceptedByParent { offending_form }) matching the least absent form in canonical Ord order.
#[test]
fn narrow_authority_scope_refuses_least_canonical_form_absent_from_parent() {
    // Arrange
    let parent_freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides {
            declared_window_millis: Some(60_000),
            stricter_local_cap_millis: Some(None),
        },
    ));
    let other_freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides {
            declared_window_millis: Some(15_000),
            stricter_local_cap_millis: Some(None),
        },
    ));
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-NARROW-FORM-NOT-IN-PARENT:single-unaccepted-form",
            BTreeSet::from([ClockRequestForm::WallClockSample]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
            ]),
            ClockRequestForm::MonotonicSample,
        ),
        (
            "BRANCH-NARROW-FORM-NOT-IN-PARENT:multiple-absent-forms-returns-least-in-canonical-order",
            BTreeSet::from([ClockRequestForm::WallClockSample]),
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                retry_form,
                parent_freshness,
                ClockRequestForm::MonotonicSample,
            ]),
            ClockRequestForm::MonotonicSample,
        ),
        (
            "BRANCH-NARROW-FORM-NOT-IN-PARENT:different-freshness-bounds-rejected",
            BTreeSet::from([parent_freshness]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([parent_freshness, other_freshness]),
            other_freshness,
        ),
    ];

    for (case_name, parent_forms, target_scope, requested_forms, expected_offending_form) in cases {
        let parent = build_os_clock_declaration(OsClockDeclarationOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
                ..Default::default()
            })),
            accepted_request_forms: Some(parent_forms),
            ..Default::default()
        });
        let params = build_narrow_os_clock_authority_scope_params(
            NarrowOsClockAuthorityScopeParamsOverrides {
                target_authority_scope: Some(target_scope),
                accepted_request_forms: Some(Some(requested_forms)),
            },
        );

        // Act
        let result = parent.narrow_authority_scope(params);

        // Assert
        assert_eq!(
            result,
            Err(OsClockDeclarationError::NarrowedFormNotAcceptedByParent {
                offending_form: expected_offending_form,
            }),
            "{case_name}"
        );
    }
} // narrow_authority_scope_refuses_least_canonical_form_absent_from_parent

/// Covers: XA-06@v3, XA-10@v3, BRANCH-NARROW-CLOCK-DECLARATION-INVALID
/// Contract: OsClockDeclaration::narrow_authority_scope fails closed without dropping unpermitted forms, propagating ClockDeclaration::try_new's ClockDeclarationError unchanged on empty requested forms or forms exceeding target_authority_scope.
/// Arrange: table covering Some(empty), retained parent forms exceeding target_authority_scope (None), and explicit parent-accepted subset exceeding target_authority_scope.
/// Act: invoke narrow_authority_scope on each row.
/// Assert: every row returns Err(OsClockDeclarationError::ClockDeclaration(expected_source)).
#[test]
fn narrow_authority_scope_propagates_clock_declaration_invalid_refusals_fail_closed() {
    // Arrange
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-NARROW-CLOCK-DECLARATION-INVALID:empty-subset-rejected",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::WallClockSample]),
            ClockAuthorityScope::WallClockReadOnly,
            Some(BTreeSet::new()),
            ClockDeclarationError::EmptyAcceptedRequestForms,
        ),
        (
            "BRANCH-NARROW-CLOCK-DECLARATION-INVALID:retained-monotonic-exceeds-wall-target",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
            ]),
            ClockAuthorityScope::WallClockReadOnly,
            None,
            ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                offending_operation: ClockOperationKind::MonotonicSample,
            },
        ),
        (
            "BRANCH-NARROW-CLOCK-DECLARATION-INVALID:explicit-subset-wall-exceeds-monotonic-wait-target",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
                retry_form,
            ]),
            ClockAuthorityScope::MonotonicReadAndWait,
            Some(BTreeSet::from([
                ClockRequestForm::WallClockSample,
                retry_form,
            ])),
            ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
                granted_scope: ClockAuthorityScope::MonotonicReadAndWait,
                offending_operation: ClockOperationKind::WallClockSample,
            },
        ),
    ];

    for (case_name, parent_scope, parent_forms, target_scope, requested_forms, expected_source) in
        cases
    {
        let parent = build_os_clock_declaration(OsClockDeclarationOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(parent_scope),
                ..Default::default()
            })),
            accepted_request_forms: Some(parent_forms),
            ..Default::default()
        });
        let params = build_narrow_os_clock_authority_scope_params(
            NarrowOsClockAuthorityScopeParamsOverrides {
                target_authority_scope: Some(target_scope),
                accepted_request_forms: Some(requested_forms),
            },
        );

        // Act
        let result = parent.narrow_authority_scope(params);

        // Assert
        assert_eq!(
            result,
            Err(OsClockDeclarationError::ClockDeclaration(expected_source)),
            "{case_name}"
        );
    }
} // narrow_authority_scope_propagates_clock_declaration_invalid_refusals_fail_closed

/// Covers: XA-06@v3, XA-10@v3, BRANCH-NARROW-RETAINING-FORMS
/// Contract: OsClockDeclaration::narrow_authority_scope with accepted_request_forms = None narrows granted_authority_scope while retaining identical accepted_request_forms and minimum_required_authority_scope when all retained forms remain permitted.
/// Arrange: table of parent declarations and permitted narrower or equal target scopes with accepted_request_forms = None.
/// Act: invoke narrow_authority_scope on each row.
/// Assert: each narrowed declaration has identifier OsClock, granted_authority_scope == target_scope, identical accepted_request_forms(), and identical minimum_required_authority_scope().
#[test]
fn narrow_authority_scope_retains_forms_and_minimum_scope_when_none_supplied() {
    // Arrange
    let freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-NARROW-RETAINING-FORMS:full-to-read-only-retaining-wall-and-freshness",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([ClockRequestForm::WallClockSample, freshness]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::WallAndMonotonicReadOnly,
        ),
        (
            "BRANCH-NARROW-RETAINING-FORMS:full-to-monotonic-wait-retaining-monotonic-only",
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadOnly,
        ),
        (
            "BRANCH-NARROW-RETAINING-FORMS:monotonic-wait-to-monotonic-only-retaining-monotonic",
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
            ClockAuthorityScope::MonotonicReadOnly,
            ClockAuthorityScope::MonotonicReadOnly,
        ),
        (
            "BRANCH-NARROW-RETAINING-FORMS:equal-scope-idempotent-retention",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::WallClockSample]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::WallClockReadOnly,
        ),
    ];

    for (case_name, parent_scope, parent_forms, target_scope, expected_min_scope) in cases {
        let parent = build_os_clock_declaration(OsClockDeclarationOverrides {
            settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
                authority_scope: Some(parent_scope),
                ..Default::default()
            })),
            accepted_request_forms: Some(parent_forms),
            ..Default::default()
        });
        let params = build_narrow_os_clock_authority_scope_params(
            NarrowOsClockAuthorityScopeParamsOverrides {
                target_authority_scope: Some(target_scope),
                accepted_request_forms: Some(None),
            },
        );

        // Act
        let narrowed = parent
            .narrow_authority_scope(params)
            .expect("permitted retained-forms narrowing succeeds");

        // Assert
        assert_eq!(
            narrowed.identifier(),
            ClockIdentifier::OsClock,
            "{case_name}"
        );
        assert_eq!(
            narrowed.granted_authority_scope(),
            target_scope,
            "{case_name}"
        );
        assert_eq!(
            narrowed.accepted_request_forms(),
            parent.accepted_request_forms(),
            "{case_name}"
        );
        assert_eq!(
            narrowed.minimum_required_authority_scope(),
            parent.minimum_required_authority_scope(),
            "{case_name}"
        );
        assert_eq!(
            narrowed.minimum_required_authority_scope(),
            expected_min_scope,
            "{case_name}"
        );
    }
} // narrow_authority_scope_retains_forms_and_minimum_scope_when_none_supplied

/// Covers: XA-06@v3, XA-10@v3, BRANCH-NARROW-SUBSET-FORMS
/// Contract: OsClockDeclaration::narrow_authority_scope with Some(requested_forms) forming a non-empty parent subset permitted by target_authority_scope narrows both forms and recomputed minimum_required_authority_scope.
/// Arrange: table narrowing a full WallAndMonotonicReadAndWait declaration to strict subsets across wall-only, monotonic-only, read-only, and retry-wait scopes, plus default builder narrowing.
/// Act: invoke narrow_authority_scope on each row.
/// Assert: each narrowed declaration matches target_authority_scope, requested_forms, recomputed expected_min_scope, and granted_authority_scope().permits_scope(minimum_required_authority_scope()).
#[test]
fn narrow_authority_scope_narrows_subset_forms_and_recomputes_minimum_scope() {
    // Arrange
    let freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let full_parent = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(build_os_clock_settings(OsClockSettingsOverrides {
            authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
            ..Default::default()
        })),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            freshness,
            retry,
        ])),
        ..Default::default()
    });
    let cases = [
        (
            "BRANCH-NARROW-SUBSET-FORMS:full-to-wall-only",
            ClockAuthorityScope::WallClockReadOnly,
            BTreeSet::from([ClockRequestForm::WallClockSample]),
            ClockAuthorityScope::WallClockReadOnly,
        ),
        (
            "BRANCH-NARROW-SUBSET-FORMS:full-to-monotonic-wait-subset",
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([ClockRequestForm::MonotonicSample, retry]),
            ClockAuthorityScope::MonotonicReadAndWait,
        ),
        (
            "BRANCH-NARROW-SUBSET-FORMS:full-to-read-only-with-monotonic-only-subset",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
            ClockAuthorityScope::MonotonicReadOnly,
        ),
        (
            "BRANCH-NARROW-SUBSET-FORMS:full-to-read-only-with-freshness-subset",
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            BTreeSet::from([freshness]),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
        ),
    ];

    for (case_name, target_scope, requested_forms, expected_min_scope) in cases {
        let params = build_narrow_os_clock_authority_scope_params(
            NarrowOsClockAuthorityScopeParamsOverrides {
                target_authority_scope: Some(target_scope),
                accepted_request_forms: Some(Some(requested_forms.clone())),
            },
        );

        // Act
        let narrowed = full_parent
            .narrow_authority_scope(params)
            .expect("valid subset narrowing succeeds");

        // Assert
        assert_eq!(
            narrowed.granted_authority_scope(),
            target_scope,
            "{case_name}"
        );
        assert_eq!(
            narrowed.accepted_request_forms(),
            &requested_forms,
            "{case_name}"
        );
        assert_eq!(
            narrowed.minimum_required_authority_scope(),
            expected_min_scope,
            "{case_name}"
        );
        assert!(
            narrowed
                .granted_authority_scope()
                .permits_scope(narrowed.minimum_required_authority_scope()),
            "{case_name}"
        );
    }

    // Default builder composition check
    let default_parent = build_os_clock_declaration(OsClockDeclarationOverrides::default());
    let default_narrow = build_narrow_os_clock_authority_scope_params(
        NarrowOsClockAuthorityScopeParamsOverrides::default(),
    );
    let narrowed_default = default_parent
        .narrow_authority_scope(default_narrow)
        .expect("default narrowing builder succeeds against default declaration builder");
    assert_eq!(
        narrowed_default.granted_authority_scope(),
        ClockAuthorityScope::WallClockReadOnly
    );
    assert_eq!(
        narrowed_default.minimum_required_authority_scope(),
        ClockAuthorityScope::WallClockReadOnly
    );
} // narrow_authority_scope_narrows_subset_forms_and_recomputes_minimum_scope

/// Covers: XA-06@v3, XA-10@v3, BRANCH-OS-DECL-ERROR-DISPLAY, BRANCH-OS-DECL-ERROR-SOURCE-CLOCK-DECLARATION, BRANCH-OS-DECL-ERROR-SOURCE-NONE
/// Contract: OsClockDeclarationError is Send + Sync + 'static, formats every variant via Display using closed scope/operation names and delegated ClockDeclarationError text, exposes ClockDeclarationError via Error::source, and returns None on local refusal variants.
/// Arrange: table covering all three OsClockDeclarationError variants alongside a compile-time Send + Sync + 'static assertion helper.
/// Act: format each variant via Display and inspect Error::source() with downcast_ref::<ClockDeclarationError>().
/// Assert: each formatted string contains its expected closed identifier or upstream diagnostic tokens, ClockDeclaration downcasts to its exact inner ClockDeclarationError, and local refusal variants return source() == None.
#[test]
fn os_clock_declaration_error_display_source_and_thread_safety_hold() {
    // Arrange
    const fn assert_error_bounds<E: Error + Send + Sync + 'static>() {}
    assert_error_bounds::<OsClockDeclarationError>();

    let upstream_inner = ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
        granted_scope: ClockAuthorityScope::WallClockReadOnly,
        offending_operation: ClockOperationKind::RetryBackoffWait,
    };
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-OS-DECL-ERROR-DISPLAY+SOURCE-NONE:authority-widening",
            OsClockDeclarationError::AuthorityScopeWideningRefused {
                current_scope: ClockAuthorityScope::MonotonicReadOnly,
                requested_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            },
            vec![
                ClockAuthorityScope::MonotonicReadOnly.name(),
                ClockAuthorityScope::WallAndMonotonicReadOnly.name(),
            ],
            None,
        ),
        (
            "BRANCH-OS-DECL-ERROR-DISPLAY+SOURCE-NONE:form-not-in-parent",
            OsClockDeclarationError::NarrowedFormNotAcceptedByParent {
                offending_form: retry_form,
            },
            vec![ClockOperationKind::RetryBackoffWait.name()],
            None,
        ),
        (
            "BRANCH-OS-DECL-ERROR-DISPLAY+SOURCE-CLOCK-DECLARATION:upstream",
            OsClockDeclarationError::ClockDeclaration(upstream_inner),
            vec![
                ClockAuthorityScope::WallClockReadOnly.name(),
                ClockOperationKind::RetryBackoffWait.name(),
            ],
            Some(upstream_inner),
        ),
    ];

    for (case_name, error, expected_tokens, expected_source) in cases {
        // Act
        let formatted = format!("{error}");
        let recovered_source = error
            .source()
            .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
            .copied();

        // Assert
        for token in expected_tokens {
            assert!(
                formatted.contains(token),
                "{case_name}: expected '{token}' in '{formatted}'"
            );
        }
        assert_eq!(recovered_source, expected_source, "{case_name}");
        if expected_source.is_none() {
            assert!(error.source().is_none(), "{case_name}");
        }
    }
} // os_clock_declaration_error_display_source_and_thread_safety_hold
