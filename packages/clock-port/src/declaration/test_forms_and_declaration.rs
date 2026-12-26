//! Unit tests proving [`ClockRequestForm`], [`ClockTimestampForm`], [`super::ClockStagePlanParams`], and [`ClockDeclaration`] branches of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    ClockAuthorityScope, ClockDeclaration, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockTimestampForm, MAX_DECLARED_CLOCK_FORMS,
};
use super::interface_error::ClockDeclarationError;
use super::mock::{
    ClockDeclarationConstructorParamsOverrides, ClockStagePlanParamsOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_clock_declaration_constructor_params, build_clock_stage_plan_params,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-REQUEST-FORM-OPERATION-KIND, BRANCH-REQUEST-FORM-IS-READ-TRUE, BRANCH-REQUEST-FORM-IS-READ-FALSE, BRANCH-REQUEST-FORM-EXPECTED-OUTPUT, BRANCH-TIMESTAMP-FORM-OPERATION-KIND
/// Contract: ClockRequestForm maps every variant to its ClockOperationKind, partitions direct reads vs. retry waits via is_read(), and inherits bound descriptors deterministically into ClockTimestampForm.
/// Arrange: all four ClockRequestForm variants with distinct FreshnessWindowBounds and RetryBackoffBounds, plus built ClockStagePlanParams.
/// Act: evaluate operation_kind(), is_read(), expected_output_form(), and output.operation_kind() across all four variants.
/// Assert: operation kinds match, is_read() is true for WallClockSample, MonotonicSample, and FreshnessWindowCheck and false for RetryBackoffWait, expected_output_form preserves FreshnessWindowBounds and RetryBackoffBounds verbatim, and stage plan params retain fields.
#[test]
fn clock_request_and_timestamp_forms_preserve_operation_kinds_and_inherited_bounds() {
    // Arrange
    let freshness = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(45_000),
        stricter_local_cap_millis: Some(Some(12_000)),
    });
    let retry = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(150),
        max_ceiling_millis: Some(4_500),
        max_attempts: Some(5),
    });
    let request_forms = [
        ClockRequestForm::WallClockSample,
        ClockRequestForm::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(freshness),
        ClockRequestForm::RetryBackoffWait(retry),
    ];
    let plan_params = build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
        required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        requested_form: Some(ClockRequestForm::FreshnessWindowCheck(freshness)),
    });

    // Act
    let request_ops = request_forms.map(ClockRequestForm::operation_kind);
    let read_flags = request_forms.map(ClockRequestForm::is_read);
    let output_forms = request_forms.map(ClockRequestForm::expected_output_form);
    let output_ops = output_forms.map(ClockTimestampForm::operation_kind);

    // Assert
    assert_eq!(
        request_ops,
        [
            ClockOperationKind::WallClockSample,
            ClockOperationKind::MonotonicSample,
            ClockOperationKind::FreshnessWindowCheck,
            ClockOperationKind::RetryBackoffWait,
        ]
    );
    assert_eq!(read_flags, [true, true, true, false]);
    assert_eq!(
        output_forms,
        [
            ClockTimestampForm::WallClock,
            ClockTimestampForm::Monotonic,
            ClockTimestampForm::FreshnessEvaluated(freshness),
            ClockTimestampForm::RetryWindowCompleted(retry),
        ]
    );
    assert_eq!(output_ops, request_ops);
    assert_eq!(
        plan_params.required_authority_scope,
        ClockAuthorityScope::WallAndMonotonicReadOnly
    );
    assert_eq!(
        plan_params.requested_form,
        ClockRequestForm::FreshnessWindowCheck(freshness)
    );
} // clock_request_and_timestamp_forms_preserve_operation_kinds_and_inherited_bounds

/// Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARATION-VALID@v2, BRANCH-DECLARATION-INSPECT-IDENTIFIER, BRANCH-DECLARATION-INSPECT-AUTHORITY-SCOPE, BRANCH-DECLARATION-INSPECT-ACCEPTED-FORMS@v2, BRANCH-DECLARATION-ACCEPTS-FORM-TRUE, BRANCH-DECLARATION-ACCEPTS-FORM-FALSE, BRANCH-DECLARATION-NO-IRREVERSIBLE-EFFECT, BRANCH-DECLARATION-NO-INNER-SELECTIONS, BRANCH-DECLARATION-INSPECT-POST-ADMISSION-FAILURE
/// Contract: ClockDeclaration::try_new admits up to MAX_DECLARED_CLOCK_FORMS ordered forms in a BTreeSet within scope and exposes all declaration predicates.
/// Arrange: ClockDeclarationConstructorParams built via build_clock_declaration_constructor_params with 16 ClockRequestForm entries in a BTreeSet under WallAndMonotonicReadOnly and an unaccepted RetryBackoffWait form.
/// Act: invoke ClockDeclaration::try_new(params) and inspect identifier, authority scope, accepted forms set, accepts_request_form, and static flags.
/// Assert: all 16 forms are accepted in canonical BTreeSet order, unadvertised form is rejected, irreversible and inner-selection flags are false, and post-admission flag is true.
#[test]
fn clock_declaration_admits_max_ascending_forms_and_exposes_all_predicates() {
    use std::collections::BTreeSet;

    // Arrange
    let mut sixteen_forms = BTreeSet::from([
        ClockRequestForm::WallClockSample,
        ClockRequestForm::MonotonicSample,
    ]);
    for idx in 1_u64..=14_u64 {
        sixteen_forms.insert(ClockRequestForm::FreshnessWindowCheck(
            build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                declared_window_millis: Some(idx.saturating_mul(1_000)),
                stricter_local_cap_millis: Some(None),
            }),
        ));
    }
    let params =
        build_clock_declaration_constructor_params(ClockDeclarationConstructorParamsOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
            accepted_request_forms: Some(sixteen_forms.clone()),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
    let unaccepted =
        ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(Default::default()));

    // Act
    let declaration =
        ClockDeclaration::try_new(params).expect("16 ordered forms within scope are valid");

    // Assert
    assert_eq!(
        declaration.accepted_request_forms().len(),
        MAX_DECLARED_CLOCK_FORMS
    );
    assert_eq!(declaration.identifier(), ClockIdentifier::OsClock);
    assert_eq!(
        declaration.granted_authority_scope(),
        ClockAuthorityScope::WallAndMonotonicReadOnly
    );
    assert_eq!(declaration.accepted_request_forms(), &sixteen_forms);
    assert!(declaration.accepts_request_form(ClockRequestForm::MonotonicSample));
    assert!(!declaration.accepts_request_form(unaccepted));
    assert!(!declaration.performs_irreversible_effect());
    assert!(!declaration.has_inner_family_selections());
    assert!(declaration.can_raise_post_admission_refusal_or_failure());
} // clock_declaration_admits_max_ascending_forms_and_exposes_all_predicates

/// Covers: XA-06@v3, XA-10@v3, BRANCH-DECLARATION-EMPTY-FORMS, BRANCH-DECLARATION-FORMS-EXCEED-MAX, BRANCH-DECLARATION-FORM-EXCEEDS-AUTHORITY-SCOPE, BRANCH-DECLARATION-POST-ADMISSION-FLAG-FALSE
/// Contract: ClockDeclaration::try_new refuses empty, >16, out-of-scope forms, and false post-admission failure flags.
/// Arrange: table of invalid ClockDeclarationConstructorParams built via build_clock_declaration_constructor_params paired with expected errors.
/// Act: invoke ClockDeclaration::try_new on each invalid declaration configuration.
/// Assert: each row fails closed with its exact expected ClockDeclarationError variant.
#[test]
fn clock_declaration_try_new_refuses_invalid_form_lists_scopes_and_flags() {
    use std::collections::BTreeSet;

    // Arrange
    let mut seventeen_forms = BTreeSet::new();
    for idx in 1_u64..=17_u64 {
        seventeen_forms.insert(ClockRequestForm::FreshnessWindowCheck(
            build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                declared_window_millis: Some(idx.saturating_mul(1_000)),
                stricter_local_cap_millis: Some(None),
            }),
        ));
    }
    let cases = [
        (
            "BRANCH-DECLARATION-EMPTY-FORMS: zero forms",
            build_clock_declaration_constructor_params(
                ClockDeclarationConstructorParamsOverrides {
                    accepted_request_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClockDeclarationError::EmptyAcceptedRequestForms,
        ),
        (
            "BRANCH-DECLARATION-FORMS-EXCEED-MAX: 17 forms > 16",
            build_clock_declaration_constructor_params(
                ClockDeclarationConstructorParamsOverrides {
                    accepted_request_forms: Some(seventeen_forms),
                    ..Default::default()
                },
            ),
            ClockDeclarationError::AcceptedRequestFormsExceedMaximum {
                actual_count: 17,
                max_count: MAX_DECLARED_CLOCK_FORMS,
            },
        ),
        (
            "BRANCH-DECLARATION-FORM-EXCEEDS-AUTHORITY-SCOPE: MonotonicSample under WallClockReadOnly",
            build_clock_declaration_constructor_params(
                ClockDeclarationConstructorParamsOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                    accepted_request_forms: Some(BTreeSet::from([
                        ClockRequestForm::WallClockSample,
                        ClockRequestForm::MonotonicSample,
                    ])),
                    ..Default::default()
                },
            ),
            ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                offending_operation: ClockOperationKind::MonotonicSample,
            },
        ),
        (
            "BRANCH-DECLARATION-POST-ADMISSION-FLAG-FALSE: false runtime refusal flag",
            build_clock_declaration_constructor_params(
                ClockDeclarationConstructorParamsOverrides {
                    can_raise_post_admission_refusal_or_failure: Some(false),
                    ..Default::default()
                },
            ),
            ClockDeclarationError::PostAdmissionFailureFlagRequired,
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = ClockDeclaration::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // clock_declaration_try_new_refuses_invalid_form_lists_scopes_and_flags
