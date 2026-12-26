//! Unit tests proving clock slot form acceptance, least-authority containment, form-bound inheritance, and [`ClockCompositionRefusal`] diagnostics of [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;

use crate::declaration::{
    CLOCK_REQUEST_INPUT_SLOT, ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, ClockStagePlanParamsOverrides, ClockTimestampForm,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_stage_plan_params, build_freshness_window_bounds, build_retry_backoff_bounds,
};

use super::accept_clock_forms;
use super::interface::{AcceptClockFormsFn, ClockCompositionRefusal};
use super::mock::{
    AcceptClockFormsParamsOverrides, AcceptClockFormsPayloadOverrides, AcceptedClockFormsOverrides,
    build_accept_clock_forms_deps, build_accept_clock_forms_params,
    build_accept_clock_forms_payload, build_accepted_clock_forms, mock_accept_clock_forms,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ACCEPT-CLOCK-WALL-CLOCK-SAMPLE, BRANCH-ACCEPT-CLOCK-MONOTONIC-SAMPLE, BRANCH-ACCEPT-CLOCK-FRESHNESS-WINDOW-CHECK, BRANCH-ACCEPT-CLOCK-RETRY-BACKOFF-WAIT
/// Contract: accept_clock_forms admits all four clock request forms under narrower stage authority scopes, inherits non-default XA-06 and XA-10 bounds verbatim, classifies Unix-timestamp eligibility, and reports PublicMultiUse non-irreversible metadata.
/// Arrange: table of four admitted (params, payload) rows covering WallClockSample, MonotonicSample, FreshnessWindowCheck(90_000, Some(18_000)), and RetryBackoffWait(400, 12_000, 5), each with granted_authority_scope strictly wider than required_authority_scope.
/// Act: invoke accept_clock_forms(&deps, params, payload) on each row.
/// Assert: each row returns Ok(AcceptedClockForms) matching independent literal expectations for member_identifier, granted_authority_scope, required_authority_scope, accepted_request_form, emitted_timestamp_form (including numeric bound accessors), PublicMultiUse custody, emits_idempotency_unix_timestamp, and performs_irreversible_effect == false.
#[test]
fn accept_clock_forms_admits_all_four_clock_forms_and_inherits_output_descriptors() {
    // Arrange
    let deps = build_accept_clock_forms_deps(Default::default());
    let cases = [
        (
            "BRANCH-ACCEPT-CLOCK-WALL-CLOCK-SAMPLE: wall-clock sample under narrower WallClockReadOnly stage scope",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                        requested_form: Some(ClockRequestForm::WallClockSample),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::WallClockSample),
            }),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::WallClockReadOnly,
            ClockRequestForm::WallClockSample,
            ClockTimestampForm::WallClock,
            true,
        ),
        (
            "BRANCH-ACCEPT-CLOCK-MONOTONIC-SAMPLE: monotonic sample disables idempotency Unix timestamp eligibility",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::MonotonicSample),
            }),
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadOnly,
            ClockRequestForm::MonotonicSample,
            ClockTimestampForm::Monotonic,
            false,
        ),
        (
            "BRANCH-ACCEPT-CLOCK-FRESHNESS-WINDOW-CHECK: XA-06 freshness check inherits non-default window and local cap",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
                    accepted_request_forms: Some(std::collections::BTreeSet::from([
                        ClockRequestForm::WallClockSample,
                        ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                            FreshnessWindowBoundsOverrides {
                                declared_window_millis: Some(90_000),
                                stricter_local_cap_millis: Some(Some(18_000)),
                            },
                        )),
                    ])),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadOnly,
                        ),
                        requested_form: Some(ClockRequestForm::FreshnessWindowCheck(
                            build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                                declared_window_millis: Some(90_000),
                                stricter_local_cap_millis: Some(Some(18_000)),
                            }),
                        )),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(90_000),
                        stricter_local_cap_millis: Some(Some(18_000)),
                    }),
                )),
            }),
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides {
                    declared_window_millis: Some(90_000),
                    stricter_local_cap_millis: Some(Some(18_000)),
                },
            )),
            ClockTimestampForm::FreshnessEvaluated(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides {
                    declared_window_millis: Some(90_000),
                    stricter_local_cap_millis: Some(Some(18_000)),
                },
            )),
            true,
        ),
        (
            "BRANCH-ACCEPT-CLOCK-RETRY-BACKOFF-WAIT: XA-10 retry backoff wait inherits non-default delay ceiling and attempt budget",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
                    accepted_request_forms: Some(std::collections::BTreeSet::from([
                        ClockRequestForm::MonotonicSample,
                        ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                            RetryBackoffBoundsOverrides {
                                base_delay_millis: Some(400),
                                max_ceiling_millis: Some(12_000),
                                max_attempts: Some(5),
                            },
                        )),
                    ])),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(ClockRequestForm::RetryBackoffWait(
                            build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                                base_delay_millis: Some(400),
                                max_ceiling_millis: Some(12_000),
                                max_attempts: Some(5),
                            }),
                        )),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::RetryBackoffWait(
                    build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                        base_delay_millis: Some(400),
                        max_ceiling_millis: Some(12_000),
                        max_attempts: Some(5),
                    }),
                )),
            }),
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides {
                    base_delay_millis: Some(400),
                    max_ceiling_millis: Some(12_000),
                    max_attempts: Some(5),
                },
            )),
            ClockTimestampForm::RetryWindowCompleted(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides {
                    base_delay_millis: Some(400),
                    max_ceiling_millis: Some(12_000),
                    max_attempts: Some(5),
                },
            )),
            false,
        ),
    ];

    for (
        case_name,
        params,
        payload,
        expected_granted_scope,
        expected_required_scope,
        expected_request_form,
        expected_emitted_form,
        expected_emits_unix,
    ) in cases
    {
        // Act
        let accepted = accept_clock_forms(&deps, params, payload)
            .expect("admitted clock stage plan and matching slot descriptor must succeed");

        // Assert
        assert_eq!(
            accepted.member_identifier,
            ClockIdentifier::OsClock,
            "{case_name}"
        );
        assert_eq!(
            accepted.granted_authority_scope, expected_granted_scope,
            "{case_name}"
        );
        assert_eq!(
            accepted.required_authority_scope, expected_required_scope,
            "{case_name}"
        );
        assert_eq!(
            accepted.accepted_request_form, expected_request_form,
            "{case_name}"
        );
        assert_eq!(
            accepted.emitted_timestamp_form, expected_emitted_form,
            "{case_name}"
        );
        assert_eq!(
            accepted.output_custody_mode,
            OutputSlotCustodyMode::PublicMultiUse,
            "{case_name}"
        );
        assert_eq!(
            accepted.emits_idempotency_unix_timestamp, expected_emits_unix,
            "{case_name}"
        );
        assert!(!accepted.performs_irreversible_effect, "{case_name}");
        match accepted.emitted_timestamp_form {
            ClockTimestampForm::WallClock | ClockTimestampForm::Monotonic => {}
            ClockTimestampForm::FreshnessEvaluated(bounds) => {
                assert_eq!(bounds.declared_window_millis(), 90_000, "{case_name}");
                assert_eq!(
                    bounds.stricter_local_cap_millis(),
                    Some(18_000),
                    "{case_name}"
                );
            }
            ClockTimestampForm::RetryWindowCompleted(bounds) => {
                assert_eq!(bounds.base_delay_millis(), 400, "{case_name}");
                assert_eq!(bounds.max_ceiling_millis(), 12_000, "{case_name}");
                assert_eq!(bounds.max_attempts(), 5, "{case_name}");
            }
        }
    }
} // accept_clock_forms_admits_all_four_clock_forms_and_inherits_output_descriptors

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOCK-REFUSAL-SLOT, BRANCH-CLOCK-REFUSAL-DISPLAY, BRANCH-CLOCK-REFUSAL-SOURCE-NONE
/// Contract: ClockCompositionRefusal is Send + Sync + 'static, maps all five closed variants to CLOCK_REQUEST_INPUT_SLOT ("clock_request"), formats secret-free Display text using canonical .name() spellings and numeric bound fields without Debug tokens, and returns None from Error::source.
/// Arrange: table of all five closed ClockCompositionRefusal variants spanning WallClockSample, MonotonicSample, FreshnessWindowBounds (with Some and None local caps), and RetryBackoffBounds paired with exact independent expected Display strings.
/// Act: evaluate refused_slot(), Display formatting (to_string()), and Error::source(&refusal) across all five variants.
/// Assert: refused_slot() equals "clock_request", Display output matches the exact expected canonical string without PascalCase Debug names or "Some(", and Error::source is None for every variant.
#[test]
fn clock_composition_refusal_reports_clock_request_slot_canonical_display_and_no_error_source() {
    // Arrange
    assert_send_sync_static::<ClockCompositionRefusal>();
    let cases = [
        (
            "BRANCH-CLOCK-REFUSAL-SLOT, BRANCH-CLOCK-REFUSAL-DISPLAY, BRANCH-CLOCK-REFUSAL-SOURCE-NONE: StageScopeDeniesOperation",
            ClockCompositionRefusal::StageScopeDeniesOperation {
                required_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_operation: ClockOperationKind::MonotonicSample,
                requested_form: ClockRequestForm::MonotonicSample,
            },
            "clock slot clock_request stage authority scope wall_clock_read_only denies operation monotonic_sample for form monotonic_sample",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-SLOT, BRANCH-CLOCK-REFUSAL-DISPLAY, BRANCH-CLOCK-REFUSAL-SOURCE-NONE: InsufficientGrantedAuthority",
            ClockCompositionRefusal::InsufficientGrantedAuthority {
                member: ClockIdentifier::OsClock,
                granted_scope: ClockAuthorityScope::MonotonicReadOnly,
                required_scope: ClockAuthorityScope::MonotonicReadAndWait,
            },
            "clock slot clock_request member os_clock granted authority scope monotonic_read_only does not contain required stage scope monotonic_read_and_wait",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-SLOT, BRANCH-CLOCK-REFUSAL-DISPLAY, BRANCH-CLOCK-REFUSAL-SOURCE-NONE: RequestedFormNotDeclared with capped XA-06 FreshnessWindowBounds",
            ClockCompositionRefusal::RequestedFormNotDeclared {
                member: ClockIdentifier::OsClock,
                requested_form: ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(45_000),
                        stricter_local_cap_millis: Some(Some(12_000)),
                    }),
                ),
            },
            "clock slot clock_request member os_clock does not declare requested form freshness_window_check(declared_window_millis=45000, stricter_local_cap_millis=12000)",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-SLOT, BRANCH-CLOCK-REFUSAL-DISPLAY, BRANCH-CLOCK-REFUSAL-SOURCE-NONE: UnacceptedSlotDescriptor with XA-10 RetryBackoffBounds and uncapped XA-06 FreshnessWindowBounds",
            ClockCompositionRefusal::UnacceptedSlotDescriptor {
                member: ClockIdentifier::OsClock,
                expected_form: ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(60_000),
                        stricter_local_cap_millis: Some(None),
                    }),
                ),
                received_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                    RetryBackoffBoundsOverrides {
                        base_delay_millis: Some(300),
                        max_ceiling_millis: Some(9_000),
                        max_attempts: Some(6),
                    },
                )),
            },
            "clock slot clock_request member os_clock refused unaccepted descriptor retry_backoff_wait(base_delay_millis=300, max_ceiling_millis=9000, max_attempts=6) while expecting freshness_window_check(declared_window_millis=60000, stricter_local_cap_millis=none)",
        ),
        (
            "BRANCH-CLOCK-REFUSAL-SLOT, BRANCH-CLOCK-REFUSAL-DISPLAY, BRANCH-CLOCK-REFUSAL-SOURCE-NONE: InputDivergesFromStagePlan",
            ClockCompositionRefusal::InputDivergesFromStagePlan {
                member: ClockIdentifier::OsClock,
                planned_form: ClockRequestForm::WallClockSample,
                received_form: ClockRequestForm::MonotonicSample,
            },
            "clock slot clock_request member os_clock received descriptor monotonic_sample diverging from stage plan wall_clock_sample",
        ),
    ];

    for (case_name, refusal, expected_display) in cases {
        // Act
        let slot = refusal.refused_slot();
        let rendered = refusal.to_string();
        let nested_source = Error::source(&refusal);

        // Assert
        assert_eq!(slot, CLOCK_REQUEST_INPUT_SLOT, "{case_name}");
        assert_eq!(slot, "clock_request", "{case_name}");
        assert_eq!(rendered, expected_display, "{case_name}");
        assert!(!rendered.contains("OsClock"), "{case_name}");
        assert!(!rendered.contains("Some("), "{case_name}");
        assert!(nested_source.is_none(), "{case_name}");
    }
} // clock_composition_refusal_reports_clock_request_slot_canonical_display_and_no_error_source

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ACCEPT-CLOCK-WALL-CLOCK-SAMPLE
/// Contract: build_accept_clock_forms_* defaults succeed under accept_clock_forms, mock_accept_clock_forms satisfies AcceptClockFormsFn and matches production defaults, and build_accepted_clock_forms derives coherent output metadata across request form overrides.
/// Arrange: default-built deps, params, and payload instances alongside AcceptClockFormsFn pointers and AcceptedClockFormsOverrides for XA-06 freshness and XA-10 retry forms.
/// Act: invoke accept_clock_forms and mock_accept_clock_forms via AcceptClockFormsFn pointers and build overridden AcceptedClockForms descriptors.
/// Assert: production and mock calls return identical Ok(AcceptedClockForms) defaults, and overridden AcceptedClockForms derive expected output forms, scopes, PublicMultiUse custody, and Unix-timestamp flags.
#[test]
fn acceptance_builders_and_function_mock_agree_with_production_acceptance_entrypoint() {
    // Arrange
    let deps = build_accept_clock_forms_deps(Default::default());
    let prod_fn: AcceptClockFormsFn = accept_clock_forms;
    let mock_fn: AcceptClockFormsFn = mock_accept_clock_forms;
    let prod_params = build_accept_clock_forms_params(Default::default());
    let prod_payload = build_accept_clock_forms_payload(Default::default());
    let mock_params = build_accept_clock_forms_params(Default::default());
    let mock_payload = build_accept_clock_forms_payload(Default::default());

    // Act
    let prod_outcome = prod_fn(&deps, prod_params, prod_payload);
    let mock_outcome = mock_fn(&deps, mock_params, mock_payload);
    let built_freshness = build_accepted_clock_forms(AcceptedClockFormsOverrides {
        accepted_request_form: Some(ClockRequestForm::FreshnessWindowCheck(
            build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                declared_window_millis: Some(25_000),
                stricter_local_cap_millis: Some(Some(5_000)),
            }),
        )),
        ..Default::default()
    });
    let built_retry = build_accepted_clock_forms(AcceptedClockFormsOverrides {
        accepted_request_form: Some(ClockRequestForm::RetryBackoffWait(
            build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                base_delay_millis: Some(125),
                max_ceiling_millis: Some(2_500),
                max_attempts: Some(3),
            }),
        )),
        ..Default::default()
    });

    // Assert
    assert_eq!(prod_outcome, mock_outcome);
    let default_accepted = prod_outcome.expect("default built acceptance inputs must succeed");
    assert_eq!(default_accepted.member_identifier, ClockIdentifier::OsClock);
    assert_eq!(
        default_accepted.granted_authority_scope,
        ClockAuthorityScope::WallAndMonotonicReadAndWait
    );
    assert_eq!(
        default_accepted.required_authority_scope,
        ClockAuthorityScope::WallClockReadOnly
    );
    assert_eq!(
        default_accepted.accepted_request_form,
        ClockRequestForm::WallClockSample
    );
    assert_eq!(
        default_accepted.emitted_timestamp_form,
        ClockTimestampForm::WallClock
    );
    assert_eq!(
        default_accepted.output_custody_mode,
        OutputSlotCustodyMode::PublicMultiUse
    );
    assert!(default_accepted.emits_idempotency_unix_timestamp);
    assert!(!default_accepted.performs_irreversible_effect);
    assert_eq!(
        built_freshness.required_authority_scope,
        ClockAuthorityScope::WallAndMonotonicReadOnly
    );
    assert_eq!(
        built_freshness.emitted_timestamp_form,
        ClockTimestampForm::FreshnessEvaluated(build_freshness_window_bounds(
            FreshnessWindowBoundsOverrides {
                declared_window_millis: Some(25_000),
                stricter_local_cap_millis: Some(Some(5_000)),
            }
        ))
    );
    assert!(built_freshness.emits_idempotency_unix_timestamp);
    assert_eq!(
        built_retry.required_authority_scope,
        ClockAuthorityScope::MonotonicReadAndWait
    );
    assert_eq!(
        built_retry.emitted_timestamp_form,
        ClockTimestampForm::RetryWindowCompleted(build_retry_backoff_bounds(
            RetryBackoffBoundsOverrides {
                base_delay_millis: Some(125),
                max_ceiling_millis: Some(2_500),
                max_attempts: Some(3),
            }
        ))
    );
    assert!(!built_retry.emits_idempotency_unix_timestamp);
} // acceptance_builders_and_function_mock_agree_with_production_acceptance_entrypoint
