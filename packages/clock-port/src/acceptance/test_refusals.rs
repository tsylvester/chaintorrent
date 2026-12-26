//! Unit tests proving authority-scope, undeclared-form, unaccepted-slot-descriptor, and stage-plan-divergence [`ClockCompositionRefusal`] branches of [`super`].

use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, ClockStagePlanParamsOverrides, FreshnessWindowBoundsOverrides,
    RetryBackoffBoundsOverrides, build_clock_declaration, build_clock_stage_plan_params,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};

use super::accept_clock_forms;
use super::interface::ClockCompositionRefusal;
use super::mock::{
    AcceptClockFormsParamsOverrides, AcceptClockFormsPayloadOverrides,
    build_accept_clock_forms_deps, build_accept_clock_forms_params,
    build_accept_clock_forms_payload,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ACCEPT-CLOCK-STAGE-SCOPE-DENIES-OPERATION, BRANCH-ACCEPT-CLOCK-INSUFFICIENT-GRANTED-AUTHORITY
/// Contract: accept_clock_forms refuses stage plans whose required_authority_scope denies requested_form.operation_kind() and refuses stage plans whose required_authority_scope widens declaration.granted_authority_scope().
/// Arrange: table of five (params, payload, expected_refusal) rows covering operation denials across wall-clock, XA-06 freshness, and XA-10 retry scopes plus handle-authority widening attempts.
/// Act: invoke accept_clock_forms(&deps, params, payload) on each row.
/// Assert: each row fails closed with Err(expected_refusal) matching the exact whole ClockCompositionRefusal value.
#[test]
fn accept_clock_forms_refuses_stage_scope_operation_denials_and_handle_authority_widening() {
    // Arrange
    let deps = build_accept_clock_forms_deps(Default::default());
    let cases = [
        (
            "BRANCH-ACCEPT-CLOCK-STAGE-SCOPE-DENIES-OPERATION: WallClockReadOnly stage scope denies MonotonicSample",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                        requested_form: Some(ClockRequestForm::MonotonicSample),
                    },
                )),
                ..Default::default()
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::MonotonicSample),
            }),
            ClockCompositionRefusal::StageScopeDeniesOperation {
                required_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_operation: ClockOperationKind::MonotonicSample,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-STAGE-SCOPE-DENIES-OPERATION: WallAndMonotonicReadOnly stage scope denies XA-10 RetryBackoffWait",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadOnly,
                        ),
                        requested_form: Some(ClockRequestForm::RetryBackoffWait(
                            build_retry_backoff_bounds(Default::default()),
                        )),
                    },
                )),
                ..Default::default()
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::RetryBackoffWait(
                    build_retry_backoff_bounds(Default::default()),
                )),
            }),
            ClockCompositionRefusal::StageScopeDeniesOperation {
                required_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                requested_operation: ClockOperationKind::RetryBackoffWait,
                requested_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                    Default::default(),
                )),
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-STAGE-SCOPE-DENIES-OPERATION: MonotonicReadAndWait stage scope denies XA-06 FreshnessWindowCheck",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(ClockRequestForm::FreshnessWindowCheck(
                            build_freshness_window_bounds(Default::default()),
                        )),
                    },
                )),
                ..Default::default()
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(Default::default()),
                )),
            }),
            ClockCompositionRefusal::StageScopeDeniesOperation {
                required_scope: ClockAuthorityScope::MonotonicReadAndWait,
                requested_operation: ClockOperationKind::FreshnessWindowCheck,
                requested_form: ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(Default::default()),
                ),
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-INSUFFICIENT-GRANTED-AUTHORITY: WallClockReadOnly declaration refuses widening to WallAndMonotonicReadOnly even for WallClockSample",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadOnly,
                        ),
                        requested_form: Some(ClockRequestForm::WallClockSample),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::WallClockSample),
            }),
            ClockCompositionRefusal::InsufficientGrantedAuthority {
                member: ClockIdentifier::OsClock,
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                required_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-INSUFFICIENT-GRANTED-AUTHORITY: WallAndMonotonicReadOnly declaration refuses sleep-bearing MonotonicReadAndWait stage scope",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(ClockRequestForm::RetryBackoffWait(
                            build_retry_backoff_bounds(Default::default()),
                        )),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::RetryBackoffWait(
                    build_retry_backoff_bounds(Default::default()),
                )),
            }),
            ClockCompositionRefusal::InsufficientGrantedAuthority {
                member: ClockIdentifier::OsClock,
                granted_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                required_scope: ClockAuthorityScope::MonotonicReadAndWait,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_clock_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_clock_forms_refuses_stage_scope_operation_denials_and_handle_authority_widening

/// Covers: XA-06@v3, XA-10@v3, BRANCH-ACCEPT-CLOCK-REQUESTED-FORM-NOT-DECLARED, BRANCH-ACCEPT-CLOCK-UNACCEPTED-SLOT-DESCRIPTOR, BRANCH-ACCEPT-CLOCK-INPUT-DIVERGES-FROM-STAGE-PLAN
/// Contract: accept_clock_forms refuses stage plans whose requested_form is omitted from declaration.accepted_request_forms(), refuses runtime slot descriptors unaccepted by declaration, and refuses declared slot descriptors that diverge from plan_params.requested_form.
/// Arrange: table of seven (params, payload, expected_refusal) rows covering omitted operation kinds, XA-06 FreshnessWindowBounds profile mismatches, XA-10 RetryBackoffBounds profile mismatches, unaccepted slot descriptors, and cross-operation/cross-bound stage-plan divergence on multi-form declarations.
/// Act: invoke accept_clock_forms(&deps, params, payload) on each row.
/// Assert: each row fails closed with Err(expected_refusal) matching the exact whole ClockCompositionRefusal value.
#[test]
fn accept_clock_forms_refuses_undeclared_forms_unaccepted_descriptors_and_plan_divergence() {
    // Arrange
    let deps = build_accept_clock_forms_deps(Default::default());
    let cases = [
        (
            "BRANCH-ACCEPT-CLOCK-REQUESTED-FORM-NOT-DECLARED: omitted MonotonicSample on WallAndMonotonicReadOnly declaration",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    accepted_request_forms: Some(std::collections::BTreeSet::from([
                        ClockRequestForm::WallClockSample,
                    ])),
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
            ClockCompositionRefusal::RequestedFormNotDeclared {
                member: ClockIdentifier::OsClock,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-REQUESTED-FORM-NOT-DECLARED: mismatched XA-06 FreshnessWindowBounds profile",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadOnly,
                        ),
                        requested_form: Some(ClockRequestForm::FreshnessWindowCheck(
                            build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                                declared_window_millis: Some(30_000),
                                stricter_local_cap_millis: Some(Some(10_000)),
                            }),
                        )),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(30_000),
                        stricter_local_cap_millis: Some(Some(10_000)),
                    }),
                )),
            }),
            ClockCompositionRefusal::RequestedFormNotDeclared {
                member: ClockIdentifier::OsClock,
                requested_form: ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(30_000),
                        stricter_local_cap_millis: Some(Some(10_000)),
                    }),
                ),
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-REQUESTED-FORM-NOT-DECLARED: mismatched XA-10 RetryBackoffBounds profile",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(ClockRequestForm::RetryBackoffWait(
                            build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                                base_delay_millis: Some(500),
                                max_ceiling_millis: Some(10_000),
                                max_attempts: Some(4),
                            }),
                        )),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::RetryBackoffWait(
                    build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                        base_delay_millis: Some(500),
                        max_ceiling_millis: Some(10_000),
                        max_attempts: Some(4),
                    }),
                )),
            }),
            ClockCompositionRefusal::RequestedFormNotDeclared {
                member: ClockIdentifier::OsClock,
                requested_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                    RetryBackoffBoundsOverrides {
                        base_delay_millis: Some(500),
                        max_ceiling_millis: Some(10_000),
                        max_attempts: Some(4),
                    },
                )),
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-UNACCEPTED-SLOT-DESCRIPTOR: undeclared MonotonicSample presented against WallClockSample declaration",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    accepted_request_forms: Some(std::collections::BTreeSet::from([
                        ClockRequestForm::WallClockSample,
                    ])),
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
                request_form: Some(ClockRequestForm::MonotonicSample),
            }),
            ClockCompositionRefusal::UnacceptedSlotDescriptor {
                member: ClockIdentifier::OsClock,
                expected_form: ClockRequestForm::WallClockSample,
                received_form: ClockRequestForm::MonotonicSample,
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-UNACCEPTED-SLOT-DESCRIPTOR: undeclared XA-10 RetryBackoffBounds profile presented on clock_request slot",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                    ..Default::default()
                })),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(ClockRequestForm::RetryBackoffWait(
                            build_retry_backoff_bounds(Default::default()),
                        )),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::RetryBackoffWait(
                    build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                        base_delay_millis: Some(100),
                        max_ceiling_millis: Some(5_000),
                        max_attempts: Some(3),
                    }),
                )),
            }),
            ClockCompositionRefusal::UnacceptedSlotDescriptor {
                member: ClockIdentifier::OsClock,
                expected_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                    Default::default(),
                )),
                received_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                    RetryBackoffBoundsOverrides {
                        base_delay_millis: Some(100),
                        max_ceiling_millis: Some(5_000),
                        max_attempts: Some(3),
                    },
                )),
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-INPUT-DIVERGES-FROM-STAGE-PLAN: cross-operation substitution on multi-form declaration",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    accepted_request_forms: Some(std::collections::BTreeSet::from([
                        ClockRequestForm::WallClockSample,
                        ClockRequestForm::MonotonicSample,
                    ])),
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
                request_form: Some(ClockRequestForm::MonotonicSample),
            }),
            ClockCompositionRefusal::InputDivergesFromStagePlan {
                member: ClockIdentifier::OsClock,
                planned_form: ClockRequestForm::WallClockSample,
                received_form: ClockRequestForm::MonotonicSample,
            },
        ),
        (
            "BRANCH-ACCEPT-CLOCK-INPUT-DIVERGES-FROM-STAGE-PLAN: cross-bound substitution loosening XA-06 freshness window on multi-form declaration",
            build_accept_clock_forms_params(AcceptClockFormsParamsOverrides {
                declaration: Some(build_clock_declaration(ClockDeclarationOverrides {
                    granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    accepted_request_forms: Some(std::collections::BTreeSet::from([
                        ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                            FreshnessWindowBoundsOverrides {
                                declared_window_millis: Some(15_000),
                                stricter_local_cap_millis: Some(None),
                            },
                        )),
                        ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                            FreshnessWindowBoundsOverrides {
                                declared_window_millis: Some(60_000),
                                stricter_local_cap_millis: Some(None),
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
                                declared_window_millis: Some(15_000),
                                stricter_local_cap_millis: Some(None),
                            }),
                        )),
                    },
                )),
            }),
            build_accept_clock_forms_payload(AcceptClockFormsPayloadOverrides {
                request_form: Some(ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(60_000),
                        stricter_local_cap_millis: Some(None),
                    }),
                )),
            }),
            ClockCompositionRefusal::InputDivergesFromStagePlan {
                member: ClockIdentifier::OsClock,
                planned_form: ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(15_000),
                        stricter_local_cap_millis: Some(None),
                    }),
                ),
                received_form: ClockRequestForm::FreshnessWindowCheck(
                    build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                        declared_window_millis: Some(60_000),
                        stricter_local_cap_millis: Some(None),
                    }),
                ),
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_clock_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_clock_forms_refuses_undeclared_forms_unaccepted_descriptors_and_plan_divergence
