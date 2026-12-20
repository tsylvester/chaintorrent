//! Unit tests for [`super::OperatorEscalationAlertView`] and [`super::OperatorEscalationAlertProduct`] (`try_new`, `form_descriptor`, and `decode_receipt`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use super::{
    EscalatedDurableJobState, EscalationDiagnosticContextOverrides,
    HostCompensationAlertViewOverrides, HostUnresolvableLeaseAlertViewOverrides,
    MAX_ESCALATION_ATTEMPT_COUNT, MIN_ESCALATION_ATTEMPT_COUNT,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationDeclarationError, ProtocolCompensationAlertViewOverrides,
    ProtocolEscalationAnchorOverrides, ProtocolUnresolvableLeaseAlertViewOverrides,
    build_chain_pq_protocol_escalation_anchor, build_escalation_diagnostic_context,
    build_host_compensation_alert_view, build_host_unresolvable_lease_alert_view,
    build_operator_escalation_alert_product_constructor_params,
    build_protocol_compensation_alert_view, build_protocol_unresolvable_lease_alert_view,
};

/// Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-VIEW-FORM-AND-DIAGNOSTIC
/// Contract: OperatorEscalationAlertView::form_descriptor and diagnostic project each of the 6 view variants to its exact form descriptor and inner EscalationDiagnosticContext reference.
/// Arrange: all 6 OperatorEscalationAlertView variants constructed via their per-form builders with distinct attempt_count markers 1..=6.
/// Act: inspect form_descriptor() and diagnostic() on each variant.
/// Assert: every variant returns its matching OperatorEscalationAlertFormDescriptor and borrows the exact EscalationDiagnosticContext.
#[test]
fn alert_view_projects_matching_form_descriptor_and_diagnostic_across_all_six_variants() {
    // Arrange
    let d1 = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        attempt_count: Some(1),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let d2 = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        attempt_count: Some(2),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let d3 = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        attempt_count: Some(3),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let d4 = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        idempotency_key: Some(comp_key),
        attempt_count: Some(4),
        durable_job_state: Some(EscalatedDurableJobState::CompensationHalted),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let d5 = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        idempotency_key: Some(comp_key),
        attempt_count: Some(5),
        durable_job_state: Some(EscalatedDurableJobState::CompensationHalted),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let d6 = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        idempotency_key: Some(comp_key),
        attempt_count: Some(6),
        durable_job_state: Some(EscalatedDurableJobState::CompensationHalted),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let views = [
        (
            OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            1_u32,
            OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(d1),
                }),
            ),
        ),
        (
            OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            2_u32,
            OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                build_protocol_unresolvable_lease_alert_view(
                    ProtocolUnresolvableLeaseAlertViewOverrides {
                        diagnostic: Some(d2),
                        ..ProtocolUnresolvableLeaseAlertViewOverrides::default()
                    },
                ),
            ),
        ),
        (
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            3_u32,
            OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
                build_protocol_unresolvable_lease_alert_view(
                    ProtocolUnresolvableLeaseAlertViewOverrides {
                        diagnostic: Some(d3),
                        protocol_anchor: Some(build_chain_pq_protocol_escalation_anchor(
                            ProtocolEscalationAnchorOverrides::default(),
                        )),
                    },
                ),
            ),
        ),
        (
            OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            4_u32,
            OperatorEscalationAlertView::HostProcessCompensationAlert(
                build_host_compensation_alert_view(HostCompensationAlertViewOverrides {
                    diagnostic: Some(d4),
                    compensation_steps: None,
                }),
            ),
        ),
        (
            OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert,
            5_u32,
            OperatorEscalationAlertView::EvmProtocolCompensationAlert(
                build_protocol_compensation_alert_view(ProtocolCompensationAlertViewOverrides {
                    diagnostic: Some(d5),
                    ..ProtocolCompensationAlertViewOverrides::default()
                }),
            ),
        ),
        (
            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            6_u32,
            OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(
                build_protocol_compensation_alert_view(ProtocolCompensationAlertViewOverrides {
                    diagnostic: Some(d6),
                    protocol_anchor: Some(build_chain_pq_protocol_escalation_anchor(
                        ProtocolEscalationAnchorOverrides::default(),
                    )),
                    compensation_steps: None,
                }),
            ),
        ),
    ];

    for (expected_form, expected_attempts, view) in views {
        // Act
        let actual_form = view.form_descriptor();
        let actual_diag = view.diagnostic();

        // Assert
        assert_eq!(actual_form, expected_form);
        assert_eq!(actual_diag.attempt_count, expected_attempts);
    }
} // alert_view_projects_matching_form_descriptor_and_diagnostic_across_all_six_variants

/// Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-TRY-NEW-FORM-VIEW-MISMATCH, BRANCH-ALERT-TRY-NEW-INCOMPATIBLE-SCOPE, BRANCH-ALERT-TRY-NEW-TIMESTAMP-PRECEDES-ISSUE, BRANCH-ALERT-TRY-NEW-ATTEMPT-COUNT-OUT-OF-BOUNDS, BRANCH-ALERT-TRY-NEW-INCOMPATIBLE-JOB-STATE
/// Contract: OperatorEscalationAlertProduct::try_new refuses mismatched (form_descriptor, view) pairs, incompatible key scopes, timestamps preceding key issue time, out-of-bounds attempt counters (0 and 65536), and cross-incident durable job states.
/// Arrange: table of single-violation OperatorEscalationAlertProductConstructorParams instances covering form-view mismatch, incompatible scope, preceding timestamp, 0 attempts, 65536 attempts, and cross-incident job state.
/// Act: invoke OperatorEscalationAlertProduct::try_new on each case.
/// Assert: each case returns its exact whole OperatorEscalationDeclarationError variant.
#[test]
fn alert_try_new_refuses_form_view_mismatch_scope_timestamp_attempt_and_job_state_violations() {
    // Arrange
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        issued_at_unix_millis: Some(5_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        issued_at_unix_millis: Some(5_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let cases = [
        (
            "form_view_mismatch",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides::default(),
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::AlertFormViewMismatch {
                declared_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                view_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            },
        ),
        (
            "incompatible_scope",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(build_escalation_diagnostic_context(
                                    EscalationDiagnosticContextOverrides {
                                        idempotency_key: Some(comp_key),
                                        ..EscalationDiagnosticContextOverrides::default()
                                    },
                                )),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::IncompatibleIdempotencyScopeForIncident {
                incident_kind: super::OperatorEscalationIncidentKind::UnresolvableLease,
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            },
        ),
        (
            "timestamp_precedes_issue",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(build_escalation_diagnostic_context(
                                    EscalationDiagnosticContextOverrides {
                                        idempotency_key: Some(stage_key),
                                        escalated_at_unix_millis: Some(4_999),
                                        ..EscalationDiagnosticContextOverrides::default()
                                    },
                                )),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::EscalationTimestampPrecedesIssueTime {
                issued_at_unix_millis: 5_000,
                actual_unix_millis: 4_999,
            },
        ),
        (
            "zero_attempts",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(build_escalation_diagnostic_context(
                                    EscalationDiagnosticContextOverrides {
                                        attempt_count: Some(0),
                                        ..EscalationDiagnosticContextOverrides::default()
                                    },
                                )),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::AttemptCountOutOfBounds {
                attempt_count: 0,
                min_attempts: MIN_ESCALATION_ATTEMPT_COUNT,
                max_attempts: MAX_ESCALATION_ATTEMPT_COUNT,
            },
        ),
        (
            "excess_attempts",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(build_escalation_diagnostic_context(
                                    EscalationDiagnosticContextOverrides {
                                        attempt_count: Some(MAX_ESCALATION_ATTEMPT_COUNT + 1),
                                        ..EscalationDiagnosticContextOverrides::default()
                                    },
                                )),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::AttemptCountOutOfBounds {
                attempt_count: MAX_ESCALATION_ATTEMPT_COUNT + 1,
                min_attempts: MIN_ESCALATION_ATTEMPT_COUNT,
                max_attempts: MAX_ESCALATION_ATTEMPT_COUNT,
            },
        ),
        (
            "incompatible_job_state",
            build_operator_escalation_alert_product_constructor_params(
                OperatorEscalationAlertProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                    ),
                    view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                        build_host_unresolvable_lease_alert_view(
                            HostUnresolvableLeaseAlertViewOverrides {
                                diagnostic: Some(build_escalation_diagnostic_context(
                                    EscalationDiagnosticContextOverrides {
                                        durable_job_state: Some(
                                            EscalatedDurableJobState::CompensationHalted,
                                        ),
                                        ..EscalationDiagnosticContextOverrides::default()
                                    },
                                )),
                            },
                        ),
                    )),
                },
            ),
            OperatorEscalationDeclarationError::IncompatibleDurableJobStateForIncident {
                incident_kind: super::OperatorEscalationIncidentKind::UnresolvableLease,
                durable_job_state: EscalatedDurableJobState::CompensationHalted,
            },
        ),
    ];

    for (case_name, params, expected_err) in cases {
        // Act
        let outcome = OperatorEscalationAlertProduct::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "case {case_name}");
    }
} // alert_try_new_refuses_form_view_mismatch_scope_timestamp_attempt_and_job_state_violations
