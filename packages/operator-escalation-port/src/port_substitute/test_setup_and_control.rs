//! Unit tests for substitute setup validation, factory construction, state transitions, virtual clock control, snapshot filtering, and subject preparation in [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::declaration::{
    DegradedDependencyKind, EscalationProtocolProfile, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationIdentifier,
    OperatorEscalationIncidentKind, OperatorEscalationMemberDeclarationParamsOverrides,
    OperatorEscalationPlanParamsOverrides, OperatorRecoveryAction,
    build_operator_escalation_alert_product, build_operator_escalation_member_declaration,
    build_operator_escalation_plan_params,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParamsOverrides, build_operator_escalation_error,
};
use crate::port::{
    EscalateIncidentParamsOverrides, EscalateIncidentPayloadOverrides, IOperatorEscalationPort,
    OperatorEscalationInputOverrides, OperatorEscalationInvocationEnvelope,
    build_escalate_incident_params, build_escalate_incident_payload,
    build_operator_escalation_input,
};
use crate::reconcile::{
    EscalationDigestKeyMaterialOverrides, build_escalation_digest_key_material,
};

use super::interface::{
    IOperatorEscalationPortContractController, IOperatorEscalationPortContractSubjectFactory,
    OperatorEscalationPortSubstitute, OperatorEscalationSubstituteControlError,
    OperatorEscalationSubstituteMemberError, OperatorEscalationSubstituteSetupError,
    OperatorEscalationSubstituteState, OperatorEscalationSubstituteSubjectFactory,
};
use super::mock::{
    AdvanceEscalationSubstituteClockParamsOverrides,
    AdvanceEscalationSubstituteClockPayloadOverrides, EscalationSubstituteClockAdvancedOverrides,
    EscalationSubstituteFromFactoryParamsOverrides, EscalationSubstituteStateTransitionedOverrides,
    InspectEscalationSubstituteParamsOverrides, InspectEscalationSubstitutePayloadOverrides,
    OperatorEscalationPortSubstituteConstructorParamsOverrides,
    OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides,
    PrepareEscalationPortContractSubjectParamsOverrides,
    PrepareEscalationPortContractSubjectPayloadOverrides,
    TransitionEscalationSubstituteStateParamsOverrides,
    TransitionEscalationSubstituteStatePayloadOverrides,
    build_advance_escalation_substitute_clock_params,
    build_advance_escalation_substitute_clock_payload, build_escalation_substitute_clock_advanced,
    build_escalation_substitute_from_factory_params,
    build_escalation_substitute_state_transitioned, build_inspect_escalation_substitute_params,
    build_inspect_escalation_substitute_payload, build_operator_escalation_port_substitute,
    build_operator_escalation_port_substitute_constructor_params,
    build_operator_escalation_substitute_subject_factory,
    build_operator_escalation_substitute_subject_factory_constructor_params,
    build_prepare_escalation_port_contract_subject_params,
    build_prepare_escalation_port_contract_subject_payload,
    build_transition_escalation_substitute_state_params,
    build_transition_escalation_substitute_state_payload,
};
use super::test_harness::{assert_member_error, poll_ready_future};

/// Covers: XA-04@v2, BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP, BRANCH-SETUP-ALL-ZERO-DIGEST-SECRET, BRANCH-SETUP-EMPTY-OR-OVERSIZED-DIGEST-KEY, BRANCH-SETUP-OVERSIZED-TRANSCRIPT-CONTEXT
/// Contract: try_new on both OperatorEscalationPortSubstitute and OperatorEscalationSubstituteSubjectFactory refuses zero initial timestamps, all-zero digest secrets, empty or oversized digest keys, and oversized transcript contexts with their exact OperatorEscalationSubstituteSetupError variants.
/// Arrange: table of five invalid setup parameter pairs covering zero timestamp, all-zero key_secret, empty digest_key, oversized digest_key, and oversized transcript_context.
/// Act: invoke OperatorEscalationPortSubstitute::try_new and OperatorEscalationSubstituteSubjectFactory::try_new across every row.
/// Assert: both constructors return Err(expected_error) on every row.
#[test]
fn setup_rejects_invalid_timestamps_secrets_digest_keys_and_transcript_contexts() {
    // Arrange
    let oversized_key_len = MAX_DIGEST_KEY_BYTE_LENGTH + 1;
    let oversized_ctx_len = MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1;
    let all_zero_witness =
        build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
            key_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(vec![0_u8; 32]),
                },
            )),
            ..Default::default()
        });
    let empty_key_witness =
        build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
            digest_key: Some(Vec::new()),
            ..Default::default()
        });
    let oversized_key_witness =
        build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
            digest_key: Some(vec![0x22_u8; oversized_key_len]),
            ..Default::default()
        });
    let oversized_ctx_witness =
        build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
            transcript_context: Some(vec![0x44_u8; oversized_ctx_len]),
            ..Default::default()
        });
    let cases = [
        (
            "zero_initial_timestamp (BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP)",
            Some(0_u64),
            None,
            OperatorEscalationSubstituteSetupError::ZeroInitialTimestamp,
        ),
        (
            "all_zero_digest_secret (BRANCH-SETUP-ALL-ZERO-DIGEST-SECRET)",
            None,
            Some(all_zero_witness),
            OperatorEscalationSubstituteSetupError::AllZeroDigestSecretMaterial,
        ),
        (
            "empty_digest_key (BRANCH-SETUP-EMPTY-OR-OVERSIZED-DIGEST-KEY)",
            None,
            Some(empty_key_witness),
            OperatorEscalationSubstituteSetupError::EmptyDigestKey,
        ),
        (
            "oversized_digest_key (BRANCH-SETUP-EMPTY-OR-OVERSIZED-DIGEST-KEY)",
            None,
            Some(oversized_key_witness),
            OperatorEscalationSubstituteSetupError::DigestKeyExceedsMaximum {
                actual_bytes: oversized_key_len,
                max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        ),
        (
            "oversized_transcript_context (BRANCH-SETUP-OVERSIZED-TRANSCRIPT-CONTEXT)",
            None,
            Some(oversized_ctx_witness),
            OperatorEscalationSubstituteSetupError::TranscriptContextExceedsMaximum {
                actual_bytes: oversized_ctx_len,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
        ),
    ]
    .map(|(case_name, initial_ts, digest_witness, expected_error)| {
        let sub_params = build_operator_escalation_port_substitute_constructor_params(
            OperatorEscalationPortSubstituteConstructorParamsOverrides {
                initial_unix_millis: initial_ts,
                digest_witness: digest_witness.clone(),
                ..Default::default()
            },
        );
        let factory_params =
            build_operator_escalation_substitute_subject_factory_constructor_params(
                OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides {
                    default_initial_unix_millis: initial_ts,
                    digest_witness,
                    ..Default::default()
                },
            );
        (case_name, sub_params, factory_params, expected_error)
    });

    for (case_name, sub_params, factory_params, expected_error) in cases {
        // Act
        let sub_res = OperatorEscalationPortSubstitute::try_new(sub_params);
        let factory_res = OperatorEscalationSubstituteSubjectFactory::try_new(factory_params);

        // Assert
        assert_eq!(sub_res.err(), Some(expected_error), "{case_name}");
        assert_eq!(factory_res, Err(expected_error), "{case_name}");
    }
} // setup_rejects_invalid_timestamps_secrets_digest_keys_and_transcript_contexts

/// Covers: XA-04@v2, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY
/// Contract: valid setup seals OperatorEscalationPortSubstitute and OperatorEscalationSubstituteSubjectFactory, and from_subject_factory honors declaration_override, initial_state, and NonZeroU64 timestamp infallibly.
/// Arrange: valid factory params and a single-form declaration_override for HostProcessUnresolvableLease.
/// Act: construct factory via try_new, inspect all factory accessors, and construct a substitute via from_subject_factory.
/// Assert: factory accessors match inputs and substitute snapshot reflects overridden declaration, initial state, timestamp, and empty tables.
#[test]
fn valid_setup_and_from_subject_factory_initialize_expected_state() {
    // Arrange
    let factory_params = build_operator_escalation_substitute_subject_factory_constructor_params(
        OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides {
            default_initial_unix_millis: Some(1_700_000_001_000),
            degraded_dependency: Some(DegradedDependencyKind::ChainRpcQuorum),
            recovery_action: Some(OperatorRecoveryAction::RestoreQuorumRpcConnectivity),
            ..Default::default()
        },
    );
    let narrowed = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ])),
            ..Default::default()
        },
    );
    let custom_ts = NonZeroU64::new(1_700_000_099_000).expect("nonzero");

    // Act
    let factory =
        OperatorEscalationSubstituteSubjectFactory::try_new(factory_params).expect("valid");
    let sub = OperatorEscalationPortSubstitute::from_subject_factory(
        build_escalation_substitute_from_factory_params(
            EscalationSubstituteFromFactoryParamsOverrides {
                factory: Some(factory.clone()),
                declaration_override: Some(Some(narrowed.clone())),
                initial_state: Some(OperatorEscalationSubstituteState::SinkPolicyValueRejected),
                initial_unix_millis: Some(custom_ts),
            },
        ),
    );
    let snapshot = sub.inspect_snapshot(
        build_inspect_escalation_substitute_params(
            InspectEscalationSubstituteParamsOverrides::default(),
        ),
        build_inspect_escalation_substitute_payload(InspectEscalationSubstitutePayloadOverrides),
    );

    // Assert
    assert_eq!(
        factory.declaration().identifier(),
        OperatorEscalationIdentifier::Ipc
    );
    assert_eq!(factory.default_initial_unix_millis(), 1_700_000_001_000);
    assert_eq!(
        factory.default_initial_nonzero_unix_millis().get(),
        1_700_000_001_000
    );
    assert_eq!(factory.timing_policy().lease_duration_millis(), 5_000);
    assert_eq!(factory.timing_policy().retention_duration_millis(), 60_000);
    assert_eq!(
        factory.digest_witness().key_secret.form_descriptor(),
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }
    );
    assert_eq!(
        factory.degraded_dependency(),
        DegradedDependencyKind::ChainRpcQuorum
    );
    assert_eq!(
        factory.recovery_action(),
        OperatorRecoveryAction::RestoreQuorumRpcConnectivity
    );
    assert_eq!(snapshot.declaration, narrowed);
    assert_eq!(
        snapshot.active_state,
        OperatorEscalationSubstituteState::SinkPolicyValueRejected
    );
    assert_eq!(snapshot.current_unix_millis, 1_700_000_099_000);
    assert_eq!(snapshot.last_issued_fencing_token, None);
    assert_eq!(snapshot.in_flight_lease_count, 0);
    assert_eq!(snapshot.settled_observed_failure_count, 0);
    assert!(snapshot.recorded_incidents.is_empty());
} // valid_setup_and_from_subject_factory_initialize_expected_state

/// Covers: XA-04@v2, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-VIRTUAL-CLOCK-OVERFLOW
/// Contract: transition_service_state and advance_virtual_clock update state and virtual time atomically, refuse u64 overflow without mutation, and match IOperatorEscalationPortContractController behavior.
/// Arrange: Healthy substitute initialized at 1_700_000_000_000.
/// Act: transition state via direct method and controller trait, advance clock validly via both, then attempt u64::MAX delta overflow via both.
/// Assert: transitions return previous/active states, valid advances accumulate cleanly, direct overflow returns VirtualClockOverflow, controller overflow returns PreEffectFailure with downcastable LeaseDeadlineArithmeticOverflow, and clock remains unchanged after overflow.
#[test]
fn control_methods_transition_state_advance_clock_and_refuse_overflow() {
    // Arrange
    let sub = build_operator_escalation_port_substitute(
        OperatorEscalationPortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(1_700_000_000_000),
            ..Default::default()
        },
    );
    let payload_state = build_transition_escalation_substitute_state_payload(
        TransitionEscalationSubstituteStatePayloadOverrides,
    );
    let payload_clock = build_advance_escalation_substitute_clock_payload(
        AdvanceEscalationSubstituteClockPayloadOverrides,
    );

    // Act
    let t1 = sub.transition_service_state(
        build_transition_escalation_substitute_state_params(
            TransitionEscalationSubstituteStateParamsOverrides {
                target_state: Some(
                    OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect,
                ),
            },
        ),
        payload_state,
    );
    let t2 = sub
        .transition_subject_state(
            build_transition_escalation_substitute_state_params(
                TransitionEscalationSubstituteStateParamsOverrides::default(),
            ),
            payload_state,
        )
        .expect("controller transition succeeds");
    let c1 = sub
        .advance_virtual_clock(
            build_advance_escalation_substitute_clock_params(
                AdvanceEscalationSubstituteClockParamsOverrides {
                    delta_millis: Some(1_500),
                },
            ),
            payload_clock,
        )
        .expect("direct clock advance succeeds");
    let c2 = sub
        .advance_subject_clock(
            build_advance_escalation_substitute_clock_params(
                AdvanceEscalationSubstituteClockParamsOverrides {
                    delta_millis: Some(500),
                },
            ),
            payload_clock,
        )
        .expect("controller clock advance succeeds");
    let max_clock_params = build_advance_escalation_substitute_clock_params(
        AdvanceEscalationSubstituteClockParamsOverrides {
            delta_millis: Some(u64::MAX),
        },
    );
    let direct_overflow = sub.advance_virtual_clock(max_clock_params, payload_clock);
    let controller_overflow = sub.advance_subject_clock(max_clock_params, payload_clock);
    let snap = sub.inspect_snapshot(
        build_inspect_escalation_substitute_params(
            InspectEscalationSubstituteParamsOverrides::default(),
        ),
        build_inspect_escalation_substitute_payload(InspectEscalationSubstitutePayloadOverrides),
    );

    // Assert
    assert_eq!(
        t1,
        build_escalation_substitute_state_transitioned(
            EscalationSubstituteStateTransitionedOverrides {
                previous_state: Some(OperatorEscalationSubstituteState::Healthy),
                active_state: Some(
                    OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect
                ),
            },
        )
    );
    assert_eq!(
        t2,
        build_escalation_substitute_state_transitioned(
            EscalationSubstituteStateTransitionedOverrides {
                previous_state: Some(
                    OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect
                ),
                active_state: Some(OperatorEscalationSubstituteState::Healthy),
            },
        )
    );
    assert_eq!(
        c1,
        build_escalation_substitute_clock_advanced(EscalationSubstituteClockAdvancedOverrides {
            previous_unix_millis: Some(1_700_000_000_000),
            current_unix_millis: Some(1_700_000_001_500),
        })
    );
    assert_eq!(c2, 1_700_000_002_000);
    assert_eq!(
        direct_overflow,
        Err(
            OperatorEscalationSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: 1_700_000_002_000,
                delta_millis: u64::MAX,
            }
        )
    );
    let ctrl_err = controller_overflow.expect_err("controller overflow fails");
    let expected_member =
        OperatorEscalationSubstituteMemberError::LeaseDeadlineArithmeticOverflow {
            granted_at_unix_millis: 1_700_000_002_000,
            lease_duration_millis: u64::MAX,
        };
    let expected_ctrl_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                expected_member,
            ))),
            idempotency_key: Some(None),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_member_error(&ctrl_err, &expected_ctrl_err, &expected_member);
    assert_eq!(snap.current_unix_millis, 1_700_000_002_000);
} // control_methods_transition_state_advance_clock_and_refuse_overflow

/// Covers: XA-04@v2, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL
/// Contract: inspect_snapshot projects filtered or complete settled RecordedEscalatedIncident entries alongside accurate in_flight_lease_count and settled_observed_failure_count.
/// Arrange: substitute holding one HostOnly UnresolvableLease incident, one BaseEvm CompensationFailure incident, one unsettled in-flight lease, and one settled observed failure.
/// Act: invoke inspect_snapshot unfiltered, filtered by incident_kind, filtered by protocol_profile, and filtered by both.
/// Assert: counts match (1 in-flight, 1 observed failure) and recorded_incidents contains exclusively the entries matching the supplied filters.
#[test]
fn inspect_snapshot_filters_incidents_and_reports_lease_and_observed_counts() {
    // Arrange
    let sub = build_operator_escalation_port_substitute(Default::default());
    let [host_key, in_flight_key, observed_key] = [0x11_u8, 0x33_u8, 0x44_u8].map(|fill| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([fill; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        })
    });
    let evm_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        correlation_id: Some([0x22_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..Default::default()
    });
    let host_params = build_escalate_incident_params(EscalateIncidentParamsOverrides::default());
    let evm_params = build_escalate_incident_params(EscalateIncidentParamsOverrides {
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_incident_kind: Some(OperatorEscalationIncidentKind::CompensationFailure),
                expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
            },
        )),
    });
    let host_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides::default(),
    );
    let evm_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert,
            ),
            view: None,
        },
    );
    for (params, key, alert) in [
        (host_params, host_key, host_alert.clone()),
        (evm_params, evm_key, evm_alert),
    ] {
        let _ = poll_ready_future(sub.escalate_incident(
            params,
            build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                    build_operator_escalation_input(OperatorEscalationInputOverrides {
                        incident_alert: Some(alert),
                    }),
                )),
            }),
        ))
        .expect("incident records");
    }
    let state_payload = build_transition_escalation_substitute_state_payload(
        TransitionEscalationSubstituteStatePayloadOverrides,
    );
    for (target_state, key) in [
        (
            OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord,
            in_flight_key,
        ),
        (
            OperatorEscalationSubstituteState::ObservedServiceRejectionSettled,
            observed_key,
        ),
    ] {
        let _ = sub.transition_service_state(
            build_transition_escalation_substitute_state_params(
                TransitionEscalationSubstituteStateParamsOverrides {
                    target_state: Some(target_state),
                },
            ),
            state_payload,
        );
        let _ = poll_ready_future(sub.escalate_incident(
            host_params,
            build_escalate_incident_payload(EscalateIncidentPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
                    build_operator_escalation_input(OperatorEscalationInputOverrides {
                        incident_alert: Some(host_alert.clone()),
                    }),
                )),
            }),
        ))
        .expect_err("fault state settles or interrupts");
    }
    let snap_payload =
        build_inspect_escalation_substitute_payload(InspectEscalationSubstitutePayloadOverrides);
    let filter_cases = [
        ("unfiltered", None, None, vec![host_key, evm_key]),
        (
            "by_kind",
            Some(Some(OperatorEscalationIncidentKind::CompensationFailure)),
            None,
            vec![evm_key],
        ),
        (
            "by_profile",
            None,
            Some(Some(EscalationProtocolProfile::HostOnly)),
            vec![host_key],
        ),
        (
            "by_both_empty",
            Some(Some(OperatorEscalationIncidentKind::CompensationFailure)),
            Some(Some(EscalationProtocolProfile::HostOnly)),
            Vec::new(),
        ),
    ];

    for (case_name, incident_kind_filter, protocol_profile_filter, expected_keys) in filter_cases {
        // Act
        let snapshot = sub.inspect_snapshot(
            build_inspect_escalation_substitute_params(
                InspectEscalationSubstituteParamsOverrides {
                    incident_kind_filter,
                    protocol_profile_filter,
                },
            ),
            snap_payload,
        );

        // Assert
        assert_eq!(snapshot.in_flight_lease_count, 1, "{case_name}");
        assert_eq!(snapshot.settled_observed_failure_count, 1, "{case_name}");
        let actual_keys: Vec<_> = snapshot.recorded_incidents.keys().copied().collect();
        let sorted_expected: Vec<_> = BTreeSet::from_iter(expected_keys).into_iter().collect();
        assert_eq!(actual_keys, sorted_expected, "{case_name}");
    }
} // inspect_snapshot_filters_incidents_and_reports_lease_and_observed_counts

/// Covers: XA-04@v2, BRANCH-FACTORY-PREPARE-ZERO-INITIAL-TIMESTAMP, BRANCH-FACTORY-PREPARE-PORT-CONTRACT-SUBJECT
/// Contract: prepare_port_contract_subject refuses initial_unix_millis == 0 with ValueRefusal wrapping ZeroInitialTimestamp and constructs isolated Healthy subjects sharing the substitute as both port and fault_controller on nonzero timestamps.
/// Arrange: validated OperatorEscalationSubstituteSubjectFactory and a narrowed declaration override.
/// Act: call prepare_port_contract_subject with timestamp 0 and with timestamp 1_700_000_050_000 and declaration override.
/// Assert: timestamp 0 fails with ValueRefusal downcastable to ZeroInitialTimestamp; nonzero succeeds with overridden declaration, current_unix_millis, Some(fault_controller), digest_witness, and timing_policy.
#[test]
fn subject_factory_prepares_isolated_subjects_and_refuses_zero_timestamp() {
    // Arrange
    let factory = build_operator_escalation_substitute_subject_factory(Default::default());
    let narrowed = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
            ])),
            ..Default::default()
        },
    );
    let prep_payload = build_prepare_escalation_port_contract_subject_payload(
        PrepareEscalationPortContractSubjectPayloadOverrides,
    );

    // Act
    let zero_res = poll_ready_future(factory.prepare_port_contract_subject(
        build_prepare_escalation_port_contract_subject_params(
            PrepareEscalationPortContractSubjectParamsOverrides {
                initial_unix_millis: Some(0),
                ..Default::default()
            },
        ),
        prep_payload,
    ));
    let prepared = poll_ready_future(factory.prepare_port_contract_subject(
        build_prepare_escalation_port_contract_subject_params(
            PrepareEscalationPortContractSubjectParamsOverrides {
                declaration_override: Some(Some(narrowed.clone())),
                initial_unix_millis: Some(1_700_000_050_000),
            },
        ),
        prep_payload,
    ))
    .expect("valid preparation succeeds");

    // Assert
    let zero_err = zero_res.expect_err("zero timestamp rejected");
    let expected_zero_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::ValueRefusal),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationSubstituteSetupError::ZeroInitialTimestamp,
            ))),
            idempotency_key: Some(None),
            escalated_capability: Some(None),
            ..Default::default()
        });
    assert_member_error(
        &zero_err,
        &expected_zero_err,
        &OperatorEscalationSubstituteSetupError::ZeroInitialTimestamp,
    );
    assert_eq!(prepared.declaration, narrowed);
    assert_eq!(prepared.current_unix_millis, 1_700_000_050_000);
    assert!(prepared.fault_controller.is_some());
    assert_eq!(prepared.digest_witness, *factory.digest_witness());
    assert_eq!(prepared.timing_policy, factory.timing_policy());
} // subject_factory_prepares_isolated_subjects_and_refuses_zero_timestamp
