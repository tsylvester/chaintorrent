//! Unit tests for closed identifier spellings, canonical ordering, secret-free `Debug`/`Display`, error `source()` delegation, and `mock.rs` builders in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParamsOverrides,
    IdempotencyPrimitiveError, ObservedSettlementFactKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};

use crate::call::OperatorEscalationContractError;
use crate::declaration::{
    EscalationProtocolProfile, OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
    OperatorEscalationIncidentKind,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationErrorCause,
    OperatorEscalationErrorConstructorParamsOverrides, OperatorEscalationRefusalKind,
    build_operator_escalation_error,
};
use crate::reconcile::{
    EscalationDigestKeyMaterialOverrides, build_escalation_digest_key_material,
    build_operator_escalation_reconcile_error_return,
};

use super::interface::{
    OperatorEscalationPortContractCheck, OperatorEscalationPortContractFaultCoverage,
    OperatorEscalationPortContractViolation, OperatorEscalationSubstituteControlError,
    OperatorEscalationSubstituteMemberError, OperatorEscalationSubstituteSetupError,
    OperatorEscalationSubstituteState, RunOperatorEscalationPortContractFn,
};
use super::mock::{
    AdvanceEscalationSubstituteClockParamsOverrides,
    EscalationSubstituteFromFactoryParamsOverrides, InspectEscalationSubstituteParamsOverrides,
    OperatorEscalationPortContractReportOverrides,
    OperatorEscalationPortContractRunnerDepsOverrides,
    OperatorEscalationPortContractRunnerParamsOverrides,
    OperatorEscalationPortContractRunnerPayloadOverrides,
    OperatorEscalationPortSubstituteConstructorParamsOverrides,
    OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides,
    PrepareEscalationPortContractSubjectParamsOverrides,
    PreparedEscalationPortContractSubjectOverrides,
    TransitionEscalationSubstituteStateParamsOverrides,
    build_advance_escalation_substitute_clock_params,
    build_escalation_substitute_from_factory_params, build_inspect_escalation_substitute_params,
    build_operator_escalation_port_contract_report,
    build_operator_escalation_port_contract_runner_deps,
    build_operator_escalation_port_contract_runner_params,
    build_operator_escalation_port_contract_runner_payload,
    build_operator_escalation_port_substitute,
    build_operator_escalation_port_substitute_constructor_params,
    build_operator_escalation_substitute_subject_factory,
    build_operator_escalation_substitute_subject_factory_constructor_params,
    build_prepare_escalation_port_contract_subject_params,
    build_prepared_escalation_port_contract_subject,
    build_transition_escalation_substitute_state_params,
    mock_run_operator_escalation_port_contract,
};
use super::test_harness::poll_ready_future;

/// Covers: XA-04@v4, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// Contract: every closed variant of OperatorEscalationSubstituteState, OperatorEscalationPortContractFaultCoverage, and OperatorEscalationPortContractCheck maps to its distinct canonical snake-case spelling.
/// Arrange: ALL slices for all three closed identifier enums.
/// Act: project name() across each ALL slice and collect into BTreeSet.
/// Assert: every slice matches its declared spelling list with zero duplicate names.
#[test]
fn closed_substitute_identifiers_map_to_canonical_distinct_spellings() {
    // Arrange
    let states = OperatorEscalationSubstituteState::ALL;
    let coverages = OperatorEscalationPortContractFaultCoverage::ALL;
    let checks = OperatorEscalationPortContractCheck::ALL;

    // Act
    let state_names = states.map(OperatorEscalationSubstituteState::name);
    let coverage_names = coverages.map(OperatorEscalationPortContractFaultCoverage::name);
    let check_names = checks.map(OperatorEscalationPortContractCheck::name);

    // Assert
    assert_eq!(
        state_names,
        [
            "healthy",
            "channel_unavailable_before_effect",
            "sink_policy_value_rejected",
            "interrupted_in_flight_before_record",
            "response_lost_after_sink_commit",
            "post_settlement_notification_failed",
            "observed_service_rejection_settled",
        ]
    );
    assert_eq!(
        coverage_names,
        [
            "full_fault_and_lease_injection",
            "live_service_reachable_only",
        ]
    );
    assert_eq!(
        check_names,
        [
            "producer_and_consumer_baseline_conformance",
            "fresh_deduplication_and_resume_by_key_replay",
            "key_payload_mismatch_and_plan_form_refusal",
            "reconcile_absent_probe_and_fenced_retry_delivery",
            "live_lease_conflict_and_lapsed_recovery",
            "outer_edge_dispositions_and_data_only_replayed_failure",
        ]
    );
    assert_eq!(BTreeSet::from(state_names).len(), states.len());
    assert_eq!(BTreeSet::from(coverage_names).len(), coverages.len());
    assert_eq!(BTreeSet::from(check_names).len(), checks.len());
} // closed_substitute_identifiers_map_to_canonical_distinct_spellings

/// Covers: XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set ALL slices are strictly ascending under Ord and ordered parameter/report structs sort deterministically in BTreeSet.
/// Arrange: ALL slices and reversed pairs of every ordered params and report struct.
/// Act: collect ALL slices and struct pairs into BTreeSet instances.
/// Assert: BTreeSet iteration reproduces each ALL slice in order and orders each struct pair lexicographically.
#[test]
fn closed_sets_and_ordered_params_maintain_deterministic_ord() {
    // Arrange
    let mut states_reversed = OperatorEscalationSubstituteState::ALL;
    states_reversed.reverse();
    let mut coverages_reversed = OperatorEscalationPortContractFaultCoverage::ALL;
    coverages_reversed.reverse();
    let mut checks_reversed = OperatorEscalationPortContractCheck::ALL;
    checks_reversed.reverse();
    let t1 = build_transition_escalation_substitute_state_params(
        TransitionEscalationSubstituteStateParamsOverrides::default(),
    );
    let t2 = build_transition_escalation_substitute_state_params(
        TransitionEscalationSubstituteStateParamsOverrides {
            target_state: Some(OperatorEscalationSubstituteState::SinkPolicyValueRejected),
        },
    );
    let c1 = build_advance_escalation_substitute_clock_params(
        AdvanceEscalationSubstituteClockParamsOverrides {
            delta_millis: Some(100),
        },
    );
    let c2 = build_advance_escalation_substitute_clock_params(
        AdvanceEscalationSubstituteClockParamsOverrides {
            delta_millis: Some(500),
        },
    );
    let i1 = build_inspect_escalation_substitute_params(
        InspectEscalationSubstituteParamsOverrides::default(),
    );
    let i2 =
        build_inspect_escalation_substitute_params(InspectEscalationSubstituteParamsOverrides {
            incident_kind_filter: Some(Some(OperatorEscalationIncidentKind::UnresolvableLease)),
            protocol_profile_filter: Some(Some(EscalationProtocolProfile::BaseEvm)),
        });
    let p1 = build_prepare_escalation_port_contract_subject_params(
        PrepareEscalationPortContractSubjectParamsOverrides {
            initial_unix_millis: Some(1_000),
            ..Default::default()
        },
    );
    let p2 = build_prepare_escalation_port_contract_subject_params(
        PrepareEscalationPortContractSubjectParamsOverrides {
            initial_unix_millis: Some(2_000),
            ..Default::default()
        },
    );
    let r1 = build_operator_escalation_port_contract_runner_params(
        OperatorEscalationPortContractRunnerParamsOverrides {
            sample_count_per_form: Some(2),
            ..Default::default()
        },
    );
    let r2 = build_operator_escalation_port_contract_runner_params(
        OperatorEscalationPortContractRunnerParamsOverrides {
            sample_count_per_form: Some(4),
            fault_coverage: Some(
                OperatorEscalationPortContractFaultCoverage::LiveServiceReachableOnly,
            ),
            ..Default::default()
        },
    );
    let rep1 = build_operator_escalation_port_contract_report(
        OperatorEscalationPortContractReportOverrides {
            verified_checks: Some(BTreeSet::from([
                OperatorEscalationPortContractCheck::ProducerAndConsumerBaselineConformance,
            ])),
            verified_case_count: Some(1),
            ..Default::default()
        },
    );
    let rep2 = build_operator_escalation_port_contract_report(
        OperatorEscalationPortContractReportOverrides {
            verified_case_count: Some(10),
            ..Default::default()
        },
    );

    // Act
    let state_set: Vec<_> = BTreeSet::from(states_reversed).into_iter().collect();
    let coverage_set: Vec<_> = BTreeSet::from(coverages_reversed).into_iter().collect();
    let check_set: Vec<_> = BTreeSet::from(checks_reversed).into_iter().collect();
    let ordered_t: Vec<_> = BTreeSet::from([t2, t1]).into_iter().collect();
    let ordered_c: Vec<_> = BTreeSet::from([c2, c1]).into_iter().collect();
    let ordered_i: Vec<_> = BTreeSet::from([i2, i1]).into_iter().collect();
    let ordered_p: Vec<_> = BTreeSet::from([p2.clone(), p1.clone()])
        .into_iter()
        .collect();
    let ordered_r: Vec<_> = BTreeSet::from([r2, r1]).into_iter().collect();
    let ordered_rep: Vec<_> = BTreeSet::from([rep2.clone(), rep1.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(state_set, OperatorEscalationSubstituteState::ALL);
    assert_eq!(
        coverage_set,
        OperatorEscalationPortContractFaultCoverage::ALL
    );
    assert_eq!(check_set, OperatorEscalationPortContractCheck::ALL);
    assert_eq!(ordered_t, vec![t1, t2]);
    assert_eq!(ordered_c, vec![c1, c2]);
    assert_eq!(ordered_i, vec![i1, i2]);
    assert_eq!(ordered_p, vec![p1, p2]);
    assert_eq!(ordered_r, vec![r1, r2]);
    assert_eq!(ordered_rep, vec![rep1, rep2]);
} // closed_sets_and_ordered_params_maintain_deterministic_ord

/// Covers: XA-04@v4, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across substitute, params, factory, prepared subject, runner deps, and error types emit metadata and form descriptors without leaking raw secret, digest_key, or transcript_context bytes.
/// Arrange: recognizable ASCII secret/key/context sentinels inside EscalationDigestKeyMaterial wired through all substitute, factory, subject, and deps structs plus all error types.
/// Act: format every struct with Debug and every error type with Debug and Display.
/// Assert: formatted output includes type/metadata labels and omits every secret/key/context sentinel string.
#[test]
fn debug_and_display_emit_metadata_only_and_never_expose_raw_secrets() {
    // Arrange
    let sentinel_secret = "RAW_SECRET_MATERIAL_32_BYTES!!!!";
    let sentinel_key = "RAW_DIGEST_KEY_SENTINEL_MARKER";
    let sentinel_ctx = "RAW_TRANSCRIPT_CTX_SENTINEL_MARKER";
    let witness = build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
        key_secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(sentinel_secret.as_bytes().to_vec()),
            },
        )),
        digest_key: Some(sentinel_key.as_bytes().to_vec()),
        transcript_context: Some(sentinel_ctx.as_bytes().to_vec()),
    });
    let sub_params = build_operator_escalation_port_substitute_constructor_params(
        OperatorEscalationPortSubstituteConstructorParamsOverrides {
            digest_witness: Some(witness.clone()),
            ..Default::default()
        },
    );
    let factory_params = build_operator_escalation_substitute_subject_factory_constructor_params(
        OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides {
            digest_witness: Some(witness.clone()),
            ..Default::default()
        },
    );
    let sub = build_operator_escalation_port_substitute(
        OperatorEscalationPortSubstituteConstructorParamsOverrides {
            digest_witness: Some(witness.clone()),
            ..Default::default()
        },
    );
    let factory = build_operator_escalation_substitute_subject_factory(
        OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides {
            digest_witness: Some(witness.clone()),
            ..Default::default()
        },
    );
    let from_factory = build_escalation_substitute_from_factory_params(
        EscalationSubstituteFromFactoryParamsOverrides {
            factory: Some(factory.clone()),
            ..Default::default()
        },
    );
    let prepared = build_prepared_escalation_port_contract_subject(
        Arc::new(sub.clone()),
        PreparedEscalationPortContractSubjectOverrides {
            digest_witness: Some(witness),
            fault_controller: Some(Some(Arc::new(sub.clone()))),
            ..Default::default()
        },
    );
    let runner_deps = build_operator_escalation_port_contract_runner_deps(
        Arc::new(factory.clone()),
        OperatorEscalationPortContractRunnerDepsOverrides,
    );
    let setup_err = OperatorEscalationSubstituteSetupError::TranscriptContextExceedsMaximum {
        actual_bytes: 40_000,
        max_bytes: 32_768,
    };
    let control_err = OperatorEscalationSubstituteControlError::VirtualClockOverflow {
        current_unix_millis: u64::MAX,
        delta_millis: 1,
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x22_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..Default::default()
    });
    let member_errs = [
        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
        OperatorEscalationSubstituteMemberError::SinkIntakePolicyRejected,
        OperatorEscalationSubstituteMemberError::InFlightDeliveryInterrupted,
        OperatorEscalationSubstituteMemberError::PostCommitAcknowledgementLost,
        OperatorEscalationSubstituteMemberError::OperatorSurfaceNotificationFailed,
        OperatorEscalationSubstituteMemberError::ObservedCounterpartyRejectionSettled {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        },
        OperatorEscalationSubstituteMemberError::UnknownResumeKey {
            idempotency_key: key,
        },
        OperatorEscalationSubstituteMemberError::SupersededReconcileFencingToken {
            presented_token: FencingToken::initial(),
            active_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(2),
            }),
        },
        OperatorEscalationSubstituteMemberError::FencingSequenceExhausted {
            last_issued_token: FencingToken::initial(),
        },
        OperatorEscalationSubstituteMemberError::LeaseDeadlineArithmeticOverflow {
            granted_at_unix_millis: u64::MAX,
            lease_duration_millis: 5_000,
        },
    ];
    let violation = OperatorEscalationPortContractViolation::ErrorClassificationMismatch {
        check: OperatorEscalationPortContractCheck::OuterEdgeDispositionsAndDataOnlyReplayedFailure,
        expected_disposition: OperatorEscalationDisposition::ValueRefusal,
        actual_disposition: OperatorEscalationDisposition::PreEffectFailure,
        expected_refusal: Some(OperatorEscalationRefusalKind::KeyPayload),
        actual_refusal: Some(OperatorEscalationRefusalKind::LiveLease),
    };

    // Act
    let mut rendered = vec![
        format!("{sub_params:?}"),
        format!("{factory_params:?}"),
        format!("{sub:?}"),
        format!("{factory:?}"),
        format!("{from_factory:?}"),
        format!("{prepared:?}"),
        format!("{runner_deps:?}"),
        format!("{setup_err:?} | {setup_err}"),
        format!("{control_err:?} | {control_err}"),
        format!("{violation:?} | {violation}"),
    ];
    for err in member_errs {
        rendered.push(format!("{err:?} | {err}"));
    }

    // Assert
    for text in &rendered {
        assert!(!text.contains(sentinel_secret), "leaked secret in: {text}");
        assert!(!text.contains(sentinel_key), "leaked digest key in: {text}");
        assert!(!text.contains(sentinel_ctx), "leaked context in: {text}");
    }
    assert!(rendered[2].contains("OperatorEscalationPortSubstitute"));
    assert!(rendered[2].contains("healthy"));
    assert!(rendered[5].contains("PreparedEscalationPortContractSubject"));
    assert!(rendered[6].contains("OperatorEscalationPortContractRunnerDeps"));
    assert!(rendered[9].contains("outer_edge_dispositions_and_data_only_replayed_failure"));
    assert!(rendered[9].contains("key_payload_mismatch"));
} // debug_and_display_emit_metadata_only_and_never_expose_raw_secrets

fn assert_violation_source<E: Error + PartialEq + std::fmt::Debug + 'static>(
    violation: &OperatorEscalationPortContractViolation,
    expected: &E,
) {
    assert_eq!(
        violation.source().and_then(|s| s.downcast_ref::<E>()),
        Some(expected)
    );
}

/// Covers: XA-04@v4, BRANCH-VIOLATION-AND-ERROR-SOURCE-DELEGATION
/// Contract: Error::source returns Some(inner) on all eight upstream variants of OperatorEscalationPortContractViolation and None on all local setup, control, member, and protocol-assertion variants.
/// Arrange: all eight upstream violation variants, all six local violation variants, plus setup, control, and member errors.
/// Act: inspect std::error::Error::source and downcast each upstream source to its exact concrete error type.
/// Assert: every upstream variant downcasts cleanly to its wrapped error and every local variant returns None.
#[test]
fn error_source_delegates_on_upstream_variants_and_returns_none_locally() {
    // Arrange
    let expected_esc =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
            ))),
            idempotency_key: Some(None),
            escalated_capability: Some(None),
            ..Default::default()
        });
    let expected_store = build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());
    let expected_contract_err = OperatorEscalationContractError::SampleCountOutOfBounds {
        actual_samples: 0,
        min_samples: 1,
        max_samples: 256,
    };
    let expected_reconcile_err = build_operator_escalation_reconcile_error_return(None);
    let check = OperatorEscalationPortContractCheck::ReconcileAbsentProbeAndFencedRetryDelivery;
    let baseline = OperatorEscalationPortContractViolation::BaselineCallContract(Box::new(
        OperatorEscalationContractError::SampleCountOutOfBounds {
            actual_samples: 0,
            min_samples: 1,
            max_samples: 256,
        },
    ));
    let esc_violations = [
        OperatorEscalationPortContractViolation::SubjectPreparation {
            check,
            source: Box::new(build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                    ))),
                    idempotency_key: Some(None),
                    escalated_capability: Some(None),
                    ..Default::default()
                },
            )),
        },
        OperatorEscalationPortContractViolation::FaultOrClockControl {
            check,
            source: Box::new(build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                    ))),
                    idempotency_key: Some(None),
                    escalated_capability: Some(None),
                    ..Default::default()
                },
            )),
        },
        OperatorEscalationPortContractViolation::UnexpectedEscalationError {
            check,
            source: Box::new(build_operator_escalation_error(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                        OperatorEscalationSubstituteMemberError::IpcChannelUnavailable,
                    ))),
                    idempotency_key: Some(None),
                    escalated_capability: Some(None),
                    ..Default::default()
                },
            )),
        },
    ];
    let unexp_rec = OperatorEscalationPortContractViolation::UnexpectedReconcileError {
        check,
        source: Box::new(build_operator_escalation_reconcile_error_return(None)),
    };
    let store_seed = OperatorEscalationPortContractViolation::IdempotencyStoreSeed {
        check,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides::default(),
        )),
    };
    let decl_inv = OperatorEscalationPortContractViolation::DeclarationInvariant {
        check,
        source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
    };
    let prim_inv = OperatorEscalationPortContractViolation::IdempotencyPrimitiveInvariant {
        check,
        source: IdempotencyPrimitiveError::ZeroFencingToken,
    };
    let local_violations = [
        OperatorEscalationPortContractViolation::SampleCountOutOfBounds {
            actual_samples: 0,
            min_samples: 1,
            max_samples: 256,
        },
        OperatorEscalationPortContractViolation::ZeroInitialTimestampConfigured,
        OperatorEscalationPortContractViolation::MissingFaultControllerForFullCoverage,
        OperatorEscalationPortContractViolation::ExpectedRefusalMissing {
            check,
            expected_disposition: OperatorEscalationDisposition::ValueRefusal,
            expected_refusal: None,
        },
        OperatorEscalationPortContractViolation::ErrorClassificationMismatch {
            check,
            expected_disposition: OperatorEscalationDisposition::ValueRefusal,
            actual_disposition: OperatorEscalationDisposition::PreEffectFailure,
            expected_refusal: None,
            actual_refusal: None,
        },
        OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
    ];

    // Act
    let local_sources: Vec<_> = local_violations.iter().map(Error::source).collect();
    let setup_source = OperatorEscalationSubstituteSetupError::ZeroInitialTimestamp.source();
    let control_source = OperatorEscalationSubstituteControlError::VirtualClockOverflow {
        current_unix_millis: u64::MAX,
        delta_millis: 1,
    }
    .source();
    let member_source = OperatorEscalationSubstituteMemberError::IpcChannelUnavailable.source();

    // Assert
    assert_violation_source(&baseline, &expected_contract_err);
    for violation in &esc_violations {
        assert_violation_source(violation, &expected_esc);
    }
    assert_violation_source(&unexp_rec, &expected_reconcile_err);
    assert_violation_source(&store_seed, &expected_store);
    assert_violation_source(
        &decl_inv,
        &OperatorEscalationDeclarationError::EmptyProductEncoding,
    );
    assert_violation_source(&prim_inv, &IdempotencyPrimitiveError::ZeroFencingToken);
    for src in local_sources {
        assert!(src.is_none());
    }
    assert!(setup_source.is_none());
    assert!(control_source.is_none());
    assert!(member_source.is_none());
} // error_source_delegates_on_upstream_variants_and_returns_none_locally

/// Covers: XA-04@v4
/// Contract: mock_run_operator_escalation_port_contract conforms to RunOperatorEscalationPortContractFn and returns a valid report covering all six checks.
/// Arrange: build_operator_escalation_port_contract_runner_deps, params, and payload bound through RunOperatorEscalationPortContractFn.
/// Act: invoke mock_run_operator_escalation_port_contract and poll the ready future.
/// Assert: returns Ok(report) covering OperatorEscalationPortContractCheck::ALL with member_identifier Ipc and positive verified_case_count.
#[test]
fn mock_run_operator_escalation_port_contract_matches_production_signature() {
    // Arrange
    let factory = build_operator_escalation_substitute_subject_factory(Default::default());
    let deps = build_operator_escalation_port_contract_runner_deps(
        Arc::new(factory),
        OperatorEscalationPortContractRunnerDepsOverrides,
    );
    let params = build_operator_escalation_port_contract_runner_params(
        OperatorEscalationPortContractRunnerParamsOverrides::default(),
    );
    let payload = build_operator_escalation_port_contract_runner_payload(
        OperatorEscalationPortContractRunnerPayloadOverrides,
    );
    let runner: RunOperatorEscalationPortContractFn = mock_run_operator_escalation_port_contract;

    // Act
    let report = poll_ready_future(runner(&deps, params, payload)).expect("mock runner succeeds");

    // Assert
    assert_eq!(report.member_identifier, OperatorEscalationIdentifier::Ipc);
    assert_eq!(
        report.verified_checks,
        BTreeSet::from(OperatorEscalationPortContractCheck::ALL)
    );
    assert!(report.verified_case_count > 0);
} // mock_run_operator_escalation_port_contract_matches_production_signature
