//! Unit tests proving `ProducerContractEnvelopeCoverage`, `ContractCaseKind`, `OperatorEscalationContractError`, and [`super::run_operator_escalation_producer_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use crate::acceptance::OperatorEscalationCompositionRefusal;
use crate::declaration::{
    DegradedDependencyKind, EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorEscalationReceiptFormDescriptor, OperatorRecoveryAction,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError,
    OperatorEscalationErrorConstructorParamsOverrides, OperatorEscalationErrorParamsOverrides,
    OperatorEscalationTypedFailure, build_operator_escalation_error,
    build_operator_escalation_error_params,
};

use super::test_harness::{FaultyPort, FaultyPortMode, poll_ready_future};
use super::{
    ContractCaseKind, MAX_CONTRACT_SAMPLES_PER_FORM, MIN_CONTRACT_SAMPLES_PER_FORM,
    OperatorEscalationCallDepsOverrides, OperatorEscalationConsumerContractSuccessReturnOverrides,
    OperatorEscalationContractError, OperatorEscalationContractRunnerParamsOverrides,
    OperatorEscalationMemberMap, OperatorEscalationPortHandle,
    OperatorEscalationProducerContractFn, OperatorEscalationProducerContractPayloadOverrides,
    OperatorEscalationProducerContractSuccessReturnOverrides, ProducerContractEnvelopeCoverage,
    build_operator_escalation_call_deps,
    build_operator_escalation_consumer_contract_success_return,
    build_operator_escalation_contract_runner_params,
    build_operator_escalation_producer_contract_payload,
    build_operator_escalation_producer_contract_success_return,
    run_operator_escalation_producer_contract,
};

/// Covers: XA-04@v2, RO-05@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ProducerContractEnvelopeCoverage and ContractCaseKind expose strictly ascending ALL slices matching BTreeSet iteration order and canonical snake-case spellings.
/// Arrange: ProducerContractEnvelopeCoverage::ALL and ContractCaseKind::ALL.
/// Act: insert each ALL slice in reverse into a BTreeSet and project spellings via name().
/// Assert: BTreeSet iteration equals ALL, adjacent variants are strictly ascending, and every spelling matches the declared contract.
#[test]
fn contract_classifiers_order_deterministically_and_map_canonical_spellings() {
    // Arrange
    let coverage_all = ProducerContractEnvelopeCoverage::ALL;
    let case_all = ContractCaseKind::ALL;

    // Act
    let coverage_set: Vec<ProducerContractEnvelopeCoverage> = coverage_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let case_set: Vec<ContractCaseKind> = case_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(coverage_set, coverage_all);
    assert!(coverage_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        coverage_all.map(ProducerContractEnvelopeCoverage::name),
        ["single_fresh_pass", "with_resume_replay"]
    );
    assert_eq!(case_set, case_all);
    assert!(case_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        case_all.map(ContractCaseKind::name),
        [
            "unaccepted_member_form",
            "plan_disagreeing_slot_form",
            "out_of_bounds_secret_length",
            "memory_only_secret_custody",
            "out_of_bounds_single_use_length",
            "memory_only_single_use_custody",
            "out_of_bounds_attempt_count",
            "out_of_bounds_compensation_trail",
            "oversized_alert_encoding",
            "malformed_alert_encoding",
        ]
    );
} // contract_classifiers_order_deterministically_and_map_canonical_spellings

/// Covers: XA-04@v2, RO-05@v2
/// Contract: OperatorEscalationContractError renders secret-free canonical Display messages across all twelve variants, distinguishes distinct variants under PartialEq, and exposes underlying Error::source causes where carried.
/// Arrange: twelve OperatorEscalationContractError instances covering every closed variant, plus built success-return overrides.
/// Act: format Display and inspect Error::source().is_some() across all twelve variants.
/// Assert: variants carrying Declaration, Acceptance, OperatorEscalationError, or ReceiptDecode sources report source().is_some() == true, local variants report false, Display messages contain canonical spellings without Debug variant names, distinct variants compare unequal, and success-return builders apply overrides.
#[test]
fn contract_error_display_and_source_render_secret_free_diagnostics_across_all_variants() {
    // Arrange
    let variants = [
        (
            OperatorEscalationContractError::SampleCountOutOfBounds {
                actual_samples: 0,
                min_samples: MIN_CONTRACT_SAMPLES_PER_FORM,
                max_samples: MAX_CONTRACT_SAMPLES_PER_FORM,
            },
            false,
            "sample_count_per_form",
        ),
        (
            OperatorEscalationContractError::MissingMemberHandle {
                identifier: OperatorEscalationIdentifier::Ipc,
            },
            false,
            "operator_escalation_ipc",
        ),
        (
            OperatorEscalationContractError::Declaration(
                OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
            ),
            true,
            "declaration error",
        ),
        (
            OperatorEscalationContractError::Acceptance(
                OperatorEscalationCompositionRefusal::ResumableOrderingViolation,
            ),
            true,
            "acceptance refusal",
        ),
        (
            OperatorEscalationContractError::GeneratorExhausted {
                alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            },
            false,
            "alert_host_process_unresolvable_lease",
        ),
        (
            OperatorEscalationContractError::UnexpectedCallFailure {
                alert_form: OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                error: build_operator_escalation_error(
                    OperatorEscalationErrorConstructorParamsOverrides::default(),
                ),
            },
            true,
            "alert_evm_protocol_unresolvable_lease",
        ),
        (
            OperatorEscalationContractError::MismatchedReceiptForm {
                expected_receipt_form:
                    OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
                actual_receipt_form:
                    OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
            },
            false,
            "receipt_host_unresolvable_lease_recorded",
        ),
        (
            OperatorEscalationContractError::ReceiptDecode {
                expected_receipt_form:
                    OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
                source: OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
            },
            true,
            "receipt_host_unresolvable_lease_recorded",
        ),
        (
            OperatorEscalationContractError::UnexpectedResumeDisposition {
                expected_disposition: EscalationRecordDisposition::DeduplicatedReplay,
                actual_disposition: EscalationRecordDisposition::NewlyRecorded,
            },
            false,
            "deduplicated_replay",
        ),
        (
            OperatorEscalationContractError::UnexpectedCallAcceptance {
                alert_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                case_kind: ContractCaseKind::MalformedAlertEncoding,
            },
            false,
            "malformed_alert_encoding",
        ),
        (
            OperatorEscalationContractError::UnexpectedErrorDisposition {
                alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                expected_disposition: OperatorEscalationDisposition::ValueRefusal,
                actual_disposition: OperatorEscalationDisposition::PreEffectFailure,
            },
            false,
            "pre_effect_failure",
        ),
        (
            OperatorEscalationContractError::UnexpectedRefusalDetail {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                expected_received_form:
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
                actual_error: build_operator_escalation_error(
                    OperatorEscalationErrorConstructorParamsOverrides::default(),
                ),
            },
            true,
            "alert_chain_pq_protocol_compensation_failure",
        ),
    ];
    let prod_success = build_operator_escalation_producer_contract_success_return(
        OperatorEscalationProducerContractSuccessReturnOverrides {
            fresh_invocations_verified: Some(6),
            resume_invocations_verified: Some(6),
            ..OperatorEscalationProducerContractSuccessReturnOverrides::default()
        },
    );
    let cons_success = build_operator_escalation_consumer_contract_success_return(
        OperatorEscalationConsumerContractSuccessReturnOverrides {
            accepted_samples_verified: Some(6),
            ..OperatorEscalationConsumerContractSuccessReturnOverrides::default()
        },
    );

    // Act
    let rendered_outcomes: Vec<(String, bool)> = variants
        .iter()
        .map(|(err, _, _)| (err.to_string(), err.source().is_some()))
        .collect();

    // Assert
    for (idx, ((err, expected_has_source, expected_substring), (rendered, actual_has_source))) in
        variants.iter().zip(rendered_outcomes.iter()).enumerate()
    {
        let next_err = variants
            .get(idx.saturating_add(1))
            .map_or(&variants[0].0, |(candidate, _, _)| candidate);
        assert_eq!(actual_has_source, expected_has_source, "case {rendered}");
        assert!(rendered.contains(*expected_substring), "case {rendered}");
        assert!(
            !rendered.contains("HostProcessUnresolvableLease"),
            "case {rendered}"
        );
        assert_ne!(err, next_err, "case {rendered}");
    }
    assert_eq!(prod_success.fresh_invocations_verified, 6);
    assert_eq!(cons_success.accepted_samples_verified, 6);
} // contract_error_display_and_source_render_secret_free_diagnostics_across_all_variants

/// Covers: XA-04@v2, RO-05@v2, BRANCH-CALL-FRESH-SUCCESS@v2, BRANCH-CALL-RESUME-BY-KEY-SUCCESS@v2
/// Contract: run_operator_escalation_producer_contract verifies seeded Fresh and WithResumeReplay invocations across all accepted forms and rejects out-of-bounds sample counts, missing member handles, call errors, mismatched receipt forms, undecodable receipts, and non-replay dispositions.
/// Arrange: valid built deps under SingleFreshPass and WithResumeReplay (2 samples per form), plus empty deps, out-of-bounds sample counts (0 and 257), and four faulty producer ports.
/// Act: execute run_operator_escalation_producer_contract across each valid and faulty configuration.
/// Assert: valid SingleFreshPass verifies 12 fresh and 0 resume calls, WithResumeReplay verifies 12 fresh and 12 resume calls across all 6 forms, and each faulty configuration returns its matching OperatorEscalationContractError variant.
#[test]
fn producer_contract_runner_verifies_fresh_and_resume_replay_and_rejects_non_conforming_ports() {
    // Arrange
    let runner_fn: OperatorEscalationProducerContractFn = run_operator_escalation_producer_contract;
    let valid_deps =
        build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides::default());
    let params_two = build_operator_escalation_contract_runner_params(
        OperatorEscalationContractRunnerParamsOverrides {
            sample_count_per_form: Some(2),
            ..OperatorEscalationContractRunnerParamsOverrides::default()
        },
    );
    let single_pass = build_operator_escalation_producer_contract_payload(
        OperatorEscalationProducerContractPayloadOverrides {
            envelope_coverage: Some(ProducerContractEnvelopeCoverage::SingleFreshPass),
        },
    );
    let replay_pass = build_operator_escalation_producer_contract_payload(
        OperatorEscalationProducerContractPayloadOverrides {
            envelope_coverage: Some(ProducerContractEnvelopeCoverage::WithResumeReplay),
        },
    );
    let empty_deps = build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
        members: Some(OperatorEscalationMemberMap::new()),
    });
    let make_faulty_deps = |mode: FaultyPortMode| {
        let handle: OperatorEscalationPortHandle = Arc::new(FaultyPort { mode });
        build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
            members: Some(BTreeMap::from([(
                OperatorEscalationIdentifier::Ipc,
                handle,
            )])),
        })
    };

    // Act
    let single_summary = poll_ready_future(runner_fn(&valid_deps, params_two.clone(), single_pass))
        .expect("SingleFreshPass succeeds");
    let replay_summary = poll_ready_future(runner_fn(
        &build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides::default()),
        params_two.clone(),
        replay_pass,
    ))
    .expect("WithResumeReplay succeeds");
    let zero_samples_err = poll_ready_future(runner_fn(
        &valid_deps,
        build_operator_escalation_contract_runner_params(
            OperatorEscalationContractRunnerParamsOverrides {
                sample_count_per_form: Some(0),
                ..OperatorEscalationContractRunnerParamsOverrides::default()
            },
        ),
        single_pass,
    ))
    .expect_err("0 samples must fail");
    let over_max_samples_err = poll_ready_future(runner_fn(
        &valid_deps,
        build_operator_escalation_contract_runner_params(
            OperatorEscalationContractRunnerParamsOverrides {
                sample_count_per_form: Some(257),
                ..OperatorEscalationContractRunnerParamsOverrides::default()
            },
        ),
        single_pass,
    ))
    .expect_err("257 samples must fail");
    let missing_member_err =
        poll_ready_future(runner_fn(&empty_deps, params_two.clone(), single_pass))
            .expect_err("missing member handle must fail");
    let call_fail_err = poll_ready_future(runner_fn(
        &make_faulty_deps(FaultyPortMode::AlwaysFail),
        params_two.clone(),
        single_pass,
    ))
    .expect_err("AlwaysFail port must fail");
    let wrong_form_err = poll_ready_future(runner_fn(
        &make_faulty_deps(FaultyPortMode::WrongReceiptForm),
        params_two.clone(),
        single_pass,
    ))
    .expect_err("WrongReceiptForm port must fail");
    let decode_err = poll_ready_future(runner_fn(
        &make_faulty_deps(FaultyPortMode::MalformedReceiptBytes),
        params_two.clone(),
        single_pass,
    ))
    .expect_err("MalformedReceiptBytes port must fail");
    let disposition_err = poll_ready_future(runner_fn(
        &make_faulty_deps(FaultyPortMode::NewlyRecordedOnResume),
        params_two,
        replay_pass,
    ))
    .expect_err("NewlyRecordedOnResume port must fail");

    // Assert
    assert_eq!(
        single_summary.verified_alert_forms,
        BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)
    );
    assert_eq!(single_summary.fresh_invocations_verified, 12);
    assert_eq!(single_summary.resume_invocations_verified, 0);
    assert_eq!(replay_summary.fresh_invocations_verified, 12);
    assert_eq!(replay_summary.resume_invocations_verified, 12);
    assert_eq!(
        zero_samples_err,
        OperatorEscalationContractError::SampleCountOutOfBounds {
            actual_samples: 0,
            min_samples: MIN_CONTRACT_SAMPLES_PER_FORM,
            max_samples: MAX_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(
        over_max_samples_err,
        OperatorEscalationContractError::SampleCountOutOfBounds {
            actual_samples: 257,
            min_samples: MIN_CONTRACT_SAMPLES_PER_FORM,
            max_samples: MAX_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(
        missing_member_err,
        OperatorEscalationContractError::MissingMemberHandle {
            identifier: OperatorEscalationIdentifier::Ipc,
        }
    );
    assert_eq!(
        call_fail_err,
        OperatorEscalationContractError::UnexpectedCallFailure {
            alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            error: OperatorEscalationError::new(build_operator_escalation_error_params(
                OperatorEscalationErrorParamsOverrides {
                    failure: Some(OperatorEscalationTypedFailure::LiveLeaseConflict {
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    }),
                    degraded_dependency: Some(DegradedDependencyKind::DurableStore),
                    recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
                    idempotency_key: Some(None),
                    escalated_capability: Some(None),
                },
            )),
        }
    );
    assert_eq!(
        wrong_form_err,
        OperatorEscalationContractError::MismatchedReceiptForm {
            expected_receipt_form:
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            actual_receipt_form:
                OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
        }
    );
    assert_eq!(
        decode_err,
        OperatorEscalationContractError::ReceiptDecode {
            expected_receipt_form:
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            source: OperatorEscalationDeclarationError::EmptyProductEncoding,
        }
    );
    assert_eq!(
        disposition_err,
        OperatorEscalationContractError::UnexpectedResumeDisposition {
            expected_disposition: EscalationRecordDisposition::DeduplicatedReplay,
            actual_disposition: EscalationRecordDisposition::NewlyRecorded,
        }
    );
} // producer_contract_runner_verifies_fresh_and_resume_replay_and_rejects_non_conforming_ports
