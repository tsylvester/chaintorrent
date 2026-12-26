//! Unit tests covering `run_submission_port_contract` configuration refusals, baseline failure propagation, policy/lifecycle/reconciliation violation detection, and full passing verification across `SelfFunded`, `Paymaster`, and `Relayer` declarations for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, SignedIntentReceiptParams};

use crate::call::{SubmissionContractCheckKind, SubmissionContractError};
use crate::declaration::{
    SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionOperationKind, SubmissionReceipt,
    SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor, SubmissionReceiptView,
    SubmissionSettlementStatus,
};
use crate::error::{
    SubmissionDisposition, SubmissionErrorOverrides, SubmissionRecoveryAction,
    build_submission_error,
};
use crate::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionOutput, SubmissionPortFuture,
    SubmissionPortParams, SubmissionPortPayload,
};

use super::super::contract_checks_confirmation::check_staged_chain_confirmation_and_receipt_query;
use super::super::contract_checks_lifecycle::check_lapsed_lease_store_reconciliation;
use super::super::contract_checks_policy::{
    check_explicit_nonce_replay_and_signature_invariance, check_nonzero_paid_self_funded_isolation,
};
use super::super::contract_checks_provisional::check_provisional_compensable_lifecycle;
use super::super::contract_checks_sponsorship_tls::{
    check_sponsorship_budget_and_quota_exhaustion, check_zero_rtt_rejecting_tls_profile_enforcement,
};
use super::super::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractConfirmationParams, AdvancePortContractConfirmationPayload,
    ISubmissionPortContractDriver, ISubmissionPortContractSubjectFactory, MAX_PORT_CONTRACT_CASES,
    MIN_PORT_CONTRACT_CASES, PortContractClockFuture, PortContractConfirmationFuture,
    PrepareSubmissionContractSubjectParams, PrepareSubmissionContractSubjectPayload,
    PrepareSubmissionContractSubjectReturn, PreparedSubmissionPortContractSubject,
    RunSubmissionPortContractFn, SubmissionPortContractCheck, SubmissionPortContractRunnerDeps,
    SubmissionPortContractRunnerParamsOverrides, SubmissionPortContractRunnerPayloadOverrides,
    SubmissionPortContractViolation, SubmissionSubstituteState, SubmissionSubstituteSubjectFactory,
    SubmissionSubstituteSubjectFactoryConstructorParamsOverrides, TransitionSubmissionStateParams,
    TransitionSubmissionStatePayload, build_submission_port_contract_runner_deps,
    build_submission_port_contract_runner_params, build_submission_port_contract_runner_payload,
    build_submission_port_substitute, build_submission_substitute_subject_factory,
    run_submission_port_contract,
};
use super::fixtures::{
    TEST_INITIAL_UNIX_MILLIS, block_on_test, build_base_chain_id, build_pq_chain_id,
    build_sponsored_declaration,
};

struct AlwaysUnavailableFactory;

impl ISubmissionPortContractSubjectFactory for AlwaysUnavailableFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareSubmissionContractSubjectParams,
        _payload: PrepareSubmissionContractSubjectPayload,
    ) -> PrepareSubmissionContractSubjectReturn {
        let sub = build_submission_port_substitute(
            super::super::SubmissionPortSubstituteConstructorParamsOverrides {
                initial_state: Some(SubmissionSubstituteState::PreEffectUnavailable),
                confirmation_mode: Some(params.confirmation_mode),
                initial_unix_millis: Some(params.initial_unix_millis),
                ..Default::default()
            },
        );
        Ok(PreparedSubmissionPortContractSubject {
            declaration: sub
                .inspect_snapshot(
                    super::super::InspectSubmissionSnapshotParams,
                    super::super::InspectSubmissionSnapshotPayload,
                )
                .declaration,
            port: Arc::new(sub.clone()),
            current_unix_millis: params.initial_unix_millis,
            driver: Arc::new(sub),
        })
    }
}

struct ReplayAcceptingPort {
    inner: super::super::SubmissionPortSubstitute,
}

impl ISubmissionPort for ReplayAcceptingPort {
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let plan_params = params.plan_params.clone();
        if plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent
            && let SubmissionInvocationEnvelope::Fresh(ref fresh) = payload.envelope
            && let Ok(view) = fresh
                .signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: plan_params.signed_intent_form(),
                })
            && let Ok(dedup) = SubmissionDeduplicationKey::from_signed_intent_view(&view)
            && let Ok(receipt) = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
                form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
                view: SubmissionReceiptView {
                    identifier: SubmissionIdentifier::SelfFunded,
                    funding_mode: plan_params.funding_mode(),
                    finality_mode: plan_params.finality_mode(),
                    settlement_status: SubmissionSettlementStatus::ConfirmedAtTier,
                    settlement_tier: plan_params.minimum_confirmation_tier(),
                    deduplication_key: dedup,
                    tx_or_operation_id: [0x77_u8; 64],
                    settled_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
                    sponsorship_units_consumed: 0,
                },
            })
        {
            return Box::pin(std::future::ready(Ok(SubmissionOutput::Receipt(receipt))));
        }
        self.inner.invoke(params, payload)
    }
}

struct FaultAfterCallIndexFactory {
    inner: SubmissionSubstituteSubjectFactory,
    prepare_count: AtomicUsize,
    fault_on_prepare_index: usize,
    mode: FaultMode,
}

#[derive(Clone, Copy)]
enum FaultMode {
    AcceptReplay,
    FailingConfirmationDriver,
}

struct FailingDriver;

impl ISubmissionPortContractDriver for FailingDriver {
    fn advance_confirmation<'a>(
        &'a self,
        _params: AdvancePortContractConfirmationParams,
        _payload: AdvancePortContractConfirmationPayload,
    ) -> PortContractConfirmationFuture<'a> {
        Box::pin(std::future::ready(Err(build_submission_error(
            SubmissionErrorOverrides {
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            },
        ))))
    }

    fn advance_subject_clock<'a>(
        &'a self,
        _params: AdvancePortContractClockParams,
        _payload: AdvancePortContractClockPayload,
    ) -> PortContractClockFuture<'a> {
        Box::pin(std::future::ready(Ok(
            TEST_INITIAL_UNIX_MILLIS.saturating_add(1_000)
        )))
    }
}

impl ISubmissionPortContractSubjectFactory for FaultAfterCallIndexFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PrepareSubmissionContractSubjectParams,
        payload: PrepareSubmissionContractSubjectPayload,
    ) -> PrepareSubmissionContractSubjectReturn {
        let index = self.prepare_count.fetch_add(1, Ordering::SeqCst);
        let prepared = self.inner.prepare_port_contract_subject(params, payload)?;
        if index != self.fault_on_prepare_index {
            return Ok(prepared);
        }
        match self.mode {
            FaultMode::AcceptReplay => {
                let fresh_sub = build_submission_port_substitute(
                    super::super::SubmissionPortSubstituteConstructorParamsOverrides {
                        declaration: Some(prepared.declaration.clone()),
                        confirmation_mode: Some(params.confirmation_mode),
                        initial_unix_millis: Some(params.initial_unix_millis),
                        ..Default::default()
                    },
                );
                let _ = fresh_sub.transition_service_state(
                    TransitionSubmissionStateParams {
                        target_state: SubmissionSubstituteState::Healthy,
                    },
                    TransitionSubmissionStatePayload,
                );
                Ok(PreparedSubmissionPortContractSubject {
                    declaration: prepared.declaration,
                    port: Arc::new(ReplayAcceptingPort { inner: fresh_sub }),
                    current_unix_millis: prepared.current_unix_millis,
                    driver: prepared.driver,
                })
            }
            FaultMode::FailingConfirmationDriver => Ok(PreparedSubmissionPortContractSubject {
                declaration: prepared.declaration,
                port: prepared.port,
                current_unix_millis: prepared.current_unix_millis,
                driver: Arc::new(FailingDriver),
            }),
        }
    }
}

/// Covers: LC-13@v2, RO-02@v2, X33@v2, BRANCH-PORT-CONTRACT-INVALID-CONFIG
/// Contract: run_submission_port_contract refuses out-of-range proptest_cases, zero initial_unix_millis, missing accepted namespace in target_chain_ids, and mismatched Caip2ChainId namespace ahead of contract execution.
/// Arrange: a valid SubmissionSubstituteSubjectFactory and four invalid runner configurations.
/// Act: invoke run_submission_port_contract for each invalid configuration.
/// Assert: returns exact InvalidCaseCount, ZeroInitialTimestampConfigured, MissingTargetChainId, and TargetChainNamespaceMismatch violations.
#[test]
fn port_contract_refuses_invalid_config_and_chain_map() {
    // Arrange
    let factory = build_submission_substitute_subject_factory(Default::default());
    let deps = build_submission_port_contract_runner_deps(Arc::new(factory), Default::default());
    let valid_payload = build_submission_port_contract_runner_payload(Default::default());
    let valid_params =
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(1),
            ..Default::default()
        });

    // Act
    let zero_cases = block_on_test(run_submission_port_contract(
        &deps,
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(0),
            ..Default::default()
        }),
        valid_payload.clone(),
    ));
    let over_cases = block_on_test(run_submission_port_contract(
        &deps,
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(MAX_PORT_CONTRACT_CASES.saturating_add(1)),
            ..Default::default()
        }),
        valid_payload.clone(),
    ));
    let zero_ts = block_on_test(run_submission_port_contract(
        &deps,
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(1),
            initial_unix_millis: Some(0),
            ..Default::default()
        }),
        valid_payload,
    ));
    let missing_ns = block_on_test(run_submission_port_contract(
        &deps,
        valid_params,
        build_submission_port_contract_runner_payload(
            SubmissionPortContractRunnerPayloadOverrides {
                target_chain_ids: Some(BTreeMap::from([(
                    Caip2ChainNamespace::Eip155,
                    build_base_chain_id(),
                )])),
                ..Default::default()
            },
        ),
    ));
    let mismatch_ns = block_on_test(run_submission_port_contract(
        &deps,
        valid_params,
        build_submission_port_contract_runner_payload(
            SubmissionPortContractRunnerPayloadOverrides {
                target_chain_ids: Some(BTreeMap::from([
                    (Caip2ChainNamespace::Eip155, build_pq_chain_id()),
                    (Caip2ChainNamespace::ChainPq, build_pq_chain_id()),
                ])),
                ..Default::default()
            },
        ),
    ));

    // Assert
    assert_eq!(
        zero_cases,
        Err(SubmissionPortContractViolation::InvalidCaseCount {
            actual_cases: 0,
            min_cases: MIN_PORT_CONTRACT_CASES,
            max_cases: MAX_PORT_CONTRACT_CASES,
        })
    );
    assert_eq!(
        over_cases,
        Err(SubmissionPortContractViolation::InvalidCaseCount {
            actual_cases: MAX_PORT_CONTRACT_CASES.saturating_add(1),
            min_cases: MIN_PORT_CONTRACT_CASES,
            max_cases: MAX_PORT_CONTRACT_CASES,
        })
    );
    assert_eq!(
        zero_ts,
        Err(SubmissionPortContractViolation::ZeroInitialTimestampConfigured)
    );
    assert_eq!(
        missing_ns,
        Err(SubmissionPortContractViolation::MissingTargetChainId {
            namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        mismatch_ns,
        Err(
            SubmissionPortContractViolation::TargetChainNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            }
        )
    );
} // port_contract_refuses_invalid_config_and_chain_map

/// Covers: LC-13@v2, RO-02@v2, X33@v2, BRANCH-PORT-CONTRACT-BASELINE-FAILED
/// Contract: run_submission_port_contract surfaces baseline producer/consumer contract failures unchanged inside BaselineCallContract.
/// Arrange: an AlwaysUnavailableFactory spawning PreEffectUnavailable subjects so ProducerAndConsumerBaseline fails immediately.
/// Act: invoke run_submission_port_contract.
/// Assert: returns Err(SubmissionPortContractViolation::BaselineCallContract(Box::new(SubmissionContractError::ValidInvocationFailed { check: ValidSubmitFresh, disposition: PreEffectFailure, recovery_action: InspectMemberDiagnostics }))).
#[test]
fn port_contract_surfaces_baseline_call_contract_failure() {
    // Arrange
    let deps = SubmissionPortContractRunnerDeps {
        subject_factory: Arc::new(AlwaysUnavailableFactory),
    };
    let params =
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(1),
            ..Default::default()
        });
    let payload = build_submission_port_contract_runner_payload(Default::default());

    // Act
    let result = block_on_test(run_submission_port_contract(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(SubmissionPortContractViolation::BaselineCallContract(
            Box::new(SubmissionContractError::ValidInvocationFailed {
                check: SubmissionContractCheckKind::ValidSubmitFresh,
                disposition: SubmissionDisposition::PreEffectFailure,
                recovery_action: SubmissionRecoveryAction::InspectMemberDiagnostics,
            })
        ))
    );
} // port_contract_surfaces_baseline_call_contract_failure

/// Covers: LC-13@v2, LC07@v2, RO-01@v2, RO-02@v2, XA-11@v2, X33@v2, BRANCH-PORT-CONTRACT-NONCE-PAID-SPONSOR-OR-TLS-FAILED, BRANCH-PORT-CONTRACT-CONFIRMATION-PROVISIONAL-OR-RECONCILE-FAILED
/// Contract: run_submission_port_contract detects a subject that accepts replayed IntentNonces during ExplicitNonceReplayAndSignatureInvariance and detects a failing confirmation driver during StagedChainConfirmationAndReceiptQuery.
/// Arrange: two FaultAfterCallIndexFactory wrappers injecting a ReplayAcceptingPort on the nonce-check subject and a FailingDriver on the confirmation-staging subject.
/// Act: run run_submission_port_contract against both faulty factories.
/// Assert: the replay-accepting subject fails with ExpectedRefusalMissing on ExplicitNonceReplayAndSignatureInvariance; the failing driver fails with whole-error DriverOperationFailed on StagedChainConfirmationAndReceiptQuery.
#[test]
fn port_contract_detects_policy_and_lifecycle_violations() {
    // Arrange
    let base_factory = build_submission_substitute_subject_factory(Default::default());
    let params =
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(1),
            ..Default::default()
        });
    let payload = build_submission_port_contract_runner_payload(Default::default());
    let replay_deps = SubmissionPortContractRunnerDeps {
        subject_factory: Arc::new(FaultAfterCallIndexFactory {
            inner: base_factory.clone(),
            prepare_count: AtomicUsize::new(0),
            fault_on_prepare_index: 3,
            mode: FaultMode::AcceptReplay,
        }),
    };
    let driver_deps = SubmissionPortContractRunnerDeps {
        subject_factory: Arc::new(FaultAfterCallIndexFactory {
            inner: base_factory,
            prepare_count: AtomicUsize::new(0),
            fault_on_prepare_index: 7,
            mode: FaultMode::FailingConfirmationDriver,
        }),
    };

    // Act
    let replay_res = block_on_test(run_submission_port_contract(
        &replay_deps,
        params,
        payload.clone(),
    ));
    let driver_res = block_on_test(run_submission_port_contract(&driver_deps, params, payload));

    // Assert
    assert_eq!(
        replay_res,
        Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
            check: SubmissionPortContractCheck::ExplicitNonceReplayAndSignatureInvariance,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        })
    );
    assert_eq!(
        driver_res,
        Err(SubmissionPortContractViolation::DriverOperationFailed {
            check: SubmissionPortContractCheck::StagedChainConfirmationAndReceiptQuery,
            source: Box::new(build_submission_error(SubmissionErrorOverrides {
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            })),
        })
    );
} // port_contract_detects_policy_and_lifecycle_violations

/// Covers: LC-13@v2, LC07@v2, RO-01@v2, RO-02@v2, XA-03@v2, XA-11@v2, X33@v2, BRANCH-PORT-CONTRACT-PASSED
/// Contract: run_submission_port_contract verifies all eight SubmissionPortContractCheck checks end-to-end across SelfFunded Terminal, Sponsored Paymaster Terminal, and Sponsored Relayer Compensable declarations without branching on SubmissionIdentifier variants.
/// Arrange: three SubmissionSubstituteSubjectFactory instances covering SelfFunded Terminal, Sponsored Paymaster Terminal, and Sponsored Relayer Compensable.
/// Act: invoke run_submission_port_contract through RunSubmissionPortContractFn on each factory.
/// Assert: every run returns Ok(SubmissionPortContractReport) with matching member_identifier, funding_mode, verified_check_count == 8, and positive verified_case_count.
#[test]
fn port_contract_passes_end_to_end_for_self_funded_paymaster_and_relayer() -> Result<(), String> {
    // Arrange
    let runner_fn: RunSubmissionPortContractFn = run_submission_port_contract;
    let params =
        build_submission_port_contract_runner_params(SubmissionPortContractRunnerParamsOverrides {
            proptest_cases: Some(1),
            ..Default::default()
        });
    let payload = build_submission_port_contract_runner_payload(Default::default());
    let factories = [
        (
            SubmissionIdentifier::SelfFunded,
            SubmissionFundingMode::SelfFunded,
            build_submission_substitute_subject_factory(Default::default()),
        ),
        (
            SubmissionIdentifier::Paymaster,
            SubmissionFundingMode::Sponsored,
            build_submission_substitute_subject_factory(
                SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
                    declaration: Some(build_sponsored_declaration(
                        SubmissionIdentifier::Paymaster,
                        SubmissionFinalityMode::Terminal,
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            SubmissionIdentifier::Relayer,
            SubmissionFundingMode::Sponsored,
            build_submission_substitute_subject_factory(
                SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
                    declaration: Some(build_sponsored_declaration(
                        SubmissionIdentifier::Relayer,
                        SubmissionFinalityMode::Compensable,
                    )),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let mut reports = Vec::new();
    for (expected_id, expected_funding, factory) in factories {
        let deps =
            build_submission_port_contract_runner_deps(Arc::new(factory), Default::default());
        let report = block_on_test(runner_fn(&deps, params, payload.clone()))
            .map_err(|err| format!("port contract failed for {}: {err}", expected_id.name()))?;
        reports.push((expected_id, expected_funding, report));
    }

    // Assert
    for (expected_id, expected_funding, report) in reports {
        assert_eq!(report.member_identifier, expected_id);
        assert_eq!(report.funding_mode, expected_funding);
        assert_eq!(report.verified_check_count, 8);
        assert!(report.verified_case_count > 0);
    }
    Ok(())
} // port_contract_passes_end_to_end_for_self_funded_paymaster_and_relayer

/// Covers: LC-13@v2, LC07@v2, RO-01@v2, RO-02@v2, XA-03@v2, XA-11@v2, X33@v2, BRANCH-PORT-CONTRACT-PASSED
/// Contract: all seven stateful policy, confirmation, provisional, and lapsed-lease store reconciliation checks pass end-to-end across SelfFunded Terminal, Sponsored Paymaster Terminal, and Sponsored Relayer Compensable declarations without branching on SubmissionIdentifier.
/// Arrange: three SubmissionSubstituteSubjectFactory instances covering SelfFunded Terminal, Sponsored Paymaster Terminal, and Sponsored Relayer Compensable.
/// Act: execute checks 2..8 directly over each subject factory.
/// Assert: every check returns Ok with strictly positive verified case counts across all three member declarations.
#[test]
fn port_contract_stateful_checks_pass_for_self_funded_paymaster_and_relayer() -> Result<(), String>
{
    // Arrange
    let payload = build_submission_port_contract_runner_payload(Default::default());
    let factories = [
        (
            SubmissionIdentifier::SelfFunded,
            build_submission_substitute_subject_factory(Default::default()),
        ),
        (
            SubmissionIdentifier::Paymaster,
            build_submission_substitute_subject_factory(
                SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
                    declaration: Some(build_sponsored_declaration(
                        SubmissionIdentifier::Paymaster,
                        SubmissionFinalityMode::Terminal,
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            SubmissionIdentifier::Relayer,
            build_submission_substitute_subject_factory(
                SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
                    declaration: Some(build_sponsored_declaration(
                        SubmissionIdentifier::Relayer,
                        SubmissionFinalityMode::Compensable,
                    )),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let mut check_counts = Vec::new();
    for (member_id, factory) in factories {
        let deps =
            build_submission_port_contract_runner_deps(Arc::new(factory), Default::default());
        let c2 = block_on_test(check_explicit_nonce_replay_and_signature_invariance(
            &deps,
            TEST_INITIAL_UNIX_MILLIS,
            &payload.target_chain_ids,
        ))
        .map_err(|err| format!("{} check 2 failed: {err}", member_id.name()))?;
        let c3 = block_on_test(check_nonzero_paid_self_funded_isolation(
            &deps,
            TEST_INITIAL_UNIX_MILLIS,
            &payload.target_chain_ids,
        ))
        .map_err(|err| format!("{} check 3 failed: {err}", member_id.name()))?;
        let c4 = block_on_test(check_sponsorship_budget_and_quota_exhaustion(
            &deps,
            TEST_INITIAL_UNIX_MILLIS,
            &payload.target_chain_ids,
        ))
        .map_err(|err| format!("{} check 4 failed: {err}", member_id.name()))?;
        let c5 = block_on_test(check_zero_rtt_rejecting_tls_profile_enforcement(
            &deps,
            TEST_INITIAL_UNIX_MILLIS,
            &payload.target_chain_ids,
        ))
        .map_err(|err| format!("{} check 5 failed: {err}", member_id.name()))?;
        let c6 = block_on_test(check_staged_chain_confirmation_and_receipt_query(
            &deps,
            TEST_INITIAL_UNIX_MILLIS,
            &payload.target_chain_ids,
        ))
        .map_err(|err| format!("{} check 6 failed: {err}", member_id.name()))?;
        let c7 = block_on_test(check_provisional_compensable_lifecycle(
            &deps,
            TEST_INITIAL_UNIX_MILLIS,
            &payload.target_chain_ids,
        ))
        .map_err(|err| format!("{} check 7 failed: {err}", member_id.name()))?;
        let c8 = block_on_test(check_lapsed_lease_store_reconciliation(
            &deps,
            TEST_INITIAL_UNIX_MILLIS,
            &payload.target_chain_ids,
        ))
        .map_err(|err| format!("{} check 8 failed: {err}", member_id.name()))?;
        check_counts.push([c2, c3, c4, c5, c6, c7, c8]);
    }

    // Assert
    for counts in check_counts {
        for count in counts {
            assert!(count > 0);
        }
    }
    Ok(())
} // port_contract_stateful_checks_pass_for_self_funded_paymaster_and_relayer
