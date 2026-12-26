//! Unit tests for `run_pairing_stage_producer_contract` across config validation, vacuous-plan refusal, acceptance/call failure with shrinking, output conformance/custody/round-trip violations, and full pass.

use std::collections::BTreeSet;

use subtle::ConstantTimeEq;

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::acceptance::PairingStageCompositionRefusal;
use crate::declaration::{
    HedgedCoinsRecovery, PAIRING_COMMITMENT_BYTES, PairingInputSlot, PairingKemSuite,
    PairingRecoverableSingleUseInputs, PairingSessionFormDescriptor, PairingStageDeclaration,
    PairingStageDeclarationConstructorParamsOverrides, PairingStageDeclarationError,
    PairingStagePlanParamsConstructorParamsOverrides, RecipientDeliverySecretForm,
    SyncedEnvelopeSecretSlotKey, SyncedEnvelopeSecretSlotKeyConstructorParams,
    VerifiedAdmissionSettlementTier, build_hedged_coins_recovery, build_pairing_stage_declaration,
    build_pairing_stage_plan_params,
};
use crate::error::{
    PairingPreEffectDisposition, PairingPreEffectRefusalDetail,
    PairingPreEffectRefusalParamsOverrides, build_pairing_stage_error,
};
use crate::port::PairingOutputKind;

use super::contract_shared::{derive_case_seed, materialize_session_seed_bundle};
use super::interface_contract::{
    MAX_PAIRING_CONTRACT_CASES, MAX_PAIRING_REGRESSION_CASES, MAX_PAIRING_SHRINK_STEPS,
    PairingContractValidationError, PairingProducerContractCheck,
    PairingStageProducerContractError, PairingStageProducerContractParams,
    PairingStageProducerContractPayload, PairingStageProducerContractSuccessReturn,
};
use super::mock::{
    PairingProducerRegressionCaseOverrides, PairingStageProducerContractParamsOverrides,
    PairingStageProducerContractPayloadOverrides, build_pairing_producer_regression_case,
    build_pairing_stage_call_deps, build_pairing_stage_producer_contract_params,
    build_pairing_stage_producer_contract_payload,
};
use super::run_pairing_stage_producer_contract;
use super::test::{
    InMemoryPairingStagePort, TestPortFaultMode, narrowed_single_suite_declaration, poll_ready_once,
};

fn extract_bounded_producer_shrink_trace(err: &PairingStageProducerContractError) -> Vec<bool> {
    use PairingStageProducerContractError as E;
    let reg = match err {
        E::AcceptanceRejectedAdmittedPlan {
            minimized_regression: r,
            ..
        } => r,
        E::CallFailedOnAcceptedInput {
            minimized_regression: r,
            ..
        } => r,
        E::UnexpectedOutputSessionKind {
            minimized_regression: r,
            ..
        } => r,
        E::OutputProductConformanceFailed {
            minimized_regression: r,
            ..
        } => r,
        E::SingleUseDecapsulationKeyViolation {
            minimized_regression: r,
            ..
        } => r,
        E::SyncedBundleConfinementOrRoundTripMismatch {
            minimized_regression: r,
            ..
        } => r,
        E::InvalidContractConfig(_)
        | E::NoAdmittedPlanCombinations { .. }
        | E::GeneratorFailure { .. } => panic!("expected regression error, got {err:?}"),
    };
    assert!(reg.shrink_trace.len() <= MAX_PAIRING_SHRINK_STEPS);
    reg.shrink_trace.clone()
}

fn run_faulty_producer_contract(
    declaration: &PairingStageDeclaration,
    fault: TestPortFaultMode,
    params: &PairingStageProducerContractParams,
    payload: &PairingStageProducerContractPayload,
) -> (PairingStageProducerContractError, Vec<bool>) {
    let deps = InMemoryPairingStagePort::new(
        declaration.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        fault,
    )
    .deps_for_q17g();
    let err = poll_ready_once(run_pairing_stage_producer_contract(
        &deps,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("fault-injected producer contract run must fail");
    let trace = extract_bounded_producer_shrink_trace(&err);
    (err, trace)
}

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-INVALID-CONFIG
/// Contract: run_pairing_stage_producer_contract rejects 0 cases, >MAX cases, >MAX persisted regressions, and >MAX shrink-trace steps fail-closed with InvalidContractConfig ahead of RNG setup or member dispatch.
/// Arrange: empty PairingStageCallDeps and four out-of-bounds parameter/payload configurations.
/// Act: invoke run_pairing_stage_producer_contract for each invalid configuration.
/// Assert: each call returns Err(InvalidContractConfig(..)) matching the exact violated bound.
#[test]
fn producer_contract_refuses_invalid_config_bounds_fail_closed() {
    // Arrange
    let deps = build_pairing_stage_call_deps(Default::default());
    let cases = [
        (
            "zero_cases",
            "BRANCH-PRODUCER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_producer_contract_params(
                PairingStageProducerContractParamsOverrides {
                    cases_per_combination: Some(0),
                    ..Default::default()
                },
            ),
            build_pairing_stage_producer_contract_payload(Default::default()),
            PairingContractValidationError::ZeroCasesPerCombination,
        ),
        (
            "too_many_cases",
            "BRANCH-PRODUCER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_producer_contract_params(
                PairingStageProducerContractParamsOverrides {
                    cases_per_combination: Some(MAX_PAIRING_CONTRACT_CASES + 1),
                    ..Default::default()
                },
            ),
            build_pairing_stage_producer_contract_payload(Default::default()),
            PairingContractValidationError::CasesPerCombinationExceedsMaximum {
                actual_cases: MAX_PAIRING_CONTRACT_CASES + 1,
                max_cases: MAX_PAIRING_CONTRACT_CASES,
            },
        ),
        (
            "too_many_regressions",
            "BRANCH-PRODUCER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_producer_contract_params(Default::default()),
            build_pairing_stage_producer_contract_payload(
                PairingStageProducerContractPayloadOverrides {
                    persisted_regressions: Some(vec![
                        build_pairing_producer_regression_case(
                            Default::default()
                        );
                        MAX_PAIRING_REGRESSION_CASES + 1
                    ]),
                },
            ),
            PairingContractValidationError::RegressionCaseCountExceedsMaximum {
                actual_count: MAX_PAIRING_REGRESSION_CASES + 1,
                max_count: MAX_PAIRING_REGRESSION_CASES,
            },
        ),
        (
            "too_long_shrink_trace",
            "BRANCH-PRODUCER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_producer_contract_params(Default::default()),
            build_pairing_stage_producer_contract_payload(
                PairingStageProducerContractPayloadOverrides {
                    persisted_regressions: Some(vec![build_pairing_producer_regression_case(
                        PairingProducerRegressionCaseOverrides {
                            shrink_trace: Some(vec![true; MAX_PAIRING_SHRINK_STEPS + 1]),
                            ..Default::default()
                        },
                    )]),
                },
            ),
            PairingContractValidationError::ShrinkTraceExceedsMaximum {
                actual_steps: MAX_PAIRING_SHRINK_STEPS + 1,
                max_steps: MAX_PAIRING_SHRINK_STEPS,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected)| {
            (
                case_name,
                branch_tag,
                poll_ready_once(run_pairing_stage_producer_contract(&deps, params, payload)),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in results {
        assert_eq!(
            actual,
            Err(PairingStageProducerContractError::InvalidContractConfig(
                expected
            )),
            "case {case_name} ({branch_tag}) must fail closed with InvalidContractConfig"
        );
    }
} // producer_contract_refuses_invalid_config_bounds_fail_closed

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-NO-ADMITTED-COMBINATIONS
/// Contract: run_pairing_stage_producer_contract refuses vacuous verification when (declaration, release_compatibility_form) admits zero mutually compatible plan combinations.
/// Arrange: an Evm-only declaration paired with ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly.
/// Act: invoke run_pairing_stage_producer_contract.
/// Assert: returns Err(NoAdmittedPlanCombinations { release_compatibility_form: PostQuantumOnly }).
#[test]
fn producer_contract_refuses_vacuous_zero_admitted_combinations() {
    // Arrange
    let evm_only_decl =
        build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::Evm])),
            accepted_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ElGamalBn254,
            ])),
            ..Default::default()
        });
    let deps = build_pairing_stage_call_deps(Default::default());
    let params =
        build_pairing_stage_producer_contract_params(PairingStageProducerContractParamsOverrides {
            declaration: Some(evm_only_decl),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });

    // Act
    let result = poll_ready_once(run_pairing_stage_producer_contract(
        &deps,
        params,
        build_pairing_stage_producer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageProducerContractError::NoAdmittedPlanCombinations {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            }
        )
    );
} // producer_contract_refuses_vacuous_zero_admitted_combinations

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-ACCEPTANCE-OR-CALL-FAILURE
/// Contract: run_pairing_stage_producer_contract detects and deterministically shrinks invoke_pairing_stage failures on accepted inputs (and acceptance refusals on persisted regressions) into CallFailedOnAcceptedInput or AcceptanceRejectedAdmittedPlan with bounded shrink_trace and intact single-use recovery.
/// Arrange: (a) a port forcing refusal on RootChallengeEncapsulate; (b) a persisted regression whose plan requests HybridMlKem1024P384 against a PureMlKem1024-only declaration.
/// Act: invoke run_pairing_stage_producer_contract for both scenarios.
/// Assert: scenario (a) equals whole CallFailedOnAcceptedInput with non-empty shrink_trace <= MAX_PAIRING_SHRINK_STEPS and constant-time-verified HedgedCoins single-use recovery, and scenario (b) equals whole AcceptanceRejectedAdmittedPlan carrying KemSuiteNotAcceptedByDeclaration { requested_suite: HybridMlKem1024P384 }.
#[test]
fn producer_contract_reports_call_failure_and_acceptance_refusal_with_minimized_regression() {
    // Arrange
    let decl_all = narrowed_single_suite_declaration(BTreeSet::from([
        PairingSessionFormDescriptor::ReaderBootstrapPrepare,
        PairingSessionFormDescriptor::RootChallengeEncapsulate,
    ]));
    let failing_deps = InMemoryPairingStagePort::new(
        decl_all.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::ForceCallRefusalOnSession(
            PairingSessionFormDescriptor::RootChallengeEncapsulate,
        ),
    )
    .deps_for_q17g();
    let params =
        build_pairing_stage_producer_contract_params(PairingStageProducerContractParamsOverrides {
            declaration: Some(decl_all.clone()),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });
    let expected_call_seed = derive_case_seed(params.seed_bytes, 0x5052_4F44, 1, 0);
    let expected_challenge_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
            ..Default::default()
        });
    let expected_call_stage_error =
        build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::ValueRefusal),
            detail: Some(PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: PairingInputSlot::PrincipalIdentity,
            }),
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                build_hedged_coins_recovery(Default::default()),
            )),
        });

    let unaccepted_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            ..Default::default()
        });
    let bad_regression =
        build_pairing_producer_regression_case(PairingProducerRegressionCaseOverrides {
            check: Some(PairingProducerContractCheck::FoldComputedOutputForms),
            plan_params: Some(unaccepted_plan),
            ..Default::default()
        });
    let bad_regression_payload = build_pairing_stage_producer_contract_payload(
        PairingStageProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![bad_regression.clone()]),
        },
    );
    let ok_deps = InMemoryPairingStagePort::new(
        decl_all,
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::Compliant,
    )
    .deps_for_q17g();

    // Act
    let call_err = poll_ready_once(run_pairing_stage_producer_contract(
        &failing_deps,
        params.clone(),
        build_pairing_stage_producer_contract_payload(Default::default()),
    ))
    .expect_err("forced challenge refusal must fail producer contract");
    let accept_err = poll_ready_once(run_pairing_stage_producer_contract(
        &ok_deps,
        params,
        bad_regression_payload,
    ))
    .expect_err("unaccepted regression plan must fail fold acceptance check");

    // Assert
    let call_trace = extract_bounded_producer_shrink_trace(&call_err);
    assert!(!call_trace.is_empty());
    let call_bundle =
        materialize_session_seed_bundle(&expected_challenge_plan, expected_call_seed, &call_trace)
            .expect("deterministic seed bundle");
    let expected_call_recovery =
        PairingRecoverableSingleUseInputs::HedgedCoins(HedgedCoinsRecovery {
            hedged_wrap_coins: call_bundle.hedged_wrap_coins,
        });
    assert_eq!(
        call_err,
        PairingStageProducerContractError::CallFailedOnAcceptedInput {
            check: PairingProducerContractCheck::IssuedChallengeConformance,
            minimized_regression: Box::new(build_pairing_producer_regression_case(
                PairingProducerRegressionCaseOverrides {
                    check: Some(PairingProducerContractCheck::IssuedChallengeConformance),
                    plan_params: Some(expected_challenge_plan),
                    observed_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                    case_seed: Some(expected_call_seed),
                    shrink_trace: Some(call_trace),
                    ..Default::default()
                },
            )),
            error: expected_call_stage_error,
        }
    );
    let PairingStageProducerContractError::CallFailedOnAcceptedInput { error, .. } = call_err
    else {
        panic!("verified CallFailedOnAcceptedInput arm");
    };
    assert!(bool::from(
        error
            .into_recoverable_single_use_inputs()
            .ct_eq(&expected_call_recovery)
    ));

    assert_eq!(
        accept_err,
        PairingStageProducerContractError::AcceptanceRejectedAdmittedPlan {
            check: PairingProducerContractCheck::FoldComputedOutputForms,
            minimized_regression: Box::new(bad_regression),
            refusal: Box::new(
                PairingStageCompositionRefusal::KemSuiteNotAcceptedByDeclaration {
                    requested_suite: PairingKemSuite::HybridMlKem1024P384,
                }
            ),
        }
    );
} // producer_contract_reports_call_failure_and_acceptance_refusal_with_minimized_regression

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-OR-CUSTODY-VIOLATION
/// Contract: run_pairing_stage_producer_contract detects wrong output session kind, corrupted output receipt product, mismatched single-use dk_pair suite, and synced reader slot-set round-trip mismatch.
/// Arrange: four fault-injected InMemoryPairingStagePort instances exercising WrongOutputSessionKindOn, CorruptedWrappedEnvelopeOutput, MismatchedSuiteDkPairInBootstrap, and MismatchedSyncedSlotsOutput.
/// Act: invoke run_pairing_stage_producer_contract against each faulty port.
/// Assert: the four runs equal whole UnexpectedOutputSessionKind, OutputProductConformanceFailed, SingleUseDecapsulationKeyViolation, and SyncedBundleConfinementOrRoundTripMismatch values with bounded shrink traces.
#[test]
fn producer_contract_detects_output_kind_conformance_dk_pair_and_bundle_violations() {
    // Arrange
    let all_sessions = BTreeSet::from(PairingSessionFormDescriptor::ALL);
    let decl = narrowed_single_suite_declaration(all_sessions);
    let params =
        build_pairing_stage_producer_contract_params(PairingStageProducerContractParamsOverrides {
            declaration: Some(decl.clone()),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });
    let seed_bytes = params.seed_bytes;
    let empty_payload = build_pairing_stage_producer_contract_payload(Default::default());
    let [boot_plan, challenge_plan, wrap_plan, sync_plan] =
        PairingSessionFormDescriptor::ALL.map(|session_form| {
            build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
                session_form: Some(session_form),
                minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                ..Default::default()
            })
        });

    // Act
    let [
        (e_kind, kind_trace),
        (e_env, env_trace),
        (e_dk, dk_trace),
        (e_sync, sync_trace),
    ] = [
        TestPortFaultMode::WrongOutputSessionKindOn(
            PairingSessionFormDescriptor::RootChallengeEncapsulate,
        ),
        TestPortFaultMode::CorruptedWrappedEnvelopeOutput,
        TestPortFaultMode::MismatchedSuiteDkPairInBootstrap,
        TestPortFaultMode::MismatchedSyncedSlotsOutput,
    ]
    .map(|fault| run_faulty_producer_contract(&decl, fault, &params, &empty_payload));

    // Assert
    assert_eq!(
        e_kind,
        PairingStageProducerContractError::UnexpectedOutputSessionKind {
            check: PairingProducerContractCheck::IssuedChallengeConformance,
            minimized_regression: Box::new(build_pairing_producer_regression_case(
                PairingProducerRegressionCaseOverrides {
                    check: Some(PairingProducerContractCheck::IssuedChallengeConformance),
                    plan_params: Some(challenge_plan),
                    observed_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                    case_seed: Some(derive_case_seed(seed_bytes, 0x5052_4F44, 1, 0)),
                    shrink_trace: Some(kind_trace),
                    ..Default::default()
                },
            )),
            expected_kind: PairingOutputKind::IssuedChallenge,
            actual_kind: PairingOutputKind::PreparedBootstrap,
        }
    );

    let PairingStageProducerContractError::OutputProductConformanceFailed {
        detail: ref env_detail_ref,
        ..
    } = e_env
    else {
        panic!("expected OutputProductConformanceFailed, got {e_env:?}");
    };
    let env_detail = env_detail_ref.clone();
    assert!(env_detail.starts_with("pairwise_sync_envelope decode_receipt failed:"));
    assert_eq!(
        e_env,
        PairingStageProducerContractError::OutputProductConformanceFailed {
            check: PairingProducerContractCheck::WrappedSecretsEnvelopeConformance,
            minimized_regression: Box::new(build_pairing_producer_regression_case(
                PairingProducerRegressionCaseOverrides {
                    check: Some(PairingProducerContractCheck::WrappedSecretsEnvelopeConformance),
                    plan_params: Some(wrap_plan),
                    observed_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                    case_seed: Some(derive_case_seed(seed_bytes, 0x5052_4F44, 2, 0)),
                    shrink_trace: Some(env_trace),
                    ..Default::default()
                },
            )),
            detail: env_detail,
        }
    );

    assert_eq!(
        e_dk,
        PairingStageProducerContractError::SingleUseDecapsulationKeyViolation {
            check: PairingProducerContractCheck::PreparedBootstrapConformance,
            minimized_regression: Box::new(build_pairing_producer_regression_case(
                PairingProducerRegressionCaseOverrides {
                    check: Some(PairingProducerContractCheck::PreparedBootstrapConformance),
                    plan_params: Some(boot_plan),
                    observed_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                    case_seed: Some(derive_case_seed(seed_bytes, 0x5052_4F44, 0, 0)),
                    shrink_trace: Some(dk_trace),
                    ..Default::default()
                },
            )),
            reason: PairingStageDeclarationError::EphemeralDecapsulationKeyFormMismatch {
                expected_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            },
        }
    );

    let sync_seed = derive_case_seed(seed_bytes, 0x5052_4F44, 3, 0);
    let sync_bundle = materialize_session_seed_bundle(&sync_plan, sync_seed, &sync_trace)
        .expect("deterministic seed bundle");
    let expected_slots: BTreeSet<SyncedEnvelopeSecretSlotKey> = sync_bundle
        .bundle_entries
        .into_iter()
        .map(|(secret_form, digest, _)| {
            let view = digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                })
                .expect("valid ParameterSetDigest");
            SyncedEnvelopeSecretSlotKey::try_new(SyncedEnvelopeSecretSlotKeyConstructorParams {
                secret_form,
                parameter_set_digest_bytes: view.bytes,
            })
            .expect("valid SyncedEnvelopeSecretSlotKey")
        })
        .collect();
    let expected_actual_slots = BTreeSet::from([SyncedEnvelopeSecretSlotKey::try_new(
        SyncedEnvelopeSecretSlotKeyConstructorParams {
            secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
            parameter_set_digest_bytes: [0xEE_u8; PAIRING_COMMITMENT_BYTES],
        },
    )
    .expect("valid mismatched slot key")]);
    assert_ne!(expected_slots, expected_actual_slots);
    assert_eq!(
        e_sync,
        PairingStageProducerContractError::SyncedBundleConfinementOrRoundTripMismatch {
            check: PairingProducerContractCheck::SyncedReaderSecretsRoundTrip,
            minimized_regression: Box::new(build_pairing_producer_regression_case(
                PairingProducerRegressionCaseOverrides {
                    check: Some(PairingProducerContractCheck::SyncedReaderSecretsRoundTrip),
                    plan_params: Some(sync_plan),
                    observed_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                    case_seed: Some(sync_seed),
                    shrink_trace: Some(sync_trace),
                    ..Default::default()
                },
            )),
            expected_slots,
            actual_slots: expected_actual_slots,
        }
    );
} // producer_contract_detects_output_kind_conformance_dk_pair_and_bundle_violations

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-ALL-ACCEPTED-FORMS-PASS
/// Contract: run_pairing_stage_producer_contract replays persisted regressions and verifies all admitted plan combinations across all four session transforms, returning Ok with accurate checked tallies.
/// Arrange: compliant InMemoryPairingStagePort over a narrowed declaration covering all 4 session transforms with cases_per_combination == 2 plus one valid persisted regression case.
/// Act: invoke run_pairing_stage_producer_contract.
/// Assert: returns Ok(PairingStageProducerContractSuccessReturn { replayed_regressions: 1, verified_combinations: 4, verified_output_samples: 9 }).
#[test]
fn producer_contract_passes_all_accepted_forms_and_replays_persisted_regressions() {
    // Arrange
    let decl = narrowed_single_suite_declaration(BTreeSet::from(PairingSessionFormDescriptor::ALL));
    let deps = InMemoryPairingStagePort::new(
        decl.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::Compliant,
    )
    .deps_for_q17g();
    let params =
        build_pairing_stage_producer_contract_params(PairingStageProducerContractParamsOverrides {
            declaration: Some(decl),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(2),
            ..Default::default()
        });
    let payload = build_pairing_stage_producer_contract_payload(
        PairingStageProducerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_pairing_producer_regression_case(
                Default::default(),
            )]),
        },
    );

    // Act
    let summary = poll_ready_once(run_pairing_stage_producer_contract(&deps, params, payload))
        .expect("compliant member must pass producer contract");

    // Assert
    assert_eq!(
        summary,
        PairingStageProducerContractSuccessReturn {
            replayed_regressions: 1,
            verified_combinations: 4,
            verified_output_samples: 9,
        }
    );
} // producer_contract_passes_all_accepted_forms_and_replays_persisted_regressions
