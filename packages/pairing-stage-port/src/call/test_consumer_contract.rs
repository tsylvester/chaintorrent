//! Unit tests for `run_pairing_stage_consumer_contract` across config bounds, vacuous plans, false rejections, false acceptances, wrong refusal disposition, lost/mutated single-use recovery, and full pass.

use std::collections::BTreeSet;

use subtle::ConstantTimeEq;

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    PairingInputSlot, PairingRecoverableSingleUseInputs, PairingSessionFormDescriptor,
    PairingStageDeclarationConstructorParamsOverrides,
    PairingStagePlanParamsConstructorParamsOverrides, RecipientDeliverySecretForm,
    VerifiedAdmissionSettlementTier, build_pairing_stage_declaration,
    build_pairing_stage_plan_params,
};
use crate::error::{
    PairingPreEffectDisposition, PairingPreEffectRefusalDetail,
    PairingPreEffectRefusalParamsOverrides, PairingRecoverableInputsKind, PairingStageDisposition,
    build_pairing_stage_error,
};
use crate::port::PairingOutputKind;

use super::contract_shared::derive_case_seed;
use super::interface_contract::{
    MAX_PAIRING_CONTRACT_CASES, MAX_PAIRING_REGRESSION_CASES, MAX_PAIRING_SHRINK_STEPS,
    PairingConsumerContractCheck, PairingContractValidationError,
    PairingStageConsumerContractError,
};
use super::mock::{
    PairingConsumerRegressionCaseOverrides, PairingStageConsumerContractParamsOverrides,
    PairingStageConsumerContractPayloadOverrides, build_pairing_consumer_regression_case,
    build_pairing_stage_call_deps, build_pairing_stage_consumer_contract_params,
    build_pairing_stage_consumer_contract_payload,
};
use super::run_pairing_stage_consumer_contract;
use super::test::{
    InMemoryPairingStagePort, TestPortFaultMode, narrowed_single_suite_declaration, poll_ready_once,
};

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-INVALID-CONFIG
/// Contract: run_pairing_stage_consumer_contract rejects 0 cases, >MAX cases, >MAX persisted regressions, and >MAX shrink-trace steps fail-closed with InvalidContractConfig ahead of RNG setup or member dispatch.
/// Arrange: empty PairingStageCallDeps and four out-of-bounds parameter/payload configurations.
/// Act: invoke run_pairing_stage_consumer_contract for each invalid configuration.
/// Assert: each call returns Err(InvalidContractConfig(..)) matching the exact violated bound.
#[test]
fn consumer_contract_refuses_invalid_config_bounds_fail_closed() {
    // Arrange
    let deps = build_pairing_stage_call_deps(Default::default());
    let cases = [
        (
            "zero_cases",
            "BRANCH-CONSUMER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_consumer_contract_params(
                PairingStageConsumerContractParamsOverrides {
                    cases_per_combination: Some(0),
                    ..Default::default()
                },
            ),
            build_pairing_stage_consumer_contract_payload(Default::default()),
            PairingContractValidationError::ZeroCasesPerCombination,
        ),
        (
            "too_many_cases",
            "BRANCH-CONSUMER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_consumer_contract_params(
                PairingStageConsumerContractParamsOverrides {
                    cases_per_combination: Some(MAX_PAIRING_CONTRACT_CASES + 1),
                    ..Default::default()
                },
            ),
            build_pairing_stage_consumer_contract_payload(Default::default()),
            PairingContractValidationError::CasesPerCombinationExceedsMaximum {
                actual_cases: MAX_PAIRING_CONTRACT_CASES + 1,
                max_cases: MAX_PAIRING_CONTRACT_CASES,
            },
        ),
        (
            "too_many_regressions",
            "BRANCH-CONSUMER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_consumer_contract_params(Default::default()),
            build_pairing_stage_consumer_contract_payload(
                PairingStageConsumerContractPayloadOverrides {
                    persisted_regressions: Some(vec![
                        build_pairing_consumer_regression_case(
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
            "BRANCH-CONSUMER-CONTRACT-INVALID-CONFIG",
            build_pairing_stage_consumer_contract_params(Default::default()),
            build_pairing_stage_consumer_contract_payload(
                PairingStageConsumerContractPayloadOverrides {
                    persisted_regressions: Some(vec![build_pairing_consumer_regression_case(
                        PairingConsumerRegressionCaseOverrides {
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
                poll_ready_once(run_pairing_stage_consumer_contract(&deps, params, payload)),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in results {
        assert_eq!(
            actual,
            Err(PairingStageConsumerContractError::InvalidContractConfig(
                expected
            )),
            "case {case_name} ({branch_tag}) must fail closed with InvalidContractConfig"
        );
    }
} // consumer_contract_refuses_invalid_config_bounds_fail_closed

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-NO-ADMITTED-COMBINATIONS
/// Contract: run_pairing_stage_consumer_contract refuses vacuous verification when (declaration, release_compatibility_form) admits zero mutually compatible plan combinations.
/// Arrange: an Evm-only declaration paired with ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly.
/// Act: invoke run_pairing_stage_consumer_contract.
/// Assert: returns Err(NoAdmittedPlanCombinations { release_compatibility_form: PostQuantumOnly }).
#[test]
fn consumer_contract_refuses_vacuous_zero_admitted_combinations() {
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
        build_pairing_stage_consumer_contract_params(PairingStageConsumerContractParamsOverrides {
            declaration: Some(evm_only_decl),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });

    // Act
    let result = poll_ready_once(run_pairing_stage_consumer_contract(
        &deps,
        params,
        build_pairing_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageConsumerContractError::NoAdmittedPlanCombinations {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            }
        )
    );
} // consumer_contract_refuses_vacuous_zero_admitted_combinations

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-AT-BOUND-INPUT-REJECTED
/// Contract: run_pairing_stage_consumer_contract catches and deterministically shrinks false rejections of accepted related-session or at-bound inputs into AcceptedInputRejected.
/// Arrange: a port forcing refusal on ReaderBootstrapPrepare.
/// Act: invoke run_pairing_stage_consumer_contract.
/// Assert: returns whole AcceptedInputRejected { check: AcceptedRelatedSessionForms, .. } with non-empty shrink_trace <= MAX_PAIRING_SHRINK_STEPS and NoneSupplied single-use recovery.
#[test]
fn consumer_contract_detects_false_rejection_of_accepted_input() {
    // Arrange
    let decl = narrowed_single_suite_declaration(BTreeSet::from([
        PairingSessionFormDescriptor::ReaderBootstrapPrepare,
    ]));
    let deps = InMemoryPairingStagePort::new(
        decl.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::ForceCallRefusalOnSession(
            PairingSessionFormDescriptor::ReaderBootstrapPrepare,
        ),
    )
    .deps_for_q17g();
    let params =
        build_pairing_stage_consumer_contract_params(PairingStageConsumerContractParamsOverrides {
            declaration: Some(decl),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });
    let expected_seed = derive_case_seed(params.seed_bytes, 0x4143_4350, 0, 0);
    let expected_stage_error = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
        disposition: Some(PairingPreEffectDisposition::ValueRefusal),
        detail: Some(PairingPreEffectRefusalDetail::ReceiptFormRefusal {
            slot: PairingInputSlot::PrincipalIdentity,
        }),
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::NoneSupplied),
    });

    // Act
    let err = poll_ready_once(run_pairing_stage_consumer_contract(
        &deps,
        params,
        build_pairing_stage_consumer_contract_payload(Default::default()),
    ))
    .expect_err("false rejection of accepted input must fail consumer contract");

    // Assert
    let PairingStageConsumerContractError::AcceptedInputRejected {
        minimized_regression: ref accepted_reg,
        ..
    } = err
    else {
        panic!("expected AcceptedInputRejected, got {err:?}");
    };
    let observed_trace = accepted_reg.shrink_trace.clone();
    assert!(!observed_trace.is_empty());
    assert!(observed_trace.len() <= MAX_PAIRING_SHRINK_STEPS);
    assert_eq!(
        err,
        PairingStageConsumerContractError::AcceptedInputRejected {
            check: PairingConsumerContractCheck::AcceptedRelatedSessionForms,
            minimized_regression: Box::new(build_pairing_consumer_regression_case(
                PairingConsumerRegressionCaseOverrides {
                    check: Some(PairingConsumerContractCheck::AcceptedRelatedSessionForms),
                    plan_params: Some(build_pairing_stage_plan_params(
                        PairingStagePlanParamsConstructorParamsOverrides {
                            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                            ..Default::default()
                        },
                    )),
                    observed_settlement_tier: Some(SettlementTierIdentifier::Soft),
                    case_seed: Some(expected_seed),
                    shrink_trace: Some(observed_trace),
                    ..Default::default()
                },
            )),
            error: expected_stage_error,
        }
    );
    let PairingStageConsumerContractError::AcceptedInputRejected { error, .. } = err else {
        panic!("verified AcceptedInputRejected arm");
    };
    assert!(bool::from(
        error
            .into_recoverable_single_use_inputs()
            .ct_eq(&PairingRecoverableSingleUseInputs::NoneSupplied)
    ));
} // consumer_contract_detects_false_rejection_of_accepted_input

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OUT-OF-BOUNDS-OR-MALFORMED-ACCEPTED
/// Contract: run_pairing_stage_consumer_contract detects when a negative input (unaccepted descriptor, outside-bound, or malformed encoding) is erroneously accepted with Ok(output).
/// Arrange: a port configured with TestPortFaultMode::ErroneouslyAcceptNegativeInput.
/// Act: invoke run_pairing_stage_consumer_contract.
/// Assert: equals whole RejectedInputUnexpectedlyAccepted { check: UnacceptedDescriptorRefusal, actual_output_kind: PreparedBootstrap, .. } with deterministic regression metadata.
#[test]
fn consumer_contract_detects_erroneous_acceptance_of_negative_input() {
    // Arrange
    let decl = narrowed_single_suite_declaration(BTreeSet::from(PairingSessionFormDescriptor::ALL));
    let deps = InMemoryPairingStagePort::new(
        decl.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::ErroneouslyAcceptNegativeInput,
    )
    .deps_for_q17g();
    let params =
        build_pairing_stage_consumer_contract_params(PairingStageConsumerContractParamsOverrides {
            declaration: Some(decl),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });
    let expected_seed = derive_case_seed(params.seed_bytes, 0x554E_4143, 0, 0);

    // Act
    let err = poll_ready_once(run_pairing_stage_consumer_contract(
        &deps,
        params,
        build_pairing_stage_consumer_contract_payload(Default::default()),
    ))
    .expect_err("erroneously accepting negative input must fail consumer contract");

    // Assert
    assert_eq!(
        err,
        PairingStageConsumerContractError::RejectedInputUnexpectedlyAccepted {
            check: PairingConsumerContractCheck::UnacceptedDescriptorRefusal,
            minimized_regression: Box::new(build_pairing_consumer_regression_case(
                PairingConsumerRegressionCaseOverrides {
                    check: Some(PairingConsumerContractCheck::UnacceptedDescriptorRefusal),
                    plan_params: Some(build_pairing_stage_plan_params(
                        PairingStagePlanParamsConstructorParamsOverrides {
                            minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                            ..Default::default()
                        },
                    )),
                    observed_settlement_tier: Some(SettlementTierIdentifier::Soft),
                    case_seed: Some(expected_seed),
                    ..Default::default()
                },
            )),
            actual_output_kind: PairingOutputKind::PreparedBootstrap,
        }
    );
} // consumer_contract_detects_erroneous_acceptance_of_negative_input

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-WRONG-DISPOSITION-OR-LOST-SINGLE-USE-RECOVERY
/// Contract: run_pairing_stage_consumer_contract detects negative refusals returning a disposition other than ValueRefusal, dropping single-use recovery, or mutating recovered single-use bytes.
/// Arrange: three ports configured with WrongRefusalDispositionOnNegative, DropSingleUseRecoveryOnNegative, and CorruptSingleUseRecoveryOnNegative.
/// Act: invoke run_pairing_stage_consumer_contract against all three ports.
/// Assert: the first equals whole UnexpectedRefusalDisposition (expected ValueRefusal, actual PreEffectFailure), the second equals whole SingleUseInputNotRecoveredIntact (expected HedgedCoins, actual NoneSupplied), and the third equals whole SingleUseInputNotRecoveredIntact (expected HedgedCoins, actual HedgedCoins failing ct_eq).
#[test]
fn consumer_contract_detects_wrong_disposition_and_lost_or_corrupted_single_use_recovery() {
    // Arrange
    let decl = narrowed_single_suite_declaration(BTreeSet::from(PairingSessionFormDescriptor::ALL));
    let params =
        build_pairing_stage_consumer_contract_params(PairingStageConsumerContractParamsOverrides {
            declaration: Some(decl.clone()),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });
    let seed_bytes = params.seed_bytes;
    let empty_payload = build_pairing_stage_consumer_contract_payload(Default::default());

    let wrong_disp_deps = InMemoryPairingStagePort::new(
        decl.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::WrongRefusalDispositionOnNegative,
    )
    .deps_for_q17g();
    let drop_rec_deps = InMemoryPairingStagePort::new(
        decl.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::DropSingleUseRecoveryOnNegative,
    )
    .deps_for_q17g();
    let corrupt_rec_deps = InMemoryPairingStagePort::new(
        decl,
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::CorruptSingleUseRecoveryOnNegative,
    )
    .deps_for_q17g();

    // Act
    let e_disp = poll_ready_once(run_pairing_stage_consumer_contract(
        &wrong_disp_deps,
        params.clone(),
        empty_payload.clone(),
    ))
    .expect_err("wrong refusal disposition must fail");
    let e_drop = poll_ready_once(run_pairing_stage_consumer_contract(
        &drop_rec_deps,
        params.clone(),
        empty_payload.clone(),
    ))
    .expect_err("dropped single-use recovery must fail");
    let e_corrupt = poll_ready_once(run_pairing_stage_consumer_contract(
        &corrupt_rec_deps,
        params,
        empty_payload,
    ))
    .expect_err("corrupted single-use recovery must fail");

    // Assert
    let expected_boot_unaccepted_reg =
        build_pairing_consumer_regression_case(PairingConsumerRegressionCaseOverrides {
            check: Some(PairingConsumerContractCheck::UnacceptedDescriptorRefusal),
            plan_params: Some(build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides {
                    minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                    ..Default::default()
                },
            )),
            observed_settlement_tier: Some(SettlementTierIdentifier::Soft),
            case_seed: Some(derive_case_seed(seed_bytes, 0x554E_4143, 0, 0)),
            ..Default::default()
        });
    let expected_challenge_unaccepted_reg =
        build_pairing_consumer_regression_case(PairingConsumerRegressionCaseOverrides {
            check: Some(PairingConsumerContractCheck::UnacceptedDescriptorRefusal),
            plan_params: Some(build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides {
                    session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
                    minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Soft),
                    ..Default::default()
                },
            )),
            observed_settlement_tier: Some(SettlementTierIdentifier::Soft),
            case_seed: Some(derive_case_seed(seed_bytes, 0x554E_4143, 16, 0)),
            ..Default::default()
        });
    assert_eq!(
        e_disp,
        PairingStageConsumerContractError::UnexpectedRefusalDisposition {
            check: PairingConsumerContractCheck::UnacceptedDescriptorRefusal,
            minimized_regression: Box::new(expected_boot_unaccepted_reg),
            expected_disposition: PairingStageDisposition::ValueRefusal,
            actual_disposition: PairingStageDisposition::PreEffectFailure,
        }
    );
    assert_eq!(
        e_drop,
        PairingStageConsumerContractError::SingleUseInputNotRecoveredIntact {
            check: PairingConsumerContractCheck::UnacceptedDescriptorRefusal,
            minimized_regression: Box::new(expected_challenge_unaccepted_reg.clone()),
            expected_kind: PairingRecoverableInputsKind::HedgedCoins,
            actual_kind: PairingRecoverableInputsKind::NoneSupplied,
        }
    );
    assert_eq!(
        e_corrupt,
        PairingStageConsumerContractError::SingleUseInputNotRecoveredIntact {
            check: PairingConsumerContractCheck::UnacceptedDescriptorRefusal,
            minimized_regression: Box::new(expected_challenge_unaccepted_reg),
            expected_kind: PairingRecoverableInputsKind::HedgedCoins,
            actual_kind: PairingRecoverableInputsKind::HedgedCoins,
        }
    );
} // consumer_contract_detects_wrong_disposition_and_lost_or_corrupted_single_use_recovery

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_pairing_stage_consumer_contract replays persisted regressions and verifies accepted related sessions, exact declared bounds, unaccepted descriptors, outside-declared-bound refusals, and malformed-encoding refusals across all 9 product slots with constant-time single-use recovery.
/// Arrange: compliant InMemoryPairingStagePort over a narrowed declaration covering all 4 session transforms plus one persisted regression case.
/// Act: invoke run_pairing_stage_consumer_contract.
/// Assert: returns Ok with replayed_regressions == 1 and positive counts across verified_accepted_cases, verified_unaccepted_descriptor_refusals, verified_boundary_cases, and verified_malformed_value_refusals (>= 9).
#[test]
fn consumer_contract_passes_all_accepted_boundary_unaccepted_and_malformed_checks() {
    // Arrange
    let decl = narrowed_single_suite_declaration(BTreeSet::from(PairingSessionFormDescriptor::ALL));
    let deps = InMemoryPairingStagePort::new(
        decl.clone(),
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        TestPortFaultMode::Compliant,
    )
    .deps_for_q17g();
    let params =
        build_pairing_stage_consumer_contract_params(PairingStageConsumerContractParamsOverrides {
            declaration: Some(decl),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            cases_per_combination: Some(1),
            ..Default::default()
        });
    let payload = build_pairing_stage_consumer_contract_payload(
        PairingStageConsumerContractPayloadOverrides {
            persisted_regressions: Some(vec![build_pairing_consumer_regression_case(
                Default::default(),
            )]),
        },
    );

    // Act
    let summary = poll_ready_once(run_pairing_stage_consumer_contract(&deps, params, payload))
        .expect("compliant member must pass consumer contract");

    // Assert
    assert_eq!(summary.replayed_regressions, 1);
    assert!(summary.verified_accepted_cases >= 4);
    assert!(summary.verified_unaccepted_descriptor_refusals >= 1);
    assert!(summary.verified_boundary_cases >= 2);
    assert!(summary.verified_malformed_value_refusals >= 9);
} // consumer_contract_passes_all_accepted_boundary_unaccepted_and_malformed_checks
