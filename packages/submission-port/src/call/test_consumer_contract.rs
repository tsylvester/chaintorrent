//! Unit tests covering all four branches of [`run_submission_consumer_contract`] (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    build_submission_member_declaration, build_submission_plan_parameters,
};
use crate::error::{SubmissionDisposition, SubmissionRecoveryAction};
use crate::port::ISubmissionPort;

use super::test_harness::{TestAdapterBehavior, TestSubmissionAdapter, poll_ready};
use super::{
    MAX_CONTRACT_RUNNER_CASES, MIN_CONTRACT_RUNNER_CASES, SubmissionCallDepsOverrides,
    SubmissionConsumerContractDepsOverrides, SubmissionConsumerContractFn,
    SubmissionConsumerContractParamsOverrides, SubmissionConsumerContractPayloadOverrides,
    SubmissionConsumerRegressionCaseOverrides, SubmissionContractCheckKind,
    SubmissionContractError, build_submission_call_deps, build_submission_consumer_contract_deps,
    build_submission_consumer_contract_params, build_submission_consumer_contract_payload,
    build_submission_consumer_regression_case, run_submission_consumer_contract,
};

/// Covers: LC-13@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONSUMER-INVALID-CONFIG
/// Contract: run_submission_consumer_contract refuses invalid case counts, missing bound member, missing target chain namespace, and mismatched target chain namespace ahead of dispatch.
/// Arrange: valid declaration/adapter plus invalid runner configurations (cases 0 and 65, empty call_deps, missing ChainPq, and mismatched namespace entry).
/// Act: invoke run_submission_consumer_contract on each invalid configuration.
/// Assert: each fails with its exact SubmissionContractError variant and zero adapter invocations.
#[test]
fn consumer_contract_refuses_invalid_config_before_dispatch() {
    // Arrange
    let decl = build_submission_member_declaration(Default::default());
    let adapter = TestSubmissionAdapter::new(decl.clone(), TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let call_deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::SelfFunded, port)]),
        SubmissionCallDepsOverrides,
    );
    let empty_deps = build_submission_call_deps(BTreeMap::new(), SubmissionCallDepsOverrides);
    let deps = build_submission_consumer_contract_deps(
        &decl,
        &call_deps,
        SubmissionConsumerContractDepsOverrides,
    );
    let missing_member_deps = build_submission_consumer_contract_deps(
        &decl,
        &empty_deps,
        SubmissionConsumerContractDepsOverrides,
    );
    let valid_payload = build_submission_consumer_contract_payload(Default::default());

    // Act
    let zero_err = poll_ready(run_submission_consumer_contract(
        &deps,
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(0),
            ..Default::default()
        }),
        valid_payload.clone(),
    ));
    let over_err = poll_ready(run_submission_consumer_contract(
        &deps,
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(MAX_CONTRACT_RUNNER_CASES + 1),
            ..Default::default()
        }),
        valid_payload.clone(),
    ));
    let missing_member = poll_ready(run_submission_consumer_contract(
        &missing_member_deps,
        build_submission_consumer_contract_params(Default::default()),
        valid_payload,
    ));
    let missing_ns = poll_ready(run_submission_consumer_contract(
        &deps,
        build_submission_consumer_contract_params(Default::default()),
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            target_chain_ids: Some(BTreeMap::from([(
                Caip2ChainNamespace::Eip155,
                build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        }),
    ));
    let mismatched_ns = poll_ready(run_submission_consumer_contract(
        &deps,
        build_submission_consumer_contract_params(Default::default()),
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            target_chain_ids: Some(BTreeMap::from([
                (
                    Caip2ChainNamespace::Eip155,
                    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default()),
                ),
                (
                    Caip2ChainNamespace::ChainPq,
                    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::Eip155),
                        chain_id: Some(8_453),
                    }),
                ),
            ])),
            ..Default::default()
        }),
    ));

    // Assert
    assert_eq!(adapter.invocation_count(), 0);
    assert_eq!(
        zero_err,
        Err(SubmissionContractError::InvalidCaseCount {
            actual_cases: 0,
            min_cases: MIN_CONTRACT_RUNNER_CASES,
            max_cases: MAX_CONTRACT_RUNNER_CASES,
        })
    );
    assert_eq!(
        over_err,
        Err(SubmissionContractError::InvalidCaseCount {
            actual_cases: MAX_CONTRACT_RUNNER_CASES + 1,
            min_cases: MIN_CONTRACT_RUNNER_CASES,
            max_cases: MAX_CONTRACT_RUNNER_CASES,
        })
    );
    assert_eq!(
        missing_member,
        Err(SubmissionContractError::MissingBoundMember {
            identifier: SubmissionIdentifier::SelfFunded,
        })
    );
    assert_eq!(
        missing_ns,
        Err(SubmissionContractError::MissingTargetChainId {
            namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        mismatched_ns,
        Err(SubmissionContractError::TargetChainNamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
        })
    );
} // consumer_contract_refuses_invalid_config_before_dispatch

/// Covers: LC-13@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONSUMER-ACCEPTED-OR-BOUNDARY-FAILED@v2
/// Contract: run_submission_consumer_contract fails closed when a valid regression case is refused by acceptance, an invalid UnacceptedFormVariant or BoundaryOutsideLimit regression case is unexpectedly admitted, or an accepted combination fails invocation or emits non-conforming output.
/// Arrange: compact Base SelfFunded declaration tested against (1) an unaccepted Grant regression marked AcceptedCombination, (2) a valid Lock regression marked UnacceptedFormVariant, (3) an in-bounds Lock regression marked BoundaryOutsideLimit, (4) an AlwaysMemberError adapter, and (5) a ReturnPendingOnSubmit adapter.
/// Act: invoke run_submission_consumer_contract for each scenario.
/// Assert: each equals its whole expected SubmissionContractError value.
#[test]
fn consumer_contract_fails_closed_on_accepted_or_boundary_faults() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
            ])),
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::NonzeroPaidNative,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
            ..Default::default()
        },
    );
    let params =
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(11),
        });
    let run_with = |behavior: TestAdapterBehavior,
                    payload: super::SubmissionConsumerContractPayload| {
        let adapter = TestSubmissionAdapter::new(decl.clone(), behavior);
        let port: &dyn ISubmissionPort = &adapter;
        let call_deps = build_submission_call_deps(
            BTreeMap::from([(decl.identifier(), port)]),
            SubmissionCallDepsOverrides,
        );
        let deps = build_submission_consumer_contract_deps(
            &decl,
            &call_deps,
            SubmissionConsumerContractDepsOverrides,
        );
        poll_ready(run_submission_consumer_contract(&deps, params, payload))
    };

    let refused_valid_reg =
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            regression_cases: Some(vec![build_submission_consumer_regression_case(
                SubmissionConsumerRegressionCaseOverrides {
                    check: Some(SubmissionContractCheckKind::AcceptedCombination),
                    intent_action: Some(IntentActionKind::Grant),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });
    let admitted_invalid_reg =
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            regression_cases: Some(vec![build_submission_consumer_regression_case(
                SubmissionConsumerRegressionCaseOverrides {
                    check: Some(SubmissionContractCheckKind::UnacceptedFormVariant),
                    intent_action: Some(IntentActionKind::Lock),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });
    let admitted_boundary_reg =
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            regression_cases: Some(vec![build_submission_consumer_regression_case(
                SubmissionConsumerRegressionCaseOverrides {
                    check: Some(SubmissionContractCheckKind::BoundaryOutsideLimit),
                    intent_action: Some(IntentActionKind::Lock),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });

    // Act
    let err_refused_valid = run_with(TestAdapterBehavior::Conforming, refused_valid_reg);
    let err_admitted_invalid = run_with(TestAdapterBehavior::Conforming, admitted_invalid_reg);
    let err_admitted_boundary = run_with(TestAdapterBehavior::Conforming, admitted_boundary_reg);
    let err_inv = run_with(
        TestAdapterBehavior::AlwaysMemberError,
        build_submission_consumer_contract_payload(Default::default()),
    );
    let err_non_receipt = run_with(
        TestAdapterBehavior::ReturnPendingOnSubmit,
        build_submission_consumer_contract_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        err_refused_valid,
        Err(SubmissionContractError::AcceptanceRefusedValidCase {
            refusal: SubmissionCompositionRefusal::IntentActionNotAccepted {
                action_kind: IntentActionKind::Grant,
            },
        })
    );
    assert_eq!(
        err_admitted_invalid,
        Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
            check: SubmissionContractCheckKind::UnacceptedFormVariant,
        })
    );
    assert_eq!(
        err_admitted_boundary,
        Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
            check: SubmissionContractCheckKind::BoundaryOutsideLimit,
        })
    );
    assert_eq!(
        err_inv,
        Err(SubmissionContractError::ValidInvocationFailed {
            check: SubmissionContractCheckKind::AcceptedCombination,
            disposition: SubmissionDisposition::ValueRefusal,
            recovery_action: SubmissionRecoveryAction::InspectMemberDiagnostics,
        })
    );
    assert_eq!(
        err_non_receipt,
        Err(SubmissionContractError::UnexpectedNonReceiptOutput {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        })
    );
} // consumer_contract_fails_closed_on_accepted_or_boundary_faults

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONSUMER-MALFORMED-REFUSAL-OR-RECOVERY-FAILED@v2
/// Contract: run_submission_consumer_contract fails closed when a malformed accepted-form encoding is unexpectedly accepted, refused with a disposition other than ValueRefusal, drops the unconsumed SignedIntentProduct, or returns a corrupted SignedIntentProduct.
/// Arrange: compact Base SelfFunded declaration tested against AcceptMalformedInputs, WrongDispositionOnMalformed, DropSingleUseOnMalformed, and CorruptSingleUseOnMalformed adapters.
/// Act: invoke run_submission_consumer_contract for all four faulty adapters.
/// Assert: returns InvalidInputUnexpectedlyAccepted, MalformedInputWrongDisposition { PreEffectFailure }, SingleUseRecoveryMissingOrCorrupted (drop), and SingleUseRecoveryMissingOrCorrupted (corrupt).
#[test]
fn consumer_contract_detects_malformed_acceptance_wrong_disposition_and_broken_recovery() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
            ])),
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::NonzeroPaidNative,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
            ..Default::default()
        },
    );
    let params =
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(23),
        });
    let run_with = |behavior: TestAdapterBehavior| {
        let adapter = TestSubmissionAdapter::new(decl.clone(), behavior);
        let port: &dyn ISubmissionPort = &adapter;
        let call_deps = build_submission_call_deps(
            BTreeMap::from([(decl.identifier(), port)]),
            SubmissionCallDepsOverrides,
        );
        let deps = build_submission_consumer_contract_deps(
            &decl,
            &call_deps,
            SubmissionConsumerContractDepsOverrides,
        );
        poll_ready(run_submission_consumer_contract(
            &deps,
            params,
            build_submission_consumer_contract_payload(Default::default()),
        ))
    };

    // Act
    let err_accepted = run_with(TestAdapterBehavior::AcceptMalformedInputs);
    let err_wrong_disp = run_with(TestAdapterBehavior::WrongDispositionOnMalformed);
    let err_dropped = run_with(TestAdapterBehavior::DropSingleUseOnMalformed);
    let err_corrupted = run_with(TestAdapterBehavior::CorruptSingleUseOnMalformed);

    // Assert
    assert_eq!(
        err_accepted,
        Err(SubmissionContractError::InvalidInputUnexpectedlyAccepted {
            check: SubmissionContractCheckKind::MalformedSignedIntent,
        })
    );
    assert_eq!(
        err_wrong_disp,
        Err(SubmissionContractError::MalformedInputWrongDisposition {
            check: SubmissionContractCheckKind::MalformedSignedIntent,
            actual_disposition: SubmissionDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        err_dropped,
        Err(
            SubmissionContractError::SingleUseRecoveryMissingOrCorrupted {
                check: SubmissionContractCheckKind::MalformedSignedIntent,
            }
        )
    );
    assert_eq!(
        err_corrupted,
        Err(
            SubmissionContractError::SingleUseRecoveryMissingOrCorrupted {
                check: SubmissionContractCheckKind::MalformedSignedIntent,
            }
        )
    );
} // consumer_contract_detects_malformed_acceptance_wrong_disposition_and_broken_recovery

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONSUMER-CONTRACT-PASSED@v2
/// Contract: run_submission_consumer_contract replays persisted regressions (including malformed_raw_bytes, ReplayPolicyRefusal, and BoundaryOutsideLimit) first and passes across SelfFunded, Sponsored (covering SponsorshipEnvelope and all three QuotaAllowance forms including PeriodicWindow), and Resumable QueryReceipt-only conforming adapters with positive tallies.
/// Arrange: conforming SelfFunded, Sponsored Paymaster, and Resumable QueryReceipt-only adapters with persisted regression cases covering malformed_raw_bytes, ReplayPolicyRefusal, and out-of-bounds BoundaryOutsideLimit.
/// Act: execute run_submission_consumer_contract via SubmissionConsumerContractFn across all three adapters.
/// Assert: all three return Ok with exact regressions_replayed and strictly positive accepted_combinations_verified, rejected_variant_cases_verified, boundary_cases_verified, and malformed_cases_verified.
#[test]
fn consumer_contract_passes_across_self_funded_sponsored_and_resumable_adapters() {
    // Arrange
    let runner_fn: SubmissionConsumerContractFn = run_submission_consumer_contract;
    let params =
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(31),
        });

    let sf_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
            ])),
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::NonzeroPaidNative,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
            max_call_payload_bytes: Some(4_096),
            ..Default::default()
        },
    );
    let sf_adapter = TestSubmissionAdapter::new(sf_decl.clone(), TestAdapterBehavior::Conforming);
    let sf_port: &dyn ISubmissionPort = &sf_adapter;
    let sf_call_deps = build_submission_call_deps(
        BTreeMap::from([(sf_decl.identifier(), sf_port)]),
        SubmissionCallDepsOverrides,
    );
    let sf_deps = build_submission_consumer_contract_deps(
        &sf_decl,
        &sf_call_deps,
        SubmissionConsumerContractDepsOverrides,
    );
    let sf_payload =
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            regression_cases: Some(vec![
                build_submission_consumer_regression_case(
                    SubmissionConsumerRegressionCaseOverrides {
                        check: Some(SubmissionContractCheckKind::MalformedSignedIntent),
                        intent_action: Some(IntentActionKind::Lock),
                        malformed_raw_bytes: Some(Some(vec![0xFF_u8; 16])),
                        sample_seed: Some(55),
                        ..Default::default()
                    },
                ),
                build_submission_consumer_regression_case(
                    SubmissionConsumerRegressionCaseOverrides {
                        check: Some(SubmissionContractCheckKind::ReplayPolicyRefusal),
                        intent_action: Some(IntentActionKind::Lock),
                        ..Default::default()
                    },
                ),
                build_submission_consumer_regression_case(
                    SubmissionConsumerRegressionCaseOverrides {
                        check: Some(SubmissionContractCheckKind::BoundaryOutsideLimit),
                        plan_params: Some(build_submission_plan_parameters(
                            SubmissionPlanParametersConstructorParamsOverrides {
                                max_call_payload_bytes: Some(4_097),
                                ..Default::default()
                            },
                        )),
                        intent_action: Some(IntentActionKind::Lock),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        });

    let sp_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Paymaster),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
            ])),
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            ])),
            accepted_quota_allowance_forms: Some(BTreeSet::from([
                QuotaAllowanceFormDescriptor::PeriodicWindow,
                QuotaAllowanceFormDescriptor::AllowedActions,
                QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
            ])),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::ZeroPricedFreePath,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Grant])),
            ..Default::default()
        },
    );
    let sp_adapter = TestSubmissionAdapter::new(sp_decl.clone(), TestAdapterBehavior::Conforming);
    let sp_port: &dyn ISubmissionPort = &sp_adapter;
    let sp_call_deps = build_submission_call_deps(
        BTreeMap::from([(sp_decl.identifier(), sp_port)]),
        SubmissionCallDepsOverrides,
    );
    let sp_deps = build_submission_consumer_contract_deps(
        &sp_decl,
        &sp_call_deps,
        SubmissionConsumerContractDepsOverrides,
    );

    let query_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Resumable),
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
            ])),
            ..Default::default()
        },
    );
    let query_adapter = TestSubmissionAdapter::new(
        query_decl.clone(),
        TestAdapterBehavior::ReturnObservedRefusalOnQuery,
    );
    let query_port: &dyn ISubmissionPort = &query_adapter;
    let query_call_deps = build_submission_call_deps(
        BTreeMap::from([(query_decl.identifier(), query_port)]),
        SubmissionCallDepsOverrides,
    );
    let query_deps = build_submission_consumer_contract_deps(
        &query_decl,
        &query_call_deps,
        SubmissionConsumerContractDepsOverrides,
    );

    // Act
    let sf_ok = poll_ready(runner_fn(&sf_deps, params, sf_payload))
        .expect("SelfFunded consumer contract must pass");
    let sp_ok = poll_ready(runner_fn(
        &sp_deps,
        params,
        build_submission_consumer_contract_payload(Default::default()),
    ))
    .expect("Sponsored Paymaster consumer contract must pass");
    let query_ok = poll_ready(runner_fn(
        &query_deps,
        params,
        build_submission_consumer_contract_payload(Default::default()),
    ))
    .expect("Resumable QueryReceipt consumer contract must pass");

    // Assert
    assert_eq!(sf_ok.regressions_replayed, 3);
    assert!(sf_ok.accepted_combinations_verified > 0);
    assert!(sf_ok.rejected_variant_cases_verified > 0);
    assert!(sf_ok.boundary_cases_verified > 0);
    assert!(sf_ok.malformed_cases_verified > 0);

    assert_eq!(sp_ok.regressions_replayed, 0);
    assert!(sp_ok.accepted_combinations_verified > 0);
    assert!(sp_ok.rejected_variant_cases_verified > 0);
    assert!(sp_ok.boundary_cases_verified > 0);
    assert!(sp_ok.malformed_cases_verified > 0);

    assert_eq!(query_ok.regressions_replayed, 0);
    assert!(query_ok.accepted_combinations_verified > 0);
    assert!(query_ok.rejected_variant_cases_verified > 0);
    assert!(query_ok.boundary_cases_verified > 0);
    assert!(query_ok.malformed_cases_verified > 0);
} // consumer_contract_passes_across_self_funded_sponsored_and_resumable_adapters
