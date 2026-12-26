//! Unit tests covering all three branches of [`run_submission_producer_contract`] (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionDeclarationError,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptFormDescriptor, build_submission_member_declaration,
    build_submission_plan_parameters,
};
use crate::error::{SubmissionDisposition, SubmissionRecoveryAction};
use crate::port::ISubmissionPort;

use super::test_harness::{TestAdapterBehavior, TestSubmissionAdapter, poll_ready};
use super::{
    MAX_CONTRACT_RUNNER_CASES, MIN_CONTRACT_RUNNER_CASES, SubmissionCallDepsOverrides,
    SubmissionContractCheckKind, SubmissionContractError, SubmissionProducerContractDepsOverrides,
    SubmissionProducerContractFn, SubmissionProducerContractParamsOverrides,
    SubmissionProducerContractPayloadOverrides, SubmissionProducerRegressionCaseOverrides,
    build_submission_call_deps, build_submission_producer_contract_deps,
    build_submission_producer_contract_params, build_submission_producer_contract_payload,
    build_submission_producer_regression_case, run_submission_producer_contract,
};

/// Covers: LC-13@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-PRODUCER-INVALID-CONFIG
/// Contract: run_submission_producer_contract refuses out-of-bounds proptest_cases, missing bound member, missing target chain namespace, and mismatched target chain namespace before invoking any port.
/// Arrange: valid declaration/adapter plus four invalid runner configurations (cases 0 and 65, empty call_deps, missing ChainPq target chain ID, and ChainPq key mapped to Eip155 chain ID).
/// Act: invoke run_submission_producer_contract across all five invalid configurations.
/// Assert: each fails with its exact SubmissionContractError variant and zero adapter invocations.
#[test]
fn producer_contract_refuses_invalid_config_before_dispatch() {
    // Arrange
    let decl = build_submission_member_declaration(Default::default());
    let adapter = TestSubmissionAdapter::new(decl.clone(), TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let call_deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::SelfFunded, port)]),
        SubmissionCallDepsOverrides,
    );
    let empty_call_deps = build_submission_call_deps(BTreeMap::new(), SubmissionCallDepsOverrides);
    let deps = build_submission_producer_contract_deps(
        &decl,
        &call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let missing_member_deps = build_submission_producer_contract_deps(
        &decl,
        &empty_call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let valid_payload = build_submission_producer_contract_payload(Default::default());

    // Act
    let zero_cases = poll_ready(run_submission_producer_contract(
        &deps,
        build_submission_producer_contract_params(SubmissionProducerContractParamsOverrides {
            proptest_cases: Some(0),
            ..Default::default()
        }),
        valid_payload.clone(),
    ));
    let over_cases = poll_ready(run_submission_producer_contract(
        &deps,
        build_submission_producer_contract_params(SubmissionProducerContractParamsOverrides {
            proptest_cases: Some(MAX_CONTRACT_RUNNER_CASES + 1),
            ..Default::default()
        }),
        valid_payload.clone(),
    ));
    let missing_member = poll_ready(run_submission_producer_contract(
        &missing_member_deps,
        build_submission_producer_contract_params(Default::default()),
        valid_payload,
    ));
    let missing_ns = poll_ready(run_submission_producer_contract(
        &deps,
        build_submission_producer_contract_params(Default::default()),
        build_submission_producer_contract_payload(SubmissionProducerContractPayloadOverrides {
            target_chain_ids: Some(BTreeMap::from([(
                Caip2ChainNamespace::Eip155,
                build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default()),
            )])),
            ..Default::default()
        }),
    ));
    let mismatched_ns = poll_ready(run_submission_producer_contract(
        &deps,
        build_submission_producer_contract_params(Default::default()),
        build_submission_producer_contract_payload(SubmissionProducerContractPayloadOverrides {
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
        zero_cases,
        Err(SubmissionContractError::InvalidCaseCount {
            actual_cases: 0,
            min_cases: MIN_CONTRACT_RUNNER_CASES,
            max_cases: MAX_CONTRACT_RUNNER_CASES,
        })
    );
    assert_eq!(
        over_cases,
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
} // producer_contract_refuses_invalid_config_before_dispatch

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-PRODUCER-REGRESSION-OR-SAMPLE-FAILED@v2
/// Contract: run_submission_producer_contract fails closed on regression refusal, adapter invocation error, non-Receipt output on SubmitIntent, wrong receipt form, and inherited-property mismatches (wrong identifier and excess sponsor units).
/// Arrange: compact Base declarations wired to fault-injecting adapters covering AlwaysMemberError, ReturnPendingOnSubmit, WrongReceiptFormOnSubmit, WrongIdentifierInReceipt, ExcessSponsorUnitsInReceipt, plus a regression case refused by admit_submission_composition.
/// Act: execute run_submission_producer_contract for each fault mode.
/// Assert: every fault equals its whole expected SubmissionContractError value.
#[test]
fn producer_contract_fails_closed_on_regression_invocation_receipt_and_property_faults() {
    // Arrange
    let base_sf_decl = build_submission_member_declaration(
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
    let base_sp_decl = build_submission_member_declaration(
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
            accepted_quota_allowance_forms: Some(BTreeSet::new()),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::ZeroPricedFreePath,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Grant])),
            ..Default::default()
        },
    );
    let params =
        build_submission_producer_contract_params(SubmissionProducerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(7),
        });
    let payload = build_submission_producer_contract_payload(Default::default());

    let run_with = |decl: &crate::declaration::SubmissionMemberDeclaration,
                    behavior: TestAdapterBehavior,
                    pl: super::SubmissionProducerContractPayload| {
        let adapter = TestSubmissionAdapter::new(decl.clone(), behavior);
        let port: &dyn ISubmissionPort = &adapter;
        let call_deps = build_submission_call_deps(
            BTreeMap::from([(decl.identifier(), port)]),
            SubmissionCallDepsOverrides,
        );
        let deps = build_submission_producer_contract_deps(
            decl,
            &call_deps,
            SubmissionProducerContractDepsOverrides,
        );
        poll_ready(run_submission_producer_contract(&deps, params, pl))
    };

    // Regression refused by acceptance (Grant not in base_sf_decl.accepted_actions)
    let bad_reg_payload =
        build_submission_producer_contract_payload(SubmissionProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_submission_producer_regression_case(
                SubmissionProducerRegressionCaseOverrides {
                    intent_action: Some(IntentActionKind::Grant),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });

    // Act
    let err_reg = run_with(
        &base_sf_decl,
        TestAdapterBehavior::Conforming,
        bad_reg_payload,
    );
    let err_inv = run_with(
        &base_sf_decl,
        TestAdapterBehavior::AlwaysMemberError,
        payload.clone(),
    );
    let err_non_receipt = run_with(
        &base_sf_decl,
        TestAdapterBehavior::ReturnPendingOnSubmit,
        payload.clone(),
    );
    let err_wrong_form = run_with(
        &base_sf_decl,
        TestAdapterBehavior::WrongReceiptFormOnSubmit,
        payload.clone(),
    );
    let err_wrong_id = run_with(
        &base_sf_decl,
        TestAdapterBehavior::WrongIdentifierInReceipt,
        payload.clone(),
    );
    let err_excess_units = run_with(
        &base_sp_decl,
        TestAdapterBehavior::ExcessSponsorUnitsInReceipt,
        payload,
    );

    // Assert
    assert_eq!(
        err_reg,
        Err(SubmissionContractError::AcceptanceRefusedValidCase {
            refusal: SubmissionCompositionRefusal::IntentActionNotAccepted {
                action_kind: IntentActionKind::Grant,
            },
        })
    );
    assert_eq!(
        err_inv,
        Err(SubmissionContractError::ValidInvocationFailed {
            check: SubmissionContractCheckKind::ValidSubmitFresh,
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
    assert_eq!(
        err_wrong_form,
        Err(SubmissionContractError::ReceiptConformanceFailed {
            expected_form: SubmissionReceiptFormDescriptor::OnChainCommit,
            error: SubmissionDeclarationError::ReceiptFormMismatch {
                expected_form: SubmissionReceiptFormDescriptor::OnChainCommit,
                actual_form: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            },
        })
    );
    assert_eq!(
        err_wrong_id,
        Err(SubmissionContractError::OutputPropertyMismatch {
            check: SubmissionContractCheckKind::ValidSubmitFresh,
        })
    );
    assert_eq!(
        err_excess_units,
        Err(SubmissionContractError::OutputPropertyMismatch {
            check: SubmissionContractCheckKind::ValidSubmitFresh,
        })
    );
} // producer_contract_fails_closed_on_regression_invocation_receipt_and_property_faults

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-PRODUCER-CONTRACT-PASSED@v2
/// Contract: run_submission_producer_contract verifies regressions first and passes across SelfFunded Terminal, Sponsored Compensable, and Resumable QueryReceipt (Absent and ObservedRefusal) adapters with positive tallies.
/// Arrange: conforming SelfFunded Terminal, Sponsored Compensable Relayer (with sponsorship + quota), and Resumable QueryReceipt (ReturnAbsentOnQuery and ReturnObservedRefusalOnQuery) adapters with persisted regression cases.
/// Act: execute run_submission_producer_contract through SubmissionProducerContractFn across all four adapter profiles.
/// Assert: all four return Ok with exact regressions_replayed and strictly positive combinations_verified and samples_verified.
#[test]
fn producer_contract_passes_across_self_funded_sponsored_and_resumable_adapters() {
    // Arrange
    let runner_fn: SubmissionProducerContractFn = run_submission_producer_contract;
    let sf_decl = build_submission_member_declaration(Default::default());
    let sf_adapter = TestSubmissionAdapter::new(sf_decl.clone(), TestAdapterBehavior::Conforming);
    let sf_port: &dyn ISubmissionPort = &sf_adapter;
    let sf_call_deps = build_submission_call_deps(
        BTreeMap::from([(sf_decl.identifier(), sf_port)]),
        SubmissionCallDepsOverrides,
    );
    let sf_deps = build_submission_producer_contract_deps(
        &sf_decl,
        &sf_call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let sf_payload =
        build_submission_producer_contract_payload(SubmissionProducerContractPayloadOverrides {
            regression_cases: Some(vec![
                build_submission_producer_regression_case(
                    SubmissionProducerRegressionCaseOverrides {
                        check: Some(SubmissionContractCheckKind::ValidSubmitFresh),
                        ..Default::default()
                    },
                ),
                build_submission_producer_regression_case(
                    SubmissionProducerRegressionCaseOverrides {
                        check: Some(SubmissionContractCheckKind::ValidSubmitResume),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        });

    let sp_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Relayer),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            accepted_quota_allowance_forms: Some(BTreeSet::from([
                QuotaAllowanceFormDescriptor::AllowedActions,
            ])),
            ..Default::default()
        },
    );
    let sp_adapter = TestSubmissionAdapter::new(sp_decl.clone(), TestAdapterBehavior::Conforming);
    let sp_port: &dyn ISubmissionPort = &sp_adapter;
    let sp_call_deps = build_submission_call_deps(
        BTreeMap::from([(sp_decl.identifier(), sp_port)]),
        SubmissionCallDepsOverrides,
    );
    let sp_deps = build_submission_producer_contract_deps(
        &sp_decl,
        &sp_call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let sp_hook_reg =
        build_submission_producer_regression_case(SubmissionProducerRegressionCaseOverrides {
            check: Some(SubmissionContractCheckKind::ValidProvisionalHook),
            plan_params: Some(build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                    operation_kind: Some(SubmissionOperationKind::FinalizeProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            )),
            intent_action: Some(IntentActionKind::Grant),
            sample_seed: Some(99),
        });
    let sp_payload =
        build_submission_producer_contract_payload(SubmissionProducerContractPayloadOverrides {
            regression_cases: Some(vec![sp_hook_reg]),
            ..Default::default()
        });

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
    let query_absent_adapter =
        TestSubmissionAdapter::new(query_decl.clone(), TestAdapterBehavior::ReturnAbsentOnQuery);
    let query_absent_port: &dyn ISubmissionPort = &query_absent_adapter;
    let query_absent_call_deps = build_submission_call_deps(
        BTreeMap::from([(query_decl.identifier(), query_absent_port)]),
        SubmissionCallDepsOverrides,
    );
    let query_absent_deps = build_submission_producer_contract_deps(
        &query_decl,
        &query_absent_call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let query_refusal_adapter = TestSubmissionAdapter::new(
        query_decl.clone(),
        TestAdapterBehavior::ReturnObservedRefusalOnQuery,
    );
    let query_refusal_port: &dyn ISubmissionPort = &query_refusal_adapter;
    let query_refusal_call_deps = build_submission_call_deps(
        BTreeMap::from([(query_decl.identifier(), query_refusal_port)]),
        SubmissionCallDepsOverrides,
    );
    let query_refusal_deps = build_submission_producer_contract_deps(
        &query_decl,
        &query_refusal_call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let params =
        build_submission_producer_contract_params(SubmissionProducerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(42),
        });

    // Act
    let sf_ok = poll_ready(runner_fn(&sf_deps, params, sf_payload))
        .expect("SelfFunded producer contract must pass");
    let sp_ok = poll_ready(runner_fn(&sp_deps, params, sp_payload))
        .expect("Sponsored Compensable producer contract must pass");
    let query_absent_ok = poll_ready(runner_fn(
        &query_absent_deps,
        params,
        build_submission_producer_contract_payload(Default::default()),
    ))
    .expect("Resumable QueryReceipt Absent producer contract must pass");
    let query_refusal_ok = poll_ready(runner_fn(
        &query_refusal_deps,
        params,
        build_submission_producer_contract_payload(Default::default()),
    ))
    .expect("Resumable QueryReceipt ObservedRefusal producer contract must pass");

    // Assert
    assert_eq!(sf_ok.regressions_replayed, 2);
    assert!(sf_ok.combinations_verified > 0);
    assert!(sf_ok.samples_verified >= sf_ok.combinations_verified);

    assert_eq!(sp_ok.regressions_replayed, 1);
    assert!(sp_ok.combinations_verified > 0);
    assert!(sp_ok.samples_verified >= sp_ok.combinations_verified);

    assert_eq!(query_absent_ok.regressions_replayed, 0);
    assert!(query_absent_ok.combinations_verified > 0);
    assert!(query_absent_ok.samples_verified >= query_absent_ok.combinations_verified);

    assert_eq!(query_refusal_ok.regressions_replayed, 0);
    assert!(query_refusal_ok.combinations_verified > 0);
    assert!(query_refusal_ok.samples_verified >= query_refusal_ok.combinations_verified);
} // producer_contract_passes_across_self_funded_sponsored_and_resumable_adapters
