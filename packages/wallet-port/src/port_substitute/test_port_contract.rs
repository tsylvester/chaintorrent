//! Unit tests covering [`super::run_wallet_port_contract`] parameter/active-session validation, passing `Base` and `Chain_PQ` runs with persisted regressions, and every [`super::WalletPortContractError`] violation branch.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapperError,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainIdConstructorParamsOverrides, IntentActionKind, build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::call::{
    WalletProducerContractCheck, WalletProducerContractError, WalletRegisteredMember,
};
use crate::declaration::{
    Eip155Caip10AccountIdConstructorParamsOverrides, WalletAccessScopeConstructorParamsOverrides,
    WalletIdentifier, WalletMemberDeclarationConstructorParamsOverrides, WalletOperationKind,
    WalletSessionBindingConstructorParamsOverrides, WalletSessionBindingReceiptParams,
    WalletSessionBindingViewOverrides, WalletSessionFormDescriptor,
    WalletStagePlanParamsConstructorParamsOverrides, arb_malformed_wallet_session_binding_for_form,
    build_eip155_caip10_account_id, build_wallet_access_scope, build_wallet_member_declaration,
    build_wallet_session_binding, build_wallet_session_binding_view,
    build_wallet_stage_plan_params,
};
use crate::error::{WalletDisposition, WalletFailedCapability, WalletRecoveryAction};

use super::interface::{
    MAX_WALLET_PORT_CONTRACT_CASES, MIN_WALLET_PORT_CONTRACT_CASES, WalletPortContractCheck,
    WalletPortContractError, WalletSubstituteResponseMode,
};
use super::mock::{
    WalletPortContractDepsOverrides, WalletPortContractParamsOverrides,
    WalletPortContractPayloadOverrides, WalletPortRegressionCaseOverrides,
    WalletPortSubstituteConfigOverrides, build_wallet_port_contract_deps,
    build_wallet_port_contract_params, build_wallet_port_contract_payload,
    build_wallet_port_regression_case, build_wallet_port_substitute,
};
use super::run_wallet_port_contract;
use super::test_harness::{
    MisbehavingPortKind, MisbehavingWrapperPort, build_dual_chain_walletconnect_fixture,
    build_wc_port_contract_deps, poll_ready,
};

/// Covers: IW-07@v3, BS32@v3, BRANCH-PORT-CONTRACT-INVALID-PARAMS-OR-DECLARATION
/// Contract: run_wallet_port_contract refuses out-of-range proptest_cases, mismatched declaration member_id, and every active_session admission violation ahead of delegated contracts or port invocation.
/// Arrange: valid default deps plus invalid params (0 and 257 cases), identifier mismatch, and invalid active_session variants (wrong member, unaccepted form, corrupt receipt, out-of-scope chain/account, unsupported scheme, no compatible action).
/// Act: invoke run_wallet_port_contract on each invalid input and poll to Ready.
/// Assert: every call returns the exact InvalidCaseCount, DeclarationIdentifierMismatch, or InvalidActiveSession error.
#[test]
fn run_wallet_port_contract_refuses_invalid_params_declaration_and_active_session() {
    // Arrange
    let deps = build_wallet_port_contract_deps(Default::default());
    let payload = build_wallet_port_contract_payload(Default::default());
    let wc = build_dual_chain_walletconnect_fixture();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x44_u8; 32]),
    );
    let malformed_session = arb_malformed_wallet_session_binding_for_form(
        WalletSessionFormDescriptor::Eip1193BaseEip712,
    )
    .new_tree(&mut runner)
    .expect("malformed session")
    .current();
    let expected_corrupt_decode_err = malformed_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        })
        .expect_err("malformed session must fail decode_receipt");
    let other_chain = build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(10),
    });
    let other_account =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(other_chain),
            address_bytes: Some([0xAB_u8; EVM_PRINCIPAL_ID_BYTES]),
        })
        .into_caip10_account_id();
    let out_of_scope_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
            view: Some(build_wallet_session_binding_view(
                WalletSessionBindingViewOverrides {
                    wallet_identifier: Some(WalletIdentifier::Eip1193),
                    active_chain_id: Some(other_account.chain_id().clone()),
                    active_account: Some(other_account),
                    ..Default::default()
                },
            )),
        });
    let unsupported_scheme_session =
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
            form_descriptor: Some(WalletSessionFormDescriptor::Eip1193BaseEip712),
            view: Some(build_wallet_session_binding_view(
                WalletSessionBindingViewOverrides {
                    wallet_identifier: Some(WalletIdentifier::Eip1193),
                    signer_scheme: Some(SignatureSchemeId::Ed25519),
                    ..Default::default()
                },
            )),
        });
    let wc_base_only_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            accepted_session_forms: Some(BTreeSet::from([
                WalletSessionFormDescriptor::WalletConnectBaseEip712,
            ])),
            ..Default::default()
        });
    let wc_base_only_deps = build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
        ready_member: Some(WalletRegisteredMember {
            declaration: wc_base_only_decl.clone(),
            port: Arc::new(build_wallet_port_substitute(
                WalletPortSubstituteConfigOverrides {
                    declaration: Some(wc_base_only_decl),
                    active_session: Some(wc.base_session.clone()),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    });
    let no_action_scope = wc.declaration.access_scope();
    let no_action_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            access_scope: Some(build_wallet_access_scope(
                WalletAccessScopeConstructorParamsOverrides {
                    wallet_identifier: Some(WalletIdentifier::WalletConnect),
                    allowed_chains: Some(no_action_scope.allowed_chains().clone()),
                    allowed_accounts: Some(no_action_scope.allowed_accounts().clone()),
                    allowed_contracts: Some(no_action_scope.allowed_contracts().clone()),
                    allowed_actions: Some(BTreeSet::from([
                        IntentActionKind::RotatePqKeyCommitment,
                    ])),
                },
            )),
            ..Default::default()
        });
    let no_action_deps = build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
        ready_member: Some(WalletRegisteredMember {
            declaration: no_action_decl.clone(),
            port: Arc::new(build_wallet_port_substitute(
                WalletPortSubstituteConfigOverrides {
                    declaration: Some(no_action_decl),
                    active_session: Some(wc.base_session.clone()),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    });

    let cases = [
        (
            "zero_cases",
            &deps,
            build_wallet_port_contract_params(WalletPortContractParamsOverrides {
                proptest_cases: Some(0),
                ..Default::default()
            }),
            payload.clone(),
            WalletPortContractError::InvalidCaseCount {
                min_cases: MIN_WALLET_PORT_CONTRACT_CASES,
                max_cases: MAX_WALLET_PORT_CONTRACT_CASES,
                actual_cases: 0,
            },
        ),
        (
            "over_max_cases",
            &deps,
            build_wallet_port_contract_params(WalletPortContractParamsOverrides {
                proptest_cases: Some(MAX_WALLET_PORT_CONTRACT_CASES.saturating_add(1)),
                ..Default::default()
            }),
            payload.clone(),
            WalletPortContractError::InvalidCaseCount {
                min_cases: MIN_WALLET_PORT_CONTRACT_CASES,
                max_cases: MAX_WALLET_PORT_CONTRACT_CASES,
                actual_cases: MAX_WALLET_PORT_CONTRACT_CASES.saturating_add(1),
            },
        ),
        (
            "identifier_mismatch",
            &deps,
            build_wallet_port_contract_params(WalletPortContractParamsOverrides {
                identifier: Some(WalletIdentifier::WalletConnect),
                ..Default::default()
            }),
            payload,
            WalletPortContractError::DeclarationIdentifierMismatch {
                expected: WalletIdentifier::WalletConnect,
                declared: WalletIdentifier::Eip1193,
            },
        ),
        (
            "wrong_member_session",
            &deps,
            build_wallet_port_contract_params(Default::default()),
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                active_session: Some(wc.pq_session.clone()),
                ..Default::default()
            }),
            WalletPortContractError::InvalidActiveSession {
                reason: "active_session form wallet_session_walletconnect_chainpq_ct_sign_intent belongs to wallet member walletconnect rather than target member eip1193".to_owned(),
            },
        ),
        (
            "unaccepted_session_form",
            &wc_base_only_deps,
            build_wallet_port_contract_params(WalletPortContractParamsOverrides {
                identifier: Some(WalletIdentifier::WalletConnect),
                ..Default::default()
            }),
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                active_session: Some(wc.pq_session),
                ..Default::default()
            }),
            WalletPortContractError::InvalidActiveSession {
                reason: "active_session form wallet_session_walletconnect_chainpq_ct_sign_intent is not accepted by declaration for member walletconnect".to_owned(),
            },
        ),
        (
            "corrupt_session_receipt",
            &deps,
            build_wallet_port_contract_params(Default::default()),
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                active_session: Some(malformed_session),
                ..Default::default()
            }),
            WalletPortContractError::InvalidActiveSession {
                reason: format!(
                    "active_session form {} failed decode_receipt: {expected_corrupt_decode_err}",
                    WalletSessionFormDescriptor::Eip1193BaseEip712.name(),
                ),
            },
        ),
        (
            "out_of_scope_session",
            &deps,
            build_wallet_port_contract_params(Default::default()),
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                active_session: Some(out_of_scope_session),
                ..Default::default()
            }),
            WalletPortContractError::InvalidActiveSession {
                reason: "active_session chain in namespace eip155 is outside declaration access_scope for member eip1193".to_owned(),
            },
        ),
        (
            "unsupported_signer_scheme",
            &deps,
            build_wallet_port_contract_params(Default::default()),
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                active_session: Some(unsupported_scheme_session),
                ..Default::default()
            }),
            WalletPortContractError::InvalidActiveSession {
                reason: "active_session signer scheme ed25519 is not in supported_signing_schemes for member eip1193".to_owned(),
            },
        ),
        (
            "no_compatible_action",
            &no_action_deps,
            build_wallet_port_contract_params(WalletPortContractParamsOverrides {
                identifier: Some(WalletIdentifier::WalletConnect),
                ..Default::default()
            }),
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                active_session: Some(wc.base_session),
                ..Default::default()
            }),
            WalletPortContractError::InvalidActiveSession {
                reason: "declaration allowed_actions has no action admitting protocol eip712_sign_typed_data_v4 with signer scheme secp256k1".to_owned(),
            },
        ),
    ];

    // Act
    let actual_errors: Vec<(&str, WalletPortContractError, WalletPortContractError)> = cases
        .into_iter()
        .map(
            |(case_name, case_deps, case_params, case_payload, expected_err)| {
                let actual_err = poll_ready(run_wallet_port_contract(
                    case_deps,
                    case_params,
                    case_payload,
                ))
                .expect_err(case_name);
                (case_name, actual_err, expected_err)
            },
        )
        .collect();

    // Assert
    for (case_name, actual_err, expected_err) in actual_errors {
        assert_eq!(actual_err, expected_err, "case: {case_name}");
    }
} // run_wallet_port_contract_refuses_invalid_params_declaration_and_active_session

/// Covers: IW-07@v3, BS32@v3, BRANCH-PORT-CONTRACT-PASS
/// Contract: run_wallet_port_contract succeeds across all eight WalletPortContractCheck invariants, delegated producer/consumer contracts, and persisted port_regression_cases for Eip1193 Base, WalletConnect Base, and WalletConnect Chain_PQ (BS32).
/// Arrange: default Eip1193 deps/payload with persisted inspect and sign port_regression_cases, plus dual-chain WalletConnect deps configured for Base and Chain_PQ active sessions.
/// Act: invoke run_wallet_port_contract across all three configurations and poll the Send futures to Ready.
/// Assert: all three return Ok with checks_passed == 8 and non-zero cases_verified, producer_cases_verified, and consumer_cases_verified.
#[test]
fn run_wallet_port_contract_passes_across_eip1193_and_dual_chain_walletconnect() {
    // Arrange
    let eip_deps = build_wallet_port_contract_deps(Default::default());
    let reg_inspect = build_wallet_port_regression_case(WalletPortRegressionCaseOverrides {
        check: Some(WalletPortContractCheck::ActiveSessionInspection),
        ..Default::default()
    });
    let reg_sign = build_wallet_port_regression_case(WalletPortRegressionCaseOverrides {
        check: Some(WalletPortContractCheck::ExplicitNonceIntentSigning),
        ..Default::default()
    });
    let eip_payload = build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
        port_regression_cases: Some(vec![reg_inspect, reg_sign]),
        ..Default::default()
    });
    let eip_params = build_wallet_port_contract_params(WalletPortContractParamsOverrides {
        proptest_cases: Some(2),
        ..Default::default()
    });

    let wc = build_dual_chain_walletconnect_fixture();
    let wc_base_deps =
        build_wc_port_contract_deps(&wc.declaration, &wc.base_session, &wc.base_mismatch_session);
    let wc_pq_deps =
        build_wc_port_contract_deps(&wc.declaration, &wc.pq_session, &wc.pq_mismatch_session);
    let wc_params = build_wallet_port_contract_params(WalletPortContractParamsOverrides {
        identifier: Some(WalletIdentifier::WalletConnect),
        proptest_cases: Some(1),
        seed: Some([0x61_u8; 32]),
    });

    // Act
    let eip_res = poll_ready(run_wallet_port_contract(&eip_deps, eip_params, eip_payload))
        .expect("Eip1193 port contract must pass");
    let wc_base_res = poll_ready(run_wallet_port_contract(
        &wc_base_deps,
        wc_params,
        build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
            active_session: Some(wc.base_session),
            ..Default::default()
        }),
    ))
    .expect("WalletConnect Base port contract must pass");
    let wc_pq_res = poll_ready(run_wallet_port_contract(
        &wc_pq_deps,
        wc_params,
        build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
            active_session: Some(wc.pq_session),
            ..Default::default()
        }),
    ))
    .expect("WalletConnect Chain_PQ port contract must pass");

    // Assert
    assert_eq!(eip_res.checks_passed, 8);
    assert!(eip_res.cases_verified >= 18);
    assert!(eip_res.producer_cases_verified >= 4);
    assert!(eip_res.consumer_cases_verified >= 4);

    assert_eq!(wc_base_res.checks_passed, 8);
    assert!(wc_base_res.cases_verified >= 8);
    assert!(wc_base_res.producer_cases_verified >= 2);
    assert!(wc_base_res.consumer_cases_verified >= 2);

    assert_eq!(wc_pq_res.checks_passed, 8);
    assert!(wc_pq_res.cases_verified >= 8);
    assert!(wc_pq_res.producer_cases_verified >= 2);
    assert!(wc_pq_res.consumer_cases_verified >= 2);
} // run_wallet_port_contract_passes_across_eip1193_and_dual_chain_walletconnect

/// Covers: IW-07@v3, BS32@v3, BRANCH-PORT-CONTRACT-VIOLATION
/// Contract: run_wallet_port_contract halts immediately with the specific WalletPortContractError variant when delegated contracts fail, a refusal port succeeds, a refusal has wrong disposition/detail, or an unconsumed presence ticket is dropped or altered.
/// Arrange: default passing deps mutated per violation probe: ready port in RejectUserPrompt (delegated ProducerContractFailed), ready port wired as user_rejection_port (ExpectedRefusalSucceeded), MisbehavingWrapperPort returning wrong disposition/detail/dropped/altered tickets, and a regression case with empty presence_ticket_bytes (FixtureConstructionFailed).
/// Act: invoke run_wallet_port_contract on each misconfigured deps/payload.
/// Assert: each probe returns the exact expected WalletPortContractError variant and WalletPortContractCheck.
#[test]
fn run_wallet_port_contract_reports_specific_violation_errors() {
    // Arrange
    let base_deps = build_wallet_port_contract_deps(Default::default());
    let params = build_wallet_port_contract_params(Default::default());
    let payload = build_wallet_port_contract_payload(Default::default());

    let expected_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let expected_producer_err = WalletProducerContractError::AcceptedCallRefused {
        check: WalletProducerContractCheck::InspectActiveSessionOutput,
        disposition: WalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::ActiveSessionInspection,
    };
    let cases = [
        (
            "failing_producer",
            build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
                ready_member: Some(WalletRegisteredMember {
                    declaration: base_deps.ready_member.declaration.clone(),
                    port: Arc::new(build_wallet_port_substitute(
                        WalletPortSubstituteConfigOverrides {
                            response_mode: Some(WalletSubstituteResponseMode::RejectUserPrompt),
                            ..Default::default()
                        },
                    )),
                }),
                ..Default::default()
            }),
            payload.clone(),
            WalletPortContractError::ProducerContractFailed {
                error: Box::new(expected_producer_err.clone()),
            },
        ),
        (
            "expected_refusal_succeeded",
            build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
                user_rejection_port: Some(Arc::clone(&base_deps.ready_member.port)),
                ..Default::default()
            }),
            payload.clone(),
            WalletPortContractError::ExpectedRefusalSucceeded {
                check: WalletPortContractCheck::UserPromptRejection,
                operation: WalletOperationKind::InspectActiveSession,
            },
        ),
        (
            "wrong_refusal_classification",
            build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
                chain_or_account_mismatch_port: Some(Arc::new(MisbehavingWrapperPort {
                    inner: Arc::clone(&base_deps.chain_or_account_mismatch_port),
                    kind: MisbehavingPortKind::WrongRefusalDisposition,
                })),
                ..Default::default()
            }),
            payload.clone(),
            WalletPortContractError::UnexpectedRefusalClassification {
                check: WalletPortContractCheck::ChainOrAccountMismatch,
                expected_disposition: WalletDisposition::ValueRefusal,
                actual_disposition: WalletDisposition::PreEffectFailure,
                expected_recovery_action: WalletRecoveryAction::SwitchChainOrAccount,
                actual_recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            },
        ),
        (
            "wrong_refusal_detail",
            build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
                chain_or_account_mismatch_port: Some(Arc::new(MisbehavingWrapperPort {
                    inner: Arc::clone(&base_deps.chain_or_account_mismatch_port),
                    kind: MisbehavingPortKind::WrongRefusalDetail,
                })),
                ..Default::default()
            }),
            payload.clone(),
            WalletPortContractError::UnexpectedRefusalDetail {
                check: WalletPortContractCheck::ChainOrAccountMismatch,
                actual_refusal_summary: "live_lease_conflict".to_owned(),
            },
        ),
        (
            "dropped_presence_ticket",
            build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
                user_rejection_port: Some(Arc::new(MisbehavingWrapperPort {
                    inner: Arc::clone(&base_deps.user_rejection_port),
                    kind: MisbehavingPortKind::DropPresenceTicket,
                })),
                ..Default::default()
            }),
            payload.clone(),
            WalletPortContractError::UnconsumedPresenceTicketLostOrAltered {
                check: WalletPortContractCheck::UserPromptRejection,
                expected_form: expected_ticket_form,
                actual_form: None,
            },
        ),
        (
            "altered_presence_ticket",
            build_wallet_port_contract_deps(WalletPortContractDepsOverrides {
                user_rejection_port: Some(Arc::new(MisbehavingWrapperPort {
                    inner: Arc::clone(&base_deps.user_rejection_port),
                    kind: MisbehavingPortKind::AlterPresenceTicket,
                })),
                ..Default::default()
            }),
            payload,
            WalletPortContractError::UnconsumedPresenceTicketLostOrAltered {
                check: WalletPortContractCheck::UserPromptRejection,
                expected_form: expected_ticket_form,
                actual_form: Some(expected_ticket_form),
            },
        ),
        (
            "fixture_construction_failed",
            base_deps.clone(),
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                port_regression_cases: Some(vec![build_wallet_port_regression_case(
                    WalletPortRegressionCaseOverrides {
                        check: Some(WalletPortContractCheck::ActiveSessionInspection),
                        presence_ticket_bytes: Some(Some(Vec::new())),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
            WalletPortContractError::FixtureConstructionFailed {
                check: WalletPortContractCheck::ActiveSessionInspection,
                reason: format!(
                    "presence ticket materialization failed: {}",
                    SingleUseWrapperError::ZeroDeclaredByteLength,
                ),
            },
        ),
        (
            "expected_success_refused",
            base_deps,
            build_wallet_port_contract_payload(WalletPortContractPayloadOverrides {
                port_regression_cases: Some(vec![build_wallet_port_regression_case(
                    WalletPortRegressionCaseOverrides {
                        check: Some(WalletPortContractCheck::ActiveSessionInspection),
                        plan_params: Some(build_wallet_stage_plan_params(
                            WalletStagePlanParamsConstructorParamsOverrides {
                                operation: Some(WalletOperationKind::InspectActiveSession),
                                allowed_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
                                ..Default::default()
                            },
                        )),
                        session_binding: Some(build_wallet_session_binding(
                            WalletSessionBindingConstructorParamsOverrides {
                                form_descriptor: Some(
                                    WalletSessionFormDescriptor::Eip1193BaseEip712,
                                ),
                                view: Some(build_wallet_session_binding_view(
                                    WalletSessionBindingViewOverrides {
                                        signer_key_commitment: Some([0x99_u8; 64]),
                                        ..Default::default()
                                    },
                                )),
                            },
                        )),
                        signing_request: Some(None),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }),
            WalletPortContractError::ExpectedSuccessRefused {
                check: WalletPortContractCheck::ActiveSessionInspection,
                disposition: WalletDisposition::ValueRefusal,
                failed_capability: WalletFailedCapability::ActiveSessionInspection,
                recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            },
        ),
    ];

    // Act
    let actual_errors: Vec<(&str, WalletPortContractError, WalletPortContractError)> = cases
        .into_iter()
        .map(|(case_name, case_deps, case_payload, expected_err)| {
            let actual_err = poll_ready(run_wallet_port_contract(&case_deps, params, case_payload))
                .expect_err(case_name);
            (case_name, actual_err, expected_err)
        })
        .collect();

    // Assert
    for (case_name, actual_err, expected_err) in actual_errors {
        assert_eq!(actual_err, expected_err, "case: {case_name}");
        if case_name == "failing_producer" {
            assert_eq!(
                actual_err
                    .source()
                    .and_then(|s| s.downcast_ref::<WalletProducerContractError>()),
                Some(&expected_producer_err)
            );
        }
    }
} // run_wallet_port_contract_reports_specific_violation_errors
