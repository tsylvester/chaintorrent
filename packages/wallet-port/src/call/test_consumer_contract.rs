//! Unit tests covering the reusable consumer-contract runner [`super::run_wallet_consumer_contract`] across invalid params, passing members, and violation detection.

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};

use crate::declaration::{
    WalletDeclarationError, WalletIdentifier, WalletInput, WalletOperationKind,
    WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionBindingConstructorParamsOverrides, WalletSessionFormDescriptor,
    WalletSigningProtocol, build_malformed_wallet_session_binding, build_wallet_execution_context,
    build_wallet_session_binding, build_wallet_stage_plan_params,
};
use crate::error::{
    RecoverableWalletDisposition, WalletAccessScopeRefusal, WalletDisposition,
    WalletFailedCapability, WalletRefusalDetail,
};
use crate::port::WalletInvocationEnvelope;

use super::call_wallet;
use super::contract_consumer_bounds::build_outside_declared_bounds_cases;
use super::contract_fixtures::materialize_ticket_fixture;
use super::interface::{
    WalletCallDeps, WalletCallParams, WalletCallPayload, WalletRegisteredMember,
};
use super::interface_contract::{
    MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
    WalletConsumerAdmittedCase, WalletConsumerContractCheck, WalletConsumerContractDeps,
    WalletConsumerContractError, WalletConsumerContractParams, WalletConsumerContractPayload,
    WalletConsumerRefusalCase, WalletConsumerRegressionCase, WalletConsumerSample,
    WalletConsumerTicketFixture,
};
use super::run_wallet_consumer_contract;
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_chain_pq_declaration,
    canonical_walletconnect_dual_chain_declaration, plan_for_chain_pq_sign,
    signing_request_for_base, signing_request_for_chain_pq, single_member_deps,
};
use super::test_harness::{TestPortBehavior, TestWalletPort, poll_ready};

/// Covers: IW-07@v4, BS32@v4, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2
/// Contract: run_wallet_consumer_contract refuses zero or oversized proptest_cases, unregistered target members, and miskeyed declarations ahead of execution.
/// Arrange: zero case count, MAX + 1 case count, empty WalletCallDeps, and miskeyed Eip1193 -> WalletConnect declaration.
/// Act: invoke run_wallet_consumer_contract across all four invalid configurations.
/// Assert: returns exact InvalidProptestCaseCount, UnregisteredTargetMember, and DeclarationKeyMismatch errors.
#[test]
fn consumer_contract_refuses_invalid_params_and_misconfigured_members() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let valid_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(base_decl, TestPortBehavior::Conformant),
    };
    let empty_deps = WalletConsumerContractDeps {
        call_deps: WalletCallDeps {
            members: BTreeMap::new(),
        },
    };
    let miskeyed_deps = WalletConsumerContractDeps {
        call_deps: WalletCallDeps {
            members: BTreeMap::from([(
                WalletIdentifier::Eip1193,
                WalletRegisteredMember {
                    declaration: canonical_walletconnect_chain_pq_declaration(
                        WalletSessionAuthPolicy::NoTransportAuthSecret,
                    ),
                    port: TestWalletPort::handle(
                        WalletIdentifier::WalletConnect,
                        TestPortBehavior::Conformant,
                    ),
                },
            )]),
        },
    };
    // Act
    let run_invalid = |deps: &WalletConsumerContractDeps, proptest_cases: u32| {
        poll_ready(run_wallet_consumer_contract(
            deps,
            WalletConsumerContractParams {
                identifier: WalletIdentifier::Eip1193,
                proptest_cases,
                seed: [0x11_u8; 32],
            },
            WalletConsumerContractPayload {
                active_session: None,
                regression_cases: Vec::new(),
            },
        ))
    };
    let zero_err = run_invalid(&valid_deps, 0);
    let oversized_err = run_invalid(&valid_deps, MAX_WALLET_CONTRACT_PROPTEST_CASES + 1);
    let missing_err = run_invalid(&empty_deps, 1);
    let mismatch_err = run_invalid(&miskeyed_deps, 1);

    // Assert
    assert_eq!(
        zero_err,
        Err(WalletConsumerContractError::InvalidProptestCaseCount {
            min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
            max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
            actual_cases: 0,
        })
    );
    assert_eq!(
        oversized_err,
        Err(WalletConsumerContractError::InvalidProptestCaseCount {
            min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
            max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
            actual_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES + 1,
        })
    );
    assert_eq!(
        missing_err,
        Err(WalletConsumerContractError::UnregisteredTargetMember {
            identifier: WalletIdentifier::Eip1193,
        })
    );
    assert_eq!(
        mismatch_err,
        Err(WalletConsumerContractError::DeclarationKeyMismatch {
            key: WalletIdentifier::Eip1193,
            declared_member: WalletIdentifier::WalletConnect,
        })
    );
} // consumer_contract_refuses_invalid_params_and_misconfigured_members

/// Covers: IW-07@v4, BS32@v4, BRANCH-CONSUMER-CONTRACT-PASS@v2
/// Contract: run_wallet_consumer_contract passes across conformant Base Eip1193 and dual-chain WalletConnect members, proving accepted forms/bounds succeed, unaccepted descriptors/BS32/IW-07 secrets refuse with ValueRefusal, outside-bounds refuse with ValueRefusal, and malformed encodings refuse with ValueRefusal while returning presence_ticket intact.
/// Arrange: conformant Eip1193 Base member and conformant dual-chain WalletConnect member plus persisted admitted and refusal regression cases.
/// Act: invoke run_wallet_consumer_contract for both members with proptest_cases = 2.
/// Assert: both return Ok with deterministic positive cases_verified counts.
#[test]
fn consumer_contract_passes_for_conformant_base_and_dual_chain_members() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let base_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(base_decl, TestPortBehavior::Conformant),
    };
    let dual_decl = canonical_walletconnect_dual_chain_declaration();
    let pq_plan = plan_for_chain_pq_sign(
        &dual_decl,
        WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
    );
    let dual_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(dual_decl, TestPortBehavior::Conformant),
    };
    let pq_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });
    let admitted_regression = WalletConsumerRegressionCase {
        check: WalletConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
        execution_context: build_wallet_execution_context(Default::default()),
        sample: WalletConsumerSample::AdmittedBoundaryCase(Box::new(WalletConsumerAdmittedCase {
            plan_params: pq_plan.clone(),
            session_binding: build_wallet_session_binding(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(
                        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                    ),
                    view: None,
                },
            ),
            signing_request: Some(signing_request_for_chain_pq(5)),
            signer_key_commitment: None,
            pq_rotation_anchor: Some(pq_anchor),
            presence_ticket_bytes: Some(b"ADMIT_REG_TKT_16".to_vec()),
            session_auth_bytes: None,
        })),
    };
    let refusal_regression = WalletConsumerRegressionCase {
        check: WalletConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
        execution_context: build_wallet_execution_context(Default::default()),
        sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(WalletConsumerRefusalCase {
            plan_params: pq_plan,
            operation: WalletOperationKind::InspectActiveSession,
            session_binding: build_wallet_session_binding(
                WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(
                        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                    ),
                    view: None,
                },
            ),
            signing_request: None,
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: Some(WalletConsumerTicketFixture {
                form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 16,
                },
                payload_bytes: b"REFUSE_REG_TKT16".to_vec(),
            }),
            session_auth: None,
        })),
    };

    // Act
    let base_res_1 = poll_ready(run_wallet_consumer_contract(
        &base_deps,
        WalletConsumerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x61_u8; 32],
        },
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ))
    .expect("conformant Base Eip1193 consumer contract must pass");
    let base_res_2 = poll_ready(run_wallet_consumer_contract(
        &base_deps,
        WalletConsumerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x61_u8; 32],
        },
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ))
    .expect("repeated Base Eip1193 consumer contract must pass");
    let dual_res = poll_ready(run_wallet_consumer_contract(
        &dual_deps,
        WalletConsumerContractParams {
            identifier: WalletIdentifier::WalletConnect,
            proptest_cases: 2,
            seed: [0x72_u8; 32],
        },
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: vec![admitted_regression, refusal_regression],
        },
    ))
    .expect("conformant dual-chain WalletConnect consumer contract must pass");

    // Assert
    assert!(base_res_1.cases_verified >= 20);
    assert_eq!(base_res_1, base_res_2);
    assert!(dual_res.cases_verified >= 24);
} // consumer_contract_passes_for_conformant_base_and_dual_chain_members

/// Covers: IW-07@v4, BS32@v4, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_wallet_consumer_contract halts with the exact WalletConsumerContractError when fixture construction fails, an admitted case is refused, a malformed encoding succeeds, a refusal returns non-ValueRefusal disposition, or an unconsumed presence ticket is lost.
/// Arrange: five faulty setups covering FixtureConstructionFailed, AcceptedBoundOrFormRefused, UnacceptedOrMalformedSucceeded, UnexpectedRefusalDisposition, and UnconsumedPresenceTicketLostOrAltered.
/// Act: invoke run_wallet_consumer_contract against each faulty setup.
/// Assert: each returns the exact expected WalletConsumerContractError variant.
#[test]
fn consumer_contract_detects_every_violation_mode() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let conformant_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(base_decl.clone(), TestPortBehavior::Conformant),
    };
    let refusing_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(
            base_decl.clone(),
            TestPortBehavior::RefuseValidCallsWithPreEffect,
        ),
    };
    let accept_malformed_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(
            base_decl.clone(),
            TestPortBehavior::AcceptMalformedWithoutDecoding,
        ),
    };
    let drop_ticket_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(
            base_decl.clone(),
            TestPortBehavior::DropPresenceTicketOnRefusal,
        ),
    };
    let pre_effect_port_deps = WalletConsumerContractDeps {
        call_deps: single_member_deps(
            base_decl,
            TestPortBehavior::PropagateLiveRefusal {
                disposition: RecoverableWalletDisposition::PreEffectFailure,
            },
        ),
    };
    let params = WalletConsumerContractParams {
        identifier: WalletIdentifier::Eip1193,
        proptest_cases: 1,
        seed: [0x88_u8; 32],
    };

    let bad_fixture_case = WalletConsumerRegressionCase {
        check: WalletConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
        execution_context: build_wallet_execution_context(Default::default()),
        sample: WalletConsumerSample::AdmittedBoundaryCase(Box::new(WalletConsumerAdmittedCase {
            plan_params: build_wallet_stage_plan_params(Default::default()),
            session_binding: build_wallet_session_binding(Default::default()),
            signing_request: Some(signing_request_for_base(1)),
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket_bytes: Some(Vec::new()),
            session_auth_bytes: None,
        })),
    };
    let malformed_regression = WalletConsumerRegressionCase {
        check: WalletConsumerContractCheck::MalformedEncodingsRefusedWithTicketRecovery,
        execution_context: build_wallet_execution_context(Default::default()),
        sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(WalletConsumerRefusalCase {
            plan_params: build_wallet_stage_plan_params(Default::default()),
            operation: WalletOperationKind::SignExplicitNonceIntent,
            session_binding: build_malformed_wallet_session_binding(Default::default()),
            signing_request: Some(signing_request_for_base(1)),
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: None,
            session_auth: None,
        })),
    };

    // Act
    let fixture_err = poll_ready(run_wallet_consumer_contract(
        &conformant_deps,
        params,
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: vec![bad_fixture_case],
        },
    ));
    let admitted_refused_err = poll_ready(run_wallet_consumer_contract(
        &refusing_deps,
        params,
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ));
    let malformed_succeeded_err = poll_ready(run_wallet_consumer_contract(
        &accept_malformed_deps,
        params,
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: vec![malformed_regression.clone()],
        },
    ));
    let dropped_ticket_err = poll_ready(run_wallet_consumer_contract(
        &drop_ticket_deps,
        params,
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ));
    let wrong_disp_err = poll_ready(run_wallet_consumer_contract(
        &pre_effect_port_deps,
        params,
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: vec![malformed_regression],
        },
    ));

    // Assert
    assert!(matches!(
        fixture_err,
        Err(WalletConsumerContractError::FixtureConstructionFailed {
            check: WalletConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            ..
        })
    ));
    assert_eq!(
        admitted_refused_err,
        Err(WalletConsumerContractError::AcceptedBoundOrFormRefused {
            check: WalletConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            disposition: WalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ActiveSessionInspection,
        })
    );
    assert!(matches!(
        malformed_succeeded_err,
        Err(
            WalletConsumerContractError::UnacceptedOrMalformedSucceeded {
                check: WalletConsumerContractCheck::MalformedEncodingsRefusedWithTicketRecovery,
                ..
            }
        )
    ));
    assert!(matches!(
        dropped_ticket_err,
        Err(
            WalletConsumerContractError::UnconsumedPresenceTicketLostOrAltered {
                check: WalletConsumerContractCheck::JustOutsideDeclaredBoundsRefused
                    | WalletConsumerContractCheck::MalformedEncodingsRefusedWithTicketRecovery,
                actual_form: None,
                ..
            }
        )
    ));
    assert_eq!(
        wrong_disp_err,
        Err(WalletConsumerContractError::UnexpectedRefusalDisposition {
            check: WalletConsumerContractCheck::MalformedEncodingsRefusedWithTicketRecovery,
            actual_disposition: WalletDisposition::PreEffectFailure,
        })
    );
} // consumer_contract_detects_every_violation_mode

fn invoke_expected_refusal_case(
    call_deps: &WalletCallDeps,
    id: WalletIdentifier,
    reg: &WalletConsumerRegressionCase,
) -> (
    crate::error::WalletError,
    boundary_wrappers::single_use_wrapper::SingleUseWrapper,
) {
    let WalletConsumerSample::ExpectedValueRefusal(refusal) = &reg.sample else {
        panic!("expected ExpectedValueRefusal sample");
    };
    let ticket_fix = refusal
        .presence_ticket
        .as_ref()
        .expect("boundary refusal case must carry recoverable presence_ticket");
    let inbound = materialize_ticket_fixture(ticket_fix).expect("inbound ticket");
    let expected = materialize_ticket_fixture(ticket_fix).expect("expected ticket");
    let err = poll_ready(call_wallet(
        call_deps,
        WalletCallParams {
            identifier: id,
            plan_params: refusal.plan_params.clone(),
        },
        WalletCallPayload {
            execution_context: reg.execution_context,
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: refusal.operation,
                session_binding: refusal.session_binding.clone(),
                signing_request: refusal.signing_request.clone(),
                signer_key_commitment: refusal.signer_key_commitment.clone(),
                pq_rotation_anchor: refusal.pq_rotation_anchor.clone(),
                presence_ticket: Some(inbound),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("boundary refusal case must fail closed");
    (err, expected)
}

/// Covers: IW-07@v4, BS32@v4, BRANCH-CONSUMER-CONTRACT-PASS@v2
/// Contract: build_outside_declared_bounds_cases emits recoverable-ticket refusal cases for same-chain out-of-scope CAIP-10 accounts (AccountOutsideMemberScope) and unsupported / non-ML-DSA-87 signing schemes (UnsupportedSigningScheme and BS32 ML-DSA-87 enforcement), and Chain_PQ-only WalletConnect passes run_wallet_consumer_contract.
/// Arrange: canonical Base Eip1193, Chain_PQ-only WalletConnect, and dual-chain WalletConnect declarations and conformant ports.
/// Act: generate outside-declared-bounds cases for all three declarations, execute the targeted account and scheme refusal cases through call_wallet, and run run_wallet_consumer_contract for Chain_PQ-only WalletConnect.
/// Assert: every declaration emits a same-chain out-of-scope account refusal yielding AccessScope::Account with intact ticket recovery; Base and dual-chain emit UnsupportedSigningScheme yielding SignerAuthority with intact ticket recovery; Chain_PQ and dual-chain emit non-ML-DSA-87 Chain_PQ session refusal yielding DisallowedSignerSchemeForProtocolOrAction with intact ticket recovery; and Chain_PQ-only consumer contract passes.
#[test]
fn consumer_contract_outside_bounds_covers_out_of_scope_account_and_unsupported_or_non_mldsa87_scheme()
 {
    // Arrange
    let members = [
        (
            canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret),
            [0x41_u8; 32],
        ),
        (
            canonical_walletconnect_chain_pq_declaration(
                WalletSessionAuthPolicy::NoTransportAuthSecret,
            ),
            [0x42_u8; 32],
        ),
        (
            canonical_walletconnect_dual_chain_declaration(),
            [0x43_u8; 32],
        ),
    ];
    let deps_list: Vec<WalletCallDeps> = members
        .iter()
        .map(|(decl, _)| single_member_deps(decl.clone(), TestPortBehavior::Conformant))
        .collect();
    let pq_contract_deps = WalletConsumerContractDeps {
        call_deps: deps_list[1].clone(),
    };

    // Act
    let case_sets: Vec<Vec<WalletConsumerRegressionCase>> = members
        .iter()
        .map(|(decl, seed)| {
            build_outside_declared_bounds_cases(decl, None, *seed).expect("bounds cases build")
        })
        .collect();
    let acct_results: Vec<_> = members
        .iter()
        .zip(deps_list.iter())
        .zip(case_sets.iter())
        .map(|(((decl, _), deps), cases)| {
            let case = cases
                .iter()
                .find(|c| {
                    matches!(
                        &c.sample,
                        WalletConsumerSample::ExpectedValueRefusal(r)
                            if decl.access_scope().admits_chain(r.plan_params.target_chain_id())
                                && !decl.access_scope().admits_account(r.plan_params.expected_signer_account())
                    )
                })
                .expect("same-chain out-of-scope account case must exist");
            invoke_expected_refusal_case(deps, decl.member_id(), case)
        })
        .collect();
    let scheme_results: Vec<_> = [0_usize, 2_usize]
        .into_iter()
        .map(|idx| {
            let decl = &members[idx].0;
            let case = case_sets[idx]
                .iter()
                .find(|c| {
                    matches!(
                        &c.sample,
                        WalletConsumerSample::ExpectedValueRefusal(r)
                            if r.plan_params
                                .allowed_signing_schemes()
                                .iter()
                                .any(|s| !decl.supported_signing_schemes().contains(s))
                    )
                })
                .expect("UnsupportedSigningScheme case must exist");
            invoke_expected_refusal_case(&deps_list[idx], decl.member_id(), case)
        })
        .collect();
    let pq_scheme_results: Vec<_> = [1_usize, 2_usize]
        .into_iter()
        .map(|idx| {
            let decl = &members[idx].0;
            let case = case_sets[idx]
                .iter()
                .find(|c| {
                    matches!(
                        &c.sample,
                        WalletConsumerSample::ExpectedValueRefusal(r)
                            if r.session_binding.form_descriptor()
                                == WalletSessionFormDescriptor::WalletConnectChainPqSignIntent
                                && r.session_binding
                                    .decode_receipt(crate::declaration::WalletSessionBindingReceiptParams {
                                        accepted_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                                    })
                                    .is_err()
                    )
                })
                .expect("non-ML-DSA-87 Chain_PQ case must exist");
            invoke_expected_refusal_case(&deps_list[idx], decl.member_id(), case)
        })
        .collect();
    let pq_contract_res = poll_ready(run_wallet_consumer_contract(
        &pq_contract_deps,
        WalletConsumerContractParams {
            identifier: WalletIdentifier::WalletConnect,
            proptest_cases: 1,
            seed: [0x44_u8; 32],
        },
        WalletConsumerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ));

    // Assert
    for (err, expected_tkt) in acct_results {
        assert_eq!(err.disposition(), WalletDisposition::ValueRefusal);
        assert!(matches!(
            err.refusal_detail(),
            Some(WalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Account { .. }
            })
        ));
        assert_eq!(err.into_unconsumed_presence_ticket(), Some(expected_tkt));
    }
    for (err, expected_tkt) in scheme_results {
        assert_eq!(err.disposition(), WalletDisposition::ValueRefusal);
        assert!(matches!(
            err.refusal_detail(),
            Some(WalletRefusalDetail::SignerAuthority { .. })
        ));
        assert_eq!(err.into_unconsumed_presence_ticket(), Some(expected_tkt));
    }
    for (err, expected_tkt) in pq_scheme_results {
        assert_eq!(err.disposition(), WalletDisposition::ValueRefusal);
        assert!(matches!(
            err.refusal_detail(),
            Some(WalletRefusalDetail::DeclarationValidation { error })
                if matches!(
                    error.as_ref(),
                    WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                        protocol: WalletSigningProtocol::ChainPqCtSignIntent,
                        actual_scheme: protocol_products::key_commitment::SignatureSchemeId::Secp256k1,
                        ..
                    }
                )
        ));
        assert_eq!(err.into_unconsumed_presence_ticket(), Some(expected_tkt));
    }
    assert!(pq_contract_res.is_ok());
} // consumer_contract_outside_bounds_covers_out_of_scope_account_and_unsupported_or_non_mldsa87_scheme
