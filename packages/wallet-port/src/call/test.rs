//! Unit tests covering canonical `Ord`, `ALL`, `name` spellings, secret-free `Debug`, contract error `Display` / `Error::source`, and builder/mock signatures for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    IntentAndVoucherFormsError, IntentNonce, IntentNonceConstructorParams,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    WalletDeclarationError, WalletIdentifier, WalletOperationKind, WalletOutputFormsOverrides,
    WalletSessionAuthPolicy, WalletStagePlanParamsConstructorParamsOverrides,
    build_wallet_output_forms, build_wallet_stage_plan_params,
};
use crate::error::{WalletDisposition, WalletFailedCapability};

use super::interface::{
    WalletCallDeps, WalletCallFn, WalletCallParams, WalletCallPayload, WalletRegisteredMember,
};
use super::interface_contract::{
    MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
    WalletConsumerContractCheck, WalletConsumerContractError, WalletConsumerContractFn,
    WalletConsumerContractParams, WalletConsumerContractSuccessReturn, WalletProducerContractCheck,
    WalletProducerContractError, WalletProducerContractFn, WalletProducerContractParams,
    WalletProducerContractSuccessReturn,
};
use super::mock::{
    WalletCallDepsOverrides, WalletCallParamsOverrides, WalletCallPayloadOverrides,
    WalletConsumerAdmittedCaseOverrides, WalletConsumerContractDepsOverrides,
    WalletConsumerContractParamsOverrides, WalletConsumerContractPayloadOverrides,
    WalletConsumerContractSuccessReturnOverrides, WalletConsumerRefusalCaseOverrides,
    WalletConsumerRegressionCaseOverrides, WalletConsumerSecretFixtureOverrides,
    WalletConsumerTicketFixtureOverrides, WalletProducerContractDepsOverrides,
    WalletProducerContractParamsOverrides, WalletProducerContractPayloadOverrides,
    WalletProducerContractSuccessReturnOverrides, WalletProducerRegressionCaseOverrides,
    WalletRegisteredMemberOverrides, build_wallet_call_deps, build_wallet_call_params,
    build_wallet_call_payload, build_wallet_consumer_admitted_case,
    build_wallet_consumer_contract_deps, build_wallet_consumer_contract_params,
    build_wallet_consumer_contract_payload, build_wallet_consumer_contract_success_return,
    build_wallet_consumer_refusal_case, build_wallet_consumer_regression_case,
    build_wallet_consumer_secret_fixture, build_wallet_consumer_ticket_fixture,
    build_wallet_producer_contract_deps, build_wallet_producer_contract_params,
    build_wallet_producer_contract_payload, build_wallet_producer_contract_success_return,
    build_wallet_producer_regression_case, build_wallet_registered_member, mock_call_wallet,
    mock_run_wallet_consumer_contract, mock_run_wallet_producer_contract,
};
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_chain_pq_declaration,
};
use super::test_harness::{TestPortBehavior, TestWalletPort, poll_ready};
use super::{call_wallet, run_wallet_consumer_contract, run_wallet_producer_contract};

/// Covers: IW-07@v4, BS32@v4, BRANCH-CLOSED-SET-AND-PARAMS-ORDER
/// Contract: WalletCallParams, WalletProducerContractCheck::ALL, WalletConsumerContractCheck::ALL, and contract parameter/success structs order strictly ascending by Ord and match BTreeSet iteration order.
/// Arrange: WalletCallParams pairs differing by identifier and plan_params, both check ALL arrays, and parameter/success structs differing by single fields.
/// Act: compare adjacent pairs, insert into BTreeSet in reverse order, and collect back into Vec.
/// Assert: every adjacent pair satisfies < and every BTreeSet iteration matches canonical ascending order.
#[test]
fn closed_sets_and_params_maintain_canonical_ascending_ord_order() {
    // Arrange
    let base_plan_inspect =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            ..Default::default()
        });
    let base_plan_sign = build_wallet_stage_plan_params(Default::default());
    let params_ordered = vec![
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: base_plan_inspect.clone(),
        },
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: base_plan_sign.clone(),
        },
        WalletCallParams {
            identifier: WalletIdentifier::WalletConnect,
            plan_params: base_plan_inspect,
        },
        WalletCallParams {
            identifier: WalletIdentifier::WalletConnect,
            plan_params: base_plan_sign,
        },
    ];
    let prod_params_ordered = vec![
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 1,
            seed: [0x01_u8; 32],
        },
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x01_u8; 32],
        },
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x02_u8; 32],
        },
        WalletProducerContractParams {
            identifier: WalletIdentifier::WalletConnect,
            proptest_cases: 1,
            seed: [0x01_u8; 32],
        },
    ];
    let cons_params_ordered = vec![
        WalletConsumerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 1,
            seed: [0x01_u8; 32],
        },
        WalletConsumerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x01_u8; 32],
        },
        WalletConsumerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x02_u8; 32],
        },
        WalletConsumerContractParams {
            identifier: WalletIdentifier::WalletConnect,
            proptest_cases: 1,
            seed: [0x01_u8; 32],
        },
    ];
    let prod_ret_low = WalletProducerContractSuccessReturn { cases_verified: 1 };
    let prod_ret_high = WalletProducerContractSuccessReturn { cases_verified: 2 };
    let cons_ret_low = WalletConsumerContractSuccessReturn { cases_verified: 1 };
    let cons_ret_high = WalletConsumerContractSuccessReturn { cases_verified: 2 };

    // Act
    let params_from_set: Vec<WalletCallParams> = params_ordered
        .iter()
        .cloned()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prod_checks_from_set: Vec<WalletProducerContractCheck> = WalletProducerContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cons_checks_from_set: Vec<WalletConsumerContractCheck> = WalletConsumerContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prod_params_from_set: Vec<WalletProducerContractParams> = prod_params_ordered
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cons_params_from_set: Vec<WalletConsumerContractParams> = cons_params_ordered
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(params_ordered.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(params_from_set, params_ordered);
    assert!(
        WalletProducerContractCheck::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(
        prod_checks_from_set,
        WalletProducerContractCheck::ALL.to_vec()
    );
    assert!(
        WalletConsumerContractCheck::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(
        cons_checks_from_set,
        WalletConsumerContractCheck::ALL.to_vec()
    );
    assert!(prod_params_ordered.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(prod_params_from_set, prod_params_ordered);
    assert!(cons_params_ordered.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(cons_params_from_set, cons_params_ordered);
    assert!(prod_ret_low < prod_ret_high);
    assert!(cons_ret_low < cons_ret_high);
} // closed_sets_and_params_maintain_canonical_ascending_ord_order

/// Covers: IW-07@v4, BS32@v4, BRANCH-CONTRACT-CHECK-SPELLING
/// Contract: WalletProducerContractCheck::name and WalletConsumerContractCheck::name map every closed variant to its distinct canonical snake-case &'static str spelling.
/// Arrange: WalletProducerContractCheck::ALL and WalletConsumerContractCheck::ALL.
/// Act: project name() across both arrays and collect into BTreeSets.
/// Assert: exact declared spellings match and all spellings are distinct within each enum.
#[test]
fn contract_check_names_return_distinct_canonical_spellings() {
    // Arrange
    let prod_all = WalletProducerContractCheck::ALL;
    let cons_all = WalletConsumerContractCheck::ALL;

    // Act
    let prod_names = prod_all.map(WalletProducerContractCheck::name);
    let cons_names = cons_all.map(WalletConsumerContractCheck::name);
    let prod_unique: BTreeSet<&'static str> = prod_names.into_iter().collect();
    let cons_unique: BTreeSet<&'static str> = cons_names.into_iter().collect();

    // Assert
    assert_eq!(
        prod_names,
        [
            "inspect_active_session_output",
            "sign_explicit_nonce_intent_output",
            "unsigned_intent_transcript_invariance",
            "presence_ticket_output_commit_receipt",
        ]
    );
    assert_eq!(
        cons_names,
        [
            "accepted_forms_and_bounds_succeed",
            "unaccepted_descriptor_variants_refused",
            "just_outside_declared_bounds_refused",
            "malformed_encodings_refused_with_ticket_recovery",
        ]
    );
    assert_eq!(prod_unique.len(), prod_all.len());
    assert_eq!(cons_unique.len(), cons_all.len());
} // contract_check_names_return_distinct_canonical_spellings

/// Covers: IW-07@v4, BS32@v4, BRANCH-REGISTERED-MEMBER-DEBUG-METADATA
/// Contract: WalletRegisteredMember and WalletCallDeps format declaration metadata and an opaque port label deterministically via Debug without requiring IWalletPort: Debug or leaking adapter internals.
/// Arrange: WalletCallDeps holding Eip1193 and WalletConnect WalletRegisteredMember entries backed by non-Debug TestWalletPort handles.
/// Act: format individual WalletRegisteredMember and WalletCallDeps via std::fmt::Debug.
/// Assert: Debug output includes WalletRegisteredMember, WalletCallDeps, ordered Eip1193 before WalletConnect keys, and static opaque port label without leaking TestWalletPort.
#[test]
fn registered_member_and_call_deps_debug_render_secret_free_metadata() {
    // Arrange
    let eip1193_decl =
        canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let wc_decl = canonical_walletconnect_chain_pq_declaration(
        WalletSessionAuthPolicy::NoTransportAuthSecret,
    );
    let eip1193_member = WalletRegisteredMember {
        declaration: eip1193_decl,
        port: TestWalletPort::handle(WalletIdentifier::Eip1193, TestPortBehavior::Conformant),
    };
    let wc_member = WalletRegisteredMember {
        declaration: wc_decl,
        port: TestWalletPort::handle(
            WalletIdentifier::WalletConnect,
            TestPortBehavior::Conformant,
        ),
    };
    let deps = WalletCallDeps {
        members: BTreeMap::from([
            (WalletIdentifier::WalletConnect, wc_member),
            (WalletIdentifier::Eip1193, eip1193_member.clone()),
        ]),
    };

    // Act
    let member_debug = format!("{eip1193_member:?}");
    let deps_debug = format!("{deps:?}");
    let eip_idx = deps_debug.find("Eip1193");
    let wc_idx = deps_debug.find("WalletConnect");

    // Assert
    assert!(member_debug.contains("WalletRegisteredMember"));
    assert!(member_debug.contains("declaration"));
    assert!(member_debug.contains("<dyn IWalletPort>"));
    assert!(!member_debug.contains("TestWalletPort"));
    assert!(deps_debug.contains("WalletCallDeps"));
    assert!(eip_idx.is_some() && wc_idx.is_some());
    assert!(eip_idx < wc_idx);
} // registered_member_and_call_deps_debug_render_secret_free_metadata

/// Covers: IW-07@v4, BS32@v4, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE@v2
/// Contract: Every WalletProducerContractError and WalletConsumerContractError variant (including InvalidActiveSession) formats secret-free canonical diagnostics on Display and delegates Error::source exclusively on VerifiedSessionConformanceFailed and SignedIntentConformanceFailed.
/// Arrange: all 12 WalletProducerContractError variants and all 10 WalletConsumerContractError variants.
/// Act: format Display and inspect std::error::Error::source() on every variant.
/// Assert: every Display output is non-empty and references canonical spellings; Error::source() is Some only on VerifiedSessionConformanceFailed and SignedIntentConformanceFailed and None on all other variants including InvalidActiveSession.
#[test]
fn contract_errors_format_secret_free_display_and_exact_error_source() {
    // Arrange
    let nonce_a = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: 1,
    })
    .expect("valid nonce 1");
    let nonce_b = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: 2,
    })
    .expect("valid nonce 2");
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let receipt = SingleUseCommitReceipt {
        form_descriptor: ticket_form,
        commit_mode: SingleUseCommitMode::OutputEmission,
    };
    let producer_errors = vec![
        WalletProducerContractError::InvalidProptestCaseCount {
            min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
            max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
            actual_cases: 0,
        },
        WalletProducerContractError::UnregisteredTargetMember {
            identifier: WalletIdentifier::Eip1193,
        },
        WalletProducerContractError::DeclarationKeyMismatch {
            key: WalletIdentifier::Eip1193,
            declared_member: WalletIdentifier::WalletConnect,
        },
        WalletProducerContractError::InvalidActiveSession {
            reason: "active_session form walletconnect_base_eip712 belongs to walletconnect"
                .to_owned(),
        },
        WalletProducerContractError::SeedGenerationFailed {
            check: WalletProducerContractCheck::InspectActiveSessionOutput,
            reason: "fixture error".to_owned(),
        },
        WalletProducerContractError::CaseCounterOverflow,
        WalletProducerContractError::AcceptedCallRefused {
            check: WalletProducerContractCheck::SignExplicitNonceIntentOutput,
            disposition: WalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
        },
        WalletProducerContractError::OutputFormMismatch {
            check: WalletProducerContractCheck::InspectActiveSessionOutput,
            expected_forms: Box::new(build_wallet_output_forms(
                WalletOutputFormsOverrides::default(),
            )),
            actual_forms: Box::new(build_wallet_output_forms(WalletOutputFormsOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                emitted_signed_intent_form: Some(None),
                ..Default::default()
            })),
        },
        WalletProducerContractError::VerifiedSessionConformanceFailed {
            check: WalletProducerContractCheck::InspectActiveSessionOutput,
            error: Box::new(WalletDeclarationError::EmptyProductEncoding),
        },
        WalletProducerContractError::SignedIntentConformanceFailed {
            check: WalletProducerContractCheck::SignExplicitNonceIntentOutput,
            error: Box::new(IntentAndVoucherFormsError::EmptyProductEncoding),
        },
        WalletProducerContractError::UnsignedFieldsAltered {
            check: WalletProducerContractCheck::UnsignedIntentTranscriptInvariance,
            expected_nonce: nonce_a,
            actual_nonce: nonce_b,
        },
        WalletProducerContractError::PresenceCommitReceiptMismatch {
            check: WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
            expected: Some(receipt),
            actual: None,
        },
    ];
    let consumer_errors = vec![
        WalletConsumerContractError::InvalidProptestCaseCount {
            min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
            max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
            actual_cases: 999,
        },
        WalletConsumerContractError::UnregisteredTargetMember {
            identifier: WalletIdentifier::WalletConnect,
        },
        WalletConsumerContractError::DeclarationKeyMismatch {
            key: WalletIdentifier::WalletConnect,
            declared_member: WalletIdentifier::Eip1193,
        },
        WalletConsumerContractError::InvalidActiveSession {
            reason: "active_session form eip1193_base_eip712 is outside member scope".to_owned(),
        },
        WalletConsumerContractError::FixtureConstructionFailed {
            check: WalletConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            reason: "bad fixture".to_owned(),
        },
        WalletConsumerContractError::AcceptedBoundOrFormRefused {
            check: WalletConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            disposition: WalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ActiveSessionInspection,
        },
        WalletConsumerContractError::UnacceptedOrMalformedSucceeded {
            check: WalletConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
            operation: WalletOperationKind::SignExplicitNonceIntent,
        },
        WalletConsumerContractError::UnexpectedRefusalDisposition {
            check: WalletConsumerContractCheck::JustOutsideDeclaredBoundsRefused,
            actual_disposition: WalletDisposition::PreEffectFailure,
        },
        WalletConsumerContractError::UnconsumedPresenceTicketLostOrAltered {
            check: WalletConsumerContractCheck::MalformedEncodingsRefusedWithTicketRecovery,
            expected_form: ticket_form,
            actual_form: None,
        },
        WalletConsumerContractError::CaseCounterOverflow,
    ];

    // Act
    let prod_results: Vec<(String, bool, bool)> = producer_errors
        .iter()
        .map(|err| {
            let text = err.to_string();
            let has_decl_src = err
                .source()
                .and_then(|s| s.downcast_ref::<WalletDeclarationError>())
                .is_some();
            let has_intent_src = err
                .source()
                .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>())
                .is_some();
            (text, has_decl_src, has_intent_src)
        })
        .collect();
    let cons_results: Vec<(String, bool)> = consumer_errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for (idx, (text, has_decl_src, has_intent_src)) in prod_results.iter().enumerate() {
        assert!(!text.is_empty());
        assert_eq!(*has_decl_src, idx == 8);
        assert_eq!(*has_intent_src, idx == 9);
        if idx != 8 && idx != 9 {
            assert!(producer_errors[idx].source().is_none());
        }
    }
    assert!(prod_results[1].0.contains("eip1193"));
    assert!(prod_results[2].0.contains("walletconnect"));
    assert!(prod_results[3].0.contains("walletconnect_base_eip712"));
    assert!(prod_results[6].0.contains("value_refusal"));
    assert!(
        prod_results[6]
            .0
            .contains("wallet_explicit_nonce_intent_signing")
    );
    for (text, source_is_none) in &cons_results {
        assert!(!text.is_empty());
        assert!(*source_is_none);
    }
    assert!(cons_results[1].0.contains("walletconnect"));
    assert!(cons_results[3].0.contains("eip1193_base_eip712"));
    assert!(cons_results[5].0.contains("pre_effect_failure"));
    assert!(cons_results[6].0.contains("sign_explicit_nonce_intent"));
    assert!(cons_results[8].0.contains("presence_confirmation_nonce"));
} // contract_errors_format_secret_free_display_and_exact_error_source

/// Covers: IW-07@v4, BS32@v4, BRANCH-CALL-SUCCESS@v3, BRANCH-PRODUCER-CONTRACT-PASS@v2, BRANCH-CONSUMER-CONTRACT-PASS@v2
/// Contract: Owned-object builders, Send+Sync bounds, and standalone function mocks conform to WalletCallFn, WalletProducerContractFn, and WalletConsumerContractFn signatures.
/// Arrange: function pointer assignments and default builder calls across all family-call and contract-runner builders.
/// Act: invoke every default builder and poll mock_call_wallet, mock_run_wallet_producer_contract, and mock_run_wallet_consumer_contract.
/// Assert: all function pointer signatures unify, Send+Sync+'static bounds hold on WalletCallPayload, and all three mocks resolve Ok.
#[test]
fn builders_and_function_mocks_satisfy_declared_signatures_and_bounds() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<WalletCallDeps>();
    assert_send_sync_static::<WalletCallPayload>();
    assert_send_sync_static::<WalletProducerContractError>();
    assert_send_sync_static::<WalletConsumerContractError>();
    let _call_fn: WalletCallFn = call_wallet;
    let _mock_call_fn: WalletCallFn = mock_call_wallet;
    let _prod_fn: WalletProducerContractFn = run_wallet_producer_contract;
    let _mock_prod_fn: WalletProducerContractFn = mock_run_wallet_producer_contract;
    let _cons_fn: WalletConsumerContractFn = run_wallet_consumer_contract;
    let _mock_cons_fn: WalletConsumerContractFn = mock_run_wallet_consumer_contract;

    let port = TestWalletPort::handle(WalletIdentifier::Eip1193, TestPortBehavior::Conformant);
    let member = build_wallet_registered_member(port, WalletRegisteredMemberOverrides::default());
    let call_deps = build_wallet_call_deps(WalletCallDepsOverrides::default());
    let call_params = build_wallet_call_params(WalletCallParamsOverrides::default());
    let call_payload = build_wallet_call_payload(WalletCallPayloadOverrides::default());
    let prod_deps =
        build_wallet_producer_contract_deps(WalletProducerContractDepsOverrides::default());
    let prod_params =
        build_wallet_producer_contract_params(WalletProducerContractParamsOverrides::default());
    let prod_reg =
        build_wallet_producer_regression_case(WalletProducerRegressionCaseOverrides::default());
    let prod_payload =
        build_wallet_producer_contract_payload(WalletProducerContractPayloadOverrides {
            active_session: None,
            regression_cases: Some(vec![prod_reg]),
        });
    assert!(prod_payload.active_session.is_none());
    let _prod_ok = build_wallet_producer_contract_success_return(
        WalletProducerContractSuccessReturnOverrides::default(),
    );
    let _ticket_fix =
        build_wallet_consumer_ticket_fixture(WalletConsumerTicketFixtureOverrides::default());
    let _secret_fix =
        build_wallet_consumer_secret_fixture(WalletConsumerSecretFixtureOverrides::default());
    let _admitted_case =
        build_wallet_consumer_admitted_case(WalletConsumerAdmittedCaseOverrides::default());
    let _refusal_case =
        build_wallet_consumer_refusal_case(WalletConsumerRefusalCaseOverrides::default());
    let cons_reg =
        build_wallet_consumer_regression_case(WalletConsumerRegressionCaseOverrides::default());
    let cons_deps =
        build_wallet_consumer_contract_deps(WalletConsumerContractDepsOverrides::default());
    let cons_params =
        build_wallet_consumer_contract_params(WalletConsumerContractParamsOverrides::default());
    let cons_payload =
        build_wallet_consumer_contract_payload(WalletConsumerContractPayloadOverrides {
            active_session: None,
            regression_cases: Some(vec![cons_reg]),
        });
    assert!(cons_payload.active_session.is_none());
    let _cons_ok = build_wallet_consumer_contract_success_return(
        WalletConsumerContractSuccessReturnOverrides::default(),
    );

    // Act
    let mock_call_out = poll_ready(mock_call_wallet(&call_deps, call_params, call_payload));
    let mock_prod_out = poll_ready(mock_run_wallet_producer_contract(
        &prod_deps,
        prod_params,
        prod_payload,
    ));
    let mock_cons_out = poll_ready(mock_run_wallet_consumer_contract(
        &cons_deps,
        cons_params,
        cons_payload,
    ));

    // Assert
    assert_eq!(member.declaration.member_id(), WalletIdentifier::Eip1193);
    assert!(call_deps.members.is_empty());
    assert!(mock_call_out.is_ok());
    assert_eq!(
        mock_prod_out,
        Ok(WalletProducerContractSuccessReturn {
            cases_verified: MIN_WALLET_CONTRACT_PROPTEST_CASES
        })
    );
    assert_eq!(
        mock_cons_out,
        Ok(WalletConsumerContractSuccessReturn {
            cases_verified: MIN_WALLET_CONTRACT_PROPTEST_CASES
        })
    );
} // builders_and_function_mocks_satisfy_declared_signatures_and_bounds
