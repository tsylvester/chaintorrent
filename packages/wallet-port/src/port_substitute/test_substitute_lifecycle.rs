//! Unit tests for [`super::WalletPortSubstitute`] construction, mutation, snapshot, lock-poisoning, and recorded-call history cap.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Eip155Caip2ChainIdConstructorParamsOverrides, build_eip155_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    Eip155Caip10AccountIdConstructorParamsOverrides, WalletDeclarationError, WalletIdentifier,
    WalletInput, WalletMemberDeclarationConstructorParamsOverrides, WalletOperationKind,
    WalletSessionBindingConstructorParamsOverrides, WalletSessionBindingReceiptParams,
    WalletSessionBindingViewOverrides, WalletSessionFormDescriptor,
    WalletStagePlanParamsConstructorParamsOverrides, arb_malformed_wallet_session_binding_for_form,
    build_eip155_caip10_account_id, build_wallet_execution_context,
    build_wallet_member_declaration, build_wallet_session_binding,
    build_wallet_session_binding_view, build_wallet_stage_plan_params,
};
use crate::port::{IWalletPort, WalletInvocationEnvelope, WalletPortParams, WalletPortPayload};

use super::interface::{
    MAX_WALLET_SUBSTITUTE_RECORDED_CALLS, WalletPortSubstitute, WalletPortSubstituteError,
    WalletSubstituteResponseMode,
};
use super::mock::{
    WalletPortSubstituteConfigOverrides, WalletSubstituteRecordedCallOverrides,
    build_wallet_port_substitute, build_wallet_port_substitute_config,
    build_wallet_substitute_recorded_call,
};
use super::test_harness::{build_dual_chain_walletconnect_fixture, poll_ready};

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-TRY-NEW-SEED-OR-SESSION-REFUSED
/// Contract: WalletPortSubstitute::try_new refuses zero signature_seed, member-mismatched session forms (including Eip1193 + WalletConnectChainPqSignIntent per BS32), unaccepted declaration session forms, malformed active_session receipts, and unsupported signer schemes fail-closed.
/// Arrange: five invalid WalletPortSubstituteConfig cases covering each try_new refusal path.
/// Act: invoke WalletPortSubstitute::try_new on each config.
/// Assert: every call returns the exact expected WalletPortSubstituteError variant.
#[test]
fn substitute_try_new_refuses_zero_seed_and_declaration_inconsistent_sessions() {
    // Arrange
    let eip_decl = build_wallet_member_declaration(Default::default());
    let wc_fixture = build_dual_chain_walletconnect_fixture();
    let wc_base_only_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            accepted_session_forms: Some(BTreeSet::from([
                WalletSessionFormDescriptor::WalletConnectBaseEip712,
            ])),
            ..Default::default()
        });
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x19_u8; 32]),
    );
    let malformed_session = arb_malformed_wallet_session_binding_for_form(
        WalletSessionFormDescriptor::Eip1193BaseEip712,
    )
    .new_tree(&mut runner)
    .expect("malformed session tree")
    .current();
    let expected_malformed_decode_err = malformed_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        })
        .expect_err("malformed session must fail decode_receipt");
    let ed25519_session =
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

    // Act
    let zero_seed_res = WalletPortSubstitute::try_new(build_wallet_port_substitute_config(
        WalletPortSubstituteConfigOverrides {
            signature_seed: Some([0_u8; 32]),
            ..Default::default()
        },
    ));
    let member_mismatch_res = WalletPortSubstitute::try_new(build_wallet_port_substitute_config(
        WalletPortSubstituteConfigOverrides {
            declaration: Some(eip_decl.clone()),
            active_session: Some(wc_fixture.pq_session.clone()),
            ..Default::default()
        },
    ));
    let unaccepted_form_res = WalletPortSubstitute::try_new(build_wallet_port_substitute_config(
        WalletPortSubstituteConfigOverrides {
            declaration: Some(wc_base_only_decl),
            active_session: Some(wc_fixture.pq_session),
            ..Default::default()
        },
    ));
    let malformed_res = WalletPortSubstitute::try_new(build_wallet_port_substitute_config(
        WalletPortSubstituteConfigOverrides {
            declaration: Some(eip_decl.clone()),
            active_session: Some(malformed_session),
            ..Default::default()
        },
    ));
    let unsupported_scheme_res = WalletPortSubstitute::try_new(
        build_wallet_port_substitute_config(WalletPortSubstituteConfigOverrides {
            declaration: Some(eip_decl),
            active_session: Some(ed25519_session),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        zero_seed_res.unwrap_err(),
        WalletPortSubstituteError::ZeroSignatureSeed
    );
    assert_eq!(
        member_mismatch_res.unwrap_err(),
        WalletPortSubstituteError::SessionFormMemberMismatch {
            declaration_member: WalletIdentifier::Eip1193,
            session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        }
    );
    assert_eq!(
        unaccepted_form_res.unwrap_err(),
        WalletPortSubstituteError::SessionFormNotAcceptedByDeclaration {
            member_id: WalletIdentifier::WalletConnect,
            session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        }
    );
    let malformed_err = malformed_res.unwrap_err();
    assert_eq!(
        malformed_err,
        WalletPortSubstituteError::InvalidActiveSession {
            error: Box::new(expected_malformed_decode_err.clone()),
        }
    );
    assert_eq!(
        malformed_err
            .source()
            .and_then(|s| s.downcast_ref::<WalletDeclarationError>()),
        Some(&expected_malformed_decode_err)
    );
    assert_eq!(
        unsupported_scheme_res.unwrap_err(),
        WalletPortSubstituteError::SessionSignerSchemeUnsupported {
            member_id: WalletIdentifier::Eip1193,
            scheme_id: SignatureSchemeId::Ed25519,
        }
    );
} // substitute_try_new_refuses_zero_seed_and_declaration_inconsistent_sessions

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-TRY-NEW-VALID, BRANCH-SUBSTITUTE-MUTATE-AND-SNAPSHOT
/// Contract: WalletPortSubstitute::try_new initializes zeroed state and permits out-of-scope active_session within the member namespace, set_active_session validates before mutating, set_response_mode updates mode, poisoned mutexes return StateLockPoisoned, and recorded_calls caps at MAX_WALLET_SUBSTITUTE_RECORDED_CALLS with history_truncated.
/// Arrange: valid Eip1193 substitute, an out-of-scope Eip155 active_session, an invalid WalletConnect active_session, and a separate substitute whose internal mutex is poisoned.
/// Act: inspect declaration() and initial snapshot(), update active_session and response_mode, attempt invalid set_active_session, poison a substitute mutex and call mutators/snapshot, and verify recorded_calls cap.
/// Assert: initial counters are zero, out-of-scope same-namespace session is admitted, invalid session is refused without mutating state, poisoned mutex yields StateLockPoisoned, and exceeding MAX_WALLET_SUBSTITUTE_RECORDED_CALLS sets history_truncated == true while total_calls continues counting.
#[test]
fn substitute_try_new_mutate_snapshot_poison_and_history_cap() {
    // Arrange
    let config = build_wallet_port_substitute_config(Default::default());
    let expected_decl = config.declaration.clone();
    let sub = WalletPortSubstitute::try_new(config).expect("valid config succeeds");
    let other_chain = build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(10),
    });
    let other_account =
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: Some(other_chain),
            address_bytes: Some([0xCD_u8; EVM_PRINCIPAL_ID_BYTES]),
        })
        .into_caip10_account_id();
    let switched_session =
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
    let wc_session = build_dual_chain_walletconnect_fixture().pq_session;

    // Act
    let initial_snap = sub.snapshot().expect("initial snapshot");
    let switch_res = sub.set_active_session(switched_session.clone());
    let bad_switch_res = sub.set_active_session(wc_session);
    let mode_res = sub.set_response_mode(WalletSubstituteResponseMode::RejectUserPrompt);
    let after_snap = sub.snapshot().expect("after snapshot");

    let poisoned_sub = Arc::new(build_wallet_port_substitute(Default::default()));
    let poisoned_clone = Arc::clone(&poisoned_sub);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned_clone.state.lock().expect("lock acquired");
        panic!("intentional poison for unit test");
    })
    .join();
    let poison_snap_res = poisoned_sub.snapshot();
    let poison_mode_res =
        poisoned_sub.set_response_mode(WalletSubstituteResponseMode::TransportUnavailable);
    let poison_session_res =
        poisoned_sub.set_active_session(build_wallet_session_binding(Default::default()));

    let cap_sub = build_wallet_port_substitute(Default::default());
    let inspect_plan =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            ..Default::default()
        });
    let active_session = build_wallet_session_binding(Default::default());
    let exec_ctx = build_wallet_execution_context(Default::default());
    {
        let mut guard = cap_sub.state.lock().expect("cap lock");
        let seed_call =
            build_wallet_substitute_recorded_call(WalletSubstituteRecordedCallOverrides {
                operation: Some(WalletOperationKind::InspectActiveSession),
                ..Default::default()
            });
        guard.recorded_calls = vec![seed_call; MAX_WALLET_SUBSTITUTE_RECORDED_CALLS];
        guard.total_calls = u64::try_from(MAX_WALLET_SUBSTITUTE_RECORDED_CALLS).expect("fits u64");
    }
    let cap_call_res = poll_ready(cap_sub.invoke(
        WalletPortParams {
            plan_params: inspect_plan,
        },
        WalletPortPayload {
            execution_context: exec_ctx,
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: active_session,
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: None,
                session_auth_token: None,
            }),
        },
    ));
    let cap_snap = cap_sub.snapshot().expect("cap snapshot");

    // Assert
    assert_eq!(sub.declaration(), &expected_decl);
    assert_eq!(initial_snap.total_calls, 0);
    assert_eq!(initial_snap.inspected_session_count, 0);
    assert_eq!(initial_snap.signed_intent_count, 0);
    assert_eq!(initial_snap.rejected_prompt_count, 0);
    assert_eq!(initial_snap.chain_or_account_mismatch_count, 0);
    assert_eq!(initial_snap.pre_effect_fault_count, 0);
    assert_eq!(initial_snap.committed_presence_ticket_count, 0);
    assert!(initial_snap.signed_nonces_by_account.is_empty());
    assert!(initial_snap.recorded_calls.is_empty());
    assert!(!initial_snap.history_truncated);
    assert_eq!(switch_res, Ok(()));
    assert_eq!(
        bad_switch_res,
        Err(WalletPortSubstituteError::SessionFormMemberMismatch {
            declaration_member: WalletIdentifier::Eip1193,
            session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        })
    );
    assert_eq!(mode_res, Ok(()));
    assert_eq!(after_snap.active_session, switched_session);
    assert_eq!(
        after_snap.response_mode,
        WalletSubstituteResponseMode::RejectUserPrompt
    );
    assert_eq!(
        poison_snap_res,
        Err(WalletPortSubstituteError::StateLockPoisoned)
    );
    assert_eq!(
        poison_mode_res,
        Err(WalletPortSubstituteError::StateLockPoisoned)
    );
    assert_eq!(
        poison_session_res,
        Err(WalletPortSubstituteError::StateLockPoisoned)
    );
    assert!(cap_call_res.is_ok());
    assert_eq!(
        cap_snap.recorded_calls.len(),
        MAX_WALLET_SUBSTITUTE_RECORDED_CALLS
    );
    assert!(cap_snap.history_truncated);
    assert_eq!(
        cap_snap.total_calls,
        u64::try_from(MAX_WALLET_SUBSTITUTE_RECORDED_CALLS)
            .expect("fits u64")
            .saturating_add(1_u64)
    );
} // substitute_try_new_mutate_snapshot_poison_and_history_cap
