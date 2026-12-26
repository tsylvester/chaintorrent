//! Unit tests covering the reusable producer-contract runner [`super::run_wallet_producer_contract`] across invalid params, passing members, and violation detection.

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    WalletIdentifier, WalletMemberDeclaration, WalletMemberDeclarationConstructorParams,
    WalletMemberDeclarationConstructorParamsOverrides, WalletOperationKind,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionBindingReceiptParams, WalletSessionFormDescriptor,
    WalletSigningRequestReceiptParams, WalletSigningRequestView, build_wallet_execution_context,
    build_wallet_member_declaration, build_wallet_session_binding,
};
use crate::error::{WalletDisposition, WalletFailedCapability};

use super::contract_producer_cases::{build_seeded_producer_case, select_pq_anchor_form};
use super::contract_types::checked_increment_case_count;
use super::interface::{WalletCallDeps, WalletRegisteredMember};
use super::interface_contract::{
    MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
    WalletProducerContractCheck, WalletProducerContractDeps, WalletProducerContractError,
    WalletProducerContractParams, WalletProducerContractPayload, WalletProducerRegressionCase,
};
use super::run_wallet_producer_contract;
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_chain_pq_declaration,
    canonical_walletconnect_dual_chain_declaration, plan_for_chain_pq_sign,
    signing_request_for_base, signing_request_for_chain_pq, single_member_deps,
};
use super::test_harness::{TestPortBehavior, TestWalletPort, poll_ready};

/// Covers: IW-07@v4, BS32@v4, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2
/// Contract: run_wallet_producer_contract refuses zero or oversized proptest_cases, unregistered target members, and miskeyed declarations ahead of fixture generation or call_wallet execution.
/// Arrange: zero case count, MAX + 1 case count, empty WalletCallDeps, and miskeyed Eip1193 -> WalletConnect declaration.
/// Act: invoke run_wallet_producer_contract across all four invalid configurations.
/// Assert: returns exact InvalidProptestCaseCount, UnregisteredTargetMember, and DeclarationKeyMismatch errors.
#[test]
fn producer_contract_refuses_invalid_params_and_misconfigured_members() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let valid_deps = WalletProducerContractDeps {
        call_deps: single_member_deps(base_decl, TestPortBehavior::Conformant),
    };
    let empty_deps = WalletProducerContractDeps {
        call_deps: WalletCallDeps {
            members: BTreeMap::new(),
        },
    };
    let miskeyed_deps = WalletProducerContractDeps {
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
    let empty_payload = || WalletProducerContractPayload {
        active_session: None,
        regression_cases: Vec::new(),
    };

    // Act
    let zero_err = poll_ready(run_wallet_producer_contract(
        &valid_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 0,
            seed: [0x11_u8; 32],
        },
        empty_payload(),
    ));
    let oversized_err = poll_ready(run_wallet_producer_contract(
        &valid_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES + 1,
            seed: [0x11_u8; 32],
        },
        empty_payload(),
    ));
    let missing_err = poll_ready(run_wallet_producer_contract(
        &empty_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 1,
            seed: [0x11_u8; 32],
        },
        empty_payload(),
    ));
    let mismatch_err = poll_ready(run_wallet_producer_contract(
        &miskeyed_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 1,
            seed: [0x11_u8; 32],
        },
        empty_payload(),
    ));

    // Assert
    assert_eq!(
        zero_err,
        Err(WalletProducerContractError::InvalidProptestCaseCount {
            min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
            max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
            actual_cases: 0,
        })
    );
    assert_eq!(
        oversized_err,
        Err(WalletProducerContractError::InvalidProptestCaseCount {
            min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
            max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
            actual_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES + 1,
        })
    );
    assert_eq!(
        missing_err,
        Err(WalletProducerContractError::UnregisteredTargetMember {
            identifier: WalletIdentifier::Eip1193,
        })
    );
    assert_eq!(
        mismatch_err,
        Err(WalletProducerContractError::DeclarationKeyMismatch {
            key: WalletIdentifier::Eip1193,
            declared_member: WalletIdentifier::WalletConnect,
        })
    );
} // producer_contract_refuses_invalid_params_and_misconfigured_members

/// Covers: IW-07@v4, BS32@v4, BRANCH-PRODUCER-CONTRACT-PASS@v2
/// Contract: run_wallet_producer_contract passes across conformant Base Eip1193 and dual-chain WalletConnect members, proving persisted regressions and seeded samples verify with deterministic case counts.
/// Arrange: conformant Eip1193 Base member (with MemoryOnlyVerificationToken) and dual-chain WalletConnect member plus one persisted regression case.
/// Act: invoke run_wallet_producer_contract for both members with proptest_cases = 2.
/// Assert: both return Ok with cases_verified > 0 and deterministically identical case counts on repeated runs.
#[test]
fn producer_contract_passes_for_conformant_base_and_dual_chain_members() {
    // Arrange
    let base_decl =
        canonical_eip1193_declaration(WalletSessionAuthPolicy::MemoryOnlyVerificationToken);
    let base_deps = WalletProducerContractDeps {
        call_deps: single_member_deps(base_decl, TestPortBehavior::Conformant),
    };
    let dual_decl = canonical_walletconnect_dual_chain_declaration();
    let pq_plan = plan_for_chain_pq_sign(
        &dual_decl,
        WalletPresenceTicketPolicy::MandatoryConfirmation,
    );
    let dual_deps = WalletProducerContractDeps {
        call_deps: single_member_deps(dual_decl, TestPortBehavior::Conformant),
    };
    let pq_anchor = protocol_products::key_commitment::build_pq_key_commitment(
        protocol_products::key_commitment::PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                protocol_products::key_commitment::PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            ),
            view: None,
        },
    );
    let regression = WalletProducerRegressionCase {
        check: WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
        plan_params: pq_plan,
        execution_context: build_wallet_execution_context(Default::default()),
        session_binding: build_wallet_session_binding(
            crate::declaration::WalletSessionBindingConstructorParamsOverrides {
                form_descriptor: Some(
                    crate::declaration::WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                ),
                view: None,
            },
        ),
        signing_request: Some(signing_request_for_chain_pq(99)),
        signer_key_commitment: None,
        pq_rotation_anchor: Some(pq_anchor),
        presence_ticket_bytes: Some(b"REGRESSION_TKT16".to_vec()),
        session_auth_bytes: Some(b"VERIFY_AUTH_16!!".to_vec()),
    };

    // Act
    let base_res_1 = poll_ready(run_wallet_producer_contract(
        &base_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x2A_u8; 32],
        },
        WalletProducerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ))
    .expect("conformant Base Eip1193 producer contract must pass");
    let base_res_2 = poll_ready(run_wallet_producer_contract(
        &base_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::Eip1193,
            proptest_cases: 2,
            seed: [0x2A_u8; 32],
        },
        WalletProducerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ))
    .expect("repeated Base Eip1193 producer contract must pass");
    let dual_res = poll_ready(run_wallet_producer_contract(
        &dual_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::WalletConnect,
            proptest_cases: 2,
            seed: [0x5C_u8; 32],
        },
        WalletProducerContractPayload {
            active_session: None,
            regression_cases: vec![regression],
        },
    ))
    .expect("conformant dual-chain WalletConnect producer contract must pass");

    // Assert
    assert!(base_res_1.cases_verified >= 4);
    assert_eq!(base_res_1, base_res_2);
    assert!(dual_res.cases_verified >= 9);
} // producer_contract_passes_for_conformant_base_and_dual_chain_members

/// Covers: IW-07@v4, BS32@v4, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: run_wallet_producer_contract halts with the exact WalletProducerContractError on fixture generation failure, refused accepted call, unsigned-field alteration, or counter overflow.
/// Arrange: regression fixture with empty presence_ticket_bytes (SeedGenerationFailed), port refusing valid calls (AcceptedCallRefused), port altering unsigned intent nonce (UnsignedFieldsAltered), and u32::MAX counter increment check (CaseCounterOverflow).
/// Act: invoke run_wallet_producer_contract across each faulty setup and invoke checked_increment_case_count on u32::MAX.
/// Assert: each returns the exact expected WalletProducerContractError variant and check identifier.
#[test]
fn producer_contract_detects_every_violation_mode() {
    // Arrange
    let base_decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let conformant_deps = WalletProducerContractDeps {
        call_deps: single_member_deps(base_decl.clone(), TestPortBehavior::Conformant),
    };
    let refusing_deps = WalletProducerContractDeps {
        call_deps: single_member_deps(
            base_decl.clone(),
            TestPortBehavior::RefuseValidCallsWithPreEffect,
        ),
    };
    let altering_deps = WalletProducerContractDeps {
        call_deps: single_member_deps(base_decl, TestPortBehavior::EmitAlteredUnsignedNonce),
    };
    let bad_seed_regression = WalletProducerRegressionCase {
        check: WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
        plan_params: crate::declaration::build_wallet_stage_plan_params(Default::default()),
        execution_context: build_wallet_execution_context(Default::default()),
        session_binding: build_wallet_session_binding(Default::default()),
        signing_request: Some(signing_request_for_base(1)),
        signer_key_commitment: None,
        pq_rotation_anchor: None,
        presence_ticket_bytes: Some(Vec::new()),
        session_auth_bytes: None,
    };
    let params = WalletProducerContractParams {
        identifier: WalletIdentifier::Eip1193,
        proptest_cases: 1,
        seed: [0x33_u8; 32],
    };

    // Act
    let seed_err = poll_ready(run_wallet_producer_contract(
        &conformant_deps,
        params,
        WalletProducerContractPayload {
            active_session: None,
            regression_cases: vec![bad_seed_regression],
        },
    ));
    let refused_err = poll_ready(run_wallet_producer_contract(
        &refusing_deps,
        params,
        WalletProducerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ));
    let altered_err = poll_ready(run_wallet_producer_contract(
        &altering_deps,
        params,
        WalletProducerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ));
    let overflow_res = checked_increment_case_count(u32::MAX);

    // Assert
    assert!(matches!(
        seed_err,
        Err(WalletProducerContractError::SeedGenerationFailed {
            check: WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
            ..
        })
    ));
    assert_eq!(
        refused_err,
        Err(WalletProducerContractError::AcceptedCallRefused {
            check: WalletProducerContractCheck::InspectActiveSessionOutput,
            disposition: WalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ActiveSessionInspection,
        })
    );
    assert!(matches!(
        altered_err,
        Err(WalletProducerContractError::UnsignedFieldsAltered {
            check: WalletProducerContractCheck::UnsignedIntentTranscriptInvariance,
            ..
        })
    ));
    assert!(overflow_res.is_none());
} // producer_contract_detects_every_violation_mode

/// Covers: IW-07@v4, BS32@v4, BRANCH-PRODUCER-CONTRACT-PASS@v2
/// Contract: Seeded producer cases exercise both PqKeyCommitmentFormDescriptor variants under NotRequired, all 2-element accepted_signer_commitment_forms, and propagate sampled non-constant signer_key_commitment identically across session_binding, signing_request, and signer_key_commitment.
/// Arrange: Base Eip1193 declaration with both PqKeyCommitmentFormDescriptor variants (under NotRequired) and Chain_PQ WalletConnect declaration with 2-element accepted_signer_commitment_forms ([PostQuantumOrHybridHandshake, AnySchemeSigner]).
/// Act: invoke select_pq_anchor_form and build_seeded_producer_case across case_index 0..4 for both declarations, decode each tuple's signer_key_commitment, and run run_wallet_producer_contract with proptest_cases = 4.
/// Assert: both PqKeyCommitmentFormDescriptor variants and both HandshakeKeyCommitmentFormDescriptor variants are exercised; each seeded case propagates one identical sampled signer_key_commitment across (session_binding, signing_request, signer_key_commitment) that varies across seeds; and run_wallet_producer_contract passes.
#[test]
fn producer_contract_seeded_cases_exercise_all_pq_and_handshake_forms_and_propagate_sampled_commitment()
 {
    // Arrange
    let base_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_pq_anchor_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            ])),
            ..Default::default()
        });
    let pq_template = canonical_walletconnect_chain_pq_declaration(
        WalletSessionAuthPolicy::NoTransportAuthSecret,
    );
    let pq_decl = WalletMemberDeclaration::try_new(WalletMemberDeclarationConstructorParams {
        member_id: pq_template.member_id(),
        access_scope: pq_template.access_scope().clone(),
        call_bounds: pq_template.call_bounds(),
        accepted_operations: pq_template.accepted_operations().clone(),
        accepted_session_forms: pq_template.accepted_session_forms().clone(),
        accepted_signing_request_forms: pq_template.accepted_signing_request_forms().clone(),
        accepted_signer_commitment_forms: BTreeSet::from([
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        ]),
        accepted_pq_anchor_forms: pq_template.accepted_pq_anchor_forms().clone(),
        accepted_presence_ticket_payload_kinds: pq_template
            .accepted_presence_ticket_payload_kinds()
            .clone(),
        session_auth_policy: pq_template.session_auth_policy(),
        supported_signing_schemes: pq_template.supported_signing_schemes().clone(),
        emitted_signed_intent_forms: pq_template.emitted_signed_intent_forms().clone(),
        output_inheritance_rules: pq_template.output_inheritance_rules().clone(),
        required_cross_slot_relations: pq_template.required_cross_slot_relations().clone(),
        declared_inner_families: pq_template.declared_inner_families().clone(),
        isolation_posture: pq_template.isolation_posture(),
        effect_posture: pq_template.effect_posture(),
        crash_repetition: pq_template.crash_repetition(),
    })
    .expect("two-element signer commitment pq declaration builds");
    let pq_deps = WalletProducerContractDeps {
        call_deps: single_member_deps(pq_decl.clone(), TestPortBehavior::Conformant),
    };
    let seed = [0x9E_u8; 32];

    // Act
    let pq_selected: Vec<Option<PqKeyCommitmentFormDescriptor>> = (0_u32..4_u32)
        .map(|idx| select_pq_anchor_form(&base_decl, WalletPqAnchorRequirement::NotRequired, idx))
        .collect();
    let base_seeded: Vec<WalletProducerRegressionCase> = (0_u32..4_u32)
        .map(|idx| {
            build_seeded_producer_case(
                &base_decl,
                WalletSessionFormDescriptor::Eip1193BaseEip712,
                None,
                WalletOperationKind::SignExplicitNonceIntent,
                seed,
                idx,
            )
            .expect("base seeded case builds")
        })
        .collect();
    let pq_seeded: Vec<WalletProducerRegressionCase> = (0_u32..4_u32)
        .map(|idx| {
            build_seeded_producer_case(
                &pq_decl,
                WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                None,
                WalletOperationKind::SignExplicitNonceIntent,
                seed,
                idx,
            )
            .expect("pq seeded case builds")
        })
        .collect();
    let pq_contract_res = poll_ready(run_wallet_producer_contract(
        &pq_deps,
        WalletProducerContractParams {
            identifier: WalletIdentifier::WalletConnect,
            proptest_cases: 4,
            seed,
        },
        WalletProducerContractPayload {
            active_session: None,
            regression_cases: Vec::new(),
        },
    ));

    // Assert
    assert_eq!(
        pq_selected,
        vec![
            None,
            Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            None,
            Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        ]
    );
    let base_pq_forms: BTreeSet<PqKeyCommitmentFormDescriptor> = base_seeded
        .iter()
        .filter_map(|case| {
            case.pq_rotation_anchor
                .as_ref()
                .map(|a| a.form_descriptor())
        })
        .collect();
    assert_eq!(
        base_pq_forms,
        BTreeSet::from([
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        ])
    );

    let pq_hc_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor> = pq_seeded
        .iter()
        .filter_map(|case| {
            case.signer_key_commitment
                .as_ref()
                .map(|hc| hc.form_descriptor())
        })
        .collect();
    assert_eq!(
        pq_hc_forms,
        pq_decl
            .accepted_signer_commitment_forms()
            .iter()
            .copied()
            .filter(
                |f| f.admits_scheme(protocol_products::key_commitment::SignatureSchemeId::MlDsa87)
            )
            .collect()
    );
    assert!(pq_hc_forms.len() >= 2);

    let mut distinct_commitments = BTreeSet::new();
    for case in &pq_seeded {
        let sess_view = case
            .session_binding
            .decode_receipt(WalletSessionBindingReceiptParams {
                accepted_form: case.session_binding.form_descriptor(),
            })
            .expect("session decodes");
        let req = case
            .signing_request
            .as_ref()
            .expect("sign case has request");
        let req_view = req
            .decode_receipt(WalletSigningRequestReceiptParams {
                accepted_form: req.form_descriptor(),
            })
            .expect("request decodes");
        let req_comm = match req_view {
            WalletSigningRequestView::BaseEip712(v) => v.expected_signer_key_commitment,
            WalletSigningRequestView::ChainPqSignIntent(v) => v.expected_signer_key_commitment,
        };
        assert_eq!(req_comm, sess_view.signer_key_commitment);
        if let Some(hc) = case.signer_key_commitment.as_ref() {
            let hc_view = hc
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: hc.form_descriptor(),
                })
                .expect("handshake commitment decodes");
            assert_eq!(hc_view.commitment, sess_view.signer_key_commitment);
        }
        distinct_commitments.insert(sess_view.signer_key_commitment);
    }
    assert!(distinct_commitments.len() >= 2);
    assert!(pq_contract_res.is_ok());
} // producer_contract_seeded_cases_exercise_all_pq_and_handshake_forms_and_propagate_sampled_commitment
