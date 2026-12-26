//! Unit tests for closed-set ordering/spelling, error `Display`/`Error::source`, `WalletPortContractDeps` `Debug`, and test-support builders/mock.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::call::{WalletConsumerContractError, WalletProducerContractError};
use crate::declaration::{
    WalletDeclarationError, WalletIdentifier, WalletOperationKind, WalletSessionFormDescriptor,
};
use crate::error::{WalletDisposition, WalletFailedCapability, WalletRecoveryAction};

use super::interface::{
    MAX_WALLET_PORT_CONTRACT_CASES, MIN_WALLET_PORT_CONTRACT_CASES, WalletPortContractCheck,
    WalletPortContractError, WalletPortContractFn, WalletPortSubstituteError,
    WalletSubstituteCallOutcome, WalletSubstituteResponseMode, WalletSubstituteTransportError,
    WalletSubstituteTransportFaultKind,
};
use super::mock::{
    WalletPortContractDepsOverrides, WalletPortContractParamsOverrides,
    WalletPortContractPayloadOverrides, WalletPortContractSuccessReturnOverrides,
    WalletPortRegressionCaseOverrides, WalletSubstituteSnapshotOverrides,
    WalletSubstituteTransportErrorOverrides, build_wallet_port_contract_deps,
    build_wallet_port_contract_params, build_wallet_port_contract_payload,
    build_wallet_port_contract_success_return, build_wallet_port_regression_case,
    build_wallet_substitute_snapshot, build_wallet_substitute_transport_error,
    mock_run_wallet_port_contract,
};
use super::test_harness::poll_ready;

/// Covers: IW-07@v3, BS32@v3, BRANCH-CLOSED-SET-AND-PARAMS-ORDER
/// Contract: every closed-set enum ALL array ascends strictly in Ord and matches BTreeSet iteration order, and WalletPortContractParams and WalletPortContractSuccessReturn order deterministically by declared fields.
/// Arrange: ALL arrays for all four closed-set enums plus pairs of WalletPortContractParams and WalletPortContractSuccessReturn differing in a single field.
/// Act: insert reversed ALL slices into BTreeSets and compare adjacent elements and record pairs via Ord::cmp.
/// Assert: every BTreeSet order matches ALL, every adjacent pair satisfies left < right, and record ordering matches declared field priority.
#[test]
fn closed_sets_and_contract_records_preserve_canonical_ord_order() {
    // Arrange
    let modes = WalletSubstituteResponseMode::ALL;
    let faults = WalletSubstituteTransportFaultKind::ALL;
    let outcomes = WalletSubstituteCallOutcome::ALL;
    let checks = WalletPortContractCheck::ALL;
    let params_a = build_wallet_port_contract_params(WalletPortContractParamsOverrides {
        identifier: Some(WalletIdentifier::Eip1193),
        proptest_cases: Some(1),
        seed: Some([0x01_u8; 32]),
    });
    let params_b = build_wallet_port_contract_params(WalletPortContractParamsOverrides {
        identifier: Some(WalletIdentifier::Eip1193),
        proptest_cases: Some(2),
        seed: Some([0x01_u8; 32]),
    });
    let params_c = build_wallet_port_contract_params(WalletPortContractParamsOverrides {
        identifier: Some(WalletIdentifier::WalletConnect),
        proptest_cases: Some(1),
        seed: Some([0x01_u8; 32]),
    });
    let ret_a =
        build_wallet_port_contract_success_return(WalletPortContractSuccessReturnOverrides {
            cases_verified: Some(8),
            ..Default::default()
        });
    let ret_b =
        build_wallet_port_contract_success_return(WalletPortContractSuccessReturnOverrides {
            cases_verified: Some(9),
            ..Default::default()
        });

    // Act
    let ordered_modes: Vec<_> = modes
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_faults: Vec<_> = faults
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_outcomes: Vec<_> = outcomes
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_checks: Vec<_> = checks
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_modes, modes.to_vec());
    assert!(modes.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(ordered_faults, faults.to_vec());
    assert!(faults.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(ordered_outcomes, outcomes.to_vec());
    assert!(outcomes.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(ordered_checks, checks.to_vec());
    assert!(checks.windows(2).all(|w| w[0] < w[1]));
    assert!(params_a < params_b);
    assert!(params_b < params_c);
    assert!(ret_a < ret_b);
} // closed_sets_and_contract_records_preserve_canonical_ord_order

/// Covers: IW-07@v3, BS32@v3, BRANCH-CLOSED-SET-SPELLING
/// Contract: every closed-set enum name(self) maps each variant to its distinct canonical lowercase snake-case &'static str spelling.
/// Arrange: ALL slices of WalletSubstituteResponseMode, WalletSubstituteTransportFaultKind, WalletSubstituteCallOutcome, and WalletPortContractCheck.
/// Act: map name() across every ALL slice.
/// Assert: every returned slice matches the exact declared snake-case spellings with zero duplicates.
#[test]
fn closed_sets_return_canonical_snake_case_spellings() {
    // Arrange
    let modes = WalletSubstituteResponseMode::ALL;
    let faults = WalletSubstituteTransportFaultKind::ALL;
    let outcomes = WalletSubstituteCallOutcome::ALL;
    let checks = WalletPortContractCheck::ALL;

    // Act
    let mode_names = modes.map(WalletSubstituteResponseMode::name);
    let fault_names = faults.map(WalletSubstituteTransportFaultKind::name);
    let outcome_names = outcomes.map(WalletSubstituteCallOutcome::name);
    let check_names = checks.map(WalletPortContractCheck::name);

    // Assert
    assert_eq!(
        mode_names,
        [
            "admit_and_sign",
            "reject_user_prompt",
            "exceed_rpc_response_ceiling",
            "transport_unavailable",
            "signing_deadline_exceeded",
        ]
    );
    assert_eq!(
        fault_names,
        ["provider_disconnected", "prompt_deadline_elapsed"]
    );
    assert_eq!(
        outcome_names,
        [
            "session_inspected",
            "intent_signed",
            "receipt_or_isolation_refused",
            "chain_or_account_mismatched",
            "prompt_rejected",
            "pre_effect_fault_raised",
        ]
    );
    assert_eq!(
        check_names,
        [
            "active_session_inspection",
            "explicit_nonce_intent_signing",
            "signing_only_secret_isolation",
            "namespace_and_scheme_scoping",
            "access_scope_and_receipt_gate",
            "chain_or_account_mismatch",
            "user_prompt_rejection",
            "pre_effect_fault_ticket_recovery",
        ]
    );
} // closed_sets_return_canonical_snake_case_spellings

/// Covers: IW-07@v3, BS32@v3, BRANCH-ERROR-DISPLAY-SOURCE-AND-DEPS-DEBUG
/// Contract: Display and Error::source on WalletSubstituteTransportError, WalletPortSubstituteError, and WalletPortContractError render secret-free canonical diagnostics and expose source() exclusively on InvalidActiveSession (substitute), ProducerContractFailed, and ConsumerContractFailed; WalletPortContractDeps Debug renders static opaque-port labels.
/// Arrange: every variant of WalletSubstituteTransportError, WalletPortSubstituteError, and WalletPortContractError plus default WalletPortContractDeps.
/// Act: format Display/Debug and inspect std::error::Error::source() across every variant.
/// Assert: Display strings contain canonical snake-case names without Debug variant leaks, Error::source() is Some strictly on the three delegated variants (None on WalletPortContractError::InvalidActiveSession and all other variants), and WalletPortContractDeps Debug shows opaque <dyn IWalletPort> labels.
#[test]
fn error_display_source_and_contract_deps_debug_are_secret_free_and_exact() {
    // Arrange
    let transport_err =
        build_wallet_substitute_transport_error(WalletSubstituteTransportErrorOverrides {
            fault: Some(WalletSubstituteTransportFaultKind::PromptDeadlineElapsed),
            ..Default::default()
        });
    let sub_errors = [
        WalletPortSubstituteError::ZeroSignatureSeed,
        WalletPortSubstituteError::SessionFormMemberMismatch {
            declaration_member: WalletIdentifier::Eip1193,
            session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        },
        WalletPortSubstituteError::SessionFormNotAcceptedByDeclaration {
            member_id: WalletIdentifier::WalletConnect,
            session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
        },
        WalletPortSubstituteError::SessionSignerSchemeUnsupported {
            member_id: WalletIdentifier::Eip1193,
            scheme_id: SignatureSchemeId::MlDsa87,
        },
        WalletPortSubstituteError::InvalidActiveSession {
            error: Box::new(WalletDeclarationError::EmptyProductEncoding),
        },
        WalletPortSubstituteError::StateLockPoisoned,
    ];
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let contract_errors = [
        WalletPortContractError::InvalidCaseCount {
            min_cases: MIN_WALLET_PORT_CONTRACT_CASES,
            max_cases: MAX_WALLET_PORT_CONTRACT_CASES,
            actual_cases: 0,
        },
        WalletPortContractError::DeclarationIdentifierMismatch {
            expected: WalletIdentifier::Eip1193,
            declared: WalletIdentifier::WalletConnect,
        },
        WalletPortContractError::InvalidActiveSession {
            reason: "active_session form walletconnect_base_eip712 rejected".to_owned(),
        },
        WalletPortContractError::FixtureConstructionFailed {
            check: WalletPortContractCheck::ActiveSessionInspection,
            reason: "fixture error".to_owned(),
        },
        WalletPortContractError::CaseCounterOverflow,
        WalletPortContractError::ProducerContractFailed {
            error: Box::new(WalletProducerContractError::CaseCounterOverflow),
        },
        WalletPortContractError::ConsumerContractFailed {
            error: Box::new(WalletConsumerContractError::CaseCounterOverflow),
        },
        WalletPortContractError::ExpectedSuccessRefused {
            check: WalletPortContractCheck::ExplicitNonceIntentSigning,
            disposition: WalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
        },
        WalletPortContractError::ExpectedRefusalSucceeded {
            check: WalletPortContractCheck::UserPromptRejection,
            operation: WalletOperationKind::SignExplicitNonceIntent,
        },
        WalletPortContractError::OutputConformanceFailed {
            check: WalletPortContractCheck::ExplicitNonceIntentSigning,
            reason: "unsigned frame altered".to_owned(),
        },
        WalletPortContractError::UnexpectedRefusalClassification {
            check: WalletPortContractCheck::ChainOrAccountMismatch,
            expected_disposition: WalletDisposition::ValueRefusal,
            actual_disposition: WalletDisposition::PreEffectFailure,
            expected_recovery_action: WalletRecoveryAction::SwitchChainOrAccount,
            actual_recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
        },
        WalletPortContractError::UnexpectedRefusalDetail {
            check: WalletPortContractCheck::UserPromptRejection,
            actual_refusal_summary: "live_lease_conflict".to_owned(),
        },
        WalletPortContractError::UnconsumedPresenceTicketLostOrAltered {
            check: WalletPortContractCheck::PreEffectFaultTicketRecovery,
            expected_form: ticket_form,
            actual_form: None,
        },
    ];
    let deps = build_wallet_port_contract_deps(WalletPortContractDepsOverrides::default());

    // Act
    let transport_display = transport_err.to_string();
    let deps_debug = format!("{deps:?}");

    // Assert
    assert!(transport_display.contains("eip1193"));
    assert!(transport_display.contains("prompt_deadline_elapsed"));
    assert!(transport_err.source().is_none());

    for err in &sub_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("Eip1193"));
        assert!(!rendered.contains("WalletConnect"));
        assert!(!rendered.contains("MlDsa87"));
        match err {
            WalletPortSubstituteError::ZeroSignatureSeed => {
                assert!(rendered.contains("signature_seed"));
                assert!(err.source().is_none());
            }
            WalletPortSubstituteError::SessionFormMemberMismatch { .. } => {
                assert!(rendered.contains("wallet_session_walletconnect_chainpq_ct_sign_intent"));
                assert!(rendered.contains("walletconnect"));
                assert!(rendered.contains("eip1193"));
                assert!(err.source().is_none());
            }
            WalletPortSubstituteError::SessionFormNotAcceptedByDeclaration { .. } => {
                assert!(rendered.contains("wallet_session_walletconnect_chainpq_ct_sign_intent"));
                assert!(rendered.contains("walletconnect"));
                assert!(err.source().is_none());
            }
            WalletPortSubstituteError::SessionSignerSchemeUnsupported { .. } => {
                assert!(rendered.contains("ml_dsa_87"));
                assert!(rendered.contains("eip1193"));
                assert!(err.source().is_none());
            }
            WalletPortSubstituteError::InvalidActiveSession { .. } => {
                assert!(rendered.contains("active_session"));
                assert_eq!(
                    err.source()
                        .and_then(|s| s.downcast_ref::<WalletDeclarationError>()),
                    Some(&WalletDeclarationError::EmptyProductEncoding)
                );
            }
            WalletPortSubstituteError::StateLockPoisoned => {
                assert!(rendered.contains("poisoned"));
                assert!(err.source().is_none());
            }
        }
    }

    for err in &contract_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("Eip1193"));
        assert!(!rendered.contains("WalletConnect"));
        assert!(!rendered.contains("ValueRefusal"));
        assert!(!rendered.contains("PreEffectFailure"));
        match err {
            WalletPortContractError::InvalidCaseCount { .. } => {
                assert!(rendered.contains("proptest_cases"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::DeclarationIdentifierMismatch { .. } => {
                assert!(rendered.contains("eip1193"));
                assert!(rendered.contains("walletconnect"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::InvalidActiveSession { .. } => {
                assert!(rendered.contains("walletconnect_base_eip712"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::FixtureConstructionFailed { .. } => {
                assert!(rendered.contains("active_session_inspection"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::CaseCounterOverflow => {
                assert!(rendered.contains("cases_verified"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::ProducerContractFailed { .. } => {
                assert!(rendered.contains("producer contract"));
                assert_eq!(
                    err.source()
                        .and_then(|s| s.downcast_ref::<WalletProducerContractError>()),
                    Some(&WalletProducerContractError::CaseCounterOverflow)
                );
            }
            WalletPortContractError::ConsumerContractFailed { .. } => {
                assert!(rendered.contains("consumer contract"));
                assert_eq!(
                    err.source()
                        .and_then(|s| s.downcast_ref::<WalletConsumerContractError>()),
                    Some(&WalletConsumerContractError::CaseCounterOverflow)
                );
            }
            WalletPortContractError::ExpectedSuccessRefused { .. } => {
                assert!(rendered.contains("explicit_nonce_intent_signing"));
                assert!(rendered.contains("value_refusal"));
                assert!(rendered.contains("correct_request_or_access_scope"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::ExpectedRefusalSucceeded { .. } => {
                assert!(rendered.contains("user_prompt_rejection"));
                assert!(rendered.contains("sign_explicit_nonce_intent"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::OutputConformanceFailed { .. } => {
                assert!(rendered.contains("explicit_nonce_intent_signing"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::UnexpectedRefusalClassification { .. } => {
                assert!(rendered.contains("chain_or_account_mismatch"));
                assert!(rendered.contains("value_refusal"));
                assert!(rendered.contains("pre_effect_failure"));
                assert!(rendered.contains("switch_chain_or_account"));
                assert!(rendered.contains("inspect_transport_or_reconcile_key"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::UnexpectedRefusalDetail { .. } => {
                assert!(rendered.contains("user_prompt_rejection"));
                assert!(rendered.contains("live_lease_conflict"));
                assert!(err.source().is_none());
            }
            WalletPortContractError::UnconsumedPresenceTicketLostOrAltered { .. } => {
                assert!(rendered.contains("pre_effect_fault_ticket_recovery"));
                assert!(rendered.contains("actual=none"));
                assert!(err.source().is_none());
            }
        }
    }

    assert!(deps_debug.contains("WalletPortContractDeps"));
    assert!(deps_debug.contains("<dyn IWalletPort>"));
    assert!(!deps_debug.contains("signature_seed"));
} // error_display_source_and_contract_deps_debug_are_secret_free_and_exact

/// Covers: IW-07@v3, BS32@v3, BRANCH-SUBSTITUTE-TRY-NEW-VALID, BRANCH-PORT-CONTRACT-PASS
/// Contract: all test-support builders produce valid aligned fixtures and mock_run_wallet_port_contract satisfies WalletPortContractFn returning the default success summary.
/// Arrange: default overrides for every builder in mock.rs plus WalletPortContractFn pointer binding to mock_run_wallet_port_contract.
/// Act: invoke every builder and poll mock_run_wallet_port_contract.
/// Assert: builders yield consistent Eip1193 fixtures and mock_run_wallet_port_contract resolves to build_wallet_port_contract_success_return(Default::default()).
#[test]
fn test_support_builders_and_function_mock_align_out_of_the_box() {
    // Arrange
    let fn_ptr: WalletPortContractFn = mock_run_wallet_port_contract;
    let deps = build_wallet_port_contract_deps(WalletPortContractDepsOverrides::default());
    let params = build_wallet_port_contract_params(WalletPortContractParamsOverrides::default());
    let payload = build_wallet_port_contract_payload(WalletPortContractPayloadOverrides::default());
    let regression =
        build_wallet_port_regression_case(WalletPortRegressionCaseOverrides::default());
    let snap = build_wallet_substitute_snapshot(WalletSubstituteSnapshotOverrides::default());
    let expected = build_wallet_port_contract_success_return(
        WalletPortContractSuccessReturnOverrides::default(),
    );
    let transport_err =
        build_wallet_substitute_transport_error(WalletSubstituteTransportErrorOverrides::default());

    // Act
    let mock_result = poll_ready(fn_ptr(&deps, params, payload.clone()));

    // Assert
    assert_eq!(mock_result, Ok(expected));
    assert_eq!(
        deps.ready_member.declaration.member_id(),
        WalletIdentifier::Eip1193
    );
    assert_eq!(
        payload.active_session.form_descriptor(),
        WalletSessionFormDescriptor::Eip1193BaseEip712
    );
    assert_eq!(
        regression.check,
        WalletPortContractCheck::ExplicitNonceIntentSigning
    );
    assert_eq!(snap.member_id, WalletIdentifier::Eip1193);
    assert_eq!(
        transport_err,
        WalletSubstituteTransportError {
            member_id: WalletIdentifier::Eip1193,
            operation: WalletOperationKind::SignExplicitNonceIntent,
            fault: WalletSubstituteTransportFaultKind::ProviderDisconnected,
            deadline_millis: 30_000,
        }
    );
} // test_support_builders_and_function_mock_align_out_of_the_box
