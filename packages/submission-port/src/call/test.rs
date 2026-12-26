//! Unit tests covering [`SubmissionCallDeps`] metadata-only `Debug`, [`SubmissionContractCheckKind`] ordering/spelling/admission, [`SubmissionContractError`] `Display`/`Error::source`, and `test-support` builders and standalone function mocks for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    SubmissionDeclarationError, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionReceiptConstructorParamsOverrides, SubmissionReceiptFormDescriptor,
    build_submission_member_declaration, build_submission_receipt,
};
use crate::error::{SubmissionDisposition, SubmissionRecoveryAction};
use crate::port::{ISubmissionPort, SubmissionOutput, build_submission_port_payload};

use super::test_harness::{TestAdapterBehavior, TestSubmissionAdapter, poll_ready};
use super::{
    SubmissionCallDepsOverrides, SubmissionCallFn, SubmissionCallParamsOverrides,
    SubmissionConsumerContractDepsOverrides, SubmissionConsumerContractFn,
    SubmissionConsumerContractParamsOverrides, SubmissionConsumerContractPayloadOverrides,
    SubmissionConsumerContractSuccessReturnOverrides, SubmissionConsumerRegressionCaseOverrides,
    SubmissionContractCheckKind, SubmissionContractError, SubmissionProducerContractDepsOverrides,
    SubmissionProducerContractFn, SubmissionProducerContractParamsOverrides,
    SubmissionProducerContractPayloadOverrides, SubmissionProducerContractSuccessReturnOverrides,
    SubmissionProducerRegressionCaseOverrides, build_submission_call_deps,
    build_submission_call_params, build_submission_consumer_contract_deps,
    build_submission_consumer_contract_params, build_submission_consumer_contract_payload,
    build_submission_consumer_contract_success_return, build_submission_consumer_regression_case,
    build_submission_producer_contract_deps, build_submission_producer_contract_params,
    build_submission_producer_contract_payload, build_submission_producer_contract_success_return,
    build_submission_producer_regression_case, mock_call_submission,
    mock_run_submission_consumer_contract, mock_run_submission_producer_contract,
};

/// Covers: LC-13@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY
/// Contract: SubmissionCallDeps::fmt renders sorted bound SubmissionIdentifier keys alone without inspecting concrete adapters or exposing secret state.
/// Arrange: an empty SubmissionCallDeps and a SubmissionCallDeps populated with Relayer, SelfFunded, and Paymaster adapters.
/// Act: format both SubmissionCallDeps values via Debug.
/// Assert: empty Debug renders members: [], populated Debug renders keys in ascending Ord order [SelfFunded, Paymaster, Relayer], and neither exposes TestSubmissionAdapter internals.
#[test]
fn submission_call_deps_debug_renders_sorted_keys_only() {
    // Arrange
    let decl = build_submission_member_declaration(Default::default());
    let adapter = TestSubmissionAdapter::new(decl, TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let empty = build_submission_call_deps(BTreeMap::new(), SubmissionCallDepsOverrides);
    let populated = build_submission_call_deps(
        BTreeMap::from([
            (SubmissionIdentifier::Relayer, port),
            (SubmissionIdentifier::SelfFunded, port),
            (SubmissionIdentifier::Paymaster, port),
        ]),
        SubmissionCallDepsOverrides,
    );

    // Act
    let empty_text = format!("{empty:?}");
    let populated_text = format!("{populated:?}");

    // Assert
    assert!(empty_text.contains("SubmissionCallDeps"));
    assert!(empty_text.contains("members: []"));
    assert!(populated_text.contains("SubmissionCallDeps"));
    assert!(populated_text.contains("members: [SelfFunded, Paymaster, Relayer]"));
    assert!(!populated_text.contains("TestSubmissionAdapter"));
} // submission_call_deps_debug_renders_sorted_keys_only

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONTRACT-CHECK-KIND-ORDER-AND-SPELLING
/// Contract: SubmissionContractCheckKind::ALL holds all 14 variants in strictly ascending Ord order with distinct snake-case name/Display spellings and fail-closed try_from_name / TryFrom<&str> admission.
/// Arrange: SubmissionContractCheckKind::ALL, its BTreeSet projection, and unrecognized names "" and "invalid_check".
/// Act: compare adjacent pairs, collect names into a BTreeSet, round-trip every spelling through Display, try_from_name, and TryFrom<&str>, and attempt admission on invalid text.
/// Assert: ALL matches BTreeSet iteration order, all 14 spellings are unique and exact, every variant round-trips identically, and invalid names return UnknownCheckKindName.
#[test]
fn contract_check_kind_order_spelling_and_admission_are_exact() {
    // Arrange
    let all = SubmissionContractCheckKind::ALL;
    let ordered_set: BTreeSet<SubmissionContractCheckKind> = all.into_iter().collect();
    let expected_names = [
        "valid_submit_fresh",
        "valid_submit_resume",
        "valid_query_receipt",
        "valid_provisional_hook",
        "accepted_combination",
        "unaccepted_form_variant",
        "boundary_at_limit",
        "boundary_outside_limit",
        "malformed_signed_intent",
        "malformed_tls_profile",
        "malformed_sponsorship_envelope",
        "malformed_quota_allowance",
        "nonzero_paid_sponsorship_refusal",
        "replay_policy_refusal",
    ];

    // Act
    let actual_names: Vec<&'static str> = all.iter().map(|kind| kind.name()).collect();
    let unique_names: BTreeSet<&'static str> = actual_names.iter().copied().collect();
    let empty_err = SubmissionContractCheckKind::try_from_name("");
    let unknown_err = SubmissionContractCheckKind::try_from("invalid_check");

    // Assert
    assert_eq!(all.len(), 14);
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_set.into_iter().collect::<Vec<_>>(), all.to_vec());
    assert_eq!(actual_names, expected_names);
    assert_eq!(unique_names.len(), 14);
    for kind in all {
        assert_eq!(kind.to_string(), kind.name());
        assert_eq!(
            SubmissionContractCheckKind::try_from_name(kind.name()),
            Ok(kind)
        );
        assert_eq!(SubmissionContractCheckKind::try_from(kind.name()), Ok(kind));
    }
    assert_eq!(
        empty_err,
        Err(SubmissionContractError::UnknownCheckKindName {
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        unknown_err,
        Err(SubmissionContractError::UnknownCheckKindName {
            unrecognized_name: "invalid_check".to_owned(),
        })
    );
} // contract_check_kind_order_spelling_and_admission_are_exact

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every SubmissionContractError variant formats secret-free diagnostics via Display and exposes Error::source solely on Declaration, AcceptanceRefusedValidCase, and ReceiptConformanceFailed.
/// Arrange: all 16 variants of SubmissionContractError covering configuration, callee-error, and producer/consumer conformance failures.
/// Act: render Display text and query Error::source on every variant.
/// Assert: every variant produces non-empty diagnostic text citing expected tokens/names, the three wrapped callee variants return Some(source) downcasting to the exact inner error, and the 13 direct variants return None.
#[test]
fn contract_error_display_and_source_cover_every_variant() {
    // Arrange
    let decl_err = SubmissionDeclarationError::ZeroExpiryTimestamp;
    let acceptance_refusal = SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled;
    let receipt_err = SubmissionDeclarationError::ZeroSettlementTimestamp;
    let cases: Vec<(SubmissionContractError, bool, &str)> = vec![
        (
            SubmissionContractError::UnknownCheckKindName {
                unrecognized_name: "bogus".to_owned(),
            },
            false,
            "bogus",
        ),
        (
            SubmissionContractError::InvalidCaseCount {
                actual_cases: 0,
                min_cases: 1,
                max_cases: 64,
            },
            false,
            "64",
        ),
        (
            SubmissionContractError::MissingBoundMember {
                identifier: SubmissionIdentifier::Paymaster,
            },
            false,
            "paymaster",
        ),
        (
            SubmissionContractError::MissingTargetChainId {
                namespace: Caip2ChainNamespace::ChainPq,
            },
            false,
            "chainpq",
        ),
        (
            SubmissionContractError::TargetChainNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
            false,
            "eip155",
        ),
        (
            SubmissionContractError::NoAdmittedCombinationFound {
                identifier: SubmissionIdentifier::Relayer,
            },
            false,
            "relayer",
        ),
        (
            SubmissionContractError::Declaration(decl_err.clone()),
            true,
            "expiry",
        ),
        (
            SubmissionContractError::AcceptanceRefusedValidCase {
                refusal: acceptance_refusal,
            },
            true,
            "0-RTT",
        ),
        (
            SubmissionContractError::AcceptanceAdmittedInvalidCase {
                check: SubmissionContractCheckKind::UnacceptedFormVariant,
            },
            false,
            "unaccepted_form_variant",
        ),
        (
            SubmissionContractError::ValidInvocationFailed {
                check: SubmissionContractCheckKind::ValidSubmitFresh,
                disposition: SubmissionDisposition::PreEffectFailure,
                recovery_action: SubmissionRecoveryAction::CorrectInputAndRetry,
            },
            false,
            "pre_effect_failure",
        ),
        (
            SubmissionContractError::ReceiptConformanceFailed {
                expected_form: SubmissionReceiptFormDescriptor::OnChainCommit,
                error: receipt_err.clone(),
            },
            true,
            "submission_receipt_on_chain_commit",
        ),
        (
            SubmissionContractError::OutputPropertyMismatch {
                check: SubmissionContractCheckKind::AcceptedCombination,
            },
            false,
            "accepted_combination",
        ),
        (
            SubmissionContractError::UnexpectedNonReceiptOutput {
                operation_kind: SubmissionOperationKind::SubmitIntent,
            },
            false,
            "submit_intent",
        ),
        (
            SubmissionContractError::InvalidInputUnexpectedlyAccepted {
                check: SubmissionContractCheckKind::MalformedSignedIntent,
            },
            false,
            "malformed_signed_intent",
        ),
        (
            SubmissionContractError::MalformedInputWrongDisposition {
                check: SubmissionContractCheckKind::MalformedTlsProfile,
                actual_disposition: SubmissionDisposition::PreEffectFailure,
            },
            false,
            "malformed_tls_profile",
        ),
        (
            SubmissionContractError::SingleUseRecoveryMissingOrCorrupted {
                check: SubmissionContractCheckKind::MalformedQuotaAllowance,
            },
            false,
            "malformed_quota_allowance",
        ),
    ];

    let decl_wrapped = SubmissionContractError::Declaration(decl_err.clone());
    let refusal_wrapped = SubmissionContractError::AcceptanceRefusedValidCase {
        refusal: acceptance_refusal,
    };
    let receipt_wrapped = SubmissionContractError::ReceiptConformanceFailed {
        expected_form: SubmissionReceiptFormDescriptor::OnChainCommit,
        error: receipt_err.clone(),
    };

    // Act
    let results: Vec<(String, bool, bool, &str)> = cases
        .into_iter()
        .map(|(err, expects_source, expected_token)| {
            (
                err.to_string(),
                err.source().is_some(),
                expects_source,
                expected_token,
            )
        })
        .collect();
    let decl_source = decl_wrapped
        .source()
        .and_then(|s| s.downcast_ref::<SubmissionDeclarationError>());
    let refusal_source = refusal_wrapped
        .source()
        .and_then(|s| s.downcast_ref::<SubmissionCompositionRefusal>());
    let receipt_source = receipt_wrapped
        .source()
        .and_then(|s| s.downcast_ref::<SubmissionDeclarationError>());

    // Assert
    for (rendered, has_source, expects_source, expected_token) in results {
        assert!(
            rendered.contains(expected_token),
            "expected '{expected_token}' in '{rendered}'"
        );
        assert_eq!(has_source, expects_source);
    }
    assert_eq!(decl_source, Some(&decl_err));
    assert_eq!(refusal_source, Some(&acceptance_refusal));
    assert_eq!(receipt_source, Some(&receipt_err));
} // contract_error_display_and_source_cover_every_variant

/// Covers: LC-13@v3, RO-01@v3, RO-02@v2, X33@v3, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY
/// Contract: Owned-object builders construct valid defaults, contract deps format metadata-only Debug without exposing concrete adapters, and standalone function mocks match their exact fn-pointer aliases.
/// Arrange: default builders for call params, producer/consumer contract deps/params/regression/payload/return, and coerced fn pointers for all three standalone mocks.
/// Act: format producer and consumer contract deps via Debug and invoke all three standalone function mocks.
/// Assert: Debug outputs omit concrete adapter names, mock_call_submission returns Ok(SubmissionOutput::Receipt(_)), and both contract runner mocks return their expected Ok tallies.
#[test]
fn builders_and_standalone_function_mocks_satisfy_aliases_and_debug() {
    // Arrange
    let decl = build_submission_member_declaration(Default::default());
    let adapter = TestSubmissionAdapter::new(decl.clone(), TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let call_deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::SelfFunded, port)]),
        SubmissionCallDepsOverrides,
    );
    let call_params = build_submission_call_params(SubmissionCallParamsOverrides::default());
    let prod_deps = build_submission_producer_contract_deps(
        &decl,
        &call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let prod_params = build_submission_producer_contract_params(
        SubmissionProducerContractParamsOverrides::default(),
    );
    let prod_reg = build_submission_producer_regression_case(
        SubmissionProducerRegressionCaseOverrides::default(),
    );
    let prod_payload =
        build_submission_producer_contract_payload(SubmissionProducerContractPayloadOverrides {
            regression_cases: Some(vec![prod_reg]),
            ..Default::default()
        });
    let cons_deps = build_submission_consumer_contract_deps(
        &decl,
        &call_deps,
        SubmissionConsumerContractDepsOverrides,
    );
    let cons_params = build_submission_consumer_contract_params(
        SubmissionConsumerContractParamsOverrides::default(),
    );
    let cons_reg = build_submission_consumer_regression_case(
        SubmissionConsumerRegressionCaseOverrides::default(),
    );
    let cons_payload =
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            regression_cases: Some(vec![cons_reg]),
            ..Default::default()
        });
    let call_fn: SubmissionCallFn = mock_call_submission;
    let prod_fn: SubmissionProducerContractFn = mock_run_submission_producer_contract;
    let cons_fn: SubmissionConsumerContractFn = mock_run_submission_consumer_contract;

    // Act
    let prod_debug = format!("{prod_deps:?}");
    let cons_debug = format!("{cons_deps:?}");
    let call_out = poll_ready(call_fn(
        &call_deps,
        call_params,
        build_submission_port_payload(Default::default()),
    ));
    let prod_out = poll_ready(prod_fn(&prod_deps, prod_params, prod_payload));
    let cons_out = poll_ready(cons_fn(&cons_deps, cons_params, cons_payload));

    // Assert
    assert!(prod_debug.contains("SubmissionProducerContractDeps"));
    assert!(!prod_debug.contains("TestSubmissionAdapter"));
    assert!(cons_debug.contains("SubmissionConsumerContractDeps"));
    assert!(!cons_debug.contains("TestSubmissionAdapter"));
    assert_eq!(
        call_out,
        Ok(SubmissionOutput::Receipt(build_submission_receipt(
            SubmissionReceiptConstructorParamsOverrides::default(),
        )))
    );
    assert_eq!(
        prod_out,
        Ok(build_submission_producer_contract_success_return(
            SubmissionProducerContractSuccessReturnOverrides::default()
        ))
    );
    assert_eq!(
        cons_out,
        Ok(build_submission_consumer_contract_success_return(
            SubmissionConsumerContractSuccessReturnOverrides::default()
        ))
    );
} // builders_and_standalone_function_mocks_satisfy_aliases_and_debug
