//! Unit tests for `PaymasterWireResponseKind`, `PaymasterSubmissionAdapter::try_new`, and `decode_paymaster_wire_response`.

use std::collections::{BTreeMap, BTreeSet};

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use proptest::prelude::*;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::declaration::SignatureIdentifier;
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
};
use submission_port::error::{
    PreEffectRecoveryAction, SubmissionDisposition, ValueRefusalRecoveryAction,
};

use crate::error::{
    PaymasterErrorOutcome, PaymasterFailureCategory, PaymasterSponsorshipPolicyFault,
    PaymasterSubmissionError, PaymasterSubmissionErrorKind, PaymasterWireFaultKind,
    TypedPaymasterSubmissionErrorParams,
};
use crate::settings::{
    MAX_WIRE_RESPONSE_BYTES, PaymasterEndpointUrl, PaymasterEndpointUrlOverrides,
    PaymasterSubmissionSettingsOverrides, build_paymaster_endpoint_url,
    build_paymaster_submission_settings,
};

use super::test::build_test_inner_deps;
use super::{
    DecodePaymasterWireResponseDeps, PaymasterSubmissionAdapter, PaymasterSubmissionAdapterDeps,
    PaymasterSubmissionAdapterParamsOverrides, PaymasterWireResponseKind,
    PaymasterWireResponseParams, PaymasterWireResponseParamsOverrides,
    arb_malformed_paymaster_wire_response_bytes, build_decode_paymaster_wire_response_deps,
    build_paymaster_submission_adapter_params, build_paymaster_wire_response_params,
    decode_paymaster_wire_response, paymaster_adapter_fuzz_regression_cases,
};

/// Covers: RO-01@v3, LC-13@v3, BRANCH-WIRE-RESPONSE-KIND-ORDER-AND-SPELLING
/// Contract: PaymasterWireResponseKind::ALL is strictly ascending under Ord, matches BTreeSet iteration order, and maps every variant to its unique lowercase snake-case name and Display spelling.
/// Arrange: PaymasterWireResponseKind::ALL and a BTreeSet built from reversed ALL.
/// Act: collect reversed ALL into a BTreeSet, check pairwise strict ordering, and collect name() and Display spellings.
/// Assert: ALL has 7 strictly ascending variants matching BTreeSet order and every variant's name() and Display match the canonical snake-case spelling.
#[test]
fn wire_response_kind_order_and_spelling_are_canonical() {
    // Arrange
    let all = PaymasterWireResponseKind::ALL;
    let expected = [
        "submit_accepted",
        "receipt_confirmed",
        "receipt_pending",
        "receipt_absent",
        "observed_refusal",
        "provisional_compensated",
        "provisional_finalized",
    ];

    // Act
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let ordered: Vec<PaymasterWireResponseKind> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let names: Vec<&'static str> = all
        .into_iter()
        .map(PaymasterWireResponseKind::name)
        .collect();
    let displays: Vec<String> = all.into_iter().map(|kind| kind.to_string()).collect();

    // Assert
    assert_eq!(all.len(), 7);
    assert!(strictly_ascending);
    assert_eq!(ordered.as_slice(), all.as_slice());
    assert_eq!(names.as_slice(), expected.as_slice());
    assert_eq!(displays, expected);
} // wire_response_kind_order_and_spelling_are_canonical

/// Covers: RO-01@v3, LC-13@v3, XA-04, BRANCH-ADAPTER-NEW-DECLARATION-OR-WIRING-REFUSED
/// Contract: PaymasterSubmissionAdapter::try_new refuses SubmissionFinalityMode::Terminal via Declaration error under ValueRefusal with no unconsumed signed intent.
/// Arrange: valid inner deps paired with Terminal finality params.
/// Act: call PaymasterSubmissionAdapter::try_new.
/// Assert: returns Err with ValueRefusal disposition, Declaration category, CorrectInputAndRetry recovery action, and has_unconsumed_signed_intent() == false.
#[test]
fn adapter_try_new_refuses_terminal_finality() {
    // Arrange
    let terminal_params =
        build_paymaster_submission_adapter_params(PaymasterSubmissionAdapterParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Terminal),
            ..Default::default()
        });

    // Act
    let terminal_err =
        match PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), terminal_params) {
            Ok(_) => unreachable!("Terminal finality must be refused"),
            Err(err) => err,
        };

    // Assert
    assert_eq!(
        terminal_err.disposition(),
        SubmissionDisposition::ValueRefusal
    );
    assert_eq!(
        terminal_err.category(),
        PaymasterFailureCategory::Declaration
    );
    assert_eq!(
        terminal_err.recovery_action(),
        ValueRefusalRecoveryAction::CorrectInputAndRetry.into_recovery_action()
    );
    assert!(!terminal_err.has_unconsumed_signed_intent());
} // adapter_try_new_refuses_terminal_finality

/// Covers: RO-01@v3, LC07@v3, XA-04, BRANCH-ADAPTER-NEW-DECLARATION-OR-WIRING-REFUSED
/// Contract: PaymasterSubmissionAdapter::try_new refuses missing SignatureSchemeId::MlDsa87 wiring when ChainPq is admitted via exact SponsorshipPolicy(ChainNamespaceUnsupported) ValueRefusal.
/// Arrange: valid inner deps paired with params omitting SignatureSchemeId::MlDsa87 while ChainPq is admitted.
/// Act: call PaymasterSubmissionAdapter::try_new.
/// Assert: returns the exact whole PaymasterSubmissionError for SponsorshipPolicy(ChainNamespaceUnsupported, ChainPq) under ValueRefusal with CorrectInputAndRetry.
#[test]
fn adapter_try_new_refuses_missing_pq_signature_wiring() {
    // Arrange
    let missing_pq_sig_params =
        build_paymaster_submission_adapter_params(PaymasterSubmissionAdapterParamsOverrides {
            signature_identifiers: Some(BTreeMap::from([(
                SignatureSchemeId::Secp256k1,
                SignatureIdentifier::Secp256k1,
            )])),
            ..Default::default()
        });
    let expected_err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        kind: PaymasterSubmissionErrorKind::SponsorshipPolicy {
            fault: PaymasterSponsorshipPolicyFault::ChainNamespaceUnsupported,
            funding_mode: SubmissionFundingMode::Sponsored,
            payment_class: None,
            action_kind: None,
            chain_namespace: Some(Caip2ChainNamespace::ChainPq),
        },
        outcome: PaymasterErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: None,
        },
    });

    // Act
    let wiring_err =
        match PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), missing_pq_sig_params) {
            Ok(_) => unreachable!("missing MlDsa87 wiring must be refused"),
            Err(err) => err,
        };

    // Assert
    assert_eq!(wiring_err, expected_err);
} // adapter_try_new_refuses_missing_pq_signature_wiring

/// Covers: XA-11@v2, BRANCH-ADAPTER-NEW-TLS-INIT-REFUSED
/// Contract: TLS client initialization confines invalid ServerName refusal into exact TlsChannelRejected under PreEffectFailure with zero_rtt_detected == false.
/// Arrange: default PaymasterSubmissionSettings and an invalid endpoint host name containing spaces and punctuation.
/// Act: call build_tls_client_and_server_name and verify default PaymasterEndpointUrl host.
/// Assert: default URL host is "paymaster.example.invalid" and TLS init returns the exact PreEffectFailure TlsChannelRejected error with zero_rtt_detected == false.
#[test]
fn adapter_tls_init_refuses_unparseable_server_name() {
    // Arrange
    let url: PaymasterEndpointUrl =
        build_paymaster_endpoint_url(PaymasterEndpointUrlOverrides::default());
    let settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default());
    let expected_err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        kind: PaymasterSubmissionErrorKind::TlsChannelRejected {
            expected_profile_form: settings.tls_profile().form_descriptor(),
            zero_rtt_detected: false,
        },
        outcome: PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: None,
        },
    });

    // Act
    let err = super::tls_transport::build_tls_client_and_server_name(
        settings.tls_profile(),
        "not a valid host name!",
    )
    .err()
    .unwrap_or_else(|| unreachable!("invalid TLS server name must be refused"));

    // Assert
    assert_eq!(url.host(), "paymaster.example.invalid");
    assert_eq!(err, expected_err);
} // adapter_tls_init_refuses_unparseable_server_name

/// Covers: RO-01@v3, RO-02@v2, XA-11@v2, LC-10, BRANCH-ADAPTER-NEW-VALID
/// Contract: PaymasterSubmissionAdapter::try_new constructs a Send + Sync adapter exposing validated declaration and settings and secret-free Debug output.
/// Arrange: valid inner deps and default PaymasterSubmissionAdapterParams.
/// Act: construct PaymasterSubmissionAdapter::try_new and format Debug on both deps and adapter.
/// Assert: adapter and deps are Send + Sync, settings and Paymaster identifier match, and Debug renders host without exposing TlsConnector.
#[test]
fn adapter_try_new_valid_exposes_accessors_and_secret_free_debug() {
    // Arrange
    fn assert_send_sync<T: Send + Sync>() {}
    let deps = build_test_inner_deps();
    let params = build_paymaster_submission_adapter_params(
        PaymasterSubmissionAdapterParamsOverrides::default(),
    );

    // Act
    let deps_debug = format!("{deps:?}");
    let adapter = PaymasterSubmissionAdapter::try_new(deps, params.clone())
        .unwrap_or_else(|err| unreachable!("valid adapter construction failed: {err}"));
    let debug_text = format!("{adapter:?}");

    // Assert
    assert_send_sync::<PaymasterSubmissionAdapter>();
    assert_send_sync::<PaymasterSubmissionAdapterDeps>();
    assert!(deps_debug.contains("PaymasterSubmissionAdapterDeps"));
    assert_eq!(adapter.settings(), &params.settings);
    assert_eq!(
        adapter.declaration().identifier(),
        SubmissionIdentifier::Paymaster
    );
    assert!(debug_text.contains("PaymasterSubmissionAdapter"));
    assert!(debug_text.contains("paymaster.example.invalid"));
    assert!(!debug_text.contains("TlsConnector"));
} // adapter_try_new_valid_exposes_accessors_and_secret_free_debug

/// Covers: LC-13@v3, XA-04, BRANCH-WIRE-DECODE-EMPTY-OR-OVER-LIMIT
/// Contract: decode_paymaster_wire_response refuses empty wire bytes with exact MalformedWireFrame error under PreEffectFailure.
/// Arrange: DecodePaymasterWireResponseDeps, default SubmitIntent params, and an empty byte slice.
/// Act: call decode_paymaster_wire_response on &(&[])[..].
/// Assert: returns the exact whole PreEffectFailure WireTransport(MalformedWireFrame, response_bytes: Some(0)) error.
#[test]
fn decode_paymaster_wire_response_refuses_empty_bytes() {
    // Arrange
    let deps = build_decode_paymaster_wire_response_deps(Default::default());
    let params =
        build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides::default());
    let expected_err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        kind: PaymasterSubmissionErrorKind::WireTransport {
            fault: PaymasterWireFaultKind::MalformedWireFrame,
            http_status: None,
            response_bytes: Some(0),
        },
        outcome: PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: None,
        },
    });

    // Act
    let result = decode_paymaster_wire_response(&deps, params, &[]);

    // Assert
    assert_eq!(result, Err(expected_err));
} // decode_paymaster_wire_response_refuses_empty_bytes

/// Covers: LC-13@v3, XA-04, BRANCH-WIRE-DECODE-EMPTY-OR-OVER-LIMIT
/// Contract: decode_paymaster_wire_response refuses max_wire_response_bytes exceeding MAX_WIRE_RESPONSE_BYTES with exact ResponseExceedsByteLimit error.
/// Arrange: DecodePaymasterWireResponseDeps and params with max_wire_response_bytes = MAX_WIRE_RESPONSE_BYTES + 1.
/// Act: call decode_paymaster_wire_response on b"{}".
/// Assert: returns the exact whole PreEffectFailure WireTransport(ResponseExceedsByteLimit, response_bytes: Some(2)) error.
#[test]
fn decode_paymaster_wire_response_refuses_over_limit_ceiling() {
    // Arrange
    let deps = build_decode_paymaster_wire_response_deps(Default::default());
    let over_limit_params =
        build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides {
            max_wire_response_bytes: Some(MAX_WIRE_RESPONSE_BYTES.saturating_add(1)),
            ..Default::default()
        });
    let expected_err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        kind: PaymasterSubmissionErrorKind::WireTransport {
            fault: PaymasterWireFaultKind::ResponseExceedsByteLimit,
            http_status: None,
            response_bytes: Some(2),
        },
        outcome: PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: None,
        },
    });

    // Act
    let result = decode_paymaster_wire_response(&deps, over_limit_params, b"{}");

    // Assert
    assert_eq!(result, Err(expected_err));
} // decode_paymaster_wire_response_refuses_over_limit_ceiling

/// Covers: LC-13@v3, XA-04, CR-09@v4, BRANCH-WIRE-DECODE-EMPTY-OR-OVER-LIMIT, BRANCH-WIRE-DECODE-MALFORMED-OR-HTTP-REJECTED
/// Contract: decode_paymaster_wire_response fails closed on every persisted fuzz regression fixture with PreEffectFailure and WireTransport category.
/// Arrange: DecodePaymasterWireResponseDeps and paymaster_adapter_fuzz_regression_cases().
/// Act: decode each regression case.
/// Assert: every regression case returns Err with PreEffectFailure disposition and WireTransport category.
#[test]
fn decode_paymaster_wire_response_refuses_all_persisted_fuzz_regressions() {
    // Arrange
    let deps = build_decode_paymaster_wire_response_deps(Default::default());
    let cases = paymaster_adapter_fuzz_regression_cases();

    // Act
    let outcomes: Vec<(SubmissionDisposition, PaymasterFailureCategory)> = cases
        .iter()
        .map(|case| {
            let err = decode_paymaster_wire_response(&deps, case.params, &case.raw_input)
                .err()
                .unwrap_or_else(|| unreachable!("fuzz regression `{}` must fail", case.label));
            (err.disposition(), err.category())
        })
        .collect();

    // Assert
    assert!(!outcomes.is_empty());
    for (disposition, category) in outcomes {
        assert_eq!(disposition, SubmissionDisposition::PreEffectFailure);
        assert_eq!(category, PaymasterFailureCategory::WireTransport);
    }
} // decode_paymaster_wire_response_refuses_all_persisted_fuzz_regressions

/// Covers: RO-01@v3, LC-13@v3, CR-09@v4, BRANCH-WIRE-DECODE-VALID
/// Contract: decode_paymaster_wire_response validates a Base EVM ABI canonical response envelope into data-only PaymasterWireResponse.
/// Arrange: valid EVM ABI encoded 64B tx_or_operation_id + 750 units envelope for Eip155.
/// Act: call decode_paymaster_wire_response on the EVM envelope.
/// Assert: returns Ok with SubmitAccepted, exact tx_or_operation_id, Included tier, and 750 units consumed.
#[test]
fn decode_paymaster_wire_response_admits_valid_evm_canonical_envelope() {
    // Arrange
    let deps: DecodePaymasterWireResponseDeps =
        build_decode_paymaster_wire_response_deps(Default::default());
    let tx_id = [0x42_u8; BYTES64_IDENTIFIER_BYTES];
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![FieldDescriptor::Bytes64, FieldDescriptor::Uint64],
        max_encoded_bytes: 256,
    })
    .unwrap_or_else(|err| unreachable!("valid schema: {err}"));
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![FieldValue::Bytes64(tx_id), FieldValue::Uint64(750_u64)],
    })
    .unwrap_or_else(|err| unreachable!("valid frame: {err}"));
    let evm_bytes = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .unwrap_or_else(|err| unreachable!("valid evm frame: {err}"))
        .bytes;
    let evm_hex: String = evm_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let evm_json = format!(
        r#"{{"status":"submit_accepted","chain_namespace":"eip155","settlement_tier":"included","canonical_frame_hex":"{evm_hex}"}}"#
    );
    let params: PaymasterWireResponseParams =
        build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides {
            operation: Some(SubmissionOperationKind::SubmitIntent),
            expected_chain_namespace: Some(Caip2ChainNamespace::Eip155),
            ..Default::default()
        });

    // Act
    let evm_decoded = decode_paymaster_wire_response(&deps, params, evm_json.as_bytes())
        .unwrap_or_else(|err| unreachable!("valid evm response failed: {err}"));

    // Assert
    assert_eq!(
        evm_decoded.kind(),
        PaymasterWireResponseKind::SubmitAccepted
    );
    assert_eq!(evm_decoded.tx_or_operation_id(), Some(&tx_id));
    assert_eq!(
        evm_decoded.settlement_tier(),
        Some(SettlementTierIdentifier::Included)
    );
    assert_eq!(evm_decoded.sponsorship_units_consumed(), Some(750_u64));
} // decode_paymaster_wire_response_admits_valid_evm_canonical_envelope

/// Covers: RO-01@v3, LC-13@v3, LC07@v3, CR-09@v4, BRANCH-WIRE-DECODE-VALID
/// Contract: decode_paymaster_wire_response validates a Chain_PQ FieldFrame canonical response envelope into data-only PaymasterWireResponse.
/// Arrange: valid FieldFrame encoded 64B tx_or_operation_id + 750 units envelope for ChainPq.
/// Act: call decode_paymaster_wire_response on the ChainPq envelope.
/// Assert: returns Ok with SubmitAccepted, exact tx_or_operation_id, Soft tier, and 750 units consumed.
#[test]
fn decode_paymaster_wire_response_admits_valid_pq_canonical_envelope() {
    // Arrange
    let deps = build_decode_paymaster_wire_response_deps(Default::default());
    let tx_id = [0x42_u8; BYTES64_IDENTIFIER_BYTES];
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![FieldDescriptor::Bytes64, FieldDescriptor::Uint64],
        max_encoded_bytes: 256,
    })
    .unwrap_or_else(|err| unreachable!("valid schema: {err}"));
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![FieldValue::Bytes64(tx_id), FieldValue::Uint64(750_u64)],
    })
    .unwrap_or_else(|err| unreachable!("valid frame: {err}"));
    let pq_bytes = FieldFrameCodec::new(FieldFrameCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .unwrap_or_else(|err| unreachable!("valid pq frame: {err}"))
        .bytes;
    let pq_hex: String = pq_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let pq_json = format!(
        r#"{{"status":"submit_accepted","chain_namespace":"chainpq","settlement_tier":"soft","canonical_frame_hex":"{pq_hex}"}}"#
    );
    let params = build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides {
        operation: Some(SubmissionOperationKind::SubmitIntent),
        expected_chain_namespace: Some(Caip2ChainNamespace::ChainPq),
        ..Default::default()
    });

    // Act
    let pq_decoded = decode_paymaster_wire_response(&deps, params, pq_json.as_bytes())
        .unwrap_or_else(|err| unreachable!("valid pq response failed: {err}"));

    // Assert
    assert_eq!(pq_decoded.kind(), PaymasterWireResponseKind::SubmitAccepted);
    assert_eq!(pq_decoded.tx_or_operation_id(), Some(&tx_id));
    assert_eq!(
        pq_decoded.settlement_tier(),
        Some(SettlementTierIdentifier::Soft)
    );
    assert_eq!(pq_decoded.sponsorship_units_consumed(), Some(750_u64));
} // decode_paymaster_wire_response_admits_valid_pq_canonical_envelope

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Covers: XA-04, LC-13@v3, CR-09@v4, BRANCH-WIRE-DECODE-EMPTY-OR-OVER-LIMIT, BRANCH-WIRE-DECODE-MALFORMED-OR-HTTP-REJECTED
    /// Contract: every malformed wire response emitted by arb_malformed_paymaster_wire_response_bytes is rejected fail-closed without panicking.
    /// Arrange: DecodePaymasterWireResponseDeps, default SubmitIntent params, and generated malformed wire bytes.
    /// Act: call decode_paymaster_wire_response on raw.
    /// Assert: returns Err with PreEffectFailure disposition and WireTransport category.
    #[test]
    fn decode_paymaster_wire_response_refuses_all_generated_malformed_frames(
        raw in arb_malformed_paymaster_wire_response_bytes()
    ) {
        // Arrange
        let deps = build_decode_paymaster_wire_response_deps(Default::default());
        let params = build_paymaster_wire_response_params(PaymasterWireResponseParamsOverrides::default());

        // Act
        let result = decode_paymaster_wire_response(&deps, params, &raw);

        // Assert
        let err = match result {
            Ok(_) => {
                prop_assert!(false, "malformed wire frame must fail");
                unreachable!()
            }
            Err(err) => err,
        };
        prop_assert_eq!(err.disposition(), SubmissionDisposition::PreEffectFailure);
        prop_assert_eq!(err.category(), PaymasterFailureCategory::WireTransport);
    } // decode_paymaster_wire_response_refuses_all_generated_malformed_frames
}
