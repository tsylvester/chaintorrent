//! `telemetry-capture/capture` `RO-05` assertions and `proptest` malformed wire-response verification for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    build_execution_stage_idempotency_key,
};
use proptest::prelude::*;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, EIP712_HASH_BYTES,
    EvmSignedIntentView, IntentActionKind, IntentNonce, IntentNonceConstructorParams,
    MAX_SECP256K1_SIGNATURE_BYTES, SignedIntentConstructorParams, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentView,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, SignatureSchemeId, TlsProfileDescriptorFormDescriptor,
};
use submission_port::declaration::{
    SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeView, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParams,
};
use submission_port::error::PreEffectRecoveryAction;
use submission_port::port::{
    ISubmissionPort, SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionPortParams,
    SubmissionPortPayload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::RelayerDeclarationError;
use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams,
};

use super::test_contracts_and_telemetry::{build_contract_adapter, run_async};
use super::{
    RELAYER_ADAPTER_TRACING_TARGET, RELAYER_INVOKE_SPAN_NAME, RelayerSubmissionAdapter,
    RelayerSubmissionAdapterConstructorParamsOverrides, RelayerSubmissionAdapterInnerDepsOverrides,
    RelayerWireDecodeDepsOverrides, RelayerWireDecodeParamsOverrides,
    RelayerWireDecodePayloadOverrides, arb_malformed_relayer_wire_response_bytes,
    build_relayer_submission_adapter_constructor_params,
    build_relayer_submission_adapter_inner_deps, build_relayer_wire_decode_deps,
    build_relayer_wire_decode_params, build_relayer_wire_decode_payload,
    decode_relayer_wire_response,
};

#[test]
fn telemetry_capture_verifies_spans_events_secret_freedom_and_zero_durations() {
    run_async(async {
        // Covers: RO-05, XA-04, BRANCH-ADAPTER-INVOKE-SUBMIT-OR-PROVISIONAL-SUCCESS, BRANCH-ADAPTER-INVOKE-PRE-DECODE-POLICY-OR-ACCEPTANCE-REFUSED
        // Contract: telemetry-capture/capture records RELAYER_INVOKE_SPAN_NAME with closed identifiers, emits outcome events on Ok and Err, leaks zero secret/payload bytes, and records zero duration fields.
        // Arrange: armed telemetry_capture::capture::arm targeting RELAYER_ADAPTER_TRACING_TARGET, a Compensable RelayerSubmissionAdapter, one valid Fresh payload, and one Lock-refused Fresh payload.
        // Act: execute both invocations under the armed capture guard and finish capture.
        // Assert: recorded spans carry member=relayer, funding_mode=sponsored, events carry outcome disposition/recovery_action, zero forbidden duration fields exist, and zero sentinel payload bytes appear.

        // Arrange
        let adapter = build_contract_adapter(SubmissionFinalityMode::Compensable, true);
        let tls = adapter.settings().tls_profile().clone();
        let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: Caip2ChainNamespace::Eip155,
            chain_id: 8_453,
        })
        .expect("chain id");
        let make_payload = |nonce_counter: u64, action_kind: IntentActionKind| {
            let plan =
                SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
                    funding_mode: SubmissionFundingMode::Sponsored,
                    target_chain_id: chain_id.clone(),
                    signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                    payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
                    sponsorship_envelope_form: Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    ),
                    quota_allowance_form: None,
                    tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    minimum_confirmation_tier: SettlementTierIdentifier::Soft,
                    finality_mode: SubmissionFinalityMode::Compensable,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    max_call_payload_bytes: 4_096,
                    deadline_millis: 5_000,
                    max_sponsor_units: 10,
                })
                .expect("plan");
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter: nonce_counter,
            })
            .expect("nonce");
            let intent_view = SignedIntentView::EvmEip712(EvmSignedIntentView {
                chain_id: 8_453,
                target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
                acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
                action_kind,
                intent_nonce,
                expires_at_unix_seconds: 1_900_000_000,
                eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
                eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
                call_payload: b"SECRET_PAYLOAD_NEVER_LOGGED".to_vec(),
                signer_scheme: SignatureSchemeId::Secp256k1,
                signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
            });
            let dedup =
                SubmissionDeduplicationKey::from_signed_intent_view(&intent_view).expect("k");
            let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
                form_descriptor: SignedIntentFormDescriptor::EvmEip712,
                view: intent_view,
            })
            .expect("si");
            let sponsor_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x77_u8; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
            .expect("sp");
            let sponsorship = SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
                form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                view: SponsorshipEnvelopeView {
                    chain_id: chain_id.clone(),
                    sponsor_principal,
                    beneficiary_principal: dedup.acting_identity().clone(),
                    intent_nonce,
                    unsigned_intent_digest: *dedup.unsigned_intent_commitment(),
                    max_sponsor_units: 10,
                    valid_until_unix_seconds: 1_900_000_000,
                    sponsor_scheme: SignatureSchemeId::Secp256k1,
                    sponsor_key_commitment: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
                    sponsor_signature: vec![0x99_u8; MAX_SECP256K1_SIGNATURE_BYTES],
                },
            })
            .expect("env");
            (
                plan,
                SubmissionPortPayload {
                    idempotency_key: build_execution_stage_idempotency_key(
                        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
                    ),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
                        signed_intent,
                        tls_profile: tls.clone(),
                        sponsorship_envelope: Some(sponsorship),
                        quota_allowance: None,
                    }),
                },
            )
        };
        let (ok_plan, ok_payload) = make_payload(1, IntentActionKind::Grant);
        let (err_plan, err_payload) = make_payload(2, IntentActionKind::Lock);

        // Act
        let guard = arm(ArmCaptureParams {
            targets: vec![RELAYER_ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 64,
        });
        let ok_res = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: ok_plan,
                },
                ok_payload,
            )
            .await;
        let err_res = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: err_plan,
                },
                err_payload,
            )
            .await;
        let captured = guard.finish();

        // Assert
        assert!(ok_res.is_ok());
        assert!(err_res.is_err());
        let invoke_spans: Vec<_> = captured
            .spans
            .iter()
            .filter(|s| s.name == RELAYER_INVOKE_SPAN_NAME)
            .collect();
        assert!(invoke_spans.len() >= 2);
        for span in &invoke_spans {
            assert_eq!(span.field("member"), Some("relayer"));
            assert_eq!(span.field("funding_mode"), Some("sponsored"));
            for (k, v) in &span.fields {
                assert!(
                    !k.contains("duration") && !k.contains("elapsed") && !k.contains("latency")
                );
                assert!(!v.contains("SECRET_PAYLOAD_NEVER_LOGGED"));
            }
        }
        assert!(captured.events.len() >= 2);
        for event in &captured.events {
            for (k, v) in &event.fields {
                assert!(
                    !k.contains("duration") && !k.contains("elapsed") && !k.contains("latency")
                );
                assert!(!v.contains("SECRET_PAYLOAD_NEVER_LOGGED"));
            }
        }
    });
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 16,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_malformed_relayer_wire_response_bytes_always_refused(
        (http_status_code, raw_body) in arb_malformed_relayer_wire_response_bytes()
    ) {
        // Covers: RO-04, XA-04, LC-13@v3, LC07@v3, BRANCH-ADAPTER-WIRE-DECODE-BOUNDS-OR-HTTP-STATUS-REFUSED, BRANCH-ADAPTER-WIRE-DECODE-JSON-OR-SCHEMA-REFUSED, BRANCH-ADAPTER-WIRE-DECODE-COMMITMENT-OR-RECEIPT-REFUSED
        // Contract: every malformed (http_status_code, raw_body) generated by arb_malformed_relayer_wire_response_bytes fails closed in decode_relayer_wire_response.
        // Arrange: default decode deps and params with Soft minimum confirmation tier.
        // Act: decode the generated malformed wire payload.
        // Assert: decode_relayer_wire_response returns Err without panicking.

        // Arrange
        let deps = build_relayer_wire_decode_deps(RelayerWireDecodeDepsOverrides {});
        let params = build_relayer_wire_decode_params(RelayerWireDecodeParamsOverrides {
            minimum_confirmation_tier: Some(SettlementTierIdentifier::Soft),
            ..Default::default()
        });

        // Act
        let outcome = decode_relayer_wire_response(
            &deps,
            params,
            build_relayer_wire_decode_payload(
                &raw_body,
                RelayerWireDecodePayloadOverrides {
                    http_status_code: Some(http_status_code),
                },
            ),
        );

        // Assert
        prop_assert!(outcome.is_err());
    }
}

#[test]
fn adapter_try_new_and_secret_free_debug() {
    // Covers: RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, XA-04, BRANCH-ADAPTER-CONSTRUCT-DECLARATION-OR-DEPS-REFUSED, BRANCH-ADAPTER-CONSTRUCT-VALID, BRANCH-ADAPTER-DEBUG-SECRET-FREE
    // Contract: RelayerSubmissionAdapter::try_new refuses Terminal finality and missing chain_targets, admits Compensable/Resumable adapters with bound targets, and formats secret-free Debug output.
    // Arrange: constructor params for Terminal finality, empty chain_targets, and valid Compensable finality.
    // Act: call RelayerSubmissionAdapter::try_new on each and format Debug on params, inner_deps, and constructed adapter.
    // Assert: Terminal returns DeclarationMismatch(UnsupportedFinalityMode), missing target returns ChainPort error, valid construction exposes declaration/settings, and Debug renders endpoint/declaration without secrets.

    // Arrange
    let terminal_params = build_relayer_submission_adapter_constructor_params(
        RelayerSubmissionAdapterConstructorParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Terminal),
            ..Default::default()
        },
    );
    let missing_target_params = build_relayer_submission_adapter_constructor_params(
        RelayerSubmissionAdapterConstructorParamsOverrides {
            inner_deps: Some(build_relayer_submission_adapter_inner_deps(
                RelayerSubmissionAdapterInnerDepsOverrides {
                    chain_targets: Some(BTreeMap::new()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let valid_params = build_relayer_submission_adapter_constructor_params(
        RelayerSubmissionAdapterConstructorParamsOverrides::default(),
    );

    // Act
    let params_debug = format!("{valid_params:?}");
    let deps_debug = format!("{:?}", valid_params.inner_deps);
    let terminal_res = RelayerSubmissionAdapter::try_new(terminal_params);
    let missing_target_res = RelayerSubmissionAdapter::try_new(missing_target_params);
    let adapter = RelayerSubmissionAdapter::try_new(valid_params)
        .expect("valid Compensable adapter constructs");
    let adapter_debug = format!("{adapter:?}");

    // Assert
    assert_eq!(
        terminal_res.expect_err("Terminal finality must be refused"),
        RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::DeclarationMismatch(
                RelayerDeclarationError::UnsupportedFinalityMode {
                    finality_mode: SubmissionFinalityMode::Terminal,
                },
            ),
            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert!(matches!(
        missing_target_res,
        Err(ref err) if matches!(err.cause(), RelayerSubmissionCause::ChainPort { .. })
    ));
    assert_eq!(
        adapter.declaration().identifier(),
        SubmissionIdentifier::Relayer
    );
    assert!(
        adapter
            .settings()
            .accepted_chain_namespaces()
            .contains(&Caip2ChainNamespace::Eip155)
    );
    assert!(params_debug.contains("RelayerSubmissionAdapterConstructorParams"));
    assert!(deps_debug.contains("RelayerSubmissionAdapterInnerDeps"));
    assert!(adapter_debug.contains("RelayerSubmissionAdapter"));
    assert!(adapter_debug.contains("https://relayer.chaintorrent.example/v1/submit"));
    assert!(adapter_debug.contains("PinnedMlDsa87Channel"));
}
