//! Unit tests covering every `ISubmissionPort::invoke` branch and cancel/drop safety on `RelayerSubmissionAdapter`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    build_execution_stage_idempotency_key,
};
use chain_forms_port::call::{ChainFormsCallDepsOverrides, build_chain_forms_call_deps};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::IChainFormsPort;
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
};
use concrete_chain_forms_pq::settings::{
    AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsParams, admit_pq_chain_forms_settings,
};
use concrete_signature_ml_dsa_87::declaration::ML_DSA_87_VERIFYING_KEY_BYTES;
use concrete_signature_p256::concrete::{P256SignatureConcrete, P256SignatureConcreteParams};
use concrete_signature_p256::settings::{
    AdmitP256SettingsDeps, AdmitP256SettingsParams, admit_p256_settings,
};
use concrete_signature_secp256k1::concrete::{Secp256k1Concrete, Secp256k1ConcreteParams};
use concrete_signature_secp256k1::declaration::{Secp256k1Declaration, Secp256k1DeclarationParams};
use concrete_signature_secp256k1::settings::{
    AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, admit_secp256k1_settings,
};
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
    ReplayKeyingModeIdentifier, SignatureSchemeId, TlsProfileDescriptor,
    TlsProfileDescriptorFormDescriptor,
};
use signature_port::call::{SignatureCallDepsOverrides, build_signature_call_deps};
use signature_port::declaration::SignatureIdentifier;
use signature_port::port::ISignaturePort;
use submission_port::declaration::{
    SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeView, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
    SubmissionReceiptFormDescriptor, SubmissionReceiptReceiptParams, SubmissionSettlementStatus,
};
use submission_port::error::SubmissionDisposition;
use submission_port::port::{
    ISubmissionPort, SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionOutput,
    SubmissionPortParams, SubmissionPortPayload,
};

use crate::error::{RelayerSubmissionCause, RelayerSubmissionError, RelayerTransportStage};
use crate::settings::{
    RelayerLiabilityCeilingsConstructorParamsOverrides,
    RelayerSubmissionSettingsConstructorParamsOverrides, build_relayer_liability_ceilings,
    build_relayer_submission_settings,
};

use super::{
    IRelayerWireTransport, RelayerSubmissionAdapter,
    RelayerSubmissionAdapterConstructorParamsOverrides, RelayerSubmissionAdapterInnerDepsOverrides,
    RelayerWireTransportFailure, RelayerWireTransportFuture, RelayerWireTransportRequest,
    RelayerWireTransportResponse, build_relayer_submission_adapter_constructor_params,
    build_relayer_submission_adapter_inner_deps,
};

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

pub(super) fn run_async<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(fut)
}

fn real_chain_forms_deps() -> chain_forms_port::call::ChainFormsCallDeps {
    let pq_settings = admit_pq_chain_forms_settings(
        &AdmitPqChainFormsSettingsDeps {},
        AdmitPqChainFormsSettingsParams {
            member_identifier: ChainFormsIdentifier::Pq,
        },
        serde_json::json!({}),
    )
    .expect("pq settings admit");
    assert_eq!(
        pq_settings.settings.member_identifier(),
        ChainFormsIdentifier::Pq
    );
    let evm_settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
    let evm: Arc<dyn IChainFormsPort> = Arc::new(EvmChainFormsConcrete::new(
        EvmChainFormsConcreteConstructorParams {
            settings: evm_settings,
        },
    ));
    build_chain_forms_call_deps(
        BTreeMap::from([(ChainFormsIdentifier::Evm, evm)]),
        ChainFormsCallDepsOverrides {},
    )
}

fn real_signature_deps() -> signature_port::call::SignatureCallDeps {
    const { assert!(ML_DSA_87_VERIFYING_KEY_BYTES > 0) };
    let secp_settings = admit_secp256k1_settings(
        &AdmitSecp256k1SettingsDeps {},
        AdmitSecp256k1SettingsParams {},
        serde_json::json!({}),
    )
    .expect("secp256k1 settings admit")
    .settings;
    let secp_decl = Secp256k1Declaration::new(Secp256k1DeclarationParams {
        settings: secp_settings,
    });
    let secp: Arc<dyn ISignaturePort> = Arc::new(Secp256k1Concrete::new(Secp256k1ConcreteParams {
        declaration: secp_decl,
    }));
    let p256_settings = admit_p256_settings(
        &AdmitP256SettingsDeps {},
        AdmitP256SettingsParams {},
        serde_json::json!({}),
    )
    .expect("p256 settings admit");
    let p256: Arc<dyn ISignaturePort> =
        Arc::new(P256SignatureConcrete::new(P256SignatureConcreteParams {
            settings: p256_settings,
        }));
    build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(BTreeMap::from([
            (SignatureIdentifier::Secp256k1, secp),
            (SignatureIdentifier::P256, p256),
        ])),
    })
}

pub(super) fn build_base_sponsored_fixture(
    nonce_counter: u64,
    action_kind: IntentActionKind,
    expires_at_unix_seconds: u64,
    max_sponsor_units: u64,
    tls_profile: TlsProfileDescriptor,
) -> (
    SubmissionPlanParameters,
    SubmissionPortPayload,
    SubmissionDeduplicationKey,
) {
    let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: 8_453,
    })
    .expect("valid base chain id");
    let plan_params =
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
            max_sponsor_units,
        })
        .expect("valid sponsored plan");
    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter: nonce_counter,
    })
    .expect("valid intent nonce");
    let intent_view = SignedIntentView::EvmEip712(EvmSignedIntentView {
        chain_id: 8_453,
        target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        action_kind,
        intent_nonce,
        expires_at_unix_seconds,
        eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
        eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
        call_payload: vec![0xAA, 0xBB, 0xCC],
        signer_scheme: SignatureSchemeId::Secp256k1,
        signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
        signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
    });
    let dedup = SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)
        .expect("dedup key derives");
    let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: SignedIntentFormDescriptor::EvmEip712,
        view: intent_view,
    })
    .expect("signed intent builds");
    let sponsor_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x77_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("sponsor principal builds");
    let sponsorship = SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
        form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
        view: SponsorshipEnvelopeView {
            chain_id,
            sponsor_principal,
            beneficiary_principal: dedup.acting_identity().clone(),
            intent_nonce,
            unsigned_intent_digest: *dedup.unsigned_intent_commitment(),
            max_sponsor_units,
            valid_until_unix_seconds: expires_at_unix_seconds,
            sponsor_scheme: SignatureSchemeId::Secp256k1,
            sponsor_key_commitment: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
            sponsor_signature: vec![0x99_u8; MAX_SECP256K1_SIGNATURE_BYTES],
        },
    })
    .expect("sponsorship envelope builds");
    let mut corr = [0x21_u8; 32];
    corr[0..8].copy_from_slice(&nonce_counter.to_be_bytes());
    let mut digest = [0x42_u8; 64];
    digest[0..8].copy_from_slice(&nonce_counter.to_be_bytes());
    let payload = SubmissionPortPayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some(corr),
                stage_identity_digest: Some(digest),
                ..Default::default()
            },
        ),
        fencing_token: Some(FencingToken::initial()),
        input_fingerprint: None,
        envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
            signed_intent,
            tls_profile,
            sponsorship_envelope: Some(sponsorship),
            quota_allowance: None,
        }),
    };
    (plan_params, payload, dedup)
}

pub(super) enum ScriptedTransportMode {
    AcceptReceipt {
        units: u64,
        settled_at: u64,
        wrong_dedup: bool,
    },
    TlsRejected(RelayerTransportStage),
    PreDispatchFault(RelayerTransportStage),
    InFlightFault(RelayerTransportStage),
    TransientThenReceipt {
        fail_count: usize,
        attempts: Arc<AtomicUsize>,
    },
    AlwaysTransient {
        attempts: Arc<AtomicUsize>,
    },
}

pub(super) struct ScriptedTransport {
    pub(super) mode: ScriptedTransportMode,
}

impl IRelayerWireTransport for ScriptedTransport {
    fn exchange<'a>(
        &'a self,
        request: RelayerWireTransportRequest,
    ) -> RelayerWireTransportFuture<'a> {
        let result = match &self.mode {
            ScriptedTransportMode::AcceptReceipt {
                units,
                settled_at,
                wrong_dedup,
            } => {
                let dedup_hex = if *wrong_dedup {
                    "ff".repeat(64)
                } else {
                    hex_lower(request.deduplication_key.unsigned_intent_commitment())
                };
                let status_str = match request.operation {
                    SubmissionOperationKind::SubmitIntent => "provisional_reserved",
                    SubmissionOperationKind::CompensateProvisional => "compensated",
                    SubmissionOperationKind::FinalizeProvisional => "finalized",
                    SubmissionOperationKind::QueryReceipt => "confirmed_at_tier",
                };
                let body = format!(
                    r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"{status_str}","settlement_tier":"soft","deduplication_key_commitment_hex":"{dedup_hex}","tx_or_operation_id_hex":"{}","settled_at_unix_millis":{settled_at},"sponsorship_units_consumed":{units}}}"#,
                    "ab".repeat(64)
                );
                Ok(RelayerWireTransportResponse {
                    http_status_code: 200_u16,
                    raw_body: body.into_bytes(),
                })
            }
            ScriptedTransportMode::TlsRejected(stage) => {
                Err(RelayerWireTransportFailure::TlsRejected { stage: *stage })
            }
            ScriptedTransportMode::PreDispatchFault(stage) => {
                Err(RelayerWireTransportFailure::PreDispatchFault {
                    stage: *stage,
                    http_status_code: Some(503_u16),
                    retry_after_seconds: None,
                })
            }
            ScriptedTransportMode::InFlightFault(stage) => {
                Err(RelayerWireTransportFailure::InFlightFault { stage: *stage })
            }
            ScriptedTransportMode::TransientThenReceipt {
                fail_count,
                attempts,
            } => {
                let prev = attempts.fetch_add(1, Ordering::SeqCst);
                if prev < *fail_count {
                    Ok(RelayerWireTransportResponse {
                        http_status_code: 503_u16,
                        raw_body: br#"{"schema_version":"v1","status":"transient_unavailable"}"#
                            .to_vec(),
                    })
                } else {
                    let dedup_hex =
                        hex_lower(request.deduplication_key.unsigned_intent_commitment());
                    let body = format!(
                        r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"confirmed_at_tier","settlement_tier":"soft","deduplication_key_commitment_hex":"{dedup_hex}","tx_or_operation_id_hex":"{}","settled_at_unix_millis":1700000001000,"sponsorship_units_consumed":1}}"#,
                        "cd".repeat(64)
                    );
                    Ok(RelayerWireTransportResponse {
                        http_status_code: 200_u16,
                        raw_body: body.into_bytes(),
                    })
                }
            }
            ScriptedTransportMode::AlwaysTransient { attempts } => {
                attempts.fetch_add(1, Ordering::SeqCst);
                Ok(RelayerWireTransportResponse {
                    http_status_code: 503_u16,
                    raw_body: br#"{"schema_version":"v1","status":"transient_unavailable"}"#
                        .to_vec(),
                })
            }
        };
        Box::pin(async move { result })
    }
}

pub(super) fn make_adapter(
    finality_mode: SubmissionFinalityMode,
    transport: ScriptedTransport,
    settings_override: Option<crate::settings::RelayerSubmissionSettings>,
) -> RelayerSubmissionAdapter {
    let inner_deps =
        build_relayer_submission_adapter_inner_deps(RelayerSubmissionAdapterInnerDepsOverrides {
            signature_deps: Some(real_signature_deps()),
            chain_forms_deps: Some(real_chain_forms_deps()),
            ..Default::default()
        });
    let params = build_relayer_submission_adapter_constructor_params(
        RelayerSubmissionAdapterConstructorParamsOverrides {
            settings: settings_override,
            finality_mode: Some(finality_mode),
            inner_deps: Some(inner_deps),
        },
    );
    RelayerSubmissionAdapter::try_new_with_transport(params, Box::new(transport))
        .expect("adapter constructs with scripted transport")
}

#[test]
fn invoke_succeeds_then_refuses_expiry_nonce_replay_and_liability_ceiling() {
    run_async(async {
        // Covers: LC-10, LC-13@v3, LC07@v3, CR-03@v4, CR-09@v4, RO-01@v3, X33@v3, RO-04, BRANCH-ADAPTER-INVOKE-SUBMIT-OR-PROVISIONAL-SUCCESS, BRANCH-ADAPTER-INVOKE-CLOCK-EXPIRY-NONCE-OR-CEILING-REFUSED
        // Contract: invoke commits valid Base sponsored submission, updates monotonic IntentNonce floor and LC-10 ceilings, and subsequently refuses expired intents, replayed nonces, and ceiling breaches with intact SignedIntentProduct recovery.
        // Arrange: Compensable RelayerSubmissionAdapter with low per-identity window ceiling (25 units), valid nonce=5 intent (10 units), expired intent, replayed nonce=5 intent, and over-ceiling nonce=6 intent (20 units).
        // Act: execute valid submission, then execute expired, replayed, and over-ceiling submissions sequentially.
        // Assert: first returns Ok(Receipt) with ProvisionalReserved, expired/replayed/over-ceiling all return Err with recovered Some(SignedIntentProduct).

        // Arrange
        let tight_settings = build_relayer_submission_settings(
            RelayerSubmissionSettingsConstructorParamsOverrides {
                liability_ceilings: Some(build_relayer_liability_ceilings(
                    RelayerLiabilityCeilingsConstructorParamsOverrides {
                        max_per_intent_sponsor_units: Some(20),
                        max_per_identity_window_units: Some(25),
                        max_global_window_units: Some(100),
                        max_intents_per_identity_per_window: Some(10),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let adapter = make_adapter(
            SubmissionFinalityMode::Compensable,
            ScriptedTransport {
                mode: ScriptedTransportMode::AcceptReceipt {
                    units: 10,
                    settled_at: 1_700_000_000_500,
                    wrong_dedup: false,
                },
            },
            Some(tight_settings),
        );
        let tls = adapter.settings().tls_profile().clone();
        let (ok_plan, ok_payload, ok_dedup) = build_base_sponsored_fixture(
            5,
            IntentActionKind::Grant,
            1_900_000_000,
            10,
            tls.clone(),
        );
        let (exp_plan, exp_payload, _) = build_base_sponsored_fixture(
            6,
            IntentActionKind::Grant,
            1_600_000_000,
            10,
            tls.clone(),
        );
        let (replay_plan, replay_payload, _) = build_base_sponsored_fixture(
            5,
            IntentActionKind::Grant,
            1_900_000_000,
            10,
            tls.clone(),
        );
        let (ceil_plan, ceil_payload, _) =
            build_base_sponsored_fixture(7, IntentActionKind::Grant, 1_900_000_000, 20, tls);

        // Act
        let ok_out = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: ok_plan,
                },
                ok_payload,
            )
            .await
            .expect("valid submission succeeds");
        let exp_err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: exp_plan,
                },
                exp_payload,
            )
            .await
            .expect_err("expired intent refused");
        let replay_err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: replay_plan,
                },
                replay_payload,
            )
            .await
            .expect_err("replayed nonce refused");
        let ceil_err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: ceil_plan,
                },
                ceil_payload,
            )
            .await
            .expect_err("LC-10 window ceiling refused");

        // Assert
        match ok_out {
            SubmissionOutput::Receipt(receipt) => {
                let view = receipt
                    .decode_receipt(SubmissionReceiptReceiptParams {
                        accepted_form: SubmissionReceiptFormDescriptor::ProvisionalReservation,
                    })
                    .expect("receipt decodes");
                assert_eq!(view.deduplication_key, ok_dedup);
                assert_eq!(
                    view.settlement_status,
                    SubmissionSettlementStatus::ProvisionalReserved
                );
                assert_eq!(view.sponsorship_units_consumed, 10);
            }
            other @ (SubmissionOutput::Pending(_)
            | SubmissionOutput::Absent(_)
            | SubmissionOutput::ObservedRefusal(_)) => {
                panic!("expected Receipt, got {other:?}")
            }
        }
        assert_eq!(exp_err.disposition(), SubmissionDisposition::ValueRefusal);
        assert!(
            exp_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_some()
        );

        assert_eq!(
            replay_err.disposition(),
            SubmissionDisposition::ValueRefusal
        );
        let replay_member = replay_err
            .downcast_member_source::<RelayerSubmissionError>()
            .expect("downcasts to RelayerSubmissionError");
        assert!(matches!(
            replay_member.cause(),
            RelayerSubmissionCause::NonceReplayRejected { .. }
        ));
        assert!(
            replay_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_some()
        );

        assert_eq!(
            ceil_err.disposition(),
            SubmissionDisposition::PreEffectFailure
        );
        let ceil_member = ceil_err
            .downcast_member_source::<RelayerSubmissionError>()
            .expect("downcasts to RelayerSubmissionError");
        assert!(matches!(
            ceil_member.cause(),
            RelayerSubmissionCause::LiabilityCeilingBreached { .. }
        ));
        assert!(
            ceil_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_some()
        );
    });
}
