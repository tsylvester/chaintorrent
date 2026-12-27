//! Integration tests running `submission-port/call` producer & consumer contract runners, `submission-port/reconcile` lapsed-lease reconciliation, and `telemetry-capture/capture` `RO-05` assertions over `RelayerSubmissionAdapter`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::settings::{
    RelayerSubmissionSettingsConstructorParamsOverrides, build_relayer_submission_settings,
};

use super::{
    IRelayerWireTransport, RelayerSubmissionAdapter,
    RelayerSubmissionAdapterConstructorParamsOverrides, RelayerSubmissionAdapterInnerDepsOverrides,
    RelayerWireTransportFuture, RelayerWireTransportRequest, RelayerWireTransportResponse,
    build_relayer_submission_adapter_constructor_params,
    build_relayer_submission_adapter_inner_deps,
};
use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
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
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_plan_params,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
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
    ReplayKeyingModeIdentifier, SignatureSchemeId, TlsProfileDescriptorFormDescriptor,
};
use signature_port::call::{SignatureCallDepsOverrides, build_signature_call_deps};
use signature_port::declaration::SignatureIdentifier;
use signature_port::port::ISignaturePort;
use submission_port::call::{
    SubmissionCallDepsOverrides, SubmissionConsumerContractDepsOverrides,
    SubmissionConsumerContractParamsOverrides, SubmissionProducerContractDepsOverrides,
    SubmissionProducerContractParamsOverrides, build_submission_call_deps,
    build_submission_consumer_contract_deps, build_submission_consumer_contract_params,
    build_submission_consumer_contract_payload, build_submission_producer_contract_deps,
    build_submission_producer_contract_params, build_submission_producer_contract_payload,
    run_submission_consumer_contract, run_submission_producer_contract,
};
use submission_port::declaration::{
    SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeView, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParams,
};
use submission_port::port::{
    ISubmissionPort, SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionPortParams,
    SubmissionPortPayload,
};
use submission_port::reconcile::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileDeps, SubmissionReconcileOutcome,
    SubmissionReconcileParams, SubmissionReconcilePayload, SubmissionReconcileRegisteredMember,
    reconcile_submission_lapsed_lease,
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

struct ContractConformingTransport {
    enforce_pin: bool,
}

impl IRelayerWireTransport for ContractConformingTransport {
    fn exchange<'a>(
        &'a self,
        request: RelayerWireTransportRequest,
    ) -> RelayerWireTransportFuture<'a> {
        let dedup_hex = hex_lower(request.deduplication_key.unsigned_intent_commitment());
        let (status_str, tier_str) = match (request.finality_mode, request.operation) {
            (SubmissionFinalityMode::Compensable, SubmissionOperationKind::SubmitIntent) => {
                ("provisional_reserved", "settled")
            }
            (
                SubmissionFinalityMode::Compensable,
                SubmissionOperationKind::CompensateProvisional,
            ) => ("compensated", "settled"),
            (SubmissionFinalityMode::Compensable, SubmissionOperationKind::FinalizeProvisional) => {
                ("finalized", "settled")
            }
            (_, SubmissionOperationKind::QueryReceipt) => ("confirmed_at_tier", "settled"),
            _ => ("provisional_reserved", "settled"),
        };
        let body = format!(
            r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"{status_str}","settlement_tier":"{tier_str}","deduplication_key_commitment_hex":"{dedup_hex}","tx_or_operation_id_hex":"{}","settled_at_unix_millis":1700000005000,"sponsorship_units_consumed":1}}"#,
            "9a".repeat(64)
        );
        Box::pin(async move {
            Ok(RelayerWireTransportResponse {
                http_status_code: 200_u16,
                raw_body: body.into_bytes(),
            })
        })
    }

    fn enforces_settings_tls_pin(&self) -> bool {
        self.enforce_pin
    }
}

pub(super) fn run_async<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(fut)
}

fn build_evm_chain_forms_deps() -> chain_forms_port::call::ChainFormsCallDeps {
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

pub(super) fn build_contract_adapter(
    finality_mode: SubmissionFinalityMode,
    enforce_pin: bool,
) -> RelayerSubmissionAdapter {
    const { assert!(ML_DSA_87_VERIFYING_KEY_BYTES > 0) };
    let chain_forms_deps = build_evm_chain_forms_deps();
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
    let signature_deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(BTreeMap::from([
            (SignatureIdentifier::Secp256k1, secp),
            (SignatureIdentifier::P256, p256),
        ])),
    });
    let compact_settings =
        build_relayer_submission_settings(RelayerSubmissionSettingsConstructorParamsOverrides {
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Grant])),
            supported_confirmation_tiers: Some(BTreeSet::from([SettlementTierIdentifier::Soft])),
            ..Default::default()
        });
    let inner_deps =
        build_relayer_submission_adapter_inner_deps(RelayerSubmissionAdapterInnerDepsOverrides {
            signature_deps: Some(signature_deps),
            chain_forms_deps: Some(chain_forms_deps),
            ..Default::default()
        });
    let params = build_relayer_submission_adapter_constructor_params(
        RelayerSubmissionAdapterConstructorParamsOverrides {
            settings: Some(compact_settings),
            finality_mode: Some(finality_mode),
            inner_deps: Some(inner_deps),
        },
    );
    RelayerSubmissionAdapter::try_new_with_transport(
        params,
        Box::new(ContractConformingTransport { enforce_pin }),
    )
    .expect("contract adapter constructs")
}

#[test]
fn submission_producer_and_consumer_contracts_pass_sequentially_on_one_stateful_adapter() {
    run_async(async {
        // Covers: LC-10, LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, CR-03@v4, CR-09@v4, RO-04, BRANCH-ADAPTER-INVOKE-SUBMIT-OR-PROVISIONAL-SUCCESS, BRANCH-ADAPTER-INVOKE-QUERY-RECEIPT-RETRY-AND-OUTCOME
        // Contract: run_submission_producer_contract and run_submission_consumer_contract both pass sequentially on one stateful RelayerSubmissionAdapter instance wired with real signature/chain-forms concretes and port substitutes.
        // Arrange: one stateful Compensable RelayerSubmissionAdapter wrapped in SubmissionCallDeps, plus compact producer and consumer runner params (proptest_cases = 1).
        // Act: run run_submission_producer_contract then run_submission_consumer_contract sequentially on the same adapter instance.
        // Assert: both runners return Ok with strictly positive verified counts.

        // Arrange
        let adapter = build_contract_adapter(SubmissionFinalityMode::Compensable, false);
        let port_ref: &dyn ISubmissionPort = &adapter;
        let call_deps = build_submission_call_deps(
            BTreeMap::from([(SubmissionIdentifier::Relayer, port_ref)]),
            SubmissionCallDepsOverrides,
        );
        let prod_deps = build_submission_producer_contract_deps(
            adapter.declaration(),
            &call_deps,
            SubmissionProducerContractDepsOverrides,
        );
        let cons_deps = build_submission_consumer_contract_deps(
            adapter.declaration(),
            &call_deps,
            SubmissionConsumerContractDepsOverrides,
        );

        // Act
        let prod_report = run_submission_producer_contract(
            &prod_deps,
            build_submission_producer_contract_params(SubmissionProducerContractParamsOverrides {
                proptest_cases: Some(1),
                seed: Some(17),
            }),
            build_submission_producer_contract_payload(Default::default()),
        )
        .await
        .expect("producer contract passes on RelayerSubmissionAdapter");
        let cons_report = run_submission_consumer_contract(
            &cons_deps,
            build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
                proptest_cases: Some(1),
                seed: Some(29),
            }),
            build_submission_consumer_contract_payload(Default::default()),
        )
        .await
        .expect("consumer contract passes on RelayerSubmissionAdapter");

        // Assert
        assert!(prod_report.combinations_verified > 0);
        assert!(prod_report.samples_verified >= prod_report.combinations_verified);
        assert!(cons_report.accepted_combinations_verified > 0);
        assert!(cons_report.rejected_variant_cases_verified > 0);
        assert!(cons_report.boundary_cases_verified > 0);
        assert!(cons_report.malformed_cases_verified > 0);
    });
}

#[test]
fn reconcile_submission_lapsed_lease_settles_relayer_from_query_receipt() {
    run_async(async {
        // Covers: XA-03@v3, LC-13@v3, X33@v3, RO-01@v3, BRANCH-ADAPTER-INVOKE-QUERY-RECEIPT-RETRY-AND-OUTCOME
        // Contract: reconcile_submission_lapsed_lease reclaims a lapsed Relayer lease in idempotency-store-port, queries RelayerSubmissionAdapter via QueryReceipt, and settles the positive receipt.
        // Arrange: shared IdempotencyStorePortSubstitute, RelayerSubmissionAdapter configured for in-flight drop on SubmitIntent and receipt on QueryReceipt, acquired lease advanced past expiry.
        // Act: invoke SubmitIntent to acquire durable lease and hit in-flight drop, advance substitute clock past lease expiry, then run reconcile_submission_lapsed_lease.
        // Assert: reconciliation returns Ok(SubmissionReconcileOutcome::SettledFromQueryReceipt) with matching deduplication key.

        // Arrange
        let store_sub = Arc::new(build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
        ));
        let store_plan = build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::RenewStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ])),
            ..Default::default()
        });
        let store_call_params =
            build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
                identifier: Some(IdempotencyStoreIdentifier::Redb),
                plan_params: Some(store_plan),
            });
        let store_sub_clone = Arc::clone(&store_sub);
        let store_port: Arc<dyn idempotency_store_port::port::IIdempotencyStorePort> =
            store_sub_clone;
        let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                build_idempotency_store_registered_member(
                    store_port,
                    IdempotencyStoreRegisteredMemberOverrides::default(),
                ),
            )])),
        });

        struct SubmitDropsQuerySucceeds;
        impl IRelayerWireTransport for SubmitDropsQuerySucceeds {
            fn exchange<'a>(
                &'a self,
                request: RelayerWireTransportRequest,
            ) -> RelayerWireTransportFuture<'a> {
                Box::pin(async move {
                    if request.operation == SubmissionOperationKind::SubmitIntent {
                        return Err(super::RelayerWireTransportFailure::InFlightFault {
                            stage: crate::error::RelayerTransportStage::HttpResponseRead,
                        });
                    }
                    let dedup_hex =
                        hex_lower(request.deduplication_key.unsigned_intent_commitment());
                    let body = format!(
                        r#"{{"schema_version":"v1","status":"accepted_receipt","identifier":"relayer","funding_mode":"sponsored","settlement_status":"provisional_reserved","settlement_tier":"soft","deduplication_key_commitment_hex":"{dedup_hex}","tx_or_operation_id_hex":"{}","settled_at_unix_millis":1700000010000,"sponsorship_units_consumed":1}}"#,
                        "de".repeat(64)
                    );
                    Ok(RelayerWireTransportResponse {
                        http_status_code: 200_u16,
                        raw_body: body.into_bytes(),
                    })
                })
            }
        }

        let inner_deps = build_relayer_submission_adapter_inner_deps(
            RelayerSubmissionAdapterInnerDepsOverrides {
                idempotency_store_deps: Some(store_deps.clone()),
                idempotency_store_call_params: Some(store_call_params.clone()),
                chain_forms_deps: Some(build_evm_chain_forms_deps()),
                ..Default::default()
            },
        );
        let adapter = Arc::new(
            RelayerSubmissionAdapter::try_new_with_transport(
                build_relayer_submission_adapter_constructor_params(
                    RelayerSubmissionAdapterConstructorParamsOverrides {
                        finality_mode: Some(SubmissionFinalityMode::Compensable),
                        inner_deps: Some(inner_deps),
                        ..Default::default()
                    },
                ),
                Box::new(SubmitDropsQuerySucceeds),
            )
            .expect("adapter constructs"),
        );
        let tls = adapter.settings().tls_profile().clone();
        let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: Caip2ChainNamespace::Eip155,
            chain_id: 8_453,
        })
        .expect("valid chain id");
        let plan = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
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
        .expect("valid plan");
        let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            counter: 1,
        })
        .expect("valid nonce");
        let intent_view = SignedIntentView::EvmEip712(EvmSignedIntentView {
            chain_id: 8_453,
            target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
            acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
            action_kind: IntentActionKind::Grant,
            intent_nonce,
            expires_at_unix_seconds: 1_900_000_000,
            eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
            eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
            call_payload: vec![0xAA, 0xBB],
            signer_scheme: SignatureSchemeId::Secp256k1,
            signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
            signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
        });
        let dedup =
            SubmissionDeduplicationKey::from_signed_intent_view(&intent_view).expect("dedup");
        let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
            form_descriptor: SignedIntentFormDescriptor::EvmEip712,
            view: intent_view,
        })
        .expect("signed intent");
        let sponsor_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x77_u8; EVM_PRINCIPAL_ID_BYTES],
            }),
        })
        .expect("sponsor");
        let sponsorship = SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
            form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            view: SponsorshipEnvelopeView {
                chain_id,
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
        .expect("sponsorship");
        let stage_key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        );

        // Act
        let submit_err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: plan.clone(),
                },
                SubmissionPortPayload {
                    idempotency_key: stage_key,
                    fencing_token: Some(
                        boundary_wrappers::idempotency_primitives::FencingToken::initial(),
                    ),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
                        signed_intent,
                        tls_profile: tls.clone(),
                        sponsorship_envelope: Some(sponsorship.clone()),
                        quota_allowance: None,
                    }),
                },
            )
            .await
            .expect_err("in-flight drop leaves lease in store");
        assert_eq!(
            submit_err.disposition(),
            submission_port::error::SubmissionDisposition::AmbiguousInFlightFailure
        );

        store_sub
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: 60_000,
                },
                AdvanceSubstituteClockPayload {},
            )
            .expect("clock advances past lease expiry");

        let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        });
        let adapter_clone = Arc::clone(&adapter);
        let submission_port_arc: Arc<dyn ISubmissionPort> = adapter_clone;
        let reconcile_out = reconcile_submission_lapsed_lease(
            &SubmissionReconcileDeps {
                submission_members: BTreeMap::from([(
                    SubmissionIdentifier::Relayer,
                    SubmissionReconcileRegisteredMember {
                        declaration: adapter.declaration().clone(),
                        port: submission_port_arc,
                    },
                )]),
                idempotency_store_deps: store_deps,
            },
            SubmissionReconcileParams {
                identifier: SubmissionIdentifier::Relayer,
                submission_plan_params: plan,
                store_call_params,
                outcome_record_version: SettlementOutcomeRecordVersion::V1,
                absence_policy: SubmissionReconcileAbsencePolicy::SettleNoEffectObserved,
            },
            SubmissionReconcilePayload {
                execution_context: IdempotencyCallExecutionContext {
                    run_key,
                    call_started_at_unix_millis: 1_700_000_060_000,
                },
                stage_key,
                deduplication_key: dedup,
                expected_input_fingerprint: None,
                tls_profile: tls,
                sponsorship_envelope: Some(sponsorship),
                quota_allowance: None,
            },
        )
        .await
        .expect("lapsed lease reconciles via QueryReceipt");

        // Assert
        assert!(matches!(
            reconcile_out,
            SubmissionReconcileOutcome::SettledFromQueryReceipt(_)
        ));
    });
}
