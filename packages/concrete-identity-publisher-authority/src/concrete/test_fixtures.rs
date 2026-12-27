//! Shared real-concrete test wiring for [`super`] unit and contract tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainStatementTranscriptConstructorParams,
    ChainStatementTranscriptProduct, ChainStatementTranscriptView, ChainWordLayout,
    PQ_QRVM_WORD_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES, PqRecipientPopTranscriptView,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsMemberContext,
    ChainFormsRefusalDetail, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
    EncodeStatementTranscriptInput, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptOutput, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptPayload, EncodeStatementTranscriptReturn,
    EncodeUnsignedIntentTranscriptParams, EncodeUnsignedIntentTranscriptPayload,
    EncodeUnsignedIntentTranscriptReturn, ExtractSignedIntentTranscriptParams,
    ExtractSignedIntentTranscriptPayload, ExtractSignedIntentTranscriptReturn, IChainFormsPort,
    RecipientPopTranscriptSummary, StatementTranscriptBindingSummary,
};
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParams, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams, PRIMARY_CHAIN_ENDPOINT_INDEX,
};
use chain_port::ledger_views::{ChainAccountStateView, ChainIdentifier, SettlementReference};
use chain_port::port_substitute::{
    ChainPortSubstituteOverrides, ChainSubstituteInitialStateOverrides,
    build_chain_port_substitute, build_chain_substitute_initial_state,
};
use concrete_chain_forms_evm::concrete::{
    EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams,
};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
};
use concrete_chain_forms_pq::settings::{
    AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsParams, admit_pq_chain_forms_settings,
};
use concrete_hashing_blake3_bao::concrete::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
};
use concrete_hashing_blake3_bao::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use concrete_signature_ml_dsa_87::settings::ML_DSA_87_MEMBER_IDENTIFIER;
use concrete_signature_p256::concrete::{P256SignatureConcrete, P256SignatureConcreteParams};
use concrete_signature_p256::settings::{
    AdmitP256SettingsDeps, AdmitP256SettingsParams, admit_p256_settings,
};
use concrete_signature_secp256k1::concrete::{Secp256k1Concrete, Secp256k1ConcreteParams};
use concrete_signature_secp256k1::declaration::{Secp256k1Declaration, Secp256k1DeclarationParams};
use concrete_signature_secp256k1::settings::{
    AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, admit_secp256k1_settings,
};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementProductReceiptParams, PopStatementView,
};
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::{
    DigitalSignatureReceiptParams, SignatureIdentifier, SignatureMessageReceiptParams,
    SignatureOperationKind, SignatureVerificationConstructorParams,
    SignatureVerificationFormDescriptor, SignatureVerificationProduct, SignatureVerificationView,
    VerifyingKeyFormDescriptor, VerifyingKeyReceiptParams,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorCause, SignatureErrorConstructorParams,
};
use signature_port::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyFuture, SignatureVerifyParams, SignatureVerifyPayload,
};

use super::interface::{
    PublisherAuthorityIdentityConcreteParams, PublisherAuthorityIdentityConcretePayload,
    PublisherAuthorityIdentityDeps,
};
use super::mock::{
    PublisherAuthorityIdentityConcreteParamsOverrides,
    PublisherAuthorityIdentityConcretePayloadOverrides, PublisherAuthorityIdentityDepsOverrides,
    build_publisher_authority_identity_concrete_params,
    build_publisher_authority_identity_concrete_payload, build_publisher_authority_identity_deps,
};

pub(super) use super::test_product_builders::{
    AccountStateFixtureParams, TEST_AKP_JCS_JSON, block_on_test, build_account_state,
    build_consistent_did_anchor, build_consistent_envelope_and_pop,
    default_sig_rejected_disposition, hash_bytes64, make_evm_principal, make_handshake,
    make_initial_pq, make_pq_principal, make_rotated_pq,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TestMlDsa87RejectedError;

impl std::fmt::Display for TestMlDsa87RejectedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ml_dsa_87 test verifier rejected rotation self-signature")
    }
}

impl std::error::Error for TestMlDsa87RejectedError {}

struct TestMlDsa87VerifyPort {
    accept_verify: bool,
}

impl ISignaturePort for TestMlDsa87VerifyPort {
    fn sign<'a>(
        &'a self,
        _params: SignatureSignParams,
        _payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        Box::pin(async {
            Err(SignatureError::try_new(SignatureErrorConstructorParams {
                disposition: SignatureDisposition::ValueRefusal,
                member_identifier: SignatureIdentifier::MlDsa87,
                operation: SignatureOperationKind::Sign,
                stage_idempotency_key: None,
                cause: SignatureErrorCause::MemberSource(Box::new(TestMlDsa87RejectedError)),
                unconsumed_signing_material: None,
            })
            .expect("valid test signature error"))
        })
    }

    fn verify<'a>(
        &'a self,
        _params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        let accept = self.accept_verify;
        Box::pin(async move {
            let vk = payload
                .input
                .verifying_key
                .decode_receipt(VerifyingKeyReceiptParams {
                    accepted_form: VerifyingKeyFormDescriptor::MlDsa87,
                })
                .expect("valid MlDsa87 verifying key");
            let msg = payload
                .input
                .message
                .decode_receipt(SignatureMessageReceiptParams {
                    accepted_form: payload.input.message.form_descriptor(),
                })
                .expect("valid rotation message");
            let _sig = payload
                .input
                .signature
                .decode_receipt(DigitalSignatureReceiptParams {
                    accepted_form: payload.input.signature.form_descriptor(),
                })
                .expect("valid MlDsa87 signature");
            if !accept {
                return Err(SignatureError::try_new(SignatureErrorConstructorParams {
                    disposition: SignatureDisposition::ValueRefusal,
                    member_identifier: SignatureIdentifier::MlDsa87,
                    operation: SignatureOperationKind::Verify,
                    stage_idempotency_key: None,
                    cause: SignatureErrorCause::MemberSource(Box::new(TestMlDsa87RejectedError)),
                    unconsumed_signing_material: None,
                })
                .expect("valid test signature error"));
            }
            let receipt =
                SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
                    form_descriptor: SignatureVerificationFormDescriptor::MlDsa87,
                    view: SignatureVerificationView {
                        scheme_id: vk.scheme_id,
                        layer_role: msg.layer_role,
                        context_policy: msg.context_policy,
                        verified_key_commitment: vk.key_commitment,
                        replay_binding: msg.replay_binding,
                    },
                })
                .expect("valid MlDsa87 verification receipt");
            Ok(receipt)
        })
    }
}

struct TestPqChainFormsPort;

impl IChainFormsPort for TestPqChainFormsPort {
    fn derive_principal(
        &self,
        _params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        Err(pq_forms_refusal(
            ChainFormsOperationKind::DerivePrincipal,
            payload.idempotency_key,
        ))
    }

    fn encode_statement_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        match payload.envelope {
            EncodeStatementTranscriptInvocationEnvelope::Fresh(
                EncodeStatementTranscriptInput::RecipientPopRegistration(input),
            ) => {
                let pop_form = input.pop_statement.form_descriptor();
                let pop_view = input
                    .pop_statement
                    .decode_receipt(PopStatementProductReceiptParams {
                        accepted_form: pop_form,
                    })
                    .map_err(|_| {
                        pq_forms_refusal(
                            ChainFormsOperationKind::EncodeStatementTranscript,
                            payload.idempotency_key,
                        )
                    })?;
                let (suite_id, registrant_principal, pk_form, envelope_algebra, pk_digest) =
                    match pop_view {
                        PopStatementView::MlweCat5T1ShortKeyPop(v) => (
                            v.suite_id,
                            v.recipient_principal,
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                            pop_form.envelope_algebra(),
                            v.public_key_digest,
                        ),
                        PopStatementView::MlweCat3T1ShortKeyPop(v) => (
                            v.suite_id,
                            v.recipient_principal,
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                            pop_form.envelope_algebra(),
                            v.public_key_digest,
                        ),
                        PopStatementView::AlternativeDDualPop(v) => (
                            v.suite_id,
                            v.recipient_principal,
                            EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                            pop_form.envelope_algebra(),
                            v.public_key_digest,
                        ),
                        PopStatementView::SchnorrBls12_381Pop(_)
                        | PopStatementView::SchnorrBn254Pop(_)
                        | PopStatementView::MlKem1024PairwiseDeviceBinding(_)
                        | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_) => {
                            return Err(pq_forms_refusal(
                                ChainFormsOperationKind::EncodeStatementTranscript,
                                payload.idempotency_key,
                            ));
                        }
                    };
                let chain_pop_form =
                    chain_forms_port::declaration::ChainPopTranscriptFormDescriptor::resolve(
                        ChainFormsIdentifier::Pq,
                        pop_form,
                    )
                    .map_err(|_| {
                        pq_forms_refusal(
                            ChainFormsOperationKind::EncodeStatementTranscript,
                            payload.idempotency_key,
                        )
                    })?;
                let transcript = ChainStatementTranscriptProduct::try_new(
                    ChainStatementTranscriptConstructorParams {
                        form_descriptor: params.expected_transcript_form,
                        view: ChainStatementTranscriptView::PqRecipientPop(
                            PqRecipientPopTranscriptView {
                                chain_id: input.caip2_chain_id.chain_id(),
                                suite_id: suite_id.clone(),
                                pop_form: chain_pop_form,
                                source_pop_form: pop_form,
                                registry_contract: input.registry_contract,
                                recipient_principal: registrant_principal.clone(),
                                recipient_pq_key_commitment: input
                                    .registrant_pq_key_commitment
                                    .clone(),
                                public_key_digest: pk_digest,
                                transcript_digest: [0x5A_u8; PQ_TRANSCRIPT_DIGEST_BYTES],
                                canonical_transcript_bytes: vec![0x7B_u8; PQ_QRVM_WORD_BYTES],
                            },
                        ),
                    },
                )
                .map_err(|_| {
                    pq_forms_refusal(
                        ChainFormsOperationKind::EncodeStatementTranscript,
                        payload.idempotency_key,
                    )
                })?;
                Ok(EncodeStatementTranscriptOutput {
                    transcript_form: params.expected_transcript_form,
                    word_layout: ChainWordLayout::PqWords512,
                    transcript,
                    summary: StatementTranscriptBindingSummary::RecipientPopRegistration(
                        RecipientPopTranscriptSummary {
                            suite_id,
                            envelope_algebra,
                            public_key_form: pk_form,
                            pop_form,
                            registrant_principal,
                            registrant_pq_key_commitment: input.registrant_pq_key_commitment,
                        },
                    ),
                })
            }
            EncodeStatementTranscriptInvocationEnvelope::Fresh(
                EncodeStatementTranscriptInput::DeliverySettlement(_),
            )
            | EncodeStatementTranscriptInvocationEnvelope::ResumeByKey => Err(pq_forms_refusal(
                ChainFormsOperationKind::EncodeStatementTranscript,
                payload.idempotency_key,
            )),
        }
    }

    fn encode_unsigned_intent_transcript(
        &self,
        _params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        Err(pq_forms_refusal(
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            payload.idempotency_key,
        ))
    }

    fn assemble_signed_intent(
        &self,
        _params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        Err(pq_forms_refusal(
            ChainFormsOperationKind::AssembleSignedIntent,
            payload.idempotency_key,
        ))
    }

    fn extract_signed_intent_transcript(
        &self,
        _params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        Err(pq_forms_refusal(
            ChainFormsOperationKind::ExtractSignedIntentTranscript,
            payload.idempotency_key,
        ))
    }
}

fn pq_forms_refusal(
    operation: ChainFormsOperationKind,
    key: StageIdempotencyKey,
) -> ChainFormsError {
    ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation,
            stage_key: ChainFormsStageKeyContext::Bound(key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    })
}

pub(super) fn build_real_hashing_call_deps() -> HashingCallDeps {
    let ct_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })
    .expect("valid CtMerkle settings");
    let ct_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(ct_settings),
    })
    .expect("valid CtMerkle declaration");
    let ct_port = Arc::new(CtMerkleHashingConcrete::new(
        CtMerkleHashingConcreteConstructorParams {
            settings: ct_settings,
            declaration: ct_decl.clone(),
        },
    ));
    let bao_settings = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )
    .expect("valid Blake3Bao settings")
    .settings;
    let bao_built = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload {
            settings: bao_settings,
        },
    )
    .expect("valid Blake3Bao concrete");

    HashingCallDeps {
        members: BTreeMap::from([
            (
                HashingIdentifier::CtMerkle,
                HashingCallMember {
                    declaration: ct_decl.member_declaration().clone(),
                    port: ct_port,
                },
            ),
            (HashingIdentifier::Blake3Bao, bao_built.member),
        ]),
    }
}

pub(super) fn build_real_signature_call_deps(accept_mldsa87_verify: bool) -> SignatureCallDeps {
    assert_eq!(ML_DSA_87_MEMBER_IDENTIFIER, SignatureIdentifier::MlDsa87);
    let p256_settings = admit_p256_settings(
        &AdmitP256SettingsDeps {},
        AdmitP256SettingsParams {},
        serde_json::json!({}),
    )
    .expect("valid P256 settings");
    let p256_concrete = P256SignatureConcrete::new(P256SignatureConcreteParams {
        settings: p256_settings,
    });
    let secp_settings = admit_secp256k1_settings(
        &AdmitSecp256k1SettingsDeps {},
        AdmitSecp256k1SettingsParams {},
        serde_json::json!({}),
    )
    .expect("valid Secp256k1 settings");
    let secp_decl = Secp256k1Declaration::new(Secp256k1DeclarationParams {
        settings: secp_settings.settings,
    });
    let secp_concrete = Secp256k1Concrete::new(Secp256k1ConcreteParams {
        declaration: secp_decl,
    });

    let mldsa_port: Arc<dyn ISignaturePort> = Arc::new(TestMlDsa87VerifyPort {
        accept_verify: accept_mldsa87_verify,
    });
    let p256_port: Arc<dyn ISignaturePort> = Arc::new(p256_concrete);
    let secp_port: Arc<dyn ISignaturePort> = Arc::new(secp_concrete);
    SignatureCallDeps {
        members: BTreeMap::from([
            (SignatureIdentifier::MlDsa87, mldsa_port),
            (SignatureIdentifier::P256, p256_port),
            (SignatureIdentifier::Secp256k1, secp_port),
        ]),
    }
}

pub(super) fn build_real_chain_forms_call_deps() -> ChainFormsCallDeps {
    let evm_settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
    let evm_port = Arc::new(EvmChainFormsConcrete::new(
        EvmChainFormsConcreteConstructorParams {
            settings: evm_settings,
        },
    ));
    let _pq_settings = admit_pq_chain_forms_settings(
        &AdmitPqChainFormsSettingsDeps {},
        AdmitPqChainFormsSettingsParams {
            member_identifier: ChainFormsIdentifier::Pq,
        },
        serde_json::json!({}),
    )
    .expect("valid Pq chain-forms settings");

    let evm_dyn: Arc<dyn IChainFormsPort> = evm_port;
    let pq_dyn: Arc<dyn IChainFormsPort> = Arc::new(TestPqChainFormsPort);
    ChainFormsCallDeps {
        members: BTreeMap::from([
            (ChainFormsIdentifier::Evm, evm_dyn),
            (ChainFormsIdentifier::Pq, pq_dyn),
        ]),
    }
}

pub(super) fn build_chain_call_deps_with_accounts(
    base_accounts: BTreeMap<PrincipalId, ChainAccountStateView>,
    pq_accounts: BTreeMap<PrincipalId, ChainAccountStateView>,
) -> (ChainCallDeps, SettlementReference, SettlementReference) {
    let ordinal = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams {
        ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
    })
    .expect("primary ordinal is valid");

    let base_default = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let base_ref = *base_default
        .tier_timeline()
        .tier_heads()
        .get(&SettlementTierIdentifier::Soft)
        .expect("base timeline has Finalized head");
    let base_state = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        accounts_by_principal: Some(base_accounts),
        ..Default::default()
    });
    let base_decl = base_state.member_declaration().clone();
    let base_sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        initial_state: Some(base_state),
    });

    let pq_default = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..Default::default()
    });
    let pq_ref = *pq_default
        .tier_timeline()
        .tier_heads()
        .get(&SettlementTierIdentifier::Soft)
        .expect("pq timeline has Finalized head");
    let pq_state = build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        accounts_by_principal: Some(pq_accounts),
        ..Default::default()
    });
    let pq_decl = pq_state.member_declaration().clone();
    let pq_sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        initial_state: Some(pq_state),
    });

    let deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
        endpoints: vec![
            ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
                endpoint_ordinal: ordinal,
                declaration: base_decl,
                port: Arc::new(base_sub),
            })
            .expect("valid base endpoint"),
            ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
                endpoint_ordinal: ordinal,
                declaration: pq_decl,
                port: Arc::new(pq_sub),
            })
            .expect("valid pq endpoint"),
        ],
    })
    .expect("valid chain call deps");

    (deps, base_ref, pq_ref)
}

pub(super) fn build_default_deps_and_params(
    accept_mldsa87_verify: bool,
    base_accounts: BTreeMap<PrincipalId, ChainAccountStateView>,
    pq_accounts: BTreeMap<PrincipalId, ChainAccountStateView>,
) -> (
    PublisherAuthorityIdentityDeps,
    PublisherAuthorityIdentityConcreteParams,
    PublisherAuthorityIdentityConcretePayload,
) {
    let hashing_deps = build_real_hashing_call_deps();
    let signature_deps = build_real_signature_call_deps(accept_mldsa87_verify);
    let chain_forms_deps = build_real_chain_forms_call_deps();
    let (chain_deps, _, _) = build_chain_call_deps_with_accounts(base_accounts, pq_accounts);
    let deps = build_publisher_authority_identity_deps(
        hashing_deps,
        signature_deps,
        chain_forms_deps,
        chain_deps,
        PublisherAuthorityIdentityDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_concrete_params(
        PublisherAuthorityIdentityConcreteParamsOverrides::default(),
    );
    let payload = build_publisher_authority_identity_concrete_payload(
        PublisherAuthorityIdentityConcretePayloadOverrides::default(),
    );
    (deps, params, payload)
}
