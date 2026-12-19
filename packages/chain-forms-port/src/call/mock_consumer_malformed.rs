//! Shrinking `arb_malformed_*` consumer-contract verification cases across consumed product forms for [`super::mock_consumer`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, arb_malformed_compatibility_statement_product,
    arb_malformed_deployment_hash_card_product, arb_malformed_release_compatibility_set_product,
};
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, arb_malformed_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, arb_malformed_content_terms_product,
    arb_malformed_payment_asset_id,
};
use protocol_products::envelope_and_pop_forms::{
    PopStatementFormDescriptor, arb_malformed_pop_statement_product,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainIdConstructorParams};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, arb_malformed_did_document_anchor,
    arb_malformed_handshake_key_commitment, arb_malformed_pq_key_commitment,
};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsPlanParams,
    ChainFormsPlanParamsOverrides, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainUnsignedIntentInputFormsOverrides,
    ContentTermsFormExpectation, HashCardFormExpectation, PaymentAssetFormExpectation,
    arb_malformed_chain_statement_transcript_product, build_chain_forms_plan_params,
    build_chain_unsigned_intent_input_forms,
};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams,
    DeliveryStatementTranscriptInputOverrides, DerivePrincipalInput,
    DerivePrincipalParamsOverrides, EncodeStatementTranscriptInput,
    EncodeStatementTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, EvmPrincipalBindingInputOverrides,
    IntentContentTermsAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentProtocolAttachmentsOverrides, IntentReleaseSetAttachment,
    IntentStatementTranscriptAttachment, PqPrincipalBindingInputOverrides,
    RecipientPopTranscriptInputOverrides, build_delivery_statement_transcript_input,
    build_derive_principal_params, build_encode_statement_transcript_params,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_params,
    build_evm_principal_binding_input, build_intent_protocol_attachments,
    build_pq_principal_binding_input, build_recipient_pop_transcript_input,
};

use super::interface::ChainFormsCallDeps;
use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractParams,
    ChainFormsConsumerRegressionCase, InternalConsumerCountReturn,
};
use super::mock_consumer::run_seeded_malformed_strategy;
use super::mock_consumer_malformed_intents::run_intent_malformed_checks;

fn fresh_malformed_case(
    operation_params: ChainFormsOperationParams,
    idempotency_key: StageIdempotencyKey,
    input: ChainFormsInput,
) -> ChainFormsConsumerRegressionCase {
    ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal,
        operation_params,
        idempotency_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(input),
        expected_single_use_count: 0,
    }
}

pub(super) fn run_all_seeded_malformed_checks(
    call_deps: &ChainFormsCallDeps,
    params: ChainFormsConsumerContractParams,
    stage_key: StageIdempotencyKey,
    mut cases_verified: usize,
) -> InternalConsumerCountReturn {
    let identifier = params.declaration.identifier;
    let release_form = match identifier {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(identifier),
        release_compatibility_form: Some(release_form),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: identifier.caip2_namespace(),
        chain_id: 42,
    })
    .expect("nonzero chain_id builds Caip2ChainId");
    let derive_params = ChainFormsOperationParams::DerivePrincipal(build_derive_principal_params(
        DerivePrincipalParamsOverrides {
            plan_params: Some(plan_params),
            expected_identity_form: Some(identifier.identity_form()),
            expected_compatibility_form: Some(
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            ),
            ..DerivePrincipalParamsOverrides::default()
        },
    ));
    if identifier == ChainFormsIdentifier::Evm {
        cases_verified = run_seeded_malformed_strategy(
            call_deps,
            params,
            arb_malformed_handshake_key_commitment(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            |bad_hk| {
                fresh_malformed_case(
                    derive_params,
                    stage_key,
                    ChainFormsInput::DerivePrincipal(DerivePrincipalInput::EvmAccount(
                        build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                            handshake_key_commitment: Some(bad_hk),
                            ..EvmPrincipalBindingInputOverrides::default()
                        }),
                    )),
                )
            },
            cases_verified,
        )?;
    }

    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_pq_key_commitment(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        |bad_pq| {
            let input = match identifier {
                ChainFormsIdentifier::Evm => DerivePrincipalInput::EvmAccount(
                    build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                        pq_key_commitment: Some(bad_pq),
                        ..EvmPrincipalBindingInputOverrides::default()
                    }),
                ),
                ChainFormsIdentifier::Pq => DerivePrincipalInput::PqNativePrincipal(
                    build_pq_principal_binding_input(PqPrincipalBindingInputOverrides {
                        pq_key_commitment: Some(bad_pq),
                        ..PqPrincipalBindingInputOverrides::default()
                    }),
                ),
            };
            fresh_malformed_case(
                derive_params,
                stage_key,
                ChainFormsInput::DerivePrincipal(input),
            )
        },
        cases_verified,
    )?;

    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_did_document_anchor(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        |bad_did| {
            let input = match identifier {
                ChainFormsIdentifier::Evm => DerivePrincipalInput::EvmAccount(
                    build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                        did_document_anchor: Some(bad_did),
                        ..EvmPrincipalBindingInputOverrides::default()
                    }),
                ),
                ChainFormsIdentifier::Pq => DerivePrincipalInput::PqNativePrincipal(
                    build_pq_principal_binding_input(PqPrincipalBindingInputOverrides {
                        did_document_anchor: Some(bad_did),
                        ..PqPrincipalBindingInputOverrides::default()
                    }),
                ),
            };
            fresh_malformed_case(
                derive_params,
                stage_key,
                ChainFormsInput::DerivePrincipal(input),
            )
        },
        cases_verified,
    )?;

    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_compatibility_statement_product(
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        ),
        |bad_compat| {
            let input = match identifier {
                ChainFormsIdentifier::Evm => DerivePrincipalInput::EvmAccount(
                    build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                        compatibility_statement: Some(bad_compat),
                        ..EvmPrincipalBindingInputOverrides::default()
                    }),
                ),
                ChainFormsIdentifier::Pq => DerivePrincipalInput::PqNativePrincipal(
                    build_pq_principal_binding_input(PqPrincipalBindingInputOverrides {
                        compatibility_statement: Some(bad_compat),
                        ..PqPrincipalBindingInputOverrides::default()
                    }),
                ),
            };
            fresh_malformed_case(
                derive_params,
                stage_key,
                ChainFormsInput::DerivePrincipal(input),
            )
        },
        cases_verified,
    )?;

    cases_verified = run_statement_and_attachment_malformed_checks(
        call_deps,
        params,
        stage_key,
        plan_params,
        &caip2,
        cases_verified,
    )?;

    run_intent_malformed_checks(
        call_deps,
        params,
        stage_key,
        plan_params,
        caip2,
        cases_verified,
    )
}

fn run_statement_and_attachment_malformed_checks(
    call_deps: &ChainFormsCallDeps,
    params: ChainFormsConsumerContractParams,
    stage_key: StageIdempotencyKey,
    plan_params: ChainFormsPlanParams,
    caip2: &Caip2ChainId,
    mut cases_verified: usize,
) -> InternalConsumerCountReturn {
    let identifier = params.declaration.identifier;
    let release_form = plan_params.release_compatibility_form;
    let check = ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal;

    let stmt_tr_form = ChainStatementTranscriptFormDescriptor::Delivery(match identifier {
        ChainFormsIdentifier::Evm => ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
        ChainFormsIdentifier::Pq => ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
    });
    let del_params = ChainFormsOperationParams::EncodeStatementTranscript(
        build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            expected_transcript_form: Some(stmt_tr_form),
            ..EncodeStatementTranscriptParamsOverrides::default()
        }),
    );
    let caip2_del = caip2.clone();
    let compat_for_del =
        build_pq_principal_binding_input(PqPrincipalBindingInputOverrides::default())
            .compatibility_statement;
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_delivery_statement_product(
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        ),
        move |bad_stmt| ChainFormsConsumerRegressionCase {
            check,
            operation_params: del_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeStatementTranscript(
                    EncodeStatementTranscriptInput::DeliverySettlement(
                        build_delivery_statement_transcript_input(
                            DeliveryStatementTranscriptInputOverrides {
                                caip2_chain_id: Some(caip2_del.clone()),
                                compatibility_statement: Some(compat_for_del.clone()),
                                delivery_statement: Some(bad_stmt),
                            },
                        ),
                    ),
                ),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let pop_tr_form = ChainStatementTranscriptFormDescriptor::RecipientPop(match identifier {
        ChainFormsIdentifier::Evm => ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
        ChainFormsIdentifier::Pq => ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey,
    });
    let pop_params = ChainFormsOperationParams::EncodeStatementTranscript(
        build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            expected_transcript_form: Some(pop_tr_form),
            ..EncodeStatementTranscriptParamsOverrides::default()
        }),
    );
    let caip2_pop = caip2.clone();
    let compat_for_pop =
        build_pq_principal_binding_input(PqPrincipalBindingInputOverrides::default())
            .compatibility_statement;
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_pop_statement_product(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        move |bad_pop| ChainFormsConsumerRegressionCase {
            check,
            operation_params: pop_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeStatementTranscript(
                    EncodeStatementTranscriptInput::RecipientPopRegistration(
                        build_recipient_pop_transcript_input(
                            RecipientPopTranscriptInputOverrides {
                                caip2_chain_id: Some(caip2_pop.clone()),
                                compatibility_statement: Some(compat_for_pop.clone()),
                                pop_statement: Some(bad_pop),
                            },
                        ),
                    ),
                ),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let unsigned_tr_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
            },
        ),
    );
    let caip2_u1 = caip2.clone();
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_chain_statement_transcript_product(stmt_tr_form),
        move |bad_st_tr| ChainFormsConsumerRegressionCase {
            check,
            operation_params: unsigned_tr_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_u1.clone()),
                            protocol_attachments: Some(build_intent_protocol_attachments(
                                IntentProtocolAttachmentsOverrides {
                                    statement_transcript: Some(
                                        IntentStatementTranscriptAttachment::Transcript(bad_st_tr),
                                    ),
                                    ..IntentProtocolAttachmentsOverrides::default()
                                },
                            )),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let caip2_u2 = caip2.clone();
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_release_compatibility_set_product(release_form),
        move |bad_rel| ChainFormsConsumerRegressionCase {
            check,
            operation_params: unsigned_tr_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_u2.clone()),
                            protocol_attachments: Some(build_intent_protocol_attachments(
                                IntentProtocolAttachmentsOverrides {
                                    release_compatibility_set: Some(
                                        IntentReleaseSetAttachment::AdmittedSet(bad_rel),
                                    ),
                                    ..IntentProtocolAttachmentsOverrides::default()
                                },
                            )),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let hc_form = DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder;
    let hc_only_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(identifier),
        release_compatibility_form: Some(release_form),
        expected_hash_card_form: Some(HashCardFormExpectation::Required(hc_form)),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let hc_only_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(hc_only_plan),
                input_forms: Some(build_chain_unsigned_intent_input_forms(
                    ChainUnsignedIntentInputFormsOverrides {
                        word_layout: Some(identifier.word_layout()),
                        hash_card_form: Some(HashCardFormExpectation::Required(hc_form)),
                        ..ChainUnsignedIntentInputFormsOverrides::default()
                    },
                )),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
            },
        ),
    );
    let caip2_hc = caip2.clone();
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_deployment_hash_card_product(hc_form),
        move |bad_hc| ChainFormsConsumerRegressionCase {
            check,
            operation_params: hc_only_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_hc.clone()),
                            protocol_attachments: Some(build_intent_protocol_attachments(
                                IntentProtocolAttachmentsOverrides {
                                    hash_card: Some(IntentHashCardAttachment::HashCard(bad_hc)),
                                    ..IntentProtocolAttachmentsOverrides::default()
                                },
                            )),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let ct_only_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(identifier),
        release_compatibility_form: Some(release_form),
        expected_content_terms_form: Some(ContentTermsFormExpectation::Required(
            ContentTermsFormDescriptor::RightsHolder,
        )),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let ct_only_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(ct_only_plan),
                input_forms: Some(build_chain_unsigned_intent_input_forms(
                    ChainUnsignedIntentInputFormsOverrides {
                        word_layout: Some(identifier.word_layout()),
                        content_terms_form: Some(ContentTermsFormExpectation::Required(
                            ContentTermsFormDescriptor::RightsHolder,
                        )),
                        ..ChainUnsignedIntentInputFormsOverrides::default()
                    },
                )),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
            },
        ),
    );
    let caip2_ct = caip2.clone();
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_content_terms_product(ContentTermsFormDescriptor::RightsHolder),
        move |bad_ct| ChainFormsConsumerRegressionCase {
            check,
            operation_params: ct_only_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_ct.clone()),
                            protocol_attachments: Some(build_intent_protocol_attachments(
                                IntentProtocolAttachmentsOverrides {
                                    content_terms: Some(IntentContentTermsAttachment::Terms(
                                        bad_ct,
                                    )),
                                    ..IntentProtocolAttachmentsOverrides::default()
                                },
                            )),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let pa_only_plan = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(identifier),
        release_compatibility_form: Some(release_form),
        expected_payment_asset_form: Some(PaymentAssetFormExpectation::Required(
            PaymentAssetIdFormDescriptor::Digest,
        )),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let pa_only_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(pa_only_plan),
                input_forms: Some(build_chain_unsigned_intent_input_forms(
                    ChainUnsignedIntentInputFormsOverrides {
                        word_layout: Some(identifier.word_layout()),
                        payment_asset_form: Some(PaymentAssetFormExpectation::Required(
                            PaymentAssetIdFormDescriptor::Digest,
                        )),
                        ..ChainUnsignedIntentInputFormsOverrides::default()
                    },
                )),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
            },
        ),
    );
    let caip2_pa = caip2.clone();
    run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_payment_asset_id(PaymentAssetIdFormDescriptor::Digest),
        move |bad_pa| ChainFormsConsumerRegressionCase {
            check,
            operation_params: pa_only_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_pa.clone()),
                            protocol_attachments: Some(build_intent_protocol_attachments(
                                IntentProtocolAttachmentsOverrides {
                                    payment_asset: Some(
                                        IntentPaymentAssetAttachment::PaymentAsset(bad_pa),
                                    ),
                                    ..IntentProtocolAttachmentsOverrides::default()
                                },
                            )),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )
}
