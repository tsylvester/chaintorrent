//! Exhaustive unaccepted closed form-descriptor rejection cases across statement, addressing, word-layout, namespace, and asset-root families for [`super::mock_consumer`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, build_compatibility_statement_product,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    build_pop_statement_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimVoucherConstructorParamsOverrides, IntentActionKind, build_caip2_chain_id,
    build_claim_voucher_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclaration, ChainFormsIdentifier,
    ChainFormsPlanParams, ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptFormDescriptor, ChainUnsignedIntentInputFormsOverrides,
    ChainWordLayout, DeliveryStatementInputForms, DeliveryStatementInputFormsOverrides,
    RecipientPopInputFormsOverrides, build_chain_unsigned_intent_input_forms,
    build_delivery_statement_input_forms, build_recipient_pop_input_forms,
};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams,
    DeliveryStatementTranscriptInputOverrides, EncodeStatementTranscriptInput,
    EncodeStatementTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, IntentClaimVoucherAttachment,
    IntentDeploymentAllocationAttachment, IntentSingleUseAttachmentsOverrides,
    RecipientPopTranscriptInputOverrides, build_delivery_statement_transcript_input,
    build_encode_statement_transcript_params, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_intent_single_use_attachments,
    build_recipient_pop_transcript_input,
};

use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerRegressionCase,
    InternalAcceptedDeliveryForms,
};
use super::mock_consumer_cases::{caip2_for, plan_for, principal_for, principal_for_form};
use super::mock_consumer_unaccepted_identity::append_unaccepted_identity_cases;
use super::mock_consumer_unaccepted_intents::append_unaccepted_intent_descriptor_cases;

fn accepted_delivery_statement_for(
    identifier: ChainFormsIdentifier,
) -> InternalAcceptedDeliveryForms {
    let tr_form = match identifier {
        ChainFormsIdentifier::Evm => ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
        ChainFormsIdentifier::Pq => ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
    };
    InternalAcceptedDeliveryForms {
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        transcript_form: ChainStatementTranscriptFormDescriptor::Delivery(tr_form),
    }
}

fn default_pop_transcript_for(
    identifier: ChainFormsIdentifier,
) -> ChainStatementTranscriptFormDescriptor {
    ChainStatementTranscriptFormDescriptor::RecipientPop(match identifier {
        ChainFormsIdentifier::Evm => ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
        ChainFormsIdentifier::Pq => ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey,
    })
}

fn caip2_for_namespace(namespace: Caip2ChainNamespace, chain_id: u64) -> Caip2ChainId {
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(namespace),
        chain_id: Some(chain_id),
    })
}

fn delivery_unaccepted_case(
    identifier: ChainFormsIdentifier,
    plan_params: ChainFormsPlanParams,
    stage_key: StageIdempotencyKey,
    forms: DeliveryStatementInputForms,
    expected_transcript_form: ChainStatementTranscriptFormDescriptor,
) -> ChainFormsConsumerRegressionCase {
    ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::UnacceptedDescriptorVariants,
        operation_params: ChainFormsOperationParams::EncodeStatementTranscript(
            build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                input_forms: Some(ChainStatementInputForms::DeliveryStatement(forms)),
                expected_compatibility_form: Some(forms.compatibility_statement_form),
                expected_transcript_form: Some(expected_transcript_form),
            }),
        ),
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::EncodeStatementTranscript(
            EncodeStatementTranscriptInput::DeliverySettlement(
                build_delivery_statement_transcript_input(
                    DeliveryStatementTranscriptInputOverrides {
                        caip2_chain_id: Some(caip2_for(identifier, 11)),
                        compatibility_statement: Some(build_compatibility_statement_product(
                            CompatibilityStatementConstructorParamsOverrides {
                                form_descriptor: Some(forms.compatibility_statement_form),
                                view: None,
                            },
                        )),
                        delivery_statement: Some(build_delivery_statement_product(
                            DeliveryStatementConstructorParamsOverrides {
                                form_descriptor: Some(forms.statement_form),
                                view: None,
                            },
                        )),
                    },
                ),
            ),
        )),
        expected_single_use_count: 0,
    }
}

fn append_unaccepted_statement_and_address_cases(
    declaration: ChainFormsDeclaration,
    stage_key: StageIdempotencyKey,
    cases: &mut Vec<ChainFormsConsumerRegressionCase>,
) {
    let identifier = declaration.identifier;
    let plan_params = plan_for(identifier);
    let check = ChainFormsConsumerContractCheck::UnacceptedDescriptorVariants;
    let accepted = accepted_delivery_statement_for(identifier);
    let accepted_stmt_form = accepted.statement_form;
    let accepted_stmt_tr_form = accepted.transcript_form;
    let pop_tr_form = default_pop_transcript_for(identifier);

    // Every unaccepted PrincipalIdFormDescriptor variant + ClaimVoucher recovery (`LC04`)
    for bad_principal_form in PrincipalIdFormDescriptor::ALL {
        if bad_principal_form == declaration.principal_form {
            continue;
        }
        let voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(identifier.claim_voucher_form()),
            view: None,
        });
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
                build_encode_unsigned_intent_transcript_params(
                    EncodeUnsignedIntentTranscriptParamsOverrides {
                        plan_params: Some(plan_params),
                        input_forms: Some(build_chain_unsigned_intent_input_forms(
                            ChainUnsignedIntentInputFormsOverrides {
                                word_layout: Some(identifier.word_layout()),
                                action_kind: Some(IntentActionKind::ClaimEscrow),
                                ..ChainUnsignedIntentInputFormsOverrides::default()
                            },
                        )),
                        expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                    },
                ),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_for(identifier, 7)),
                            target_contract: Some(principal_for_form(bad_principal_form, 0x33)),
                            acting_identity: Some(principal_for(identifier, 0x44)),
                            action_kind: Some(IntentActionKind::ClaimEscrow),
                            single_use_attachments: Some(build_intent_single_use_attachments(
                                IntentSingleUseAttachmentsOverrides {
                                    deployment_allocation: Some(
                                        IntentDeploymentAllocationAttachment::Absent,
                                    ),
                                    claim_voucher: Some(
                                        IntentClaimVoucherAttachment::ClaimVoucher(voucher),
                                    ),
                                },
                            )),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 1,
        });
    }

    // Every unaccepted EntitlementIdFormDescriptor variant (`LC04`)
    for bad_entitlement_form in EntitlementIdFormDescriptor::ALL {
        if bad_entitlement_form == declaration.entitlement_form {
            continue;
        }
        let forms = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            statement_form: Some(accepted_stmt_form),
            word_layout: Some(identifier.word_layout()),
            source_entitlement_form: Some(bad_entitlement_form),
            target_entitlement_form: Some(bad_entitlement_form),
            ..DeliveryStatementInputFormsOverrides::default()
        });
        cases.push(delivery_unaccepted_case(
            identifier,
            plan_params,
            stage_key,
            forms,
            accepted_stmt_tr_form,
        ));
    }

    // Every unaccepted ChainWordLayout variant (`BS33`)
    for bad_layout in ChainWordLayout::ALL {
        if bad_layout == declaration.word_layout {
            continue;
        }
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
                build_encode_unsigned_intent_transcript_params(
                    EncodeUnsignedIntentTranscriptParamsOverrides {
                        plan_params: Some(plan_params),
                        input_forms: Some(build_chain_unsigned_intent_input_forms(
                            ChainUnsignedIntentInputFormsOverrides {
                                caip2_namespace: Some(identifier.caip2_namespace()),
                                word_layout: Some(bad_layout),
                                target_contract_form: Some(identifier.principal_form()),
                                acting_identity_form: Some(identifier.principal_form()),
                                claim_voucher_form: Some(identifier.claim_voucher_form()),
                                ..ChainUnsignedIntentInputFormsOverrides::default()
                            },
                        )),
                        expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                    },
                ),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_for(identifier, 7)),
                            target_contract: Some(principal_for(identifier, 0x33)),
                            acting_identity: Some(principal_for(identifier, 0x44)),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted Caip2ChainNamespace variant (`BS32`)
    for bad_ns in Caip2ChainNamespace::ALL {
        if bad_ns == declaration.caip2_namespace {
            continue;
        }
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
                build_encode_unsigned_intent_transcript_params(
                    EncodeUnsignedIntentTranscriptParamsOverrides {
                        plan_params: Some(plan_params),
                        expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                        ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
                    },
                ),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_for_namespace(bad_ns, 7)),
                            target_contract: Some(principal_for(identifier, 0x33)),
                            acting_identity: Some(principal_for(identifier, 0x44)),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted DeliveryStatementFormDescriptor variant
    for stmt_form in DeliveryStatementFormDescriptor::ALL {
        if declaration
            .accepted_delivery_statement_forms
            .contains(&stmt_form)
        {
            continue;
        }
        let (purpose, new_interval_form) = if stmt_form.admits_purpose(DeliveryPurpose::Mint) {
            (
                DeliveryPurpose::Mint,
                IntervalIndexFormDescriptor::GenesisZero,
            )
        } else {
            (
                DeliveryPurpose::Resale,
                IntervalIndexFormDescriptor::PostGenesisPositive,
            )
        };
        let forms = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            statement_form: Some(stmt_form),
            purpose: Some(purpose),
            word_layout: Some(identifier.word_layout()),
            old_interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
            new_interval_form: Some(new_interval_form),
            ..DeliveryStatementInputFormsOverrides::default()
        });
        cases.push(delivery_unaccepted_case(
            identifier,
            plan_params,
            stage_key,
            forms,
            accepted_stmt_tr_form,
        ));
    }

    // Every unaccepted PopStatementFormDescriptor variant
    let valid_pop_pq_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: None,
    });
    for pop_form in PopStatementFormDescriptor::ALL {
        if declaration.accepted_pop_statement_forms.contains(&pop_form) {
            continue;
        }
        let forms = build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
            pop_form: Some(pop_form),
            word_layout: Some(identifier.word_layout()),
            ..RecipientPopInputFormsOverrides::default()
        });
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::EncodeStatementTranscript(
                build_encode_statement_transcript_params(
                    EncodeStatementTranscriptParamsOverrides {
                        plan_params: Some(plan_params),
                        input_forms: Some(ChainStatementInputForms::RecipientPopRegistration(
                            forms,
                        )),
                        expected_compatibility_form: Some(forms.compatibility_statement_form),
                        expected_transcript_form: Some(pop_tr_form),
                    },
                ),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeStatementTranscript(
                    EncodeStatementTranscriptInput::RecipientPopRegistration(
                        build_recipient_pop_transcript_input(
                            RecipientPopTranscriptInputOverrides {
                                caip2_chain_id: Some(caip2_for(identifier, 11)),
                                compatibility_statement: Some(
                                    build_compatibility_statement_product(
                                        CompatibilityStatementConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                forms.compatibility_statement_form,
                                            ),
                                            view: None,
                                        },
                                    ),
                                ),
                                registry_contract: Some(principal_for(identifier, 0x45)),
                                registrant_pq_key_commitment: Some(valid_pop_pq_anchor.clone()),
                                pop_statement: Some(build_pop_statement_product(
                                    PopStatementProductConstructorParamsOverrides {
                                        form_descriptor: Some(pop_form),
                                        view: None,
                                    },
                                )),
                            },
                        ),
                    ),
                ),
            ),
            expected_single_use_count: 0,
        });
    }

    // Unaccepted registry_contract principal width on RecipientPopRegistration (`LC04`)
    let accepted_pop_forms = build_recipient_pop_input_forms(RecipientPopInputFormsOverrides {
        pop_form: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        word_layout: Some(identifier.word_layout()),
        ..RecipientPopInputFormsOverrides::default()
    });
    for bad_principal_form in PrincipalIdFormDescriptor::ALL {
        if bad_principal_form == declaration.principal_form {
            continue;
        }
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::EncodeStatementTranscript(
                build_encode_statement_transcript_params(
                    EncodeStatementTranscriptParamsOverrides {
                        plan_params: Some(plan_params),
                        input_forms: Some(ChainStatementInputForms::RecipientPopRegistration(
                            accepted_pop_forms,
                        )),
                        expected_compatibility_form: Some(
                            accepted_pop_forms.compatibility_statement_form,
                        ),
                        expected_transcript_form: Some(pop_tr_form),
                    },
                ),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeStatementTranscript(
                    EncodeStatementTranscriptInput::RecipientPopRegistration(
                        build_recipient_pop_transcript_input(
                            RecipientPopTranscriptInputOverrides {
                                caip2_chain_id: Some(caip2_for(identifier, 11)),
                                compatibility_statement: Some(
                                    build_compatibility_statement_product(
                                        CompatibilityStatementConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                accepted_pop_forms.compatibility_statement_form,
                                            ),
                                            view: None,
                                        },
                                    ),
                                ),
                                registry_contract: Some(principal_for_form(
                                    bad_principal_form,
                                    0x45,
                                )),
                                registrant_pq_key_commitment: Some(valid_pop_pq_anchor.clone()),
                                pop_statement: Some(build_pop_statement_product(
                                    PopStatementProductConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                                        ),
                                        view: None,
                                    },
                                )),
                            },
                        ),
                    ),
                ),
            ),
            expected_single_use_count: 0,
        });
    }

    // Non-InitialMlDsa87Anchor registrant_pq_key_commitment on RecipientPopRegistration
    for bad_pq_form in PqKeyCommitmentFormDescriptor::ALL {
        if bad_pq_form == PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
            continue;
        }
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::EncodeStatementTranscript(
                build_encode_statement_transcript_params(
                    EncodeStatementTranscriptParamsOverrides {
                        plan_params: Some(plan_params),
                        input_forms: Some(ChainStatementInputForms::RecipientPopRegistration(
                            accepted_pop_forms,
                        )),
                        expected_compatibility_form: Some(
                            accepted_pop_forms.compatibility_statement_form,
                        ),
                        expected_transcript_form: Some(pop_tr_form),
                    },
                ),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeStatementTranscript(
                    EncodeStatementTranscriptInput::RecipientPopRegistration(
                        build_recipient_pop_transcript_input(
                            RecipientPopTranscriptInputOverrides {
                                caip2_chain_id: Some(caip2_for(identifier, 11)),
                                compatibility_statement: Some(
                                    build_compatibility_statement_product(
                                        CompatibilityStatementConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                accepted_pop_forms.compatibility_statement_form,
                                            ),
                                            view: None,
                                        },
                                    ),
                                ),
                                registry_contract: Some(principal_for(identifier, 0x45)),
                                registrant_pq_key_commitment: Some(build_pq_key_commitment(
                                    PqKeyCommitmentConstructorParamsOverrides {
                                        form_descriptor: Some(bad_pq_form),
                                        view: None,
                                    },
                                )),
                                pop_statement: Some(build_pop_statement_product(
                                    PopStatementProductConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                                        ),
                                        view: None,
                                    },
                                )),
                            },
                        ),
                    ),
                ),
            ),
            expected_single_use_count: 0,
        });
    }

    // Grant disallowed under IdentityScope::Entitlement
    let alt_d_tr_form = ChainStatementTranscriptFormDescriptor::Delivery(match identifier {
        ChainFormsIdentifier::Evm => {
            ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive
        }
        ChainFormsIdentifier::Pq => {
            ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive
        }
    });
    let grant_forms = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint),
        purpose: Some(DeliveryPurpose::Grant),
        word_layout: Some(identifier.word_layout()),
        ..DeliveryStatementInputFormsOverrides::default()
    });
    cases.push(delivery_unaccepted_case(
        identifier,
        plan_params,
        stage_key,
        grant_forms,
        alt_d_tr_form,
    ));

    // Every unaccepted asset-root CommitmentSchemeId variant (`CR-09`)
    for scheme_id in CommitmentSchemeId::ALL {
        if declaration.accepted_asset_root_schemes.contains(&scheme_id) {
            continue;
        }
        let forms = build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            statement_form: Some(accepted_stmt_form),
            word_layout: Some(identifier.word_layout()),
            asset_root_form: Some(MerkleRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            ..DeliveryStatementInputFormsOverrides::default()
        });
        cases.push(delivery_unaccepted_case(
            identifier,
            plan_params,
            stage_key,
            forms,
            accepted_stmt_tr_form,
        ));
    }
}

pub(super) fn build_unaccepted_descriptor_cases(
    declaration: ChainFormsDeclaration,
    stage_key: StageIdempotencyKey,
) -> Vec<ChainFormsConsumerRegressionCase> {
    let mut cases = Vec::new();
    append_unaccepted_statement_and_address_cases(declaration, stage_key, &mut cases);
    append_unaccepted_identity_cases(declaration, stage_key, &mut cases);
    append_unaccepted_intent_descriptor_cases(declaration, stage_key, &mut cases);
    cases
}
