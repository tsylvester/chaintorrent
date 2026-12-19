//! Exhaustive unaccepted closed form-descriptor rejection cases across intent, signer-scheme, signed-intent, claim-voucher, and single-use wrapper families for [`super::mock_consumer_unaccepted`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_pq_key_commitment,
};

use crate::declaration::{
    ChainAssembleIntentInputFormsOverrides, ChainFormsDeclaration, ChainIntentSignerCommitmentForm,
    ChainIntentTranscriptConstructorParamsOverrides, ChainIntentTranscriptFormDescriptor,
    ChainUnsignedIntentInputFormsOverrides, DeploymentAllocationSlotExpectation,
    build_chain_assemble_intent_input_forms, build_chain_intent_transcript_product,
    build_chain_unsigned_intent_input_forms,
};
use crate::port::{
    AssembleSignedIntentInputOverrides, AssembleSignedIntentParamsOverrides, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOperationParams,
    EncodeUnsignedIntentTranscriptInputOverrides, EncodeUnsignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptParamsOverrides,
    IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
    IntentSignerKeyCommitmentInput, IntentSingleUseAttachmentsOverrides,
    build_assemble_signed_intent_input, build_assemble_signed_intent_params,
    build_encode_unsigned_intent_transcript_input, build_encode_unsigned_intent_transcript_params,
    build_extract_signed_intent_transcript_input, build_extract_signed_intent_transcript_params,
    build_intent_single_use_attachments,
};

use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerRegressionCase,
};
use super::mock_consumer_cases::{caip2_for, plan_for, principal_for};

pub(super) fn append_unaccepted_intent_descriptor_cases(
    declaration: ChainFormsDeclaration,
    stage_key: StageIdempotencyKey,
    cases: &mut Vec<ChainFormsConsumerRegressionCase>,
) {
    let identifier = declaration.identifier;
    let plan_params = plan_for(identifier);
    let check = ChainFormsConsumerContractCheck::UnacceptedDescriptorVariants;

    // Every unaccepted non-rotation SignatureSchemeId variant (`X33`)
    for scheme in SignatureSchemeId::ALL {
        if declaration.accepted_intent_signer_schemes.contains(&scheme) {
            continue;
        }
        let bounds = signature_byte_bounds_for_scheme(scheme);
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::AssembleSignedIntent(
                build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
                    plan_params: Some(plan_params),
                    input_forms: Some(build_chain_assemble_intent_input_forms(
                        ChainAssembleIntentInputFormsOverrides {
                            intent_transcript_form: Some(identifier.intent_transcript_form()),
                            action_kind: Some(IntentActionKind::Lock),
                            signer_scheme: Some(scheme),
                            signer_commitment_form: Some(
                                ChainIntentSignerCommitmentForm::PqAnchor(
                                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                                ),
                            ),
                            ..ChainAssembleIntentInputFormsOverrides::default()
                        },
                    )),
                    expected_signed_intent_form: Some(identifier.signed_intent_form()),
                }),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::AssembleSignedIntent(
                build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                    intent_transcript: Some(build_chain_intent_transcript_product(
                        ChainIntentTranscriptConstructorParamsOverrides {
                            form_descriptor: Some(identifier.intent_transcript_form()),
                            view: None,
                        },
                    )),
                    signer_key_commitment: Some(IntentSignerKeyCommitmentInput::PqAnchor(
                        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            ),
                            view: None,
                        }),
                    )),
                    signer_scheme: Some(scheme),
                    signature_bytes: Some(vec![0x44; bounds.min_bytes]),
                }),
            )),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted rotation-authority SignatureSchemeId variant (`X33`)
    for scheme in SignatureSchemeId::ALL {
        if declaration.rotation_authority_schemes.contains(&scheme) {
            continue;
        }
        let bounds = signature_byte_bounds_for_scheme(scheme);
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::AssembleSignedIntent(
                build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
                    plan_params: Some(plan_params),
                    input_forms: Some(build_chain_assemble_intent_input_forms(
                        ChainAssembleIntentInputFormsOverrides {
                            intent_transcript_form: Some(identifier.intent_transcript_form()),
                            action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                            signer_scheme: Some(scheme),
                            signer_commitment_form: Some(
                                ChainIntentSignerCommitmentForm::PqAnchor(
                                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                                ),
                            ),
                            ..ChainAssembleIntentInputFormsOverrides::default()
                        },
                    )),
                    expected_signed_intent_form: Some(identifier.signed_intent_form()),
                }),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::AssembleSignedIntent(
                build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                    intent_transcript: Some(build_chain_intent_transcript_product(
                        ChainIntentTranscriptConstructorParamsOverrides {
                            form_descriptor: Some(identifier.intent_transcript_form()),
                            view: None,
                        },
                    )),
                    signer_key_commitment: Some(IntentSignerKeyCommitmentInput::PqAnchor(
                        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            ),
                            view: None,
                        }),
                    )),
                    signer_scheme: Some(scheme),
                    signature_bytes: Some(vec![0x44; bounds.min_bytes]),
                }),
            )),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted ChainIntentTranscriptFormDescriptor variant
    for tr_form in ChainIntentTranscriptFormDescriptor::ALL {
        if declaration
            .accepted_intent_transcript_forms
            .contains(&tr_form)
        {
            continue;
        }
        let bounds = signature_byte_bounds_for_scheme(SignatureSchemeId::MlDsa87);
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::AssembleSignedIntent(
                build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
                    plan_params: Some(plan_params),
                    input_forms: Some(build_chain_assemble_intent_input_forms(
                        ChainAssembleIntentInputFormsOverrides {
                            intent_transcript_form: Some(tr_form),
                            word_layout: Some(identifier.word_layout()),
                            caip2_namespace: Some(identifier.caip2_namespace()),
                            target_contract_form: Some(identifier.principal_form()),
                            acting_identity_form: Some(identifier.principal_form()),
                            signer_scheme: Some(SignatureSchemeId::MlDsa87),
                            signer_commitment_form: Some(
                                ChainIntentSignerCommitmentForm::PqAnchor(
                                    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                                ),
                            ),
                            ..ChainAssembleIntentInputFormsOverrides::default()
                        },
                    )),
                    expected_signed_intent_form: Some(identifier.signed_intent_form()),
                }),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::AssembleSignedIntent(
                build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                    intent_transcript: Some(build_chain_intent_transcript_product(
                        ChainIntentTranscriptConstructorParamsOverrides {
                            form_descriptor: Some(tr_form),
                            view: None,
                        },
                    )),
                    signer_key_commitment: Some(IntentSignerKeyCommitmentInput::PqAnchor(
                        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            ),
                            view: None,
                        }),
                    )),
                    signer_scheme: Some(SignatureSchemeId::MlDsa87),
                    signature_bytes: Some(vec![0x44; bounds.min_bytes]),
                }),
            )),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted SignedIntentFormDescriptor variant + SignedIntentProduct recovery
    for si_form in SignedIntentFormDescriptor::ALL {
        if declaration.accepted_signed_intent_forms.contains(&si_form) {
            continue;
        }
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::ExtractSignedIntentTranscript(
                build_extract_signed_intent_transcript_params(
                    ExtractSignedIntentTranscriptParamsOverrides {
                        plan_params: Some(plan_params),
                        accepted_signed_intent_form: Some(si_form),
                        expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                    },
                ),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::ExtractSignedIntentTranscript(
                    build_extract_signed_intent_transcript_input(
                        ExtractSignedIntentTranscriptInputOverrides {
                            signed_intent: Some(build_signed_intent_product(
                                SignedIntentConstructorParamsOverrides {
                                    form_descriptor: Some(si_form),
                                    view: None,
                                },
                            )),
                        },
                    ),
                ),
            ),
            expected_single_use_count: 1,
        });
    }

    // Every unaccepted ClaimVoucherFormDescriptor variant + ClaimVoucherProduct recovery
    for cv_form in ClaimVoucherFormDescriptor::ALL {
        if declaration.accepted_claim_voucher_forms.contains(&cv_form) {
            continue;
        }
        let voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
            form_descriptor: Some(cv_form),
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
                                claim_voucher_form: Some(cv_form),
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

    // Secret-backed SingleUseWrapper on public RegisterDeployment slot + recovery
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let secret_su = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: vec![0x7B; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES],
            })
            .expect("valid secret wrapper"),
        ),
    })
    .expect("valid secret-backed single-use wrapper");
    cases.push(ChainFormsConsumerRegressionCase {
        check,
        operation_params: ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
            build_encode_unsigned_intent_transcript_params(
                EncodeUnsignedIntentTranscriptParamsOverrides {
                    plan_params: Some(plan_params),
                    input_forms: Some(build_chain_unsigned_intent_input_forms(
                        ChainUnsignedIntentInputFormsOverrides {
                            word_layout: Some(identifier.word_layout()),
                            action_kind: Some(IntentActionKind::RegisterDeployment),
                            allocation_slot: Some(
                                DeploymentAllocationSlotExpectation::SingleUseAllocation(
                                    DeploymentIdFormDescriptor::CanonicalBytes64,
                                ),
                            ),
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
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        secret_su,
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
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
