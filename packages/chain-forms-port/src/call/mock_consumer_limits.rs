//! Exact signature-envelope bounds, out-of-bound value refusals, and stateless `ResumeByKey` consumer-contract test cases for [`super::mock_consumer`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    build_claim_voucher_product, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ChainAssembleIntentInputFormsOverrides, ChainFormsDeclaration, ChainFormsIdentifier,
    ChainFormsPlanParams, ChainIntentTranscriptConstructorParamsOverrides,
    ChainUnsignedIntentInputFormsOverrides, DeploymentAllocationSlotExpectation,
    build_chain_assemble_intent_input_forms, build_chain_intent_transcript_product,
    build_chain_unsigned_intent_input_forms,
};
use crate::port::{
    AssembleSignedIntentInputOverrides, AssembleSignedIntentParamsOverrides, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOperationParams, DerivePrincipalParamsOverrides,
    EncodeStatementTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, ExtractSignedIntentTranscriptParamsOverrides,
    IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
    IntentSingleUseAttachmentsOverrides, build_assemble_signed_intent_input,
    build_assemble_signed_intent_params, build_derive_principal_params,
    build_encode_statement_transcript_params, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_extract_signed_intent_transcript_params,
    build_intent_single_use_attachments,
};

use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerRegressionCase,
};
use super::mock_consumer_cases::{
    caip2_for, plan_for, principal_for, signer_commitment_for, valid_allocation_wrapper,
};

fn build_signature_length_case(
    check: ChainFormsConsumerContractCheck,
    identifier: ChainFormsIdentifier,
    plan_params: ChainFormsPlanParams,
    stage_key: StageIdempotencyKey,
    scheme: SignatureSchemeId,
    sig_len: usize,
) -> ChainFormsConsumerRegressionCase {
    let signer = signer_commitment_for(identifier, scheme, 0x63);
    let assemble_params = ChainFormsOperationParams::AssembleSignedIntent(
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_assemble_intent_input_forms(
                ChainAssembleIntentInputFormsOverrides {
                    intent_transcript_form: Some(identifier.intent_transcript_form()),
                    signer_scheme: Some(scheme),
                    signer_commitment_form: Some(signer.form),
                    ..ChainAssembleIntentInputFormsOverrides::default()
                },
            )),
            expected_signed_intent_form: Some(identifier.signed_intent_form()),
        }),
    );
    ChainFormsConsumerRegressionCase {
        check,
        operation_params: assemble_params,
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::AssembleSignedIntent(
            build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                intent_transcript: Some(build_chain_intent_transcript_product(
                    ChainIntentTranscriptConstructorParamsOverrides {
                        form_descriptor: Some(identifier.intent_transcript_form()),
                        view: None,
                    },
                )),
                signer_key_commitment: Some(signer.commitment),
                signer_scheme: Some(scheme),
                signature_bytes: Some(vec![0x77; sig_len]),
            }),
        )),
        expected_single_use_count: 0,
    }
}

pub(super) fn build_accepted_signature_boundary_cases(
    declaration: ChainFormsDeclaration,
    stage_key: StageIdempotencyKey,
) -> Vec<ChainFormsConsumerRegressionCase> {
    let identifier = declaration.identifier;
    let plan_params = plan_for(identifier);
    let mut cases = Vec::new();
    for &scheme in declaration.accepted_intent_signer_schemes {
        let sig_bounds = signature_byte_bounds_for_scheme(scheme);
        cases.push(build_signature_length_case(
            ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
            identifier,
            plan_params,
            stage_key,
            scheme,
            sig_bounds.min_bytes,
        ));
        if sig_bounds.max_bytes != sig_bounds.min_bytes {
            cases.push(build_signature_length_case(
                ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
                identifier,
                plan_params,
                stage_key,
                scheme,
                sig_bounds.max_bytes,
            ));
        }
    }
    cases
}

pub(super) fn build_outside_declared_limits_cases(
    declaration: ChainFormsDeclaration,
    stage_key: StageIdempotencyKey,
) -> Vec<ChainFormsConsumerRegressionCase> {
    let identifier = declaration.identifier;
    let plan_params = plan_for(identifier);
    let reg_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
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
    );
    let zero_expiry_case = ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
        operation_params: reg_params,
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(caip2_for(identifier, 9)),
                        target_contract: Some(principal_for(identifier, 0x31)),
                        acting_identity: Some(principal_for(identifier, 0x32)),
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        expires_at_unix_seconds: Some(0),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        valid_allocation_wrapper(0x88),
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
    };

    let claim_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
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
    );
    let empty_payload_case = ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
        operation_params: claim_params,
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(caip2_for(identifier, 9)),
                        target_contract: Some(principal_for(identifier, 0x31)),
                        acting_identity: Some(principal_for(identifier, 0x32)),
                        action_kind: Some(IntentActionKind::ClaimEscrow),
                        call_payload: Some(Vec::new()),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::Absent,
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::ClaimVoucher(
                                    build_claim_voucher_product(
                                        ClaimVoucherConstructorParamsOverrides {
                                            form_descriptor: Some(identifier.claim_voucher_form()),
                                            view: None,
                                        },
                                    ),
                                )),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        ),
        expected_single_use_count: 1,
    };

    let lock_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
            },
        ),
    );
    let oversized_payload_case = ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
        operation_params: lock_params,
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(caip2_for(identifier, 9)),
                        target_contract: Some(principal_for(identifier, 0x31)),
                        acting_identity: Some(principal_for(identifier, 0x32)),
                        call_payload: Some(vec![
                            0x55;
                            MAX_INTENT_CALL_PAYLOAD_BYTES.saturating_add(1)
                        ]),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        ),
        expected_single_use_count: 0,
    };

    let mut cases = vec![zero_expiry_case, empty_payload_case, oversized_payload_case];
    for &scheme in declaration.accepted_intent_signer_schemes {
        let sig_bounds = signature_byte_bounds_for_scheme(scheme);
        if sig_bounds.min_bytes > 0 {
            cases.push(build_signature_length_case(
                ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
                identifier,
                plan_params,
                stage_key,
                scheme,
                sig_bounds.min_bytes.saturating_sub(1),
            ));
        }
        cases.push(build_signature_length_case(
            ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
            identifier,
            plan_params,
            stage_key,
            scheme,
            sig_bounds.max_bytes.saturating_add(1),
        ));
    }
    cases
}

pub(super) fn build_stateless_resume_cases(
    identifier: ChainFormsIdentifier,
    stage_key: StageIdempotencyKey,
) -> Vec<ChainFormsConsumerRegressionCase> {
    let plan_params = plan_for(identifier);
    let op_list = [
        ChainFormsOperationParams::DerivePrincipal(build_derive_principal_params(
            DerivePrincipalParamsOverrides {
                plan_params: Some(plan_params),
                expected_identity_form: Some(identifier.identity_form()),
                ..DerivePrincipalParamsOverrides::default()
            },
        )),
        ChainFormsOperationParams::EncodeStatementTranscript(
            build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                ..EncodeStatementTranscriptParamsOverrides::default()
            }),
        ),
        ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
            build_encode_unsigned_intent_transcript_params(
                EncodeUnsignedIntentTranscriptParamsOverrides {
                    plan_params: Some(plan_params),
                    expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                    ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
                },
            ),
        ),
        ChainFormsOperationParams::AssembleSignedIntent(build_assemble_signed_intent_params(
            AssembleSignedIntentParamsOverrides {
                plan_params: Some(plan_params),
                expected_signed_intent_form: Some(identifier.signed_intent_form()),
                ..AssembleSignedIntentParamsOverrides::default()
            },
        )),
        ChainFormsOperationParams::ExtractSignedIntentTranscript(
            build_extract_signed_intent_transcript_params(
                ExtractSignedIntentTranscriptParamsOverrides {
                    plan_params: Some(plan_params),
                    accepted_signed_intent_form: Some(identifier.signed_intent_form()),
                    expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                },
            ),
        ),
    ];
    op_list
        .into_iter()
        .map(|operation_params| ChainFormsConsumerRegressionCase {
            check: ChainFormsConsumerContractCheck::StatelessResumeKeyMismatch,
            operation_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::ResumeByKey,
            expected_single_use_count: 0,
        })
        .collect()
}
