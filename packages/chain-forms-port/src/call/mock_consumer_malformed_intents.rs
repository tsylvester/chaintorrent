//! Shrinking `arb_malformed_*` explicit-nonce intent and single-use attachment consumer-contract checks for [`super::mock_consumer_malformed`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, arb_malformed_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, IntentActionKind, arb_malformed_claim_voucher_product,
    arb_malformed_signed_intent_product,
};

use crate::declaration::{
    ChainFormsPlanParams, ChainUnsignedIntentInputFormsOverrides,
    DeploymentAllocationSlotExpectation, arb_malformed_chain_intent_transcript_product,
    build_chain_unsigned_intent_input_forms,
};
use crate::port::{
    AssembleSignedIntentInputOverrides, AssembleSignedIntentParamsOverrides, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOperationParams,
    EncodeUnsignedIntentTranscriptInputOverrides, EncodeUnsignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptParamsOverrides,
    IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
    IntentSingleUseAttachmentsOverrides, build_assemble_signed_intent_input,
    build_assemble_signed_intent_params, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_extract_signed_intent_transcript_input,
    build_extract_signed_intent_transcript_params, build_intent_single_use_attachments,
};

use super::interface::ChainFormsCallDeps;
use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractParams,
    ChainFormsConsumerRegressionCase, InternalConsumerCountReturn,
};
use super::mock_consumer::{
    increment_consumer_cases, run_seeded_malformed_strategy, verify_consumer_case,
};

pub(super) fn run_intent_malformed_checks(
    call_deps: &ChainFormsCallDeps,
    params: ChainFormsConsumerContractParams,
    stage_key: StageIdempotencyKey,
    plan_params: ChainFormsPlanParams,
    caip2: Caip2ChainId,
    mut cases_verified: usize,
) -> InternalConsumerCountReturn {
    let identifier = params.declaration.identifier;
    let check = ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal;

    let unsigned_lock_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
                ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
            },
        ),
    );
    let caip2_tc = caip2.clone();
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_principal_id(identifier.principal_form()),
        move |bad_target| ChainFormsConsumerRegressionCase {
            check,
            operation_params: unsigned_lock_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_tc.clone()),
                            target_contract: Some(bad_target),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let caip2_ai = caip2.clone();
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_principal_id(identifier.principal_form()),
        move |bad_acting| ChainFormsConsumerRegressionCase {
            check,
            operation_params: unsigned_lock_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_ai.clone()),
                            acting_identity: Some(bad_acting),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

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
    let caip2_cv = caip2.clone();
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_claim_voucher_product(identifier.claim_voucher_form()),
        move |bad_voucher| ChainFormsConsumerRegressionCase {
            check,
            operation_params: claim_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2_cv.clone()),
                            action_kind: Some(IntentActionKind::ClaimEscrow),
                            single_use_attachments: Some(build_intent_single_use_attachments(
                                IntentSingleUseAttachmentsOverrides {
                                    deployment_allocation: Some(
                                        IntentDeploymentAllocationAttachment::Absent,
                                    ),
                                    claim_voucher: Some(
                                        IntentClaimVoucherAttachment::ClaimVoucher(bad_voucher),
                                    ),
                                },
                            )),
                            ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                        },
                    ),
                )),
            ),
            expected_single_use_count: 1,
        },
        cases_verified,
    )?;

    let reg_malformed_alloc = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
        material: SingleUseMaterial::Public(vec![0_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES]),
    })
    .expect("65-byte zeroed malformed allocation wrapper");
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
    verify_consumer_case(
        call_deps,
        identifier,
        ChainFormsConsumerRegressionCase {
            check,
            operation_params: reg_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                    build_encode_unsigned_intent_transcript_input(
                        EncodeUnsignedIntentTranscriptInputOverrides {
                            caip2_chain_id: Some(caip2),
                            action_kind: Some(IntentActionKind::RegisterDeployment),
                            single_use_attachments: Some(build_intent_single_use_attachments(
                                IntentSingleUseAttachmentsOverrides {
                                    deployment_allocation: Some(
                                        IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                            reg_malformed_alloc,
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
        },
    )?;
    cases_verified = increment_consumer_cases(cases_verified)?;

    let assemble_params = ChainFormsOperationParams::AssembleSignedIntent(
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            plan_params: Some(plan_params),
            expected_signed_intent_form: Some(identifier.signed_intent_form()),
            ..AssembleSignedIntentParamsOverrides::default()
        }),
    );
    cases_verified = run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_chain_intent_transcript_product(identifier.intent_transcript_form()),
        move |bad_intent_tr| ChainFormsConsumerRegressionCase {
            check,
            operation_params: assemble_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::AssembleSignedIntent(
                build_assemble_signed_intent_input(AssembleSignedIntentInputOverrides {
                    intent_transcript: Some(bad_intent_tr),
                    ..AssembleSignedIntentInputOverrides::default()
                }),
            )),
            expected_single_use_count: 0,
        },
        cases_verified,
    )?;

    let extract_params = ChainFormsOperationParams::ExtractSignedIntentTranscript(
        build_extract_signed_intent_transcript_params(
            ExtractSignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                accepted_signed_intent_form: Some(identifier.signed_intent_form()),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
            },
        ),
    );
    run_seeded_malformed_strategy(
        call_deps,
        params,
        arb_malformed_signed_intent_product(identifier.signed_intent_form()),
        move |bad_signed| ChainFormsConsumerRegressionCase {
            check,
            operation_params: extract_params,
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::ExtractSignedIntentTranscript(
                    build_extract_signed_intent_transcript_input(
                        ExtractSignedIntentTranscriptInputOverrides {
                            signed_intent: Some(bad_signed),
                        },
                    ),
                ),
            ),
            expected_single_use_count: 1,
        },
        cases_verified,
    )
}
