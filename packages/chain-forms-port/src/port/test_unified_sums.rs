//! Unit tests for [`super`] unified five-operation `ChainFormsInput`, `ChainFormsInvocationEnvelope`, and `ChainFormsOutput` sums across constant-time `test-support` equality and `Send + Sync + 'static` thread-safety bounds.

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use super::{
    AssembleSignedIntentInputOverrides, AssembleSignedIntentOutputOverrides, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOutput, DeliveryStatementTranscriptInputOverrides,
    DerivePrincipalInput, DerivePrincipalOutputOverrides, EncodeStatementTranscriptInput,
    EncodeStatementTranscriptOutputOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptOutputOverrides, EvmPrincipalBindingInputOverrides,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptOutputOverrides,
    IChainFormsPort, IntentDeploymentAllocationAttachment, IntentSingleUseAttachmentsOverrides,
    build_assemble_signed_intent_input, build_assemble_signed_intent_output,
    build_delivery_statement_transcript_input, build_derive_principal_output,
    build_encode_statement_transcript_output, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_output, build_evm_principal_binding_input,
    build_extract_signed_intent_transcript_input, build_extract_signed_intent_transcript_output,
    build_intent_single_use_attachments,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-09@v2, LC-13, BS32, BS33@v2
/// Contract: Box<dyn IChainFormsPort> and every ChainFormsInput, ChainFormsInvocationEnvelope, and ChainFormsOutput arm satisfy Send + Sync + 'static and compare equal on identical instances while rejecting single-byte mutations and distinct arms under test-support PartialEq.
/// Arrange: pairs of identical, single-byte-mutated, and distinct-arm ChainFormsInput, ChainFormsInvocationEnvelope, and ChainFormsOutput values across all five operations.
/// Act: verify compile-time Send + Sync + 'static bounds and evaluate PartialEq across matching pairs, single-byte-mutated single-use payload pairs, distinct arms, and ResumeByKey vs Fresh envelopes.
/// Assert: identical pairs compare equal, single-byte-mutated single-use payload pairs and distinct arms compare unequal, and ResumeByKey compares equal to ResumeByKey and unequal to Fresh.
#[test]
fn unified_chain_forms_sums_preserve_constant_time_equality_and_send_sync_bounds() {
    // Arrange
    assert_send_sync_static::<Box<dyn IChainFormsPort>>();
    assert_send_sync_static::<ChainFormsInput>();
    assert_send_sync_static::<ChainFormsInvocationEnvelope>();
    assert_send_sync_static::<ChainFormsOutput>();

    let allocation_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 32,
    };

    let input_derive = ChainFormsInput::DerivePrincipal(DerivePrincipalInput::EvmAccount(
        build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default()),
    ));
    let input_stmt = ChainFormsInput::EncodeStatementTranscript(
        EncodeStatementTranscriptInput::DeliverySettlement(
            build_delivery_statement_transcript_input(
                DeliveryStatementTranscriptInputOverrides::default(),
            ),
        ),
    );
    let input_assemble = ChainFormsInput::AssembleSignedIntent(build_assemble_signed_intent_input(
        AssembleSignedIntentInputOverrides::default(),
    ));
    let input_extract_evm_first = ChainFormsInput::ExtractSignedIntentTranscript(
        build_extract_signed_intent_transcript_input(
            ExtractSignedIntentTranscriptInputOverrides::default(),
        ),
    );
    let input_extract_evm_second = ChainFormsInput::ExtractSignedIntentTranscript(
        build_extract_signed_intent_transcript_input(
            ExtractSignedIntentTranscriptInputOverrides::default(),
        ),
    );
    let input_extract_pq = ChainFormsInput::ExtractSignedIntentTranscript(
        build_extract_signed_intent_transcript_input(ExtractSignedIntentTranscriptInputOverrides {
            signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    ..SignedIntentConstructorParamsOverrides::default()
                },
            )),
        }),
    );

    // Act
    let env_fresh_a =
        ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::EncodeUnsignedIntentTranscript(
            Box::new(build_encode_unsigned_intent_transcript_input(
                EncodeUnsignedIntentTranscriptInputOverrides {
                    single_use_attachments: Some(build_intent_single_use_attachments(
                        IntentSingleUseAttachmentsOverrides {
                            deployment_allocation: Some(
                                IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                    build_public_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(allocation_form),
                                            material: Some(SingleUseMaterial::Public(vec![
                                                0x41_u8;
                                                32
                                            ])),
                                        },
                                    ),
                                ),
                            ),
                            ..IntentSingleUseAttachmentsOverrides::default()
                        },
                    )),
                    ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                },
            )),
        ));
    let env_fresh_a_dup =
        ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::EncodeUnsignedIntentTranscript(
            Box::new(build_encode_unsigned_intent_transcript_input(
                EncodeUnsignedIntentTranscriptInputOverrides {
                    single_use_attachments: Some(build_intent_single_use_attachments(
                        IntentSingleUseAttachmentsOverrides {
                            deployment_allocation: Some(
                                IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                    build_public_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(allocation_form),
                                            material: Some(SingleUseMaterial::Public(vec![
                                                0x41_u8;
                                                32
                                            ])),
                                        },
                                    ),
                                ),
                            ),
                            ..IntentSingleUseAttachmentsOverrides::default()
                        },
                    )),
                    ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                },
            )),
        ));
    let env_fresh_b =
        ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::EncodeUnsignedIntentTranscript(
            Box::new(build_encode_unsigned_intent_transcript_input(
                EncodeUnsignedIntentTranscriptInputOverrides {
                    single_use_attachments: Some(build_intent_single_use_attachments(
                        IntentSingleUseAttachmentsOverrides {
                            deployment_allocation: Some(
                                IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                    build_public_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(allocation_form),
                                            material: Some(SingleUseMaterial::Public(vec![
                                                0x42_u8;
                                                32
                                            ])),
                                        },
                                    ),
                                ),
                            ),
                            ..IntentSingleUseAttachmentsOverrides::default()
                        },
                    )),
                    ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                },
            )),
        ));
    let env_resume = ChainFormsInvocationEnvelope::ResumeByKey;

    let out_derive = ChainFormsOutput::DerivePrincipal(build_derive_principal_output(
        DerivePrincipalOutputOverrides::default(),
    ));
    let out_stmt =
        ChainFormsOutput::EncodeStatementTranscript(build_encode_statement_transcript_output(
            EncodeStatementTranscriptOutputOverrides::default(),
        ));
    let out_unsigned_a = ChainFormsOutput::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_output(
            EncodeUnsignedIntentTranscriptOutputOverrides {
                returned_single_use_attachments: Some(build_intent_single_use_attachments(
                    IntentSingleUseAttachmentsOverrides {
                        deployment_allocation: Some(
                            IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                build_public_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(allocation_form),
                                        material: Some(SingleUseMaterial::Public(vec![
                                            0x41_u8;
                                            32
                                        ])),
                                    },
                                ),
                            ),
                        ),
                        ..IntentSingleUseAttachmentsOverrides::default()
                    },
                )),
                ..EncodeUnsignedIntentTranscriptOutputOverrides::default()
            },
        ),
    );
    let out_unsigned_a_dup = ChainFormsOutput::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_output(
            EncodeUnsignedIntentTranscriptOutputOverrides {
                returned_single_use_attachments: Some(build_intent_single_use_attachments(
                    IntentSingleUseAttachmentsOverrides {
                        deployment_allocation: Some(
                            IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                build_public_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(allocation_form),
                                        material: Some(SingleUseMaterial::Public(vec![
                                            0x41_u8;
                                            32
                                        ])),
                                    },
                                ),
                            ),
                        ),
                        ..IntentSingleUseAttachmentsOverrides::default()
                    },
                )),
                ..EncodeUnsignedIntentTranscriptOutputOverrides::default()
            },
        ),
    );
    let mut mutated_out_bytes = vec![0x41_u8; 32];
    mutated_out_bytes[31] = 0x42_u8;
    let out_unsigned_mutated = ChainFormsOutput::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_output(
            EncodeUnsignedIntentTranscriptOutputOverrides {
                returned_single_use_attachments: Some(build_intent_single_use_attachments(
                    IntentSingleUseAttachmentsOverrides {
                        deployment_allocation: Some(
                            IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                build_public_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(allocation_form),
                                        material: Some(SingleUseMaterial::Public(
                                            mutated_out_bytes,
                                        )),
                                    },
                                ),
                            ),
                        ),
                        ..IntentSingleUseAttachmentsOverrides::default()
                    },
                )),
                ..EncodeUnsignedIntentTranscriptOutputOverrides::default()
            },
        ),
    );
    let out_assemble_evm = ChainFormsOutput::AssembleSignedIntent(
        build_assemble_signed_intent_output(AssembleSignedIntentOutputOverrides::default()),
    );
    let out_assemble_pq = ChainFormsOutput::AssembleSignedIntent(
        build_assemble_signed_intent_output(AssembleSignedIntentOutputOverrides {
            signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            ..AssembleSignedIntentOutputOverrides::default()
        }),
    );
    let out_extract = ChainFormsOutput::ExtractSignedIntentTranscript(
        build_extract_signed_intent_transcript_output(
            ExtractSignedIntentTranscriptOutputOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(env_fresh_a, env_fresh_a_dup);
    assert_ne!(env_fresh_a, env_fresh_b);
    assert_eq!(env_resume, ChainFormsInvocationEnvelope::ResumeByKey);
    assert_ne!(env_fresh_a, env_resume);
    assert_ne!(input_derive, input_stmt);
    assert_ne!(input_stmt, input_assemble);
    assert_eq!(input_extract_evm_first, input_extract_evm_second);
    assert_ne!(input_extract_evm_first, input_extract_pq);
    assert_eq!(out_unsigned_a, out_unsigned_a_dup);
    assert_ne!(out_unsigned_a, out_unsigned_mutated);
    assert_ne!(out_derive, out_stmt);
    assert_ne!(out_unsigned_a, out_assemble_evm);
    assert_ne!(out_assemble_evm, out_assemble_pq);
    assert_ne!(out_assemble_evm, out_extract);
} // unified_chain_forms_sums_preserve_constant_time_equality_and_send_sync_bounds
