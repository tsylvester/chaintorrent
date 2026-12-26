//! Shared intent test helpers and unit tests for `ResumeByKey` and `IChainFormsPort::encode_unsigned_intent_transcript` refusal branches with move-only single-use recovery (`CR-09`, `LC-13`, `BS33`, `X33`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainUnsignedIntentInputFormsOverrides,
    DeploymentAllocationSlotExpectation, build_chain_forms_plan_params,
    build_chain_unsigned_intent_input_forms,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectDisposition, ChainFormsRefusalDetail,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentParamsOverrides,
    AssembleSignedIntentPayload, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptInvocationEnvelope, ExtractSignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptPayload, IChainFormsPort, IntentClaimVoucherAttachment,
    IntentDeploymentAllocationAttachment, IntentPqCommitmentAttachment,
    IntentProtocolAttachmentsOverrides, IntentSingleUseAttachmentsOverrides,
    build_assemble_signed_intent_params, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_extract_signed_intent_transcript_params,
    build_intent_protocol_attachments, build_intent_single_use_attachments,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, IntentActionKind,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, build_claim_voucher_product,
};

use crate::error::{
    EvmChainFormsError, EvmChainFormsErrorContext, EvmChainFormsErrorDetail,
    EvmChainFormsErrorParams, EvmChainFormsFailureClassification, EvmIntentFieldDefect,
};

use super::{EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete};

pub(super) fn assert_evm_value_refusal(
    label: &str,
    operation: ChainFormsOperationKind,
    stage_key: StageIdempotencyKey,
    maybe_err: Option<ChainFormsError>,
    expected_detail: EvmChainFormsErrorDetail,
    expected_recovered: Vec<ChainFormsSingleUseInput>,
    expected_outer_recovered: Vec<ChainFormsSingleUseInput>,
) {
    let context = EvmChainFormsErrorContext {
        operation,
        stage_key: ChainFormsStageKeyContext::Bound(stage_key),
    };
    let expected_member = EvmChainFormsError::new(EvmChainFormsErrorParams {
        context,
        classification: EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: expected_detail.clone(),
        },
    });
    let expected_outer = EvmChainFormsError::new(EvmChainFormsErrorParams {
        context,
        classification: if expected_outer_recovered.is_empty() {
            EvmChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::ValueRefusal,
                detail: expected_detail,
            }
        } else {
            EvmChainFormsFailureClassification::PreEffectRecovered {
                disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                detail: expected_detail,
                unconsumed_inputs: expected_outer_recovered,
            }
        },
    })
    .into_family_error();
    assert!(maybe_err.is_some(), "case `{label}` must fail closed");
    if let Some(err) = maybe_err {
        assert_eq!(err, expected_outer, "case `{label}` outer error");
        assert_eq!(
            err.downcast_member_source::<EvmChainFormsError>(),
            Some(&expected_member),
            "case `{label}` member error",
        );
        assert_eq!(
            err.into_unconsumed_single_use_inputs(),
            expected_recovered,
            "case `{label}` recovered single-use inputs",
        );
    }
}

pub(super) fn evm_principal(fill: u8) -> Result<PrincipalId, Box<dyn std::error::Error>> {
    Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })?)
}

pub(super) fn valid_allocation_wrapper(
    fill: u8,
) -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
    let mut raw = vec![1_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES];
    raw[1..].fill(fill);
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64
                .single_use_form_descriptor(),
            material: SingleUseMaterial::Public(raw),
        },
    )?)
}

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ENCODE-UNSIGNED-INTENT-RESUME-BY-KEY-REFUSED@v2, BRANCH-ASSEMBLE-SIGNED-INTENT-RESUME-BY-KEY-REFUSED@v2, BRANCH-EXTRACT-SIGNED-INTENT-RESUME-BY-KEY-REFUSED@v2
/// Contract: all three intent operations on EvmChainFormsConcrete refuse ResumeByKey fail-closed with PreEffectFailure, Selected(Evm), Bound(stage_key), KeyPayloadMismatch, and zero unconsumed inputs.
/// Arrange: EvmChainFormsConcrete and ResumeByKey payloads for encode_unsigned_intent_transcript, assemble_signed_intent, and extract_signed_intent_transcript.
/// Act: invoke each of the three methods with ResumeByKey.
/// Assert: all three fail closed with PreEffectFailure, Selected(Evm), exact operation kind, Bound(stage_key), and KeyPayloadMismatch.
#[test]
fn intent_operations_refuse_resume_by_key_fail_closed() {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let r_unsigned = concrete.encode_unsigned_intent_transcript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides::default(),
        ),
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::ResumeByKey,
        },
    );
    let r_assemble = concrete.assemble_signed_intent(
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides::default()),
        AssembleSignedIntentPayload {
            idempotency_key: stage_key,
            envelope: AssembleSignedIntentInvocationEnvelope::ResumeByKey,
        },
    );
    let r_extract = concrete.extract_signed_intent_transcript(
        build_extract_signed_intent_transcript_params(
            ExtractSignedIntentTranscriptParamsOverrides::default(),
        ),
        ExtractSignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: ExtractSignedIntentTranscriptInvocationEnvelope::ResumeByKey,
        },
    );

    // Assert
    let expected_ops = [
        (
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            r_unsigned.err(),
        ),
        (
            ChainFormsOperationKind::AssembleSignedIntent,
            r_assemble.err(),
        ),
        (
            ChainFormsOperationKind::ExtractSignedIntentTranscript,
            r_extract.err(),
        ),
    ];
    for (op, maybe_err) in expected_ops {
        let expected_err = ChainFormsError::new(ChainFormsErrorParams {
            context: ChainFormsErrorContext {
                member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
                operation: op,
                stage_key: ChainFormsStageKeyContext::Bound(stage_key),
            },
            classification: ChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::PreEffectFailure,
                cause: ChainFormsErrorCause::RefusalDetail(
                    ChainFormsRefusalDetail::KeyPayloadMismatch,
                ),
            },
        });
        assert_eq!(maybe_err, Some(expected_err));
    }
} // intent_operations_refuse_resume_by_key_fail_closed

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ENCODE-UNSIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-ENCODE-UNSIGNED-INTENT-DECODE-OR-INVARIANT-REFUSED@v2
/// Contract: encode_unsigned_intent_transcript refuses secret-backed single-use wrappers, missing RotatePqKeyCommitment attachments, zero expiry, malformed single-use allocation bytes, and oversized call payloads while recovering every moved single-use wrapper unchanged by value and preserving EvmChainFormsError member source.
/// Arrange: five refusal cases covering secret-backed RegisterDeployment wrapper (slot/acceptance refusal with 1 recovered BoundaryWrapper), missing RotatePqKeyCommitment attachment (slot refusal with 0 recovered inputs), zero expiry on ClaimEscrow (decode/invariant refusal with 1 recovered ClaimVoucher), malformed zeroed 65-byte allocation wrapper (1 recovered BoundaryWrapper), and oversized call_payload (0 recovered inputs).
/// Act: invoke encode_unsigned_intent_transcript across each case and inspect outer ChainFormsError equality, downcast EvmChainFormsError equality, and constant-time equality of recovered single-use inputs.
/// Assert: every case equals its whole expected ChainFormsError, downcasts to its whole expected EvmChainFormsError, and returns exact value-equal unconsumed single-use inputs.
#[test]
fn encode_unsigned_intent_refuses_pre_decode_and_invariant_violations_with_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete =
        build_evm_chain_forms_concrete(EvmChainFormsConcreteConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let plan_params = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let reg_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_unsigned_intent_input_forms(
                ChainUnsignedIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RegisterDeployment),
                    allocation_slot: Some(
                        DeploymentAllocationSlotExpectation::SingleUseAllocation(
                            DeploymentIdFormDescriptor::CanonicalBytes64,
                        ),
                    ),
                    ..ChainUnsignedIntentInputFormsOverrides::default()
                },
            )),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );
    let rot_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_unsigned_intent_input_forms(
                ChainUnsignedIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                    ..ChainUnsignedIntentInputFormsOverrides::default()
                },
            )),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let make_secret_wrapper = || -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
        Ok(SingleUseWrapper::try_new(
            SingleUseWrapperConstructorParams {
                form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
                material: SingleUseMaterial::Secret(SecretWrapper::try_new(
                    SecretWrapperConstructorParams {
                        form_descriptor: secret_form,
                        secret_bytes: vec![0x5E; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES],
                    },
                )?),
            },
        )?)
    };
    let secret_wrapper = make_secret_wrapper()?;
    let expected_secret_wrapper = make_secret_wrapper()?;

    let claim_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            plan_params: Some(plan_params),
            input_forms: Some(build_chain_unsigned_intent_input_forms(
                ChainUnsignedIntentInputFormsOverrides {
                    action_kind: Some(IntentActionKind::ClaimEscrow),
                    ..ChainUnsignedIntentInputFormsOverrides::default()
                },
            )),
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::EvmEip712),
        },
    );
    let voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
        view: None,
    });
    let expected_voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
        view: None,
    });
    let make_malformed_alloc = || -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
        Ok(SingleUseWrapper::try_new(
            SingleUseWrapperConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64
                    .single_use_form_descriptor(),
                material: SingleUseMaterial::Public(vec![
                    0_u8;
                    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES
                ]),
            },
        )?)
    };
    let malformed_alloc = make_malformed_alloc()?;
    let expected_malformed_alloc = make_malformed_alloc()?;

    // Act: Case 1 — secret-backed single-use wrapper (slot/acceptance refusal + recovery)
    let r_secret = concrete.encode_unsigned_intent_transcript(
        reg_params,
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        secret_wrapper,
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act: Case 2 — missing RotatePqKeyCommitment PQ attachment (slot refusal)
    let r_missing_rot_pq = concrete.encode_unsigned_intent_transcript(
        rot_params,
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        action_kind: Some(IntentActionKind::RotatePqKeyCommitment),
                        protocol_attachments: Some(build_intent_protocol_attachments(
                            IntentProtocolAttachmentsOverrides {
                                pq_key_commitment: Some(IntentPqCommitmentAttachment::Unattached),
                                ..IntentProtocolAttachmentsOverrides::default()
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act: Case 3 — zero expiry with ClaimVoucher recovery
    let r_zero_exp = concrete.encode_unsigned_intent_transcript(
        claim_params,
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        action_kind: Some(IntentActionKind::ClaimEscrow),
                        expires_at_unix_seconds: Some(0),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::Absent,
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::ClaimVoucher(
                                    voucher,
                                )),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act: Case 4 — malformed zeroed 65-byte allocation wrapper recovery
    let r_bad_alloc = concrete.encode_unsigned_intent_transcript(
        reg_params,
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        action_kind: Some(IntentActionKind::RegisterDeployment),
                        single_use_attachments: Some(build_intent_single_use_attachments(
                            IntentSingleUseAttachmentsOverrides {
                                deployment_allocation: Some(
                                    IntentDeploymentAllocationAttachment::SingleUseAllocation(
                                        malformed_alloc,
                                    ),
                                ),
                                claim_voucher: Some(IntentClaimVoucherAttachment::Absent),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act: Case 5 — oversized call payload (zero single-use inputs)
    let r_oversized = concrete.encode_unsigned_intent_transcript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
            },
        ),
        EncodeUnsignedIntentTranscriptPayload {
            idempotency_key: stage_key,
            envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        call_payload: Some(vec![
                            0x42;
                            MAX_INTENT_CALL_PAYLOAD_BYTES.saturating_add(1)
                        ]),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        },
    );

    // Assert
    let op = ChainFormsOperationKind::EncodeUnsignedIntentTranscript;
    assert_evm_value_refusal(
        "secret_wrapper",
        op,
        stage_key,
        r_secret.err(),
        EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: ChainFormsAcceptanceSlot::DeploymentAllocation,
            source: ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot {
                slot: ChainFormsAcceptanceSlot::DeploymentAllocation,
                material_kind: SecretMaterialKind::ProtocolWitness,
                custody_class: SecretCustodyClass::MemoryOnly,
            },
        },
        vec![ChainFormsSingleUseInput::BoundaryWrapper(
            expected_secret_wrapper,
        )],
        vec![ChainFormsSingleUseInput::BoundaryWrapper(
            make_secret_wrapper()?,
        )],
    );
    assert_evm_value_refusal(
        "missing_rotation_pq_attachment",
        op,
        stage_key,
        r_missing_rot_pq.err(),
        EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::PqKeyCommitment,
            defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
        },
        Vec::new(),
        Vec::new(),
    );
    assert_evm_value_refusal(
        "zero_expiry_with_claim_voucher",
        op,
        stage_key,
        r_zero_exp.err(),
        EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::IntentCallPayload,
            defect: EvmIntentFieldDefect::InvalidExpiryTimestamp,
        },
        vec![ChainFormsSingleUseInput::ClaimVoucher(expected_voucher)],
        vec![ChainFormsSingleUseInput::ClaimVoucher(
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                view: None,
            }),
        )],
    );
    assert_evm_value_refusal(
        "malformed_zeroed_allocation",
        op,
        stage_key,
        r_bad_alloc.err(),
        EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::DeploymentAllocation,
            defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
        },
        vec![ChainFormsSingleUseInput::BoundaryWrapper(
            expected_malformed_alloc,
        )],
        vec![ChainFormsSingleUseInput::BoundaryWrapper(
            make_malformed_alloc()?,
        )],
    );
    assert_evm_value_refusal(
        "oversized_call_payload",
        op,
        stage_key,
        r_oversized.err(),
        EvmChainFormsErrorDetail::WireLengthOutOfBounds {
            slot: ChainFormsInputSlot::IntentCallPayload,
            actual_byte_length: MAX_INTENT_CALL_PAYLOAD_BYTES.saturating_add(1),
            min_byte_length: MIN_INTENT_CALL_PAYLOAD_BYTES,
            max_byte_length: MAX_INTENT_CALL_PAYLOAD_BYTES,
        },
        Vec::new(),
        Vec::new(),
    );
    Ok(())
} // encode_unsigned_intent_refuses_pre_decode_and_invariant_violations_with_recovery
