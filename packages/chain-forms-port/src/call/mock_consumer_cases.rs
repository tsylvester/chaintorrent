//! Deterministic accepted exact-bound consumer-contract cases and shared fixture helpers for [`super::mock_consumer`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalViewOverrides,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, IntentNonceConstructorParamsOverrides,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, build_intent_nonce,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentView, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    ChainFormsDeclaration, ChainFormsIdentifier, ChainFormsPlanParams,
    ChainFormsPlanParamsOverrides, ChainIntentSignerCommitmentForm,
    ChainUnsignedIntentInputFormsOverrides, build_chain_forms_plan_params,
    build_chain_unsigned_intent_input_forms,
};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, DerivePrincipalInput,
    DerivePrincipalParamsOverrides, EncodeUnsignedIntentTranscriptInputOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, EvmPrincipalBindingInputOverrides,
    IntentSignerKeyCommitmentInput, PqPrincipalBindingInputOverrides,
    build_derive_principal_params, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_params, build_evm_principal_binding_input,
    build_pq_principal_binding_input,
};

use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerRegressionCase,
    InternalSignerCommitmentFixture,
};

pub(super) const fn release_form_for(
    identifier: ChainFormsIdentifier,
) -> ReleaseCompatibilitySetFormDescriptor {
    match identifier {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    }
}

pub(super) fn plan_for(identifier: ChainFormsIdentifier) -> ChainFormsPlanParams {
    build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(identifier),
        release_compatibility_form: Some(release_form_for(identifier)),
        ..ChainFormsPlanParamsOverrides::default()
    })
}

pub(super) fn caip2_for(identifier: ChainFormsIdentifier, chain_id: u64) -> Caip2ChainId {
    Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: identifier.caip2_namespace(),
        chain_id,
    })
    .expect("nonzero chain_id builds Caip2ChainId")
}

pub(super) fn principal_for_form(
    form_descriptor: PrincipalIdFormDescriptor,
    fill: u8,
) -> PrincipalId {
    match form_descriptor {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([fill; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                        bytes: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    }),
                )),
            })
        }
    }
}

pub(super) fn principal_for(identifier: ChainFormsIdentifier, fill: u8) -> PrincipalId {
    principal_for_form(identifier.principal_form(), fill)
}

pub(super) fn valid_allocation_wrapper(fill: u8) -> SingleUseWrapper {
    let mut raw = vec![1_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES];
    raw[1..].fill(fill);
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
        material: SingleUseMaterial::Public(raw),
    })
    .expect("valid deployment allocation wrapper")
}

pub(super) fn signer_commitment_for(
    identifier: ChainFormsIdentifier,
    scheme: SignatureSchemeId,
    fill: u8,
) -> InternalSignerCommitmentFixture {
    if identifier == ChainFormsIdentifier::Pq || scheme == SignatureSchemeId::MlDsa87 {
        let pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
            form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: [fill; BYTES64_IDENTIFIER_BYTES],
            }),
        })
        .expect("initial MlDsa87 anchor commitment encodes cleanly");
        InternalSignerCommitmentFixture {
            form: ChainIntentSignerCommitmentForm::PqAnchor(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ),
            commitment: IntentSignerKeyCommitmentInput::PqAnchor(pq),
        }
    } else {
        let hk = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            view: HandshakeKeyCommitmentView {
                scheme_id: scheme,
                commitment: [fill; BYTES64_IDENTIFIER_BYTES],
            },
        })
        .expect("AnySchemeSigner HandshakeKeyCommitment encodes cleanly");
        InternalSignerCommitmentFixture {
            form: ChainIntentSignerCommitmentForm::Handshake(
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            ),
            commitment: IntentSignerKeyCommitmentInput::Handshake(hk),
        }
    }
}

pub(super) fn build_accepted_boundary_cases(
    declaration: ChainFormsDeclaration,
    stage_key: StageIdempotencyKey,
) -> Vec<ChainFormsConsumerRegressionCase> {
    let identifier = declaration.identifier;
    let plan_params = plan_for(identifier);
    let unsigned_params = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                plan_params: Some(plan_params),
                input_forms: Some(build_chain_unsigned_intent_input_forms(
                    ChainUnsignedIntentInputFormsOverrides {
                        word_layout: Some(identifier.word_layout()),
                        ..ChainUnsignedIntentInputFormsOverrides::default()
                    },
                )),
                expected_intent_transcript_form: Some(identifier.intent_transcript_form()),
            },
        ),
    );
    let min_unsigned = ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
        operation_params: unsigned_params,
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(caip2_for(identifier, 1)),
                        target_contract: Some(principal_for(identifier, 0x11)),
                        acting_identity: Some(principal_for(identifier, 0x22)),
                        intent_nonce: Some(build_intent_nonce(
                            IntentNonceConstructorParamsOverrides {
                                replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                                counter: Some(0),
                            },
                        )),
                        expires_at_unix_seconds: Some(1),
                        call_payload: Some(vec![0x01; MIN_INTENT_CALL_PAYLOAD_BYTES]),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        ),
        expected_single_use_count: 0,
    };
    let max_unsigned = ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
        operation_params: unsigned_params,
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(caip2_for(identifier, u64::MAX)),
                        target_contract: Some(principal_for(identifier, 0xFE)),
                        acting_identity: Some(principal_for(identifier, 0xFD)),
                        intent_nonce: Some(build_intent_nonce(
                            IntentNonceConstructorParamsOverrides {
                                replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                                counter: Some(u64::MAX),
                            },
                        )),
                        expires_at_unix_seconds: Some(u64::MAX),
                        call_payload: Some(vec![0xAB; MAX_INTENT_CALL_PAYLOAD_BYTES]),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                ),
            )),
        ),
        expected_single_use_count: 0,
    };
    let derive_input = match identifier {
        ChainFormsIdentifier::Evm => {
            ChainFormsInput::DerivePrincipal(DerivePrincipalInput::EvmAccount(
                build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default()),
            ))
        }
        ChainFormsIdentifier::Pq => {
            ChainFormsInput::DerivePrincipal(DerivePrincipalInput::PqNativePrincipal(
                build_pq_principal_binding_input(PqPrincipalBindingInputOverrides::default()),
            ))
        }
    };
    let derive_case = ChainFormsConsumerRegressionCase {
        check: ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
        operation_params: ChainFormsOperationParams::DerivePrincipal(
            build_derive_principal_params(DerivePrincipalParamsOverrides {
                plan_params: Some(plan_params),
                expected_identity_form: Some(identifier.identity_form()),
                ..DerivePrincipalParamsOverrides::default()
            }),
        ),
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(derive_input),
        expected_single_use_count: 0,
    };
    vec![derive_case, min_unsigned, max_unsigned]
}
