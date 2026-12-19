//! Seeded `proptest` explicit-`IntentNonce` unsigned-intent, signed-intent assembly, and transcript-extraction producer sample generators for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::sample;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    arb_deployment_hash_card_product_for_form, arb_release_compatibility_set_product_for_form,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, PaymentAssetIdFormDescriptor,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, arb_content_terms_product_for_form, arb_deployment_id,
    arb_payment_asset_id_for_form, arb_principal_id_for_form,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimVoucherConstructorParams, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    ClaimVoucherReceiptParams, ClaimVoucherView, IntentActionKind,
    IntentNonceConstructorParamsOverrides, MIN_INTENT_CALL_PAYLOAD_BYTES,
    SignedIntentConstructorParams, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentReceiptParams, SignedIntentView, arb_chain_pq_caip2_chain_id,
    arb_claim_voucher_product_for_form, arb_eip155_caip2_chain_id,
    arb_signed_intent_product_for_form, build_intent_nonce, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentView, ReplayKeyingModeIdentifier, SignatureSchemeId,
    arb_pq_key_commitment_for_form,
};

use crate::declaration::{
    ChainAssembleIntentInputForms, ChainFormsDeclaration, ChainFormsIdentifier,
    ChainIntentSignerCommitmentForm, ChainIntentTranscriptReceiptParams, ChainIntentTranscriptView,
    ChainStatementTranscriptFormDescriptor, ChainUnsignedIntentInputForms,
    ContentTermsFormExpectation, DeploymentAllocationSlotExpectation, HashCardFormExpectation,
    PaymentAssetFormExpectation, arb_chain_intent_transcript_product_for_form,
    arb_chain_statement_transcript_product_for_form,
};
use crate::port::{
    AssembleSignedIntentInput, AssembleSignedIntentParams, EncodeUnsignedIntentTranscriptInput,
    EncodeUnsignedIntentTranscriptParams, ExtractSignedIntentTranscriptInput,
    ExtractSignedIntentTranscriptParams, IntentClaimVoucherAttachment,
    IntentContentTermsAttachment, IntentDeploymentAllocationAttachment, IntentHashCardAttachment,
    IntentPaymentAssetAttachment, IntentPqCommitmentAttachment, IntentProtocolAttachments,
    IntentReleaseSetAttachment, IntentSignerKeyCommitmentInput, IntentSingleUseAttachments,
    IntentStatementTranscriptAttachment,
};

use super::interface_contract::InternalSeedStrategy;
use super::mock_samples::plan_for_identifier_and_release;

#[derive(Clone, Debug)]
pub(super) enum SingleUseSeedAttachment {
    None,
    DeploymentAllocation([u8; BYTES64_IDENTIFIER_BYTES]),
    ClaimVoucher {
        form: ClaimVoucherFormDescriptor,
        view: Box<ClaimVoucherView>,
    },
}

#[derive(Clone, Debug)]
pub(super) struct UnsignedIntentSeed {
    pub(super) params: EncodeUnsignedIntentTranscriptParams,
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) target_contract: protocol_products::deployment_identity::PrincipalId,
    pub(super) acting_identity: protocol_products::deployment_identity::PrincipalId,
    pub(super) action_kind: IntentActionKind,
    pub(super) nonce_counter: u64,
    pub(super) expires_at_unix_seconds: u64,
    pub(super) call_payload: Vec<u8>,
    pub(super) protocol_attachments: IntentProtocolAttachments,
    pub(super) single_use: SingleUseSeedAttachment,
}

impl UnsignedIntentSeed {
    pub(super) fn instantiate_attachments(&self) -> IntentSingleUseAttachments {
        match &self.single_use {
            SingleUseSeedAttachment::None => IntentSingleUseAttachments {
                deployment_allocation: IntentDeploymentAllocationAttachment::Absent,
                claim_voucher: IntentClaimVoucherAttachment::Absent,
            },
            SingleUseSeedAttachment::DeploymentAllocation(bytes) => {
                let mut raw = Vec::with_capacity(VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES);
                raw.push(1_u8);
                raw.extend_from_slice(bytes);
                let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64
                        .single_use_form_descriptor(),
                    material: SingleUseMaterial::Public(raw),
                })
                .expect("seeded DeploymentId SingleUseWrapper encodes cleanly");
                IntentSingleUseAttachments {
                    deployment_allocation:
                        IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper),
                    claim_voucher: IntentClaimVoucherAttachment::Absent,
                }
            }
            SingleUseSeedAttachment::ClaimVoucher { form, view } => {
                let voucher = ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                    form_descriptor: *form,
                    view: (**view).clone(),
                })
                .expect("seeded ClaimVoucherProduct re-encodes cleanly");
                IntentSingleUseAttachments {
                    deployment_allocation: IntentDeploymentAllocationAttachment::Absent,
                    claim_voucher: IntentClaimVoucherAttachment::ClaimVoucher(voucher),
                }
            }
        }
    }

    pub(super) fn instantiate_input(&self) -> EncodeUnsignedIntentTranscriptInput {
        EncodeUnsignedIntentTranscriptInput {
            caip2_chain_id: self.caip2_chain_id.clone(),
            target_contract: self.target_contract.clone(),
            acting_identity: self.acting_identity.clone(),
            action_kind: self.action_kind,
            intent_nonce: build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                counter: Some(self.nonce_counter),
            }),
            expires_at_unix_seconds: self.expires_at_unix_seconds,
            call_payload: self.call_payload.clone(),
            protocol_attachments: self.protocol_attachments.clone(),
            single_use_attachments: self.instantiate_attachments(),
        }
    }
}

pub(super) fn arb_unsigned_intent_seed(
    declaration: ChainFormsDeclaration,
) -> InternalSeedStrategy<UnsignedIntentSeed> {
    let identifier = declaration.identifier;
    let p_form = identifier.principal_form();
    let release_form = match identifier {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let voucher_form = identifier.claim_voucher_form();
    let caip2_strategy = match identifier {
        ChainFormsIdentifier::Evm => arb_eip155_caip2_chain_id()
            .prop_map(|c| c.into_caip2_chain_id())
            .boxed(),
        ChainFormsIdentifier::Pq => arb_chain_pq_caip2_chain_id()
            .prop_map(|c| c.into_caip2_chain_id())
            .boxed(),
    };
    let stmt_tr_form = match identifier {
        ChainFormsIdentifier::Evm => ChainStatementTranscriptFormDescriptor::Delivery(
            crate::declaration::ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
        ),
        ChainFormsIdentifier::Pq => ChainStatementTranscriptFormDescriptor::Delivery(
            crate::declaration::ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
        ),
    };
    let payload_strategy = (MIN_INTENT_CALL_PAYLOAD_BYTES..=256_usize, 1_u8..=u8::MAX)
        .prop_map(|(len, fill)| vec![fill; len])
        .boxed();
    let action_selector = prop_oneof![
        Just(IntentActionKind::Lock),
        Just(IntentActionKind::RegisterDeployment),
        Just(IntentActionKind::ClaimEscrow),
        Just(IntentActionKind::Deliver),
        Just(IntentActionKind::RotatePqKeyCommitment),
    ];

    (
        action_selector,
        caip2_strategy,
        arb_principal_id_for_form(p_form),
        arb_principal_id_for_form(p_form),
        prop_oneof![Just(0_u64), Just(1_u64), Just(u64::MAX), 2_u64..=10_000_u64],
        1_u64..=4_102_444_800_u64,
        payload_strategy,
        arb_deployment_id(),
        arb_claim_voucher_product_for_form(voucher_form),
        arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        (
            arb_release_compatibility_set_product_for_form(release_form),
            arb_deployment_hash_card_product_for_form(
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            ),
            arb_content_terms_product_for_form(ContentTermsFormDescriptor::RightsHolder),
            arb_payment_asset_id_for_form(PaymentAssetIdFormDescriptor::Digest),
            arb_chain_statement_transcript_product_for_form(stmt_tr_form),
        ),
    )
        .prop_map(
            move |(
                action_kind,
                caip2_chain_id,
                target_contract,
                acting_identity,
                nonce_counter,
                expires_at_unix_seconds,
                call_payload,
                dep_id,
                raw_voucher,
                rot_pq,
                (rel_set, hc_prod, ct_prod, pa_prod, stmt_tr),
            )| {
                let dep_bytes = dep_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    })
                    .expect("seeded DeploymentId decodes")
                    .bytes;
                let voucher_view = raw_voucher
                    .decode_receipt(ClaimVoucherReceiptParams {
                        accepted_form: voucher_form,
                    })
                    .expect("seeded ClaimVoucherProduct decodes");

                let (hc_exp, ct_exp, pa_exp, alloc_slot, protocol_attachments, single_use) =
                    match action_kind {
                        IntentActionKind::RegisterDeployment => (
                            HashCardFormExpectation::Required(
                                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                            ),
                            ContentTermsFormExpectation::Required(
                                ContentTermsFormDescriptor::RightsHolder,
                            ),
                            PaymentAssetFormExpectation::Required(
                                PaymentAssetIdFormDescriptor::Digest,
                            ),
                            DeploymentAllocationSlotExpectation::SingleUseAllocation(
                                DeploymentIdFormDescriptor::CanonicalBytes64,
                            ),
                            IntentProtocolAttachments {
                                release_compatibility_set: IntentReleaseSetAttachment::AdmittedSet(
                                    rel_set,
                                ),
                                hash_card: IntentHashCardAttachment::HashCard(hc_prod),
                                content_terms: IntentContentTermsAttachment::Terms(ct_prod),
                                payment_asset: IntentPaymentAssetAttachment::PaymentAsset(pa_prod),
                                statement_transcript:
                                    IntentStatementTranscriptAttachment::Unattached,
                                pq_key_commitment: IntentPqCommitmentAttachment::Unattached,
                            },
                            SingleUseSeedAttachment::DeploymentAllocation(dep_bytes),
                        ),
                        IntentActionKind::ClaimEscrow => (
                            HashCardFormExpectation::Unconstrained,
                            ContentTermsFormExpectation::Unconstrained,
                            PaymentAssetFormExpectation::Unconstrained,
                            DeploymentAllocationSlotExpectation::Absent,
                            IntentProtocolAttachments {
                                release_compatibility_set:
                                    IntentReleaseSetAttachment::Unconstrained,
                                hash_card: IntentHashCardAttachment::Unattached,
                                content_terms: IntentContentTermsAttachment::Unattached,
                                payment_asset: IntentPaymentAssetAttachment::Unattached,
                                statement_transcript:
                                    IntentStatementTranscriptAttachment::Unattached,
                                pq_key_commitment: IntentPqCommitmentAttachment::Unattached,
                            },
                            SingleUseSeedAttachment::ClaimVoucher {
                                form: voucher_form,
                                view: Box::new(voucher_view),
                            },
                        ),
                        IntentActionKind::Deliver => (
                            HashCardFormExpectation::Unconstrained,
                            ContentTermsFormExpectation::Unconstrained,
                            PaymentAssetFormExpectation::Unconstrained,
                            DeploymentAllocationSlotExpectation::Absent,
                            IntentProtocolAttachments {
                                release_compatibility_set:
                                    IntentReleaseSetAttachment::Unconstrained,
                                hash_card: IntentHashCardAttachment::Unattached,
                                content_terms: IntentContentTermsAttachment::Unattached,
                                payment_asset: IntentPaymentAssetAttachment::Unattached,
                                statement_transcript:
                                    IntentStatementTranscriptAttachment::Transcript(stmt_tr),
                                pq_key_commitment: IntentPqCommitmentAttachment::Unattached,
                            },
                            SingleUseSeedAttachment::None,
                        ),
                        IntentActionKind::RotatePqKeyCommitment => (
                            HashCardFormExpectation::Unconstrained,
                            ContentTermsFormExpectation::Unconstrained,
                            PaymentAssetFormExpectation::Unconstrained,
                            DeploymentAllocationSlotExpectation::Absent,
                            IntentProtocolAttachments {
                                release_compatibility_set:
                                    IntentReleaseSetAttachment::Unconstrained,
                                hash_card: IntentHashCardAttachment::Unattached,
                                content_terms: IntentContentTermsAttachment::Unattached,
                                payment_asset: IntentPaymentAssetAttachment::Unattached,
                                statement_transcript:
                                    IntentStatementTranscriptAttachment::Unattached,
                                pq_key_commitment: IntentPqCommitmentAttachment::PqCommitment(
                                    rot_pq,
                                ),
                            },
                            SingleUseSeedAttachment::None,
                        ),
                        IntentActionKind::BindHandshakeKey
                        | IntentActionKind::AdmitDevice
                        | IntentActionKind::RescopeDevice
                        | IntentActionKind::RevokeDevice
                        | IntentActionKind::RegisterEnvelopeKeys
                        | IntentActionKind::RequestGrants
                        | IntentActionKind::WithdrawGrantRequests
                        | IntentActionKind::Grant
                        | IntentActionKind::Mint
                        | IntentActionKind::Lock
                        | IntentActionKind::WithdrawLapsedLock
                        | IntentActionKind::Replace
                        | IntentActionKind::RegisterAsset
                        | IntentActionKind::AddSidecar
                        | IntentActionKind::RegisterParameterSet
                        | IntentActionKind::RetireParameterSet
                        | IntentActionKind::RegisterEscrow
                        | IntentActionKind::TransferAuthority
                        | IntentActionKind::RotateSourceKey
                        | IntentActionKind::RevokeSourceKey
                        | IntentActionKind::RotateVerifierKey
                        | IntentActionKind::RevokeVerifierKey => (
                            HashCardFormExpectation::Unconstrained,
                            ContentTermsFormExpectation::Unconstrained,
                            PaymentAssetFormExpectation::Unconstrained,
                            DeploymentAllocationSlotExpectation::Absent,
                            IntentProtocolAttachments {
                                release_compatibility_set:
                                    IntentReleaseSetAttachment::Unconstrained,
                                hash_card: IntentHashCardAttachment::Unattached,
                                content_terms: IntentContentTermsAttachment::Unattached,
                                payment_asset: IntentPaymentAssetAttachment::Unattached,
                                statement_transcript:
                                    IntentStatementTranscriptAttachment::Unattached,
                                pq_key_commitment: IntentPqCommitmentAttachment::Unattached,
                            },
                            SingleUseSeedAttachment::None,
                        ),
                    };

                let plan_params = plan_for_identifier_and_release(
                    identifier,
                    release_form,
                    hc_exp,
                    ct_exp,
                    pa_exp,
                );
                let params = EncodeUnsignedIntentTranscriptParams {
                    plan_params,
                    input_forms: ChainUnsignedIntentInputForms {
                        caip2_namespace: identifier.caip2_namespace(),
                        word_layout: identifier.word_layout(),
                        target_contract_form: p_form,
                        acting_identity_form: p_form,
                        action_kind,
                        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        allocation_slot: alloc_slot,
                        hash_card_form: hc_exp,
                        content_terms_form: ct_exp,
                        payment_asset_form: pa_exp,
                        claim_voucher_form: voucher_form,
                    },
                    expected_intent_transcript_form: identifier.intent_transcript_form(),
                };
                UnsignedIntentSeed {
                    params,
                    caip2_chain_id,
                    target_contract,
                    acting_identity,
                    action_kind,
                    nonce_counter,
                    expires_at_unix_seconds,
                    call_payload,
                    protocol_attachments,
                    single_use,
                }
            },
        )
        .boxed()
}

#[derive(Clone, Debug)]
pub(super) struct AssembleSignedIntentSeed {
    pub(super) params: AssembleSignedIntentParams,
    pub(super) input: AssembleSignedIntentInput,
    pub(super) alt_signature_bytes: Vec<u8>,
}

pub(super) fn arb_assemble_signed_intent_seed(
    declaration: ChainFormsDeclaration,
) -> InternalSeedStrategy<AssembleSignedIntentSeed> {
    let identifier = declaration.identifier;
    let p_form = identifier.principal_form();
    let tr_form = identifier.intent_transcript_form();
    let release_form = match identifier {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let non_rot_schemes = declaration.accepted_intent_signer_schemes.to_vec();

    (
        arb_chain_intent_transcript_product_for_form(tr_form),
        sample::select(non_rot_schemes),
        1_u8..=250_u8,
        any::<bool>(),
    )
        .prop_map(
            move |(intent_transcript, candidate_scheme, fill, use_pq_anchor)| {
                let tr_view = intent_transcript
                    .decode_receipt(ChainIntentTranscriptReceiptParams {
                        accepted_form: tr_form,
                    })
                    .expect("seeded ChainIntentTranscriptProduct decodes");
                let action_kind = match &tr_view {
                    ChainIntentTranscriptView::EvmEip712(v) => v.action_kind,
                    ChainIntentTranscriptView::PqMlDsa87(v) => v.action_kind,
                };
                let signer_scheme = if identifier == ChainFormsIdentifier::Pq
                    || action_kind == IntentActionKind::RotatePqKeyCommitment
                {
                    SignatureSchemeId::MlDsa87
                } else {
                    candidate_scheme
                };
                let (signer_commitment_form, signer_key_commitment) = if identifier
                    == ChainFormsIdentifier::Pq
                    || action_kind == IntentActionKind::RotatePqKeyCommitment
                    || (use_pq_anchor && signer_scheme == SignatureSchemeId::MlDsa87)
                {
                    let pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
                        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                            scheme_id: SignatureSchemeId::MlDsa87,
                            commitment: [fill; BYTES64_IDENTIFIER_BYTES],
                        }),
                    })
                    .expect("seeded InitialMlDsa87Anchor encodes");
                    (
                        ChainIntentSignerCommitmentForm::PqAnchor(
                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        ),
                        IntentSignerKeyCommitmentInput::PqAnchor(pq),
                    )
                } else {
                    let hk =
                        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
                            form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                            view: HandshakeKeyCommitmentView {
                                scheme_id: signer_scheme,
                                commitment: [fill; BYTES64_IDENTIFIER_BYTES],
                            },
                        })
                        .expect("seeded AnySchemeSigner HandshakeKeyCommitment encodes");
                    (
                        ChainIntentSignerCommitmentForm::Handshake(
                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                        ),
                        IntentSignerKeyCommitmentInput::Handshake(hk),
                    )
                };
                let bounds = signature_byte_bounds_for_scheme(signer_scheme);
                let signature_bytes = vec![fill; bounds.min_bytes];
                let alt_fill = if fill == 250 {
                    1
                } else {
                    fill.saturating_add(1)
                };
                let alt_signature_bytes = vec![alt_fill; bounds.max_bytes];
                let plan_params = plan_for_identifier_and_release(
                    identifier,
                    release_form,
                    HashCardFormExpectation::Unconstrained,
                    ContentTermsFormExpectation::Unconstrained,
                    PaymentAssetFormExpectation::Unconstrained,
                );
                AssembleSignedIntentSeed {
                    params: AssembleSignedIntentParams {
                        plan_params,
                        input_forms: ChainAssembleIntentInputForms {
                            intent_transcript_form: tr_form,
                            word_layout: identifier.word_layout(),
                            caip2_namespace: identifier.caip2_namespace(),
                            target_contract_form: p_form,
                            acting_identity_form: p_form,
                            action_kind,
                            signer_scheme,
                            signer_commitment_form,
                        },
                        expected_signed_intent_form: identifier.signed_intent_form(),
                    },
                    input: AssembleSignedIntentInput {
                        intent_transcript,
                        signer_key_commitment,
                        signer_scheme,
                        signature_bytes,
                    },
                    alt_signature_bytes,
                }
            },
        )
        .boxed()
}

#[derive(Clone, Debug)]
pub(super) struct ExtractSignedIntentSeed {
    pub(super) params: ExtractSignedIntentTranscriptParams,
    pub(super) signed_form: SignedIntentFormDescriptor,
    pub(super) view: SignedIntentView,
}

impl ExtractSignedIntentSeed {
    pub(super) fn instantiate_product(&self) -> SignedIntentProduct {
        SignedIntentProduct::try_new(SignedIntentConstructorParams {
            form_descriptor: self.signed_form,
            view: self.view.clone(),
        })
        .expect("seeded SignedIntentProduct re-encodes cleanly")
    }

    pub(super) fn instantiate_input(&self) -> ExtractSignedIntentTranscriptInput {
        ExtractSignedIntentTranscriptInput {
            signed_intent: self.instantiate_product(),
        }
    }
}

pub(super) fn arb_extract_signed_intent_seed(
    declaration: ChainFormsDeclaration,
) -> InternalSeedStrategy<ExtractSignedIntentSeed> {
    let identifier = declaration.identifier;
    let signed_form = identifier.signed_intent_form();
    let release_form = match identifier {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    arb_signed_intent_product_for_form(signed_form)
        .prop_map(move |raw_product| {
            let mut view = raw_product
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: signed_form,
                })
                .expect("seeded SignedIntentProduct decodes");
            if let SignedIntentView::EvmEip712(ref mut evm) = view
                && evm.action_kind == IntentActionKind::RotatePqKeyCommitment
                && evm.signer_scheme != SignatureSchemeId::MlDsa87
            {
                evm.signer_scheme = SignatureSchemeId::MlDsa87;
                let bounds = signature_byte_bounds_for_scheme(SignatureSchemeId::MlDsa87);
                evm.signature_bytes = vec![0x9A; bounds.min_bytes];
            }
            let plan_params = plan_for_identifier_and_release(
                identifier,
                release_form,
                HashCardFormExpectation::Unconstrained,
                ContentTermsFormExpectation::Unconstrained,
                PaymentAssetFormExpectation::Unconstrained,
            );
            ExtractSignedIntentSeed {
                params: ExtractSignedIntentTranscriptParams {
                    plan_params,
                    accepted_signed_intent_form: signed_form,
                    expected_intent_transcript_form: identifier.intent_transcript_form(),
                },
                signed_form,
                view,
            }
        })
        .boxed()
}
