//! Unit tests for [`super::AtRestSealInput`] upstream product representation, role isolation (`IW-05`), and memory-only persistence refusals (`CR-07`).

use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, build_encapsulated_key_product,
    build_piece_group_key_product, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
    build_credential_product, build_issuance_secret_product, build_reissue_witness_product,
    build_single_use_credential_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id, build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, WrapCoinsFormDescriptor,
    build_envelope_secret_key_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor, build_claim_voucher_product,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, InitialPqKeyCommitmentViewOverrides,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    SignatureSchemeId, build_handshake_key_commitment, build_handshake_key_commitment_view,
    build_initial_pq_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::{
    AtRestCipherDeclarationError, AtRestContextConstructorParamsOverrides,
    AtRestContextFormDescriptor, AtRestContextView, AtRestCustodySubject,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, DeviceCustodyRole,
    HolderKeyringContextViewOverrides, StageCustodyPlaintextParams,
    build_at_rest_associated_data_context, build_holder_keyring_context_view,
};

use super::{AtRestSealInput, AtRestSealInputOverrides, build_at_rest_seal_input};

/// Covers: CR-07@v2, IW-05@v2
/// Contract: AtRestSealInput carries custody-capable upstream products across Root, InFlightLease, and PairwiseReaderSync contexts while confining IssuanceSecret away from Reader keyrings, restricting PairwiseReaderSync to RecipientEnvelopeSecret (refusing ephemeral dk_pair), and refusing every memory-only upstream product fail-closed without consuming the input.
/// Arrange: AtRestSealInput instances built with PrincipalId, PqKeyCommitment, and MlDsa87 HandshakeKeyCommitment contexts across IssuanceSecretProduct, SingleUseDeploymentId, EnvelopeSecretKeyProduct (recipient vs pairwise ephemeral), SignedIntentProduct, ClaimVoucherProduct, CredentialProduct, SingleUseCredentialProduct, ReissueWitnessProduct, EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct, PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct, and WrapCoinsProduct.
/// Act: run non-consuming stage_custody_plaintext over each AtRestSealInput's subject and context form.
/// Assert: Root admits IssuanceSecretProduct while Reader refuses it, InFlightLease admits SingleUseDeploymentId/SignedIntentProduct/ClaimVoucherProduct, PairwiseReaderSync admits recipient EnvelopeSecretKeyProduct and refuses pairwise ephemeral dk_pair, and all eight memory-only upstream product forms fail closed.
#[test]
fn seal_input_represents_custody_capable_and_memory_only_upstream_products_across_roles() {
    // Arrange
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let root_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                commitment: Some([0x29_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let reader_signer =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([0x3B_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let root_ctx = build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
        form_descriptor: Some(AtRestContextFormDescriptor::HolderKeyringRootPq),
        view: Some(AtRestContextView::HolderKeyring(
            build_holder_keyring_context_view(HolderKeyringContextViewOverrides {
                holder_principal: Some(pq_principal.clone()),
                device_role: Some(DeviceCustodyRole::Root),
                pq_anchor_commitment: Some(root_anchor.clone()),
                device_signer_commitment: Some(reader_signer.clone()),
                ..Default::default()
            }),
        )),
    });
    let reader_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::HolderKeyringReaderPq),
            view: Some(AtRestContextView::HolderKeyring(
                build_holder_keyring_context_view(HolderKeyringContextViewOverrides {
                    holder_principal: Some(pq_principal),
                    device_role: Some(DeviceCustodyRole::Reader),
                    pq_anchor_commitment: Some(root_anchor),
                    device_signer_commitment: Some(reader_signer),
                    ..Default::default()
                }),
            )),
        });
    let lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            view: None,
        });
    let pairwise_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
            view: None,
        });

    let root_issuance = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::IssuanceSecret(
            build_issuance_secret_product(Default::default()),
        )),
        context: Some(root_ctx.clone()),
        pairwise_session_key: Some(None),
    });
    let reader_issuance = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::IssuanceSecret(
            build_issuance_secret_product(Default::default()),
        )),
        context: Some(reader_ctx),
        pairwise_session_key: Some(None),
    });
    let lease_deployment = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::AllocatedDeploymentId(
            build_single_use_deployment_id(Default::default()),
        )),
        context: Some(lease_ctx.clone()),
        pairwise_session_key: Some(None),
    });
    let lease_intent = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::SignedIntent(
            build_signed_intent_product(Default::default()),
        )),
        context: Some(lease_ctx.clone()),
        pairwise_session_key: Some(None),
    });
    let lease_voucher = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::ClaimVoucher(
            build_claim_voucher_product(Default::default()),
        )),
        context: Some(lease_ctx),
        pairwise_session_key: Some(None),
    });
    let recipient_key_form =
        EnvelopeSecretKeyFormDescriptor::from_algebra(EnvelopeAlgebraIdentifier::ElGamalBn254);
    let pairwise_recipient_env = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::EnvelopeSecretKey(
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(recipient_key_form),
                view: None,
            }),
        )),
        context: Some(pairwise_ctx.clone()),
        pairwise_session_key: None,
    });
    let ephemeral_dk_pair_form =
        EnvelopeSecretKeyFormDescriptor::from_algebra(EnvelopeAlgebraIdentifier::MlKem1024Pairwise);
    let pairwise_ephemeral_dk = build_at_rest_seal_input(AtRestSealInputOverrides {
        subject: Some(AtRestCustodySubject::EnvelopeSecretKey(
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(ephemeral_dk_pair_form),
                view: None,
            }),
        )),
        context: Some(pairwise_ctx),
        pairwise_session_key: None,
    });

    let memory_only_inputs = [
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::DecryptedCredential(
                build_credential_product(Default::default()),
            )),
            context: Some(root_ctx.clone()),
            pairwise_session_key: Some(None),
        }),
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::SingleUseDecryptedCredential(
                build_single_use_credential_product(Default::default()),
            )),
            context: Some(root_ctx.clone()),
            pairwise_session_key: Some(None),
        }),
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::ReissueWitness(
                build_reissue_witness_product(Default::default()),
            )),
            context: Some(root_ctx.clone()),
            pairwise_session_key: Some(None),
        }),
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::EncapsulatedKey(
                build_encapsulated_key_product(Default::default()),
            )),
            context: Some(root_ctx.clone()),
            pairwise_session_key: Some(None),
        }),
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::SingleUseEncapsulatedKey(
                build_single_use_encapsulated_key_product(Default::default()),
            )),
            context: Some(root_ctx.clone()),
            pairwise_session_key: Some(None),
        }),
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::PieceGroupKey(
                build_piece_group_key_product(Default::default()),
            )),
            context: Some(root_ctx.clone()),
            pairwise_session_key: Some(None),
        }),
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::SingleUsePieceGroupKey(
                build_single_use_piece_group_key_product(Default::default()),
            )),
            context: Some(root_ctx.clone()),
            pairwise_session_key: Some(None),
        }),
        build_at_rest_seal_input(AtRestSealInputOverrides {
            subject: Some(AtRestCustodySubject::WrapCoins(build_wrap_coins_product(
                Default::default(),
            ))),
            context: Some(root_ctx),
            pairwise_session_key: Some(None),
        }),
    ];

    // Act
    let stage = |input: &AtRestSealInput| {
        input
            .subject
            .stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: input.subject.form_descriptor(),
                context_form: input.context.form_descriptor(),
            })
    };
    let root_issuance_res = stage(&root_issuance);
    let reader_issuance_res = stage(&reader_issuance);
    let lease_dep_res = stage(&lease_deployment);
    let lease_intent_res = stage(&lease_intent);
    let lease_voucher_res = stage(&lease_voucher);
    let pairwise_recipient_res = stage(&pairwise_recipient_env);
    let pairwise_dk_res = stage(&pairwise_ephemeral_dk);

    // Assert
    assert!(root_issuance_res.is_ok());
    assert_eq!(
        reader_issuance_res,
        Err(
            AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
                device_role: DeviceCustodyRole::Reader,
                material_kind:
                    boundary_wrappers::secret_wrapper::SecretMaterialKind::IssuanceSecret,
            }
        )
    );
    assert!(lease_dep_res.is_ok());
    assert!(lease_intent_res.is_ok());
    assert!(lease_voucher_res.is_ok());
    assert!(pairwise_recipient_res.is_ok());
    assert!(pairwise_recipient_env.pairwise_session_key.is_some());
    assert_eq!(
        pairwise_dk_res,
        Err(
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::EnvelopeSecretKey,
                material_kind: Some(
                    boundary_wrappers::secret_wrapper::SecretMaterialKind::EphemeralPairingSecret,
                ),
            }
        )
    );
    assert_eq!(
        memory_only_inputs[0].subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::DecryptedCredential {
            credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            single_use: false,
        }
    );
    assert_eq!(
        memory_only_inputs[2].subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::ReissueWitness {
            witness_form: ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
        }
    );
    assert_eq!(
        memory_only_inputs[3].subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::EncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            single_use: false,
        }
    );
    assert_eq!(
        memory_only_inputs[5].subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::PieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            single_use: false,
        }
    );
    assert_eq!(
        memory_only_inputs[7].subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::WrapCoins {
            wrap_coins_form: WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        }
    );
    assert_eq!(
        root_issuance.subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::IssuanceSecret {
            issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        }
    );
    assert_eq!(
        lease_intent.subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::SignedIntent {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
        }
    );
    assert_eq!(
        lease_voucher.subject.form_descriptor(),
        AtRestPlaintextFormDescriptor::ClaimVoucher {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        }
    );
    for mem_input in &memory_only_inputs {
        let target_kind = mem_input.subject.form_descriptor().target_kind();
        let material_kind = mem_input.subject.form_descriptor().secret_material_kind();
        assert_eq!(
            stage(mem_input),
            Err(
                AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                    target_kind,
                    material_kind,
                }
            )
        );
    }
} // seal_input_represents_custody_capable_and_memory_only_upstream_products_across_roles
