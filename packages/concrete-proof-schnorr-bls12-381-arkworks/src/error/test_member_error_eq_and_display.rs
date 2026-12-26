//! Unit tests for [`SchnorrBls12_381ArkworksError`] unconditional outer `PartialEq`/`Eq` and secret-free `Display`.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsErrorCause, ChainFormsErrorParamsOverrides,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsPreEffectCause,
    ChainFormsPreEffectDisposition, ChainFormsRefusalDetail, ChainFormsSingleUseInput,
    SampleChainFormsMemberErrorOverrides, build_chain_forms_error,
    build_sample_chain_forms_member_error,
};
use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
use entropy_port::error::{
    EntropyError, EntropyMemberSourceParamsOverrides, build_entropy_member_source_params,
};
use envelope_port::declaration::EnvelopeIdentifier;
use envelope_port::error::{EnvelopeErrorConstructorParamsOverrides, build_envelope_error};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kem_port::declaration::KemIdentifier;
use kem_port::error::{
    KemDisposition, KemErrorCause, KemErrorOverrides, KemSingleUseProductKind,
    SampleKemMemberError, build_kem_error, build_kem_unconsumed_input_for_kind,
};
use proof_port::declaration::{
    DeliveryProofCollaboratorRole, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofOperationKind,
};

use super::{SchnorrBls12_381ArkworksError, SchnorrBls12_381ArkworksSlotRefusalKind};

/// Covers: CD-01, CD-02, CR-09, BRANCH-MEMBER-ERROR-EQUALITY-MATCH, BRANCH-MEMBER-ERROR-EQUALITY-MISMATCH
/// Contract: unconditional PartialEq/Eq matches equal declaration, Entropy, Envelope, concrete-originated, Hashing, ChainForms, and Kem errors by outer non-secret metadata without comparing opaque inner sources or raw secret bytes, and returns false on variant or outer-field mismatches.
/// Arrange: matching and mismatching pairs across concrete-originated variants and Hashing, ChainForms, and Kem variants carrying distinct opaque inner member errors and distinct secret bytes with matching or differing form descriptors.
/// Act: evaluate PartialEq::eq (== and !=) across all matching and mismatching pairs.
/// Assert: matching outer-metadata pairs compare equal even when opaque sources or secret bytes differ, while variant, disposition, cause, or single-use descriptor differences compare unequal.
#[test]
fn member_error_unconditional_equality_matches_outer_metadata_and_detects_mismatches() {
    // Arrange
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 32,
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let su_a = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x11_u8; 32]),
            },
        ))),
    });
    let su_b = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x22_u8; 32]),
            },
        ))),
    });

    let hashing_left = SchnorrBls12_381ArkworksError::Hashing(Box::new(build_hashing_error(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides {
                        detail_code: Some(10),
                        ..HashingSyntheticMemberErrorOverrides::default()
                    },
                )),
                unconsumed_single_use_inputs: vec![su_a],
            }),
        },
    )));
    let hashing_right_same_outer = SchnorrBls12_381ArkworksError::Hashing(Box::new(
        build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides {
                        detail_code: Some(99),
                        ..HashingSyntheticMemberErrorOverrides::default()
                    },
                )),
                unconsumed_single_use_inputs: vec![su_b],
            }),
        }),
    ));
    let hashing_diff_inputs = SchnorrBls12_381ArkworksError::Hashing(Box::new(
        build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
                unconsumed_single_use_inputs: Vec::new(),
            }),
        }),
    ));

    let cf_su_a = ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![0x33_u8; 32]),
                },
            ))),
        },
    ));
    let cf_su_b = ChainFormsSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![0x44_u8; 32]),
                },
            ))),
        },
    ));
    let cf_left = SchnorrBls12_381ArkworksError::ChainForms(Box::new(build_chain_forms_error(
        ChainFormsErrorParamsOverrides {
            classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
                disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                cause: ChainFormsPreEffectCause::from_member_error(
                    build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
                        code: Some(1),
                        ..SampleChainFormsMemberErrorOverrides::default()
                    }),
                ),
                unconsumed_inputs: vec![cf_su_a],
            }),
            ..ChainFormsErrorParamsOverrides::default()
        },
    )));
    let cf_right_same_outer = SchnorrBls12_381ArkworksError::ChainForms(Box::new(
        build_chain_forms_error(ChainFormsErrorParamsOverrides {
            classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
                disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                cause: ChainFormsPreEffectCause::from_member_error(
                    build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
                        code: Some(2),
                        ..SampleChainFormsMemberErrorOverrides::default()
                    }),
                ),
                unconsumed_inputs: vec![cf_su_b],
            }),
            ..ChainFormsErrorParamsOverrides::default()
        }),
    ));
    let cf_diff_cause = SchnorrBls12_381ArkworksError::ChainForms(Box::new(
        build_chain_forms_error(ChainFormsErrorParamsOverrides {
            classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::ValueRefusal,
                cause: ChainFormsErrorCause::RefusalDetail(
                    ChainFormsRefusalDetail::ReceiptFormRefusal {
                        expected_slot: ChainFormsInputSlot::DeliveryStatement,
                    },
                ),
            }),
            ..ChainFormsErrorParamsOverrides::default()
        }),
    ));

    let kem_left =
        SchnorrBls12_381ArkworksError::Kem(Box::new(build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::ValueRefusal),
            cause: Some(KemErrorCause::from_member_error(
                SampleKemMemberError::AlgebraicInvariantRefused,
            )),
            unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
                KemSingleUseProductKind::ReissueWitness,
            ))),
        })));
    let kem_right_same_outer =
        SchnorrBls12_381ArkworksError::Kem(Box::new(build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::ValueRefusal),
            cause: Some(KemErrorCause::from_member_error(
                SampleKemMemberError::InnerCollaboratorFailure,
            )),
            unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
                KemSingleUseProductKind::ReissueWitness,
            ))),
        })));
    let kem_diff_su =
        SchnorrBls12_381ArkworksError::Kem(Box::new(build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::ValueRefusal),
            cause: Some(KemErrorCause::from_member_error(
                SampleKemMemberError::AlgebraicInvariantRefused,
            )),
            unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
                KemSingleUseProductKind::Credential,
            ))),
        })));

    let slot_a = SchnorrBls12_381ArkworksError::SlotEncoding {
        operation: DeliveryProofOperationKind::ProveMint,
        slot: DeliveryProofInputSlot::ParameterSet,
        reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
    };
    let slot_b = SchnorrBls12_381ArkworksError::SlotEncoding {
        operation: DeliveryProofOperationKind::ProveMint,
        slot: DeliveryProofInputSlot::ParameterSet,
        reason: SchnorrBls12_381ArkworksSlotRefusalKind::ScalarOutOfRange,
    };

    // Act
    let hashing_match = hashing_left == hashing_right_same_outer;
    let hashing_mismatch = hashing_left == hashing_diff_inputs;
    let cf_match = cf_left == cf_right_same_outer;
    let cf_mismatch = cf_left == cf_diff_cause;
    let kem_match = kem_left == kem_right_same_outer;
    let kem_mismatch = kem_left == kem_diff_su;
    let cross_variant_mismatch = slot_a == hashing_left;
    let field_mismatch = slot_a == slot_b;

    // Assert
    assert!(hashing_match);
    assert!(!hashing_mismatch);
    assert!(cf_match);
    assert!(!cf_mismatch);
    assert!(kem_match);
    assert!(!kem_mismatch);
    assert!(!cross_variant_mismatch);
    assert!(!field_mismatch);
} // member_error_unconditional_equality_matches_outer_metadata_and_detects_mismatches

/// Covers: CD-01, CD-02, CR-09, BRANCH-MEMBER-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on every SchnorrBls12_381ArkworksError variant prefixes "schnorr_bls12_381_arkworks", renders only canonical closed identifier spellings, collaborator names, declared byte widths, or upstream secret-free Display text, and never leaks raw secret bytes.
/// Arrange: inner collaborator errors (including a HashingError holding a SingleUseWrapper with ASCII secret canary "SCHNORR_DISPLAY_SECRET_CANARY_32") and concrete-originated refusal errors.
/// Act: format Display and Debug output for each error variant.
/// Assert: every Display string begins with "schnorr_bls12_381_arkworks", includes the fixed collaborator name or closed refusal spellings/widths, and omits the secret canary from both Display and Debug output.
#[test]
fn member_error_display_is_canonical_and_secret_free() {
    // Arrange
    let canary = "SCHNORR_DISPLAY_SECRET_CANARY_32";
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 32,
    };
    let su_with_canary = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(canary.as_bytes().to_vec()),
            },
        ))),
    });
    let hashing_err = SchnorrBls12_381ArkworksError::Hashing(Box::new(build_hashing_error(
        HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides::default(),
                )),
                unconsumed_single_use_inputs: vec![su_with_canary],
            }),
        },
    )));
    let entropy_err = SchnorrBls12_381ArkworksError::Entropy(Box::new(
        EntropyError::from_member_source(build_entropy_member_source_params(
            EntropyDeclarationError::ZeroDrawByteLength,
            EntropyMemberSourceParamsOverrides::default(),
        )),
    ));
    let chain_err = SchnorrBls12_381ArkworksError::ChainForms(Box::new(build_chain_forms_error(
        ChainFormsErrorParamsOverrides::default(),
    )));
    let kem_err =
        SchnorrBls12_381ArkworksError::Kem(Box::new(build_kem_error(KemErrorOverrides::default())));
    let env_err = SchnorrBls12_381ArkworksError::Envelope(Box::new(build_envelope_error(
        EnvelopeErrorConstructorParamsOverrides::default(),
    )));
    let width_err = SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
        operation: DeliveryProofOperationKind::ProveTransfer,
        expected_byte_length: 384,
        actual_byte_length: 16,
    };
    let collab_err = SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
        operation: DeliveryProofOperationKind::ProveMint,
        role: DeliveryProofCollaboratorRole::RecipientEnvelopeSlot,
    };

    // Act
    let hashing_display = hashing_err.to_string();
    let hashing_debug = format!("{hashing_err:?}");
    let entropy_display = entropy_err.to_string();
    let chain_display = chain_err.to_string();
    let kem_display = kem_err.to_string();
    let env_display = env_err.to_string();
    let width_display = width_err.to_string();
    let collab_display = collab_err.to_string();

    // Assert
    let member_prefix = DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name();
    for text in [
        &hashing_display,
        &entropy_display,
        &chain_display,
        &kem_display,
        &env_display,
        &width_display,
        &collab_display,
    ] {
        assert!(text.starts_with(member_prefix));
        assert!(!text.contains(canary));
    }
    assert!(!hashing_debug.contains(canary));
    assert!(entropy_display.contains(EntropyIdentifier::Os.name()));
    assert!(hashing_display.contains(HashingIdentifier::CtMerkle.name()));
    assert!(chain_display.contains(ChainFormsIdentifier::Evm.name()));
    assert!(kem_display.contains(KemIdentifier::Bb1Bls12_381Arkworks.name()));
    assert!(env_display.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
    assert!(width_display.contains("384"));
    assert!(width_display.contains("16"));
    assert!(collab_display.contains(DeliveryProofCollaboratorRole::RecipientEnvelopeSlot.name()));
} // member_error_display_is_canonical_and_secret_free
