//! Unit tests for `KdfContextFormDescriptor` and `KdfOutputFormDescriptor` validations, projections, and ordered slot-inheritance provenance.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleFormDescriptor,
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use super::{
    KDF_OUTPUT_256_BYTES, KdfContextFormDescriptor, KdfContextKind, KdfDeclarationError,
    KdfDomainProfile, KdfInheritedSlotProperty, KdfInputSlot, KdfOutputFormDescriptor,
    KdfOutputKind, KdfOutputSlotInheritance, MAX_KDF_OUTPUT_BYTES, MIN_KDF_OUTPUT_BYTES,
};

/// Covers: CR-05, CR-11, BRANCH-CONTEXT-INVALID-DUAL-KEM-CAPSULE, BRANCH-CONTEXT-INCOMPATIBLE-SIDECAR-WRAP-SUITE, BRANCH-CONTEXT-VALID-AND-PROJECTIONS
/// Contract: KdfContextFormDescriptor::validate refuses non-dual capsules on DualKemCapsuleTranscript and post-quantum credentials paired with Blake3KeyedClassical on SidecarParameterSetGroup, and admits valid context forms with deterministic metadata projections.
/// Arrange: invalid dual-KEM and sidecar context forms alongside all five valid KdfContextFormDescriptor variants.
/// Act: evaluate validate, kind, requires_non_empty_bytes, counter_layout, credential_form, capability_choice, and wrap_suite.
/// Assert: invalid dual-KEM and sidecar forms return exact KdfDeclarationError variants and valid context forms project exact metadata.
#[test]
fn context_form_descriptor_validates_dual_capsule_and_sidecar_suite_compatibility() {
    // Arrange
    let invalid_dual = KdfContextFormDescriptor::DualKemCapsuleTranscript {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
    };
    let incompatible_sidecar = KdfContextFormDescriptor::SidecarParameterSetGroup {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::FieldFrame,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
    };
    let bounded_public = KdfContextFormDescriptor::BoundedPublicTranscript;
    let piece_group = KdfContextFormDescriptor::DeploymentPieceGroup {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::FieldFrame,
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
    };
    let valid_sidecar = KdfContextFormDescriptor::SidecarParameterSetGroup {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::FieldFrame,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
    };
    let valid_dual = KdfContextFormDescriptor::DualKemCapsuleTranscript {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
    };
    let pairwise = KdfContextFormDescriptor::PairwiseSessionTranscript;

    // Act
    let invalid_dual_res = invalid_dual.validate();
    let incompatible_sidecar_res = incompatible_sidecar.validate();
    let bounded_public_res = bounded_public.validate();
    let piece_group_res = piece_group.validate();
    let valid_sidecar_res = valid_sidecar.validate();
    let valid_dual_res = valid_dual.validate();
    let pairwise_res = pairwise.validate();

    // Assert
    assert_eq!(
        invalid_dual_res,
        Err(KdfDeclarationError::InvalidDualKemCapsuleForm {
            actual_form: CapsuleFormDescriptor::C12MpCat5Asset,
        })
    );
    assert_eq!(
        incompatible_sidecar_res,
        Err(KdfDeclarationError::IncompatibleSidecarWrapSuite {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );

    assert_eq!(bounded_public_res, Ok(bounded_public));
    assert_eq!(
        bounded_public.kind(),
        KdfContextKind::BoundedPublicTranscript
    );
    assert!(!bounded_public.requires_non_empty_bytes());
    assert_eq!(bounded_public.counter_layout(), None);
    assert_eq!(bounded_public.credential_form(), None);
    assert_eq!(bounded_public.capability_choice(), None);
    assert_eq!(bounded_public.wrap_suite(), None);

    assert_eq!(piece_group_res, Ok(piece_group));
    assert_eq!(piece_group.kind(), KdfContextKind::DeploymentPieceGroup);
    assert!(piece_group.requires_non_empty_bytes());
    assert_eq!(
        piece_group.counter_layout(),
        Some(CounterLayout::NinetySixIvThirtyTwo)
    );

    assert_eq!(valid_sidecar_res, Ok(valid_sidecar));
    assert_eq!(
        valid_sidecar.kind(),
        KdfContextKind::SidecarParameterSetGroup
    );
    assert!(valid_sidecar.requires_non_empty_bytes());
    assert_eq!(
        valid_sidecar.counter_layout(),
        Some(CounterLayout::SixtyFourIvSixtyFour)
    );
    assert_eq!(
        valid_sidecar.credential_form(),
        Some(CredentialForm::BonehBoyenBls12_381Entitlement)
    );
    assert_eq!(
        valid_sidecar.capability_choice(),
        Some(AlgebraicCapabilityChoice::Bls12_381)
    );
    assert_eq!(
        valid_sidecar.wrap_suite(),
        Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical)
    );

    assert_eq!(valid_dual_res, Ok(valid_dual));
    assert_eq!(valid_dual.kind(), KdfContextKind::DualKemCapsuleTranscript);
    assert!(valid_dual.requires_non_empty_bytes());
    assert_eq!(
        valid_dual.credential_form(),
        Some(CredentialForm::AlternativeDDualEntitlement)
    );
    assert_eq!(
        valid_dual.capability_choice(),
        Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
    );
    assert_eq!(valid_dual.wrap_suite(), None);

    assert_eq!(pairwise_res, Ok(pairwise));
    assert_eq!(pairwise.kind(), KdfContextKind::PairwiseSessionTranscript);
    assert!(pairwise.requires_non_empty_bytes());
} // context_form_descriptor_validates_dual_capsule_and_sidecar_suite_compatibility

/// Covers: CR-05, CR-11, BRANCH-OUTPUT-PUBLIC-SINGLE-USE-FORBIDDEN, BRANCH-OUTPUT-DECRYPTED-CREDENTIAL-FORBIDDEN, BRANCH-OUTPUT-BYTE-LENGTH-OUT-OF-BOUNDS, BRANCH-OUTPUT-VALID-AND-SLOT-PROVENANCE
/// Contract: KdfOutputFormDescriptor::validate refuses PublicUnscoped single-use outputs, DecryptedCredential material, and out-of-bounds output lengths (< 32 or > 262144), and valid forms project metadata and strictly ordered inherited_slot_provenance slices.
/// Arrange: invalid public single-use, multi/single-use DecryptedCredential, 31-byte, and 262145-byte output forms alongside valid secret, scoped single-use, piece-group key, single-KEM, and Alternative D encapsulated-key output forms.
/// Act: evaluate validate, metadata projections, and inherited_slot_provenance across each output form.
/// Assert: invalid forms return exact KdfDeclarationError variants and valid forms return strictly ascending static KdfOutputSlotInheritance slices without duplicates.
#[test]
fn output_form_descriptor_validates_material_bounds_and_slot_provenance() {
    // Arrange
    let public_out = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: 64,
        },
    };
    let multi_cred_out = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 64,
        },
    };
    let single_cred_out = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 64,
            },
        },
    };
    let short_out = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: MIN_KDF_OUTPUT_BYTES - 1,
        },
    };
    let long_out = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: MAX_KDF_OUTPUT_BYTES + 1,
            },
        },
    };

    let unscoped_secret_out = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: MAX_KDF_OUTPUT_BYTES,
        },
    };
    let unscoped_single_out = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: MIN_KDF_OUTPUT_BYTES,
            },
        },
    };
    let scoped_single_out = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 64,
            },
        },
    };
    let multi_piece_out = KdfOutputFormDescriptor::MultiUsePieceGroupKey {
        piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
    };
    let single_piece_out = KdfOutputFormDescriptor::SingleUsePieceGroupKey {
        piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
    };
    let single_kem_out = KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
    };
    let pairing_kem_out = KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
    };
    let dual_kem_out = KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
    };

    // Act
    let public_out_res = public_out.validate();
    let multi_cred_res = multi_cred_out.validate();
    let single_cred_res = single_cred_out.validate();
    let short_out_res = short_out.validate();
    let long_out_res = long_out.validate();
    let unscoped_secret_res = unscoped_secret_out.validate();
    let unscoped_single_res = unscoped_single_out.validate();
    let scoped_single_res = scoped_single_out.validate();
    let multi_piece_res = multi_piece_out.validate();
    let single_piece_res = single_piece_out.validate();
    let single_kem_res = single_kem_out.validate();
    let pairing_kem_res = pairing_kem_out.validate();
    let dual_kem_res = dual_kem_out.validate();
    let dual_prov = dual_kem_out.inherited_slot_provenance(KdfDomainProfile::AlternativeDDualKem);

    // Assert
    assert_eq!(
        public_out_res,
        Err(KdfDeclarationError::PublicSingleUseOutputForbidden)
    );
    assert_eq!(
        multi_cred_res,
        Err(KdfDeclarationError::DecryptedCredentialOutputForbidden)
    );
    assert_eq!(
        single_cred_res,
        Err(KdfDeclarationError::DecryptedCredentialOutputForbidden)
    );
    assert_eq!(
        short_out_res,
        Err(KdfDeclarationError::OutputFormByteLengthOutOfBounds {
            actual_bytes: MIN_KDF_OUTPUT_BYTES - 1,
            min_bytes: MIN_KDF_OUTPUT_BYTES,
            max_bytes: MAX_KDF_OUTPUT_BYTES,
        })
    );
    assert_eq!(
        long_out_res,
        Err(KdfDeclarationError::OutputFormByteLengthOutOfBounds {
            actual_bytes: MAX_KDF_OUTPUT_BYTES + 1,
            min_bytes: MIN_KDF_OUTPUT_BYTES,
            max_bytes: MAX_KDF_OUTPUT_BYTES,
        })
    );

    assert_eq!(unscoped_secret_res, Ok(unscoped_secret_out));
    assert_eq!(unscoped_secret_out.kind(), KdfOutputKind::MultiUseSecret);
    assert!(!unscoped_secret_out.is_single_use());
    assert_eq!(
        unscoped_secret_out.declared_output_byte_length(),
        MAX_KDF_OUTPUT_BYTES
    );
    assert_eq!(
        unscoped_secret_out.inherited_slot_provenance(KdfDomainProfile::ParameterSetIssuanceSeed),
        &[]
    );

    assert_eq!(unscoped_single_res, Ok(unscoped_single_out));
    assert_eq!(unscoped_single_out.identity_scope(), None);
    assert_eq!(
        unscoped_single_out.inherited_slot_provenance(KdfDomainProfile::PieceGroupCapsuleCoins),
        &[]
    );

    assert_eq!(scoped_single_res, Ok(scoped_single_out));
    assert_eq!(scoped_single_out.kind(), KdfOutputKind::SingleUseSecret);
    assert!(scoped_single_out.is_single_use());
    assert_eq!(
        scoped_single_out.identity_scope(),
        Some(IdentityScope::Entitlement)
    );
    assert_eq!(
        scoped_single_out.inherited_slot_provenance(KdfDomainProfile::HolderCustodySubkey),
        &[KdfOutputSlotInheritance {
            source_slot: KdfInputSlot::PrimaryKey,
            property: KdfInheritedSlotProperty::SingleUseIdentityScope,
        }]
    );

    assert_eq!(multi_piece_res, Ok(multi_piece_out));
    assert_eq!(multi_piece_out.kind(), KdfOutputKind::MultiUsePieceGroupKey);
    assert!(!multi_piece_out.is_single_use());
    assert_eq!(
        multi_piece_out.declared_output_byte_length(),
        KDF_OUTPUT_256_BYTES
    );
    assert_eq!(
        multi_piece_out.counter_layout(),
        Some(CounterLayout::SixtyFourIvSixtyFour)
    );
    assert_eq!(
        multi_piece_out.inherited_slot_provenance(KdfDomainProfile::PublisherPieceGroupKey),
        &[KdfOutputSlotInheritance {
            source_slot: KdfInputSlot::DerivationContext,
            property: KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity,
        }]
    );
    assert_eq!(single_piece_res, Ok(single_piece_out));
    assert!(single_piece_out.is_single_use());

    assert_eq!(single_kem_res, Ok(single_kem_out));
    assert_eq!(
        single_kem_out.kind(),
        KdfOutputKind::MultiUseEncapsulatedKey
    );
    assert_eq!(
        single_kem_out.declared_output_byte_length(),
        C12_MP_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(
        single_kem_out.capability_choice(),
        Some(AlgebraicCapabilityChoice::ModuleLweCat5)
    );
    assert_eq!(
        single_kem_out.inherited_slot_provenance(KdfDomainProfile::KemEncapsulatedKey),
        &[KdfOutputSlotInheritance {
            source_slot: KdfInputSlot::DerivationContext,
            property: KdfInheritedSlotProperty::ParameterSetDigestBinding,
        }]
    );
    assert_eq!(pairing_kem_res, Ok(pairing_kem_out));
    assert_eq!(
        pairing_kem_out.declared_output_byte_length(),
        BLS12_381_GT_ENCAPSULATED_KEY_BYTES
    );

    assert_eq!(dual_kem_res, Ok(dual_kem_out));
    assert_eq!(dual_kem_out.kind(), KdfOutputKind::SingleUseEncapsulatedKey);
    assert_eq!(
        dual_prov,
        &[
            KdfOutputSlotInheritance {
                source_slot: KdfInputSlot::PrimaryKey,
                property: KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
            },
            KdfOutputSlotInheritance {
                source_slot: KdfInputSlot::SecondaryKey,
                property: KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
            },
            KdfOutputSlotInheritance {
                source_slot: KdfInputSlot::DerivationContext,
                property: KdfInheritedSlotProperty::DualKemEntitlementScopeAndCapability,
            },
        ]
    );
    for pair in dual_prov.windows(2) {
        assert!(
            pair[0] < pair[1],
            "provenance slice must be strictly ascending"
        );
    }
} // output_form_descriptor_validates_material_bounds_and_slot_provenance
