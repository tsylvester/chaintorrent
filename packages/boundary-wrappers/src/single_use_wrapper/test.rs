//! Unit tests for [`super`] scope, payload-kind, public-material-kind, commit-mode, form-descriptor, and constructor-material classifications.

use crate::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use super::interface::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUsePayloadKind, SingleUseScope,
};

/// Covers: CR-07@v2, CD-08, BRANCH-SCOPE-SPELLING
/// Contract: SingleUseScope::name maps Unscoped, AssetScope, and EntitlementScope to distinct canonical snake-case spellings.
/// Arrange: all three closed SingleUseScope variants.
/// Act: invoke SingleUseScope::name on each variant.
/// Assert: Unscoped maps to "unscoped", AssetScope maps to "asset_scope", EntitlementScope maps to "entitlement_scope", and all three spellings are pairwise distinct.
#[test]
fn single_use_scope_name_maps_every_variant_to_distinct_canonical_spelling() {
    // Arrange
    let unscoped = SingleUseScope::Unscoped;
    let asset = SingleUseScope::AssetScope;
    let entitlement = SingleUseScope::EntitlementScope;

    // Act
    let unscoped_name = unscoped.name();
    let asset_name = asset.name();
    let entitlement_name = entitlement.name();

    // Assert
    assert_eq!(unscoped_name, "unscoped");
    assert_eq!(asset_name, "asset_scope");
    assert_eq!(entitlement_name, "entitlement_scope");
    assert_ne!(unscoped_name, asset_name);
    assert_ne!(asset_name, entitlement_name);
    assert_ne!(unscoped_name, entitlement_name);
} // single_use_scope_name_maps_every_variant_to_distinct_canonical_spelling

/// Covers: CR-07@v2, CD-08, BRANCH-SCOPE-TAG
/// Contract: SingleUseScope::tag maps Unscoped, AssetScope, and EntitlementScope to distinct nonzero framing tags 1, 2, and 3.
/// Arrange: all three closed SingleUseScope variants.
/// Act: invoke SingleUseScope::tag on each variant.
/// Assert: tags equal 1_u8, 2_u8, and 3_u8 respectively, each tag is nonzero, and all three tags are pairwise distinct.
#[test]
fn single_use_scope_tag_maps_every_variant_to_distinct_nonzero_tag() {
    // Arrange
    let unscoped = SingleUseScope::Unscoped;
    let asset = SingleUseScope::AssetScope;
    let entitlement = SingleUseScope::EntitlementScope;

    // Act
    let unscoped_tag = unscoped.tag();
    let asset_tag = asset.tag();
    let entitlement_tag = entitlement.tag();

    // Assert
    assert_eq!(unscoped_tag, 1_u8);
    assert_eq!(asset_tag, 2_u8);
    assert_eq!(entitlement_tag, 3_u8);
    assert_ne!(unscoped_tag, 0_u8);
    assert_ne!(asset_tag, 0_u8);
    assert_ne!(entitlement_tag, 0_u8);
    assert_ne!(unscoped_tag, asset_tag);
    assert_ne!(asset_tag, entitlement_tag);
    assert_ne!(unscoped_tag, entitlement_tag);
} // single_use_scope_tag_maps_every_variant_to_distinct_nonzero_tag

/// Covers: CD-08, BRANCH-SCOPE-ADMITS-HOLDER-GRANT-ASSET
/// Contract: SingleUseScope::admits_holder_assisted_grant returns true for AssetScope.
/// Arrange: SingleUseScope::AssetScope.
/// Act: evaluate SingleUseScope::admits_holder_assisted_grant.
/// Assert: returns true.
#[test]
fn single_use_scope_admits_holder_assisted_grant_for_asset_scope() {
    // Arrange
    let scope = SingleUseScope::AssetScope;

    // Act
    let admitted = scope.admits_holder_assisted_grant();

    // Assert
    assert!(admitted);
} // single_use_scope_admits_holder_assisted_grant_for_asset_scope

/// Covers: CD-08, BRANCH-SCOPE-REFUSES-HOLDER-GRANT-NON-ASSET
/// Contract: SingleUseScope::admits_holder_assisted_grant returns false for EntitlementScope and Unscoped.
/// Arrange: SingleUseScope::EntitlementScope and SingleUseScope::Unscoped.
/// Act: evaluate SingleUseScope::admits_holder_assisted_grant on both non-asset scopes.
/// Assert: both return false.
#[test]
fn single_use_scope_refuses_holder_assisted_grant_for_entitlement_and_unscoped() {
    // Arrange
    let entitlement = SingleUseScope::EntitlementScope;
    let unscoped = SingleUseScope::Unscoped;

    // Act
    let entitlement_admitted = entitlement.admits_holder_assisted_grant();
    let unscoped_admitted = unscoped.admits_holder_assisted_grant();

    // Assert
    assert!(!entitlement_admitted);
    assert!(!unscoped_admitted);
} // single_use_scope_refuses_holder_assisted_grant_for_entitlement_and_unscoped

/// Covers: CR-07@v2, BRANCH-COMMIT-MODE-SPELLING
/// Contract: SingleUseCommitMode::name maps every closed variant to its distinct canonical snake-case spelling.
/// Arrange: DurableStoreCustody, OutputEmission, and HolderAssistedGrantEmission.
/// Act: invoke SingleUseCommitMode::name on each variant.
/// Assert: spellings equal "durable_store_custody", "output_emission", and "holder_assisted_grant_emission", and are pairwise distinct.
#[test]
fn single_use_commit_mode_name_maps_every_variant_to_distinct_canonical_spelling() {
    // Arrange
    let custody = SingleUseCommitMode::DurableStoreCustody;
    let output = SingleUseCommitMode::OutputEmission;
    let grant = SingleUseCommitMode::HolderAssistedGrantEmission;

    // Act
    let custody_name = custody.name();
    let output_name = output.name();
    let grant_name = grant.name();

    // Assert
    assert_eq!(custody_name, "durable_store_custody");
    assert_eq!(output_name, "output_emission");
    assert_eq!(grant_name, "holder_assisted_grant_emission");
    assert_ne!(custody_name, output_name);
    assert_ne!(output_name, grant_name);
    assert_ne!(custody_name, grant_name);
} // single_use_commit_mode_name_maps_every_variant_to_distinct_canonical_spelling

/// Covers: CR-07@v2, BRANCH-COMMIT-MODE-TAG
/// Contract: SingleUseCommitMode::tag maps every closed variant to its distinct nonzero u8 framing tag 1, 2, and 3.
/// Arrange: DurableStoreCustody, OutputEmission, and HolderAssistedGrantEmission.
/// Act: invoke SingleUseCommitMode::tag on each variant.
/// Assert: tags equal 1_u8, 2_u8, and 3_u8 respectively, each tag is nonzero, and all three tags are pairwise distinct.
#[test]
fn single_use_commit_mode_tag_maps_every_variant_to_distinct_nonzero_tag() {
    // Arrange
    let custody = SingleUseCommitMode::DurableStoreCustody;
    let output = SingleUseCommitMode::OutputEmission;
    let grant = SingleUseCommitMode::HolderAssistedGrantEmission;

    // Act
    let custody_tag = custody.tag();
    let output_tag = output.tag();
    let grant_tag = grant.tag();

    // Assert
    assert_eq!(custody_tag, 1_u8);
    assert_eq!(output_tag, 2_u8);
    assert_eq!(grant_tag, 3_u8);
    assert_ne!(custody_tag, 0_u8);
    assert_ne!(output_tag, 0_u8);
    assert_ne!(grant_tag, 0_u8);
    assert_ne!(custody_tag, output_tag);
    assert_ne!(output_tag, grant_tag);
    assert_ne!(custody_tag, grant_tag);
} // single_use_commit_mode_tag_maps_every_variant_to_distinct_nonzero_tag

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-FORM-DESCRIPTOR-SCOPE@v2
/// Contract: SingleUseFormDescriptor::scope maps Unscoped and PublicUnscoped to Unscoped, AssetScoped to AssetScope, and EntitlementScoped to EntitlementScope.
/// Arrange: Unscoped, AssetScoped, EntitlementScoped, and PublicUnscoped SingleUseFormDescriptor values.
/// Act: call SingleUseFormDescriptor::scope on each descriptor.
/// Assert: returns SingleUseScope::Unscoped for Unscoped and PublicUnscoped, AssetScope for AssetScoped, and EntitlementScope for EntitlementScoped.
#[test]
fn single_use_form_descriptor_scope_maps_every_variant_to_its_scope() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let unscoped = SingleUseFormDescriptor::Unscoped { secret_form };
    let asset = SingleUseFormDescriptor::AssetScoped { secret_form };
    let entitlement = SingleUseFormDescriptor::EntitlementScoped { secret_form };
    let public_unscoped = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };

    // Act
    let unscoped_scope = unscoped.scope();
    let asset_scope = asset.scope();
    let entitlement_scope = entitlement.scope();
    let public_scope = public_unscoped.scope();

    // Assert
    assert_eq!(unscoped_scope, SingleUseScope::Unscoped);
    assert_eq!(asset_scope, SingleUseScope::AssetScope);
    assert_eq!(entitlement_scope, SingleUseScope::EntitlementScope);
    assert_eq!(public_scope, SingleUseScope::Unscoped);
} // single_use_form_descriptor_scope_maps_every_variant_to_its_scope

/// Covers: CR-07@v2, FF-04, BRANCH-FORM-DESCRIPTOR-SECRET-FORM@v2, BRANCH-FORM-DESCRIPTOR-SECRET-FORM-NONE-PUBLIC
/// Contract: SingleUseFormDescriptor::secret_form returns Some(SecretFormDescriptor) for secret-backed variants and None for PublicUnscoped.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped descriptors carrying distinct SecretFormDescriptor values, plus a PublicUnscoped descriptor.
/// Act: call SingleUseFormDescriptor::secret_form on all four variants.
/// Assert: secret-backed variants return Some(secret_form) and PublicUnscoped returns None.
#[test]
fn single_use_form_descriptor_secret_form_extracts_underlying_descriptor() {
    // Arrange
    let witness_secret = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 24,
    };
    let credential_secret = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 48,
    };
    let seed_secret = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 64,
    };
    let unscoped = SingleUseFormDescriptor::Unscoped {
        secret_form: witness_secret,
    };
    let asset = SingleUseFormDescriptor::AssetScoped {
        secret_form: credential_secret,
    };
    let entitlement = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: seed_secret,
    };
    let public_unscoped = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 64,
    };

    // Act
    let extracted_unscoped = unscoped.secret_form();
    let extracted_asset = asset.secret_form();
    let extracted_entitlement = entitlement.secret_form();
    let extracted_public = public_unscoped.secret_form();

    // Assert
    assert_eq!(extracted_unscoped, Some(witness_secret));
    assert_eq!(extracted_asset, Some(credential_secret));
    assert_eq!(extracted_entitlement, Some(seed_secret));
    assert_eq!(extracted_public, None);
} // single_use_form_descriptor_secret_form_extracts_underlying_descriptor

/// Covers: CR-07@v2, FF-04, BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND@v2, BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND-NONE-PUBLIC
/// Contract: SingleUseFormDescriptor::material_kind returns Some(SecretMaterialKind) for secret-backed descriptors and None for PublicUnscoped.
/// Arrange: AssetScoped PieceGroupKey, Unscoped IssuanceSecret, and PublicUnscoped PayloadCipherIv descriptors.
/// Act: call SingleUseFormDescriptor::material_kind on all three descriptors.
/// Assert: returns Some(PieceGroupKey), Some(IssuanceSecret), and None respectively.
#[test]
fn single_use_form_descriptor_material_kind_delegates_to_secret_form() {
    // Arrange
    let piece_key_descriptor = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    let issuance_descriptor = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 32,
        },
    };
    let public_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: 12,
    };

    // Act
    let piece_key_kind = piece_key_descriptor.material_kind();
    let issuance_kind = issuance_descriptor.material_kind();
    let public_kind = public_descriptor.material_kind();

    // Assert
    assert_eq!(piece_key_kind, Some(SecretMaterialKind::PieceGroupKey));
    assert_eq!(issuance_kind, Some(SecretMaterialKind::IssuanceSecret));
    assert_eq!(public_kind, None);
} // single_use_form_descriptor_material_kind_delegates_to_secret_form

/// Covers: CR-07@v2, FF-04, BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS@v2, BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS-NONE-PUBLIC
/// Contract: SingleUseFormDescriptor::custody_class returns Some(SecretCustodyClass) for secret-backed descriptors and None for PublicUnscoped.
/// Arrange: one CustodyProtected (WrappingKey), one MemoryOnly (DecryptedCredential), and one PublicUnscoped (ClaimVoucher) descriptor.
/// Act: call SingleUseFormDescriptor::custody_class on all three descriptors.
/// Assert: returns Some(CustodyProtected), Some(MemoryOnly), and None respectively.
#[test]
fn single_use_form_descriptor_custody_class_delegates_to_secret_form() {
    // Arrange
    let protected_descriptor = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let memory_only_descriptor = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let public_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 256,
    };

    // Act
    let protected_class = protected_descriptor.custody_class();
    let memory_only_class = memory_only_descriptor.custody_class();
    let public_class = public_descriptor.custody_class();

    // Assert
    assert_eq!(protected_class, Some(SecretCustodyClass::CustodyProtected));
    assert_eq!(memory_only_class, Some(SecretCustodyClass::MemoryOnly));
    assert_eq!(public_class, None);
} // single_use_form_descriptor_custody_class_delegates_to_secret_form

/// Covers: CR-07@v2, FF-04, BRANCH-FORM-DESCRIPTOR-DECLARED-BYTE-LENGTH@v2
/// Contract: SingleUseFormDescriptor::declared_byte_length extracts declared_byte_length across secret-backed and PublicUnscoped variants.
/// Arrange: Unscoped (16), AssetScoped (48), EntitlementScoped (96), and PublicUnscoped (128) descriptors.
/// Act: call SingleUseFormDescriptor::declared_byte_length on each descriptor.
/// Assert: returns 16, 48, 96, and 128 respectively.
#[test]
fn single_use_form_descriptor_declared_byte_length_delegates_to_secret_form() {
    // Arrange
    let first = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        },
    };
    let second = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 48,
        },
    };
    let third = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 96,
        },
    };
    let fourth = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 128,
    };

    // Act
    let first_len = first.declared_byte_length();
    let second_len = second.declared_byte_length();
    let third_len = third.declared_byte_length();
    let fourth_len = fourth.declared_byte_length();

    // Assert
    assert_eq!(first_len, 16);
    assert_eq!(second_len, 48);
    assert_eq!(third_len, 96);
    assert_eq!(fourth_len, 128);
} // single_use_form_descriptor_declared_byte_length_delegates_to_secret_form

/// Covers: CR-07@v2, CD-08, FF-04, BRANCH-FORM-DESCRIPTOR-DISPLAY@v2, BRANCH-FORM-DESCRIPTOR-DISPLAY-PUBLIC
/// Contract: Display formats secret-backed descriptors as <scope>:<secret_form> and PublicUnscoped as unscoped:public:<material_kind>:<len>B.
/// Arrange: Unscoped, AssetScoped, EntitlementScoped, and PublicUnscoped SingleUseFormDescriptor values.
/// Act: render each descriptor via to_string().
/// Assert: rendered texts match independent canonical Display summaries across all four variants.
#[test]
fn single_use_form_descriptor_display_formats_scope_and_secret_form() {
    // Arrange
    let unscoped = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        },
    };
    let asset = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 64,
        },
    };
    let entitlement = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 48,
        },
    };
    let public_unscoped = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 24,
    };

    // Act
    let unscoped_text = unscoped.to_string();
    let asset_text = asset.to_string();
    let entitlement_text = entitlement.to_string();
    let public_text = public_unscoped.to_string();

    // Assert
    assert_eq!(unscoped_text, "unscoped:entropy_draw:memory_only:32B");
    assert_eq!(
        asset_text,
        "asset_scope:decrypted_credential:memory_only:64B"
    );
    assert_eq!(
        entitlement_text,
        "entitlement_scope:holder_seed:custody_protected:48B"
    );
    assert_eq!(
        public_text,
        "unscoped:public:presence_confirmation_nonce:24B"
    );
} // single_use_form_descriptor_display_formats_scope_and_secret_form

/// Covers: CR-07@v2, FF-04, BRANCH-PAYLOAD-KIND-SPELLING, BRANCH-PAYLOAD-KIND-TAG
/// Contract: SingleUsePayloadKind::name and tag map Secret and Public to distinct canonical spellings and nonzero framing tags 1 and 2.
/// Arrange: SingleUsePayloadKind::Secret and SingleUsePayloadKind::Public.
/// Act: invoke SingleUsePayloadKind::name and SingleUsePayloadKind::tag on both variants.
/// Assert: Secret maps to ("secret", 1_u8), Public maps to ("public", 2_u8), both tags are nonzero, and both spellings and tags are distinct.
#[test]
fn single_use_payload_kind_name_and_tag_map_every_variant() {
    // Arrange
    let secret = SingleUsePayloadKind::Secret;
    let public = SingleUsePayloadKind::Public;

    // Act
    let secret_name = secret.name();
    let public_name = public.name();
    let secret_tag = secret.tag();
    let public_tag = public.tag();

    // Assert
    assert_eq!(secret_name, "secret");
    assert_eq!(public_name, "public");
    assert_ne!(secret_name, public_name);
    assert_eq!(secret_tag, 1_u8);
    assert_eq!(public_tag, 2_u8);
    assert_ne!(secret_tag, 0_u8);
    assert_ne!(public_tag, 0_u8);
    assert_ne!(secret_tag, public_tag);
} // single_use_payload_kind_name_and_tag_map_every_variant

/// Covers: FF-04, BRANCH-PUBLIC-MATERIAL-KIND-SPELLING, BRANCH-PUBLIC-MATERIAL-KIND-TAG
/// Contract: PublicSingleUseMaterialKind::name and tag map all five closed variants to distinct snake-case spellings and nonzero tags 1..=5.
/// Arrange: all five closed PublicSingleUseMaterialKind variants.
/// Act: invoke PublicSingleUseMaterialKind::name and PublicSingleUseMaterialKind::tag on every variant.
/// Assert: spellings and tags equal the exact 5-element canonical table in 1_u8..=5_u8 with zero tag collisions.
#[test]
fn public_single_use_material_kind_name_and_tag_map_every_variant() {
    // Arrange
    let variants = [
        PublicSingleUseMaterialKind::DeploymentId,
        PublicSingleUseMaterialKind::PayloadCipherIv,
        PublicSingleUseMaterialKind::SignedIntent,
        PublicSingleUseMaterialKind::ClaimVoucher,
        PublicSingleUseMaterialKind::PresenceConfirmationNonce,
    ];

    // Act
    let actual = variants.map(|kind| (kind.name(), kind.tag()));

    // Assert
    assert_eq!(
        actual,
        [
            ("deployment_id", 1_u8),
            ("payload_cipher_iv", 2_u8),
            ("signed_intent", 3_u8),
            ("claim_voucher", 4_u8),
            ("presence_confirmation_nonce", 5_u8),
        ]
    );
} // public_single_use_material_kind_name_and_tag_map_every_variant

/// Covers: CR-07@v2, FF-04, BRANCH-FORM-DESCRIPTOR-PAYLOAD-KIND-SECRET, BRANCH-FORM-DESCRIPTOR-PAYLOAD-KIND-PUBLIC, BRANCH-FORM-DESCRIPTOR-PUBLIC-MATERIAL-KIND-SOME, BRANCH-FORM-DESCRIPTOR-PUBLIC-MATERIAL-KIND-NONE
/// Contract: SingleUseFormDescriptor::payload_kind and public_material_kind distinguish secret-backed variants from PublicUnscoped.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped secret descriptors plus a PublicUnscoped SignedIntent descriptor.
/// Act: invoke payload_kind() and public_material_kind() across all four descriptors.
/// Assert: secret descriptors return (SingleUsePayloadKind::Secret, None) and PublicUnscoped returns (SingleUsePayloadKind::Public, Some(SignedIntent)).
#[test]
fn single_use_form_descriptor_payload_kind_and_public_material_kind_classify_all_variants() {
    // Arrange
    let secret_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let unscoped = SingleUseFormDescriptor::Unscoped { secret_form };
    let asset = SingleUseFormDescriptor::AssetScoped { secret_form };
    let entitlement = SingleUseFormDescriptor::EntitlementScoped { secret_form };
    let public_unscoped = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 96,
    };

    // Act
    let unscoped_pair = (unscoped.payload_kind(), unscoped.public_material_kind());
    let asset_pair = (asset.payload_kind(), asset.public_material_kind());
    let entitlement_pair = (
        entitlement.payload_kind(),
        entitlement.public_material_kind(),
    );
    let public_pair = (
        public_unscoped.payload_kind(),
        public_unscoped.public_material_kind(),
    );

    // Assert
    assert_eq!(unscoped_pair, (SingleUsePayloadKind::Secret, None));
    assert_eq!(asset_pair, (SingleUsePayloadKind::Secret, None));
    assert_eq!(entitlement_pair, (SingleUsePayloadKind::Secret, None));
    assert_eq!(
        public_pair,
        (
            SingleUsePayloadKind::Public,
            Some(PublicSingleUseMaterialKind::SignedIntent)
        )
    );
} // single_use_form_descriptor_payload_kind_and_public_material_kind_classify_all_variants

/// Covers: CR-07@v2, FF-04, BRANCH-MATERIAL-PAYLOAD-KIND, BRANCH-MATERIAL-DEBUG-METADATA-ONLY
/// Contract: SingleUseMaterial::payload_kind classifies Secret and Public without reading bytes, and Debug emits metadata-only struct representations.
/// Arrange: SingleUseMaterial::Secret carrying ASCII "LEAK_SECRET_MAT!" and SingleUseMaterial::Public carrying ASCII "LEAK_PUBLIC_MAT!".
/// Act: evaluate payload_kind() and format both values via std::fmt::Debug.
/// Assert: payload_kind() returns Secret and Public, Debug matches exact metadata-only struct output, and neither string contains "LEAK_".
#[test]
fn single_use_material_payload_kind_and_debug_render_metadata_only() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let secret_material = SingleUseMaterial::Secret(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: Some(b"LEAK_SECRET_MAT!".to_vec()),
        },
    ));
    let public_material = SingleUseMaterial::Public(b"LEAK_PUBLIC_MAT!".to_vec());

    // Act
    let secret_kind = secret_material.payload_kind();
    let public_kind = public_material.payload_kind();
    let secret_debug = format!("{secret_material:?}");
    let public_debug = format!("{public_material:?}");

    // Assert
    assert_eq!(secret_kind, SingleUsePayloadKind::Secret);
    assert_eq!(public_kind, SingleUsePayloadKind::Public);
    assert_eq!(
        secret_debug,
        "SingleUseMaterial::Secret { secret: SecretWrapper { form_descriptor: WrappingKey { declared_byte_length: 16 } } }"
    );
    assert_eq!(
        public_debug,
        "SingleUseMaterial::Public { byte_length: 16 }"
    );
    assert!(!secret_debug.contains("LEAK_"));
    assert!(!public_debug.contains("LEAK_"));
} // single_use_material_payload_kind_and_debug_render_metadata_only
