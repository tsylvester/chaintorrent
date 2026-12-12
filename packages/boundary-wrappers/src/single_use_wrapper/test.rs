//! Unit tests for [`super`] scope, commit-mode, and form-descriptor classifications.

use crate::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind};

use super::interface::{SingleUseCommitMode, SingleUseFormDescriptor, SingleUseScope};

/// Covers: CR-07, CD-08, BRANCH-SCOPE-SPELLING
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

/// Covers: CR-07, CD-08, BRANCH-SCOPE-TAG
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

/// Covers: CR-07, CD-08, BRANCH-COMMIT-MODE-SPELLING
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

/// Covers: CR-07, CD-08, BRANCH-COMMIT-MODE-TAG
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

/// Covers: CR-07, CD-08, BRANCH-FORM-DESCRIPTOR-SCOPE
/// Contract: SingleUseFormDescriptor::scope maps Unscoped, AssetScoped, and EntitlementScoped to their corresponding SingleUseScope values.
/// Arrange: one Unscoped, one AssetScoped, and one EntitlementScoped SingleUseFormDescriptor.
/// Act: call SingleUseFormDescriptor::scope on each descriptor.
/// Assert: returns SingleUseScope::Unscoped, SingleUseScope::AssetScope, and SingleUseScope::EntitlementScope respectively.
#[test]
fn single_use_form_descriptor_scope_maps_every_variant_to_its_scope() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let unscoped = SingleUseFormDescriptor::Unscoped { secret_form };
    let asset = SingleUseFormDescriptor::AssetScoped { secret_form };
    let entitlement = SingleUseFormDescriptor::EntitlementScoped { secret_form };

    // Act
    let unscoped_scope = unscoped.scope();
    let asset_scope = asset.scope();
    let entitlement_scope = entitlement.scope();

    // Assert
    assert_eq!(unscoped_scope, SingleUseScope::Unscoped);
    assert_eq!(asset_scope, SingleUseScope::AssetScope);
    assert_eq!(entitlement_scope, SingleUseScope::EntitlementScope);
} // single_use_form_descriptor_scope_maps_every_variant_to_its_scope

/// Covers: CR-07, BRANCH-FORM-DESCRIPTOR-SECRET-FORM
/// Contract: SingleUseFormDescriptor::secret_form extracts the underlying SecretFormDescriptor from every variant.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped descriptors carrying distinct SecretFormDescriptor values.
/// Act: call SingleUseFormDescriptor::secret_form on each variant.
/// Assert: each call returns the exact SecretFormDescriptor wrapped by that variant.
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

    // Act
    let extracted_unscoped = unscoped.secret_form();
    let extracted_asset = asset.secret_form();
    let extracted_entitlement = entitlement.secret_form();

    // Assert
    assert_eq!(extracted_unscoped, witness_secret);
    assert_eq!(extracted_asset, credential_secret);
    assert_eq!(extracted_entitlement, seed_secret);
} // single_use_form_descriptor_secret_form_extracts_underlying_descriptor

/// Covers: CR-07, BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND
/// Contract: SingleUseFormDescriptor::material_kind delegates material classification to the underlying SecretFormDescriptor.
/// Arrange: AssetScoped PieceGroupKey and Unscoped IssuanceSecret descriptors.
/// Act: call SingleUseFormDescriptor::material_kind on both descriptors.
/// Assert: returns SecretMaterialKind::PieceGroupKey and SecretMaterialKind::IssuanceSecret respectively.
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

    // Act
    let piece_key_kind = piece_key_descriptor.material_kind();
    let issuance_kind = issuance_descriptor.material_kind();

    // Assert
    assert_eq!(piece_key_kind, SecretMaterialKind::PieceGroupKey);
    assert_eq!(issuance_kind, SecretMaterialKind::IssuanceSecret);
} // single_use_form_descriptor_material_kind_delegates_to_secret_form

/// Covers: CR-07, BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS
/// Contract: SingleUseFormDescriptor::custody_class delegates custody classification to the underlying SecretFormDescriptor.
/// Arrange: one CustodyProtected (WrappingKey) descriptor and one MemoryOnly (DecryptedCredential) descriptor.
/// Act: call SingleUseFormDescriptor::custody_class on both descriptors.
/// Assert: WrappingKey classifies as SecretCustodyClass::CustodyProtected and DecryptedCredential classifies as SecretCustodyClass::MemoryOnly.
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

    // Act
    let protected_class = protected_descriptor.custody_class();
    let memory_only_class = memory_only_descriptor.custody_class();

    // Assert
    assert_eq!(protected_class, SecretCustodyClass::CustodyProtected);
    assert_eq!(memory_only_class, SecretCustodyClass::MemoryOnly);
} // single_use_form_descriptor_custody_class_delegates_to_secret_form

/// Covers: CR-07, BRANCH-FORM-DESCRIPTOR-DECLARED-BYTE-LENGTH
/// Contract: SingleUseFormDescriptor::declared_byte_length delegates byte-length extraction to the underlying SecretFormDescriptor.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped descriptors with declared byte lengths 16, 48, and 96.
/// Act: call SingleUseFormDescriptor::declared_byte_length on each descriptor.
/// Assert: returns 16, 48, and 96 respectively.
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

    // Act
    let first_len = first.declared_byte_length();
    let second_len = second.declared_byte_length();
    let third_len = third.declared_byte_length();

    // Assert
    assert_eq!(first_len, 16);
    assert_eq!(second_len, 48);
    assert_eq!(third_len, 96);
} // single_use_form_descriptor_declared_byte_length_delegates_to_secret_form

/// Covers: CR-07, CD-08, BRANCH-FORM-DESCRIPTOR-DISPLAY
/// Contract: Display formats SingleUseFormDescriptor as <scope>:<secret_form> across all closed scope variants.
/// Arrange: Unscoped, AssetScoped, and EntitlementScoped SingleUseFormDescriptor values.
/// Act: render each descriptor via to_string().
/// Assert: rendered texts match independent canonical <scope>:<material_kind>:<custody_class>:<len>B strings.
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

    // Act
    let unscoped_text = unscoped.to_string();
    let asset_text = asset.to_string();
    let entitlement_text = entitlement.to_string();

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
} // single_use_form_descriptor_display_formats_scope_and_secret_form
