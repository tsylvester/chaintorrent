//! Unit tests for deterministic `RFC 6979` `ECDSA P-256` static concrete member declaration
//! (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    MAX_ECDSA_P256_SIGNATURE_BYTES, MIN_ECDSA_P256_SIGNATURE_BYTES,
};
use protocol_products::key_commitment::{
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    SignatureSchemeId,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, ECDSA_P256_SIGNING_KEY_BYTES, EcdsaNistAcceptedMessageForm,
    SignatureCollaboratorSet, SignatureEffectProfile, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureSlotRelation, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};

use crate::declaration::{
    P256_ACCEPTED_MESSAGE_FORMS, P256_ADMITTED_LAYER_ROLES, P256_COLLABORATOR_SET,
    P256_EFFECT_PROFILE, P256_KEY_USAGE_ISOLATION, P256_MEMBER_IDENTIFIER, P256_SCHEME_ID,
    P256_SIGNATURE_FORM, P256_SIGNING_KEY_FORM, P256_VERIFICATION_FORM, P256_VERIFYING_KEY_FORM,
    P256Declaration, P256DeclarationParams, P256DeclarationParamsOverrides, build_p256_declaration,
    build_p256_declaration_params,
};
use crate::settings::{P256SettingsOverrides, build_p256_settings};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-NEW-P256-DECLARATION
/// Contract: P256Declaration::new infallibly constructs a P256Declaration sealing admitted P256Settings and SignatureMemberDeclaration for SignatureIdentifier::P256 and SignatureSchemeId::EcdsaP256 covering all four EcdsaNistAcceptedMessageForm variants with zero entropy collaborator, zero address derivation, zero public-key recovery, and zero PQ rotation authority.
/// Arrange: default and explicit-override P256DeclarationParams built over admitted P256Settings from crate::settings.
/// Act: invoke P256Declaration::new and build_p256_declaration, then inspect every field of member_declaration().
/// Assert: direct construction and builder output are equal; member_declaration() carries P256 member identifier, EcdsaP256 scheme, None collaborator set, SingleSchemeIsolated isolation, PureInProcessTransform effect profile, false PQ rotation / address derivation / public-key recovery flags, complete SignatureSlotRelation::ALL, exact EcdsaP256 signing/verifying/signature/verification forms, and accepted_message_forms matching both P256_ACCEPTED_MESSAGE_FORMS and widened EcdsaNistAcceptedMessageForm::ALL.
#[test]
fn new_seals_admitted_settings_and_complete_p256_member_declaration() {
    // Arrange
    let explicit_settings = build_p256_settings(P256SettingsOverrides::default());
    let default_params = build_p256_declaration_params(P256DeclarationParamsOverrides::default());
    let override_params = build_p256_declaration_params(P256DeclarationParamsOverrides {
        settings: Some(explicit_settings),
    });
    let expected_widened_messages: BTreeSet<SignatureMessageFormDescriptor> =
        EcdsaNistAcceptedMessageForm::ALL
            .into_iter()
            .map(EcdsaNistAcceptedMessageForm::into_form_descriptor)
            .collect();

    // Act
    let declaration = P256Declaration::new(default_params);
    let override_declaration = P256Declaration::new(override_params);
    let built_declaration = build_p256_declaration(P256DeclarationParamsOverrides::default());
    let member = declaration.member_declaration();

    // Assert
    assert_eq!(declaration, override_declaration);
    assert_eq!(declaration, built_declaration);
    assert_eq!(member.member_identifier(), SignatureIdentifier::P256);
    assert_eq!(member.scheme_id(), SignatureSchemeId::EcdsaP256);
    assert_eq!(member.collaborator_set(), SignatureCollaboratorSet::None);
    assert_eq!(
        member.key_usage_isolation(),
        SignatureKeyUsageIsolation::SingleSchemeIsolated,
    );
    assert_eq!(
        member.effect_profile(),
        SignatureEffectProfile::PureInProcessTransform,
    );
    assert!(!member.has_pq_rotation_and_migration_authority());
    assert!(!member.exposes_address_derivation());
    assert!(!member.exposes_public_key_recovery());
    assert_eq!(
        member.slot_relations(),
        &BTreeSet::from(SignatureSlotRelation::ALL),
    );
    assert_eq!(
        member.accepted_signing_key_forms(),
        &BTreeSet::from([SigningKeyFormDescriptor::EcdsaP256IdentityScalar]),
    );
    assert_eq!(
        member.accepted_verifying_key_forms(),
        &BTreeSet::from([VerifyingKeyFormDescriptor::EcdsaP256]),
    );
    assert_eq!(
        member.accepted_message_forms(),
        &BTreeSet::from(P256_ACCEPTED_MESSAGE_FORMS),
    );
    assert_eq!(member.accepted_message_forms(), &expected_widened_messages);
    assert_eq!(
        member.accepted_signature_forms(),
        &BTreeSet::from([DigitalSignatureFormDescriptor::EcdsaP256]),
    );
    assert_eq!(
        member.emitted_signature_form(),
        DigitalSignatureFormDescriptor::EcdsaP256,
    );
    assert_eq!(
        member.emitted_verification_form(),
        SignatureVerificationFormDescriptor::EcdsaP256,
    );
} // new_seals_admitted_settings_and_complete_p256_member_declaration

/// Covers: CR-03, LC08, BRANCH-ACCESS-SETTINGS-AND-MEMBER-DECLARATION
/// Contract: settings(&self), member_declaration(&self), and into_member_declaration(self) return the sealed P256Settings copy, borrowed &SignatureMemberDeclaration, and moved SignatureMemberDeclaration identically.
/// Arrange: admitted P256Settings wrapped via build_p256_declaration_params and constructed into P256Declaration.
/// Act: check Send + Sync + 'static bounds, read settings(), clone member_declaration(), and consume into_member_declaration().
/// Assert: P256DeclarationParams and P256Declaration are Send + Sync + 'static, settings() equals the admitted P256Settings bound to SignatureIdentifier::P256, and into_member_declaration() equals the previously borrowed member_declaration().
#[test]
fn accessors_return_bound_settings_borrowed_declaration_and_owned_declaration() {
    // Arrange
    let settings = build_p256_settings(P256SettingsOverrides::default());
    let params = build_p256_declaration_params(P256DeclarationParamsOverrides {
        settings: Some(settings),
    });
    let declaration = P256Declaration::new(params);

    // Act
    assert_send_sync_static::<P256DeclarationParams>();
    assert_send_sync_static::<P256Declaration>();
    let returned_settings = declaration.settings();
    let borrowed_snapshot = declaration.member_declaration().clone();
    let moved_member = declaration.into_member_declaration();

    // Assert
    assert_eq!(returned_settings, settings);
    assert_eq!(
        returned_settings.member_identifier(),
        SignatureIdentifier::P256,
    );
    assert_eq!(moved_member, borrowed_snapshot);
} // accessors_return_bound_settings_borrowed_declaration_and_owned_declaration

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-PROJECT-STATIC-CAPABILITY-FLAGS
/// Contract: every static identity, collaborator, isolation, effect-profile, and capability-flag accessor on P256Declaration projects the deterministic ECDSA P-256 constant values and matches the sealed SignatureMemberDeclaration identically.
/// Arrange: built P256Declaration from build_p256_declaration.
/// Act: read member_identifier(), scheme_id(), collaborator_set(), key_usage_isolation(), effect_profile(), has_pq_rotation_and_migration_authority(), exposes_address_derivation(), and exposes_public_key_recovery().
/// Assert: each projection equals its P256_* constant, canonical spelling and wire code ("p256"/7_u8, "ecdsa_p256"/0x0007_u16), and sealed member_declaration() accessor, while PQ rotation authority, address derivation, and public-key recovery are all false.
#[test]
fn static_capability_projections_match_constants_and_sealed_member_declaration() {
    // Arrange
    let declaration = build_p256_declaration(P256DeclarationParamsOverrides::default());
    let member = declaration.member_declaration();

    // Act
    let member_identifier = declaration.member_identifier();
    let scheme_id = declaration.scheme_id();
    let collaborator_set = declaration.collaborator_set();
    let key_usage_isolation = declaration.key_usage_isolation();
    let effect_profile = declaration.effect_profile();
    let pq_authority = declaration.has_pq_rotation_and_migration_authority();
    let address_derivation = declaration.exposes_address_derivation();
    let public_key_recovery = declaration.exposes_public_key_recovery();

    // Assert
    assert_eq!(member_identifier, P256_MEMBER_IDENTIFIER);
    assert_eq!(member_identifier, member.member_identifier());
    assert_eq!(member_identifier.name(), "p256");
    assert_eq!(member_identifier.wire_code(), 7_u8);
    assert_eq!(scheme_id, P256_SCHEME_ID);
    assert_eq!(scheme_id, member.scheme_id());
    assert_eq!(scheme_id.name(), "ecdsa_p256");
    assert_eq!(scheme_id.wire_code(), 0x0007_u16);
    assert_eq!(collaborator_set, P256_COLLABORATOR_SET);
    assert_eq!(collaborator_set, member.collaborator_set());
    assert_eq!(key_usage_isolation, P256_KEY_USAGE_ISOLATION);
    assert_eq!(key_usage_isolation, member.key_usage_isolation());
    assert_eq!(effect_profile, P256_EFFECT_PROFILE);
    assert_eq!(effect_profile, member.effect_profile());
    assert!(!pq_authority);
    assert_eq!(
        pq_authority,
        member.has_pq_rotation_and_migration_authority()
    );
    assert!(!address_derivation);
    assert_eq!(address_derivation, member.exposes_address_derivation());
    assert!(!public_key_recovery);
    assert_eq!(public_key_recovery, member.exposes_public_key_recovery());
} // static_capability_projections_match_constants_and_sealed_member_declaration

/// Covers: CR-03, LC-13, LC08, BRANCH-PROJECT-STATIC-SLOT-FORMS
/// Contract: static slot-form accessors project P256 signing-key, secret-custody, single-use, verifying-key, signature, and verification descriptors matching exact P-256 byte bounds and the sealed SignatureMemberDeclaration.
/// Arrange: built P256Declaration from build_p256_declaration.
/// Act: read accepted_signing_key_form(), accepted_signing_key_secret_form(), accepted_signing_key_single_use_form(), accepted_verifying_key_form(), emitted_signature_form(), and emitted_verification_form().
/// Assert: each descriptor matches its P256_* constant and member_declaration(); signing key is 32-byte IdentitySigningKey/CustodyProtected wrapped in SingleUseFormDescriptor::Unscoped; verifying key admits 33-byte compressed and 65-byte uncompressed SEC1 points while refusing 64-byte raw width; signature bounds span 64..=72 bytes; verification form is EcdsaP256.
#[test]
fn static_slot_form_projections_match_p256_bounds_and_secret_custody() {
    // Arrange
    let declaration = build_p256_declaration(P256DeclarationParamsOverrides::default());
    let member = declaration.member_declaration();

    // Act
    let signing_key_form = declaration.accepted_signing_key_form();
    let secret_form: SecretFormDescriptor = declaration.accepted_signing_key_secret_form();
    let single_use_form = declaration.accepted_signing_key_single_use_form();
    let verifying_key_form = declaration.accepted_verifying_key_form();
    let signature_form = declaration.emitted_signature_form();
    let verification_form = declaration.emitted_verification_form();

    // Assert
    assert_eq!(signing_key_form, P256_SIGNING_KEY_FORM);
    assert_eq!(
        member.accepted_signing_key_forms(),
        &BTreeSet::from([signing_key_form]),
    );
    assert_eq!(
        signing_key_form.key_byte_length(),
        ECDSA_P256_SIGNING_KEY_BYTES
    );
    assert_eq!(signing_key_form.key_byte_length(), 32);
    assert_eq!(
        signing_key_form.material_kind(),
        SecretMaterialKind::IdentitySigningKey,
    );
    assert_eq!(secret_form, P256_SIGNING_KEY_FORM.secret_form_descriptor());
    assert_eq!(
        secret_form.material_kind(),
        SecretMaterialKind::IdentitySigningKey,
    );
    assert_eq!(
        secret_form.custody_class(),
        SecretCustodyClass::CustodyProtected,
    );
    assert_eq!(
        single_use_form,
        P256_SIGNING_KEY_FORM.single_use_form_descriptor(),
    );
    assert_eq!(
        single_use_form,
        SingleUseFormDescriptor::Unscoped { secret_form },
    );
    assert_eq!(verifying_key_form, P256_VERIFYING_KEY_FORM);
    assert_eq!(
        member.accepted_verifying_key_forms(),
        &BTreeSet::from([verifying_key_form]),
    );
    assert!(
        verifying_key_form.admits_public_key_byte_length(ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES)
    );
    assert!(
        verifying_key_form.admits_public_key_byte_length(ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES)
    );
    assert!(!verifying_key_form.admits_public_key_byte_length(64));
    assert_eq!(signature_form, P256_SIGNATURE_FORM);
    assert_eq!(
        member.accepted_signature_forms(),
        &BTreeSet::from([signature_form]),
    );
    assert_eq!(signature_form, member.emitted_signature_form());
    assert_eq!(
        signature_form.signature_byte_bounds().min_bytes(),
        MIN_ECDSA_P256_SIGNATURE_BYTES,
    );
    assert_eq!(signature_form.signature_byte_bounds().min_bytes(), 64);
    assert_eq!(
        signature_form.signature_byte_bounds().max_bytes(),
        MAX_ECDSA_P256_SIGNATURE_BYTES,
    );
    assert_eq!(signature_form.signature_byte_bounds().max_bytes(), 72);
    assert_eq!(verification_form, P256_VERIFICATION_FORM);
    assert_eq!(
        verification_form,
        SignatureVerificationFormDescriptor::EcdsaP256,
    );
    assert_eq!(verification_form, member.emitted_verification_form());
} // static_slot_form_projections_match_p256_bounds_and_secret_custody

/// Covers: CR-03, LC08, BRANCH-DECLARATION-CANONICAL-ORDER
/// Contract: derived Ord on P256DeclarationParams and P256Declaration is deterministic across BTreeSet and BTreeMap, and P256_ADMITTED_LAYER_ROLES and P256_ACCEPTED_MESSAGE_FORMS are strictly ascending in both Ord and wire_code order matching BTreeSet iteration.
/// Arrange: pairs of P256DeclarationParams and P256Declaration instances alongside P256_ADMITTED_LAYER_ROLES and P256_ACCEPTED_MESSAGE_FORMS.
/// Act: compare values via cmp, partial_cmp, Hash, BTreeSet, and BTreeMap, and inspect adjacent pairs and wire codes of both static arrays.
/// Assert: equal P256DeclarationParams and P256Declaration values compare Ordering::Equal with identical hashes and deduplicate to length 1 in BTreeSet and BTreeMap; P256_ADMITTED_LAYER_ROLES has strictly ascending Ord and wire codes [3, 4, 8] matching BTreeSet order; P256_ACCEPTED_MESSAGE_FORMS has strictly ascending Ord and wire codes [3, 4, 9, 10] matching BTreeSet order.
#[test]
fn canonical_ordering_is_deterministic_across_params_declarations_and_static_arrays() {
    // Arrange
    let first_params = build_p256_declaration_params(P256DeclarationParamsOverrides::default());
    let second_params = build_p256_declaration_params(P256DeclarationParamsOverrides::default());
    let first_decl = P256Declaration::new(first_params);
    let second_decl = P256Declaration::new(second_params);

    // Act
    let params_ord = first_params.cmp(&second_params);
    let params_partial = first_params.partial_cmp(&second_params);
    let decl_ord = first_decl.cmp(&second_decl);
    let decl_partial = first_decl.partial_cmp(&second_decl);
    let params_set = BTreeSet::from([first_params, second_params]);
    let decl_set = BTreeSet::from([first_decl.clone(), second_decl.clone()]);
    let mut decl_map = BTreeMap::new();
    decl_map.insert(first_decl.clone(), "p256");
    let layer_wire_codes: Vec<u8> = P256_ADMITTED_LAYER_ROLES
        .iter()
        .map(|role| role.wire_code())
        .collect();
    let layer_btree: Vec<SignatureLayerRole> = BTreeSet::from(P256_ADMITTED_LAYER_ROLES)
        .into_iter()
        .collect();
    let message_wire_codes: Vec<u8> = P256_ACCEPTED_MESSAGE_FORMS
        .iter()
        .map(|form| form.wire_code())
        .collect();
    let message_btree: Vec<SignatureMessageFormDescriptor> =
        BTreeSet::from(P256_ACCEPTED_MESSAGE_FORMS)
            .into_iter()
            .collect();

    // Assert
    assert_eq!(params_ord, Ordering::Equal);
    assert_eq!(params_partial, Some(Ordering::Equal));
    assert_eq!(hash_of(&first_params), hash_of(&second_params));
    assert_eq!(decl_ord, Ordering::Equal);
    assert_eq!(decl_partial, Some(Ordering::Equal));
    assert_eq!(hash_of(&first_decl), hash_of(&second_decl));
    assert_eq!(params_set.len(), 1);
    assert_eq!(decl_set.len(), 1);
    assert_eq!(decl_map.len(), 1);
    assert_eq!(decl_map.get(&second_decl), Some(&"p256"));
    assert!(
        P256_ADMITTED_LAYER_ROLES
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()),
    );
    assert_eq!(layer_wire_codes, vec![3_u8, 4_u8, 8_u8]);
    assert_eq!(layer_btree.as_slice(), &P256_ADMITTED_LAYER_ROLES);
    assert!(
        P256_ACCEPTED_MESSAGE_FORMS
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()),
    );
    assert_eq!(message_wire_codes, vec![3_u8, 4_u8, 9_u8, 10_u8]);
    assert_eq!(message_btree.as_slice(), &P256_ACCEPTED_MESSAGE_FORMS);
} // canonical_ordering_is_deterministic_across_params_declarations_and_static_arrays
