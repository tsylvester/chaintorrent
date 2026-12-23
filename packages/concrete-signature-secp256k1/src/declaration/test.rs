//! Unit tests for deterministic `RFC 6979` `secp256k1` static member declaration (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, MAX_SECP256K1_SIGNATURE_BYTES, MIN_SECP256K1_SIGNATURE_BYTES,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SECP256K1_SIGNING_KEY_BYTES, Secp256k1AcceptedMessageForm,
    SignatureCollaboratorSet, SignatureEffectProfile, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclarationParamsOverrides,
    SignatureMessageFormDescriptor, SignatureSlotRelation, SignatureVerificationFormDescriptor,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor, build_signature_member_declaration,
};

use crate::declaration::{
    SECP256K1_ACCEPTED_MESSAGE_FORMS, SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS,
    SECP256K1_ACCEPTED_SIGNING_KEY_FORM, SECP256K1_ACCEPTED_VERIFYING_KEY_FORM,
    SECP256K1_COLLABORATOR_SET, SECP256K1_EFFECT_PROFILE, SECP256K1_EMITTED_SIGNATURE_FORM,
    SECP256K1_EMITTED_VERIFICATION_FORM, SECP256K1_KEY_COMMITMENT_BYTES,
    SECP256K1_KEY_USAGE_ISOLATION, SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID,
    SECP256K1_SCOPED_CHAIN_NAMESPACE, SECP256K1_SIGNATURE_BYTE_MAX, SECP256K1_SIGNATURE_BYTE_MIN,
    SECP256K1_SIGNING_KEY_SCALAR_BYTES, Secp256k1Declaration, Secp256k1DeclarationOverrides,
    Secp256k1DeclarationParams, Secp256k1DeclarationParamsOverrides, build_secp256k1_declaration,
    build_secp256k1_declaration_params,
};
use crate::settings::{Secp256k1SettingsOverrides, build_secp256k1_settings};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
const fn assert_copy<T: Copy>() {}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-STATIC-SECP256K1-DECLARATION
/// Contract: static member-declaration metadata and width constants expose exact secp256k1 identity, zero collaborator set, Base eip155 chain namespace, form descriptors, strictly ascending message forms, and canonical key/signature byte widths ahead of runtime construction.
/// Arrange: the sixteen exported SECP256K1_* constants from crate::declaration.
/// Act: inspect each constant against its upstream identifier, form descriptor, and canonical width bounds.
/// Assert: all identity, scheme (0x0006), collaborator, isolation, effect, eip155 chain-scope, form-descriptor, strictly ascending message-form, 64-byte key-commitment, 32-byte scalar, [33, 64, 65] public-key, and [64, 65] signature-width invariants hold.
#[test]
fn static_metadata_and_width_constants_match_closed_upstream_bounds() {
    // Arrange
    let message_forms = SECP256K1_ACCEPTED_MESSAGE_FORMS;
    let public_key_widths = SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS;
    let signature_bounds = SECP256K1_EMITTED_SIGNATURE_FORM.signature_byte_bounds();

    // Act
    let message_forms_strictly_ascending = message_forms.windows(2).all(|pair| pair[0] < pair[1]);
    let widths_strictly_ascending = public_key_widths.windows(2).all(|pair| pair[0] < pair[1]);
    let admitted_widths: Vec<bool> = public_key_widths
        .into_iter()
        .map(|width| SECP256K1_ACCEPTED_VERIFYING_KEY_FORM.admits_public_key_byte_length(width))
        .collect();
    let refused_widths: Vec<bool> = [32_usize, 34_usize, 63_usize, 66_usize]
        .into_iter()
        .map(|width| SECP256K1_ACCEPTED_VERIFYING_KEY_FORM.admits_public_key_byte_length(width))
        .collect();

    // Assert
    assert_eq!(SECP256K1_MEMBER_IDENTIFIER, SignatureIdentifier::Secp256k1);
    assert_eq!(SECP256K1_SCHEME_ID, SignatureSchemeId::Secp256k1);
    assert_eq!(SECP256K1_SCHEME_ID.wire_code(), 0x0006_u16);
    assert_eq!(SECP256K1_COLLABORATOR_SET, SignatureCollaboratorSet::None);
    assert_eq!(
        SECP256K1_KEY_USAGE_ISOLATION,
        SignatureKeyUsageIsolation::SingleSchemeIsolated,
    );
    assert_eq!(
        SECP256K1_EFFECT_PROFILE,
        SignatureEffectProfile::PureInProcessTransform,
    );
    assert_eq!(
        SECP256K1_SCOPED_CHAIN_NAMESPACE,
        Caip2ChainNamespace::Eip155,
    );
    assert_ne!(
        SECP256K1_SCOPED_CHAIN_NAMESPACE,
        Caip2ChainNamespace::ChainPq,
    );
    assert_eq!(
        SECP256K1_ACCEPTED_SIGNING_KEY_FORM,
        SigningKeyFormDescriptor::Secp256k1IdentityScalar,
    );
    assert_eq!(
        SECP256K1_ACCEPTED_VERIFYING_KEY_FORM,
        VerifyingKeyFormDescriptor::Secp256k1,
    );
    assert_eq!(message_forms, Secp256k1AcceptedMessageForm::ALL);
    assert_eq!(
        message_forms,
        [
            Secp256k1AcceptedMessageForm::ClaimVoucherNonEmptyContext,
            Secp256k1AcceptedMessageForm::BaseChainExplicitContextIntent,
            Secp256k1AcceptedMessageForm::BaseChainEip712DigestIntent,
        ],
    );
    assert!(message_forms_strictly_ascending);
    assert_eq!(
        SECP256K1_EMITTED_SIGNATURE_FORM,
        DigitalSignatureFormDescriptor::Secp256k1,
    );
    assert_eq!(
        SECP256K1_EMITTED_VERIFICATION_FORM,
        SignatureVerificationFormDescriptor::Secp256k1,
    );
    assert_eq!(SECP256K1_KEY_COMMITMENT_BYTES, BYTES64_IDENTIFIER_BYTES);
    assert_eq!(SECP256K1_KEY_COMMITMENT_BYTES, 64_usize);
    assert_eq!(
        SECP256K1_SIGNING_KEY_SCALAR_BYTES,
        SECP256K1_SIGNING_KEY_BYTES,
    );
    assert_eq!(SECP256K1_SIGNING_KEY_SCALAR_BYTES, 32_usize);
    assert_eq!(
        public_key_widths,
        [
            SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
            SECP256K1_RAW_PUBLIC_KEY_BYTES,
            SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        ],
    );
    assert_eq!(public_key_widths, [33_usize, 64_usize, 65_usize]);
    assert!(widths_strictly_ascending);
    assert_eq!(admitted_widths, vec![true, true, true]);
    assert_eq!(refused_widths, vec![false, false, false, false]);
    assert_eq!(SECP256K1_SIGNATURE_BYTE_MIN, MIN_SECP256K1_SIGNATURE_BYTES);
    assert_eq!(SECP256K1_SIGNATURE_BYTE_MAX, MAX_SECP256K1_SIGNATURE_BYTES);
    assert_eq!(SECP256K1_SIGNATURE_BYTE_MIN, 64_usize);
    assert_eq!(SECP256K1_SIGNATURE_BYTE_MAX, 65_usize);
    assert_eq!(signature_bounds.min_bytes(), SECP256K1_SIGNATURE_BYTE_MIN);
    assert_eq!(signature_bounds.max_bytes(), SECP256K1_SIGNATURE_BYTE_MAX);
} // static_metadata_and_width_constants_match_closed_upstream_bounds

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-STATIC-SECP256K1-DECLARATION
/// Contract: Secp256k1Declaration::new constructs SignatureMemberDeclaration infallibly from admitted Secp256k1Settings covering all three closed Secp256k1AcceptedMessageForm variants and exact secp256k1 capabilities.
/// Arrange: Secp256k1DeclarationParams from build_secp256k1_declaration_params and an independently validated SignatureMemberDeclaration from build_signature_member_declaration.
/// Act: invoke Secp256k1Declaration::new(params).
/// Assert: the constructed declaration's sealed SignatureMemberDeclaration matches the independently validated baseline across all identity, capability, slot-relation, accepted-form, and emitted-form fields.
#[test]
fn new_constructs_fold_admissible_secp256k1_member_declaration_infallibly() {
    // Arrange
    let params = build_secp256k1_declaration_params(Secp256k1DeclarationParamsOverrides::default());
    let expected_member =
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            scheme_id: Some(SignatureSchemeId::Secp256k1),
            ..Default::default()
        });

    // Act
    let declaration = Secp256k1Declaration::new(params);
    let member = declaration.member_declaration();

    // Assert
    assert_eq!(member, &expected_member);
    assert_eq!(member.member_identifier(), SignatureIdentifier::Secp256k1);
    assert_eq!(member.scheme_id(), SignatureSchemeId::Secp256k1);
    assert_eq!(member.collaborator_set(), SignatureCollaboratorSet::None);
    assert_eq!(
        member.key_usage_isolation(),
        SignatureKeyUsageIsolation::SingleSchemeIsolated,
    );
    assert!(!member.has_pq_rotation_and_migration_authority());
    assert!(!member.exposes_address_derivation());
    assert!(!member.exposes_public_key_recovery());
    assert_eq!(
        member.effect_profile(),
        SignatureEffectProfile::PureInProcessTransform,
    );
    assert_eq!(
        member.slot_relations(),
        &BTreeSet::from(SignatureSlotRelation::ALL),
    );
    assert_eq!(
        member.accepted_signing_key_forms(),
        &BTreeSet::from([SigningKeyFormDescriptor::Secp256k1IdentityScalar]),
    );
    assert_eq!(
        member.accepted_verifying_key_forms(),
        &BTreeSet::from([VerifyingKeyFormDescriptor::Secp256k1]),
    );
    assert_eq!(
        member.accepted_message_forms(),
        &BTreeSet::from([
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
        ]),
    );
    assert_eq!(
        member.accepted_signature_forms(),
        &BTreeSet::from([DigitalSignatureFormDescriptor::Secp256k1]),
    );
    assert_eq!(
        member.emitted_signature_form(),
        DigitalSignatureFormDescriptor::Secp256k1,
    );
    assert_eq!(
        member.emitted_verification_form(),
        SignatureVerificationFormDescriptor::Secp256k1,
    );
} // new_constructs_fold_admissible_secp256k1_member_declaration_infallibly

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-DECLARATION-SETTINGS-AND-MEMBER-ACCESS
/// Contract: settings(&self) copies the sealed Secp256k1Settings, member_declaration(&self) borrows the sealed SignatureMemberDeclaration, and into_member_declaration(self) moves out the identical owned SignatureMemberDeclaration.
/// Arrange: an explicit admitted Secp256k1Settings value wrapped via build_secp256k1_declaration.
/// Act: read settings(), borrow member_declaration(), and consume the declaration via into_member_declaration().
/// Assert: settings() equals the admitted Secp256k1Settings with SignatureIdentifier::Secp256k1 and SignatureCollaboratorSet::None, and into_member_declaration() equals the previously borrowed member_declaration().
#[test]
fn settings_member_declaration_and_into_member_declaration_expose_sealed_state() {
    // Arrange
    let settings = build_secp256k1_settings(Secp256k1SettingsOverrides::default());
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides {
        settings: Some(settings),
    });

    // Act
    let copied_settings = declaration.settings();
    let borrowed_snapshot = declaration.member_declaration().clone();
    let moved_member = declaration.into_member_declaration();

    // Assert
    assert_eq!(copied_settings, settings);
    assert_eq!(
        copied_settings.member_identifier(),
        SignatureIdentifier::Secp256k1
    );
    assert_eq!(
        copied_settings.collaborator_set(),
        SignatureCollaboratorSet::None
    );
    assert_eq!(moved_member, borrowed_snapshot);
} // settings_member_declaration_and_into_member_declaration_expose_sealed_state

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-DECLARATION-IDENTITY-AUTHORITY-AND-CAPABILITY-PROJECTIONS
/// Contract: identity, scheme, collaborator, isolation, authority, address-derivation, recovery, effect-profile, and chain-namespace projections return exact secp256k1 invariants without runtime re-checking.
/// Arrange: a built Secp256k1Declaration value.
/// Act: invoke all nine identity, authority, capability, and chain-scope projection methods.
/// Assert: every projection matches its closed secp256k1 constant and sealed member_declaration getter, with false for rotation/migration authority, address derivation, and public-key recovery, and Caip2ChainNamespace::Eip155 for scoped_chain_namespace.
#[test]
fn identity_authority_capability_and_chain_scope_projections_match_invariants() {
    // Arrange
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let member = declaration.member_declaration();

    // Act
    let member_identifier = declaration.member_identifier();
    let scheme_id = declaration.scheme_id();
    let collaborator_set = declaration.collaborator_set();
    let key_usage_isolation = declaration.key_usage_isolation();
    let has_pq_authority = declaration.has_pq_rotation_and_migration_authority();
    let exposes_address_derivation = declaration.exposes_address_derivation();
    let exposes_public_key_recovery = declaration.exposes_public_key_recovery();
    let effect_profile = declaration.effect_profile();
    let scoped_chain_namespace = declaration.scoped_chain_namespace();

    // Assert
    assert_eq!(member_identifier, SECP256K1_MEMBER_IDENTIFIER);
    assert_eq!(member_identifier, member.member_identifier());
    assert_eq!(scheme_id, SECP256K1_SCHEME_ID);
    assert_eq!(scheme_id, member.scheme_id());
    assert_eq!(collaborator_set, SECP256K1_COLLABORATOR_SET);
    assert_eq!(collaborator_set, member.collaborator_set());
    assert_eq!(key_usage_isolation, SECP256K1_KEY_USAGE_ISOLATION);
    assert_eq!(key_usage_isolation, member.key_usage_isolation());
    assert!(!has_pq_authority);
    assert_eq!(
        has_pq_authority,
        member.has_pq_rotation_and_migration_authority()
    );
    assert!(!exposes_address_derivation);
    assert_eq!(
        exposes_address_derivation,
        member.exposes_address_derivation()
    );
    assert!(!exposes_public_key_recovery);
    assert_eq!(
        exposes_public_key_recovery,
        member.exposes_public_key_recovery()
    );
    assert_eq!(effect_profile, SECP256K1_EFFECT_PROFILE);
    assert_eq!(effect_profile, member.effect_profile());
    assert_eq!(scoped_chain_namespace, SECP256K1_SCOPED_CHAIN_NAMESPACE);
    assert_eq!(scoped_chain_namespace, Caip2ChainNamespace::Eip155);
    assert_ne!(scoped_chain_namespace, Caip2ChainNamespace::ChainPq);
} // identity_authority_capability_and_chain_scope_projections_match_invariants

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-DECLARATION-FORM-WRAPPER-AND-REPLAY-PROJECTIONS
/// Contract: form, secret/single-use wrapper, and replay-mode projections bind Secp256k1IdentityScalar under CustodyProtected IdentitySigningKey (never PostQuantumAnchorKey) and Unscoped SingleUseFormDescriptor, Secp256k1 verifying/signature/verification forms, and explicit-nonce replay modes {IntentCounter, VoucherIdentifier} excluding RotationCounter.
/// Arrange: a built Secp256k1Declaration value.
/// Act: invoke all eight form, wrapper, and replay-keying-mode projection methods.
/// Assert: every descriptor matches its upstream secp256k1 definition, secret custody is CustodyProtected IdentitySigningKey (never PostQuantumAnchorKey), single-use scope is Unscoped wrapping signing_key_secret_form(), and admitted_replay_keying_modes equals {IntentCounter, VoucherIdentifier} without RotationCounter.
#[test]
fn form_wrapper_and_replay_projections_bind_identity_custody_and_explicit_nonces() {
    // Arrange
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());

    // Act
    let signing_key_form = declaration.signing_key_form();
    let raw_secret_form = declaration.signing_key_raw_secret_form();
    let secret_form = declaration.signing_key_secret_form();
    let single_use_form = declaration.signing_key_single_use_form();
    let verifying_key_form = declaration.verifying_key_form();
    let emitted_signature_form = declaration.emitted_signature_form();
    let emitted_verification_form = declaration.emitted_verification_form();
    let replay_modes = declaration.admitted_replay_keying_modes();

    // Assert
    assert_eq!(signing_key_form, SECP256K1_ACCEPTED_SIGNING_KEY_FORM);
    assert_eq!(
        raw_secret_form,
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: SECP256K1_SIGNING_KEY_SCALAR_BYTES,
        },
    );
    assert_eq!(
        raw_secret_form,
        signing_key_form.raw_key_secret_form_descriptor()
    );
    assert_eq!(
        raw_secret_form.material_kind(),
        SecretMaterialKind::IdentitySigningKey,
    );
    assert_ne!(
        raw_secret_form.material_kind(),
        SecretMaterialKind::PostQuantumAnchorKey,
    );
    assert_eq!(
        raw_secret_form.custody_class(),
        SecretCustodyClass::CustodyProtected,
    );
    assert_eq!(secret_form, signing_key_form.secret_form_descriptor());
    assert_eq!(
        secret_form.material_kind(),
        SecretMaterialKind::IdentitySigningKey,
    );
    assert_ne!(
        secret_form.material_kind(),
        SecretMaterialKind::PostQuantumAnchorKey,
    );
    assert_eq!(
        secret_form.custody_class(),
        SecretCustodyClass::CustodyProtected,
    );
    assert_eq!(
        single_use_form,
        SingleUseFormDescriptor::Unscoped { secret_form },
    );
    assert_eq!(
        single_use_form,
        signing_key_form.single_use_form_descriptor()
    );
    assert_eq!(single_use_form.scope(), SingleUseScope::Unscoped);
    assert_eq!(single_use_form.secret_form(), Some(secret_form));
    assert_eq!(verifying_key_form, SECP256K1_ACCEPTED_VERIFYING_KEY_FORM);
    assert_eq!(emitted_signature_form, SECP256K1_EMITTED_SIGNATURE_FORM);
    assert_eq!(
        emitted_verification_form,
        SECP256K1_EMITTED_VERIFICATION_FORM,
    );
    assert_eq!(
        replay_modes,
        BTreeSet::from([
            ReplayKeyingModeIdentifier::IntentCounter,
            ReplayKeyingModeIdentifier::VoucherIdentifier,
        ]),
    );
    assert!(!replay_modes.contains(&ReplayKeyingModeIdentifier::RotationCounter));
} // form_wrapper_and_replay_projections_bind_identity_custody_and_explicit_nonces

/// Covers: CR-03, IW-07, LC-13, BRANCH-ADMITS-LAYER-ROLE-BASE-AND-VOUCHER
/// Contract: admits_layer_role returns true for SignatureLayerRole::ClaimVoucherAttestation and SignatureLayerRole::BaseChainAccountAndIntent.
/// Arrange: a built Secp256k1Declaration and both Base/voucher SignatureLayerRole variants.
/// Act: evaluate admits_layer_role for ClaimVoucherAttestation and BaseChainAccountAndIntent.
/// Assert: both roles return true and agree with SignatureLayerRole::admits_scheme(SignatureSchemeId::Secp256k1).
#[test]
fn admits_layer_role_accepts_base_chain_and_claim_voucher_roles() {
    // Arrange
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let admitted_roles = [
        SignatureLayerRole::ClaimVoucherAttestation,
        SignatureLayerRole::BaseChainAccountAndIntent,
    ];

    for role in admitted_roles {
        // Act
        let admitted = declaration.admits_layer_role(role);

        // Assert
        assert!(admitted, "expected secp256k1 to admit layer role {role:?}");
        assert_eq!(admitted, role.admits_scheme(SignatureSchemeId::Secp256k1));
    }
} // admits_layer_role_accepts_base_chain_and_claim_voucher_roles

/// Covers: CR-03, LC-13, X33, BRANCH-REFUSES-LAYER-ROLE-NON-BASE-AND-ROTATION
/// Contract: admits_layer_role returns false for HandshakeAndContent, DidRfc9964Profile, ChainPqNativeIntent, ChainPqContractSigner, PqAnchorRotationAndMigration, and UpstreamIngestAttestation.
/// Arrange: a built Secp256k1Declaration, all six refused SignatureLayerRole variants, and SignatureLayerRole::ALL.
/// Act: evaluate admits_layer_role across all six refused roles and partition SignatureLayerRole::ALL.
/// Assert: all six non-Base and rotation roles return false, each matches role.admits_scheme(Secp256k1), and the admitted partition of SignatureLayerRole::ALL equals {ClaimVoucherAttestation, BaseChainAccountAndIntent}.
#[test]
fn admits_layer_role_refuses_all_non_base_and_rotation_roles() {
    // Arrange
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let refused_roles = [
        SignatureLayerRole::HandshakeAndContent,
        SignatureLayerRole::DidRfc9964Profile,
        SignatureLayerRole::ChainPqNativeIntent,
        SignatureLayerRole::ChainPqContractSigner,
        SignatureLayerRole::PqAnchorRotationAndMigration,
        SignatureLayerRole::UpstreamIngestAttestation,
    ];

    // Act
    let mut refused_outcomes = Vec::new();
    for role in refused_roles {
        refused_outcomes.push((role, declaration.admits_layer_role(role)));
    }
    let admitted_partition: BTreeSet<SignatureLayerRole> = SignatureLayerRole::ALL
        .into_iter()
        .filter(|&role| declaration.admits_layer_role(role))
        .collect();

    // Assert
    for (role, admitted) in refused_outcomes {
        assert!(
            !admitted,
            "expected secp256k1 to refuse layer role {role:?}"
        );
        assert_eq!(admitted, role.admits_scheme(SignatureSchemeId::Secp256k1));
    }
    assert_eq!(
        admitted_partition,
        BTreeSet::from([
            SignatureLayerRole::ClaimVoucherAttestation,
            SignatureLayerRole::BaseChainAccountAndIntent,
        ]),
    );
} // admits_layer_role_refuses_all_non_base_and_rotation_roles

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-ADMITS-MESSAGE-FORM-BASE-AND-VOUCHER
/// Contract: admits_message_form returns true for ClaimVoucherNonEmptyContext, BaseChainExplicitContextIntent, and BaseChainEip712DigestIntent.
/// Arrange: a built Secp256k1Declaration and all three Base/voucher SignatureMessageFormDescriptor variants.
/// Act: evaluate admits_message_form on each admitted message form.
/// Assert: all three return true, match message_form.admits_scheme(Secp256k1), and are present in member_declaration().accepted_message_forms().
#[test]
fn admits_message_form_accepts_base_chain_and_claim_voucher_forms() {
    // Arrange
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let admitted_forms = [
        SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
        SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
        SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
    ];

    for form in admitted_forms {
        // Act
        let admitted = declaration.admits_message_form(form);

        // Assert
        assert!(
            admitted,
            "expected secp256k1 to admit message form {form:?}"
        );
        assert_eq!(admitted, form.admits_scheme(SignatureSchemeId::Secp256k1));
        assert!(
            declaration
                .member_declaration()
                .accepted_message_forms()
                .contains(&form),
        );
    }
} // admits_message_form_accepts_base_chain_and_claim_voucher_forms

/// Covers: CR-03, LC-13, X33, BRANCH-REFUSES-MESSAGE-FORM-NON-BASE-AND-ROTATION
/// Contract: admits_message_form returns false for HandshakeAndContentNonEmptyContext, DidRfc9964EmptyContext, ChainPqNativeIntentNonEmptyContext, ChainPqContractIntentNonEmptyContext, PqAnchorRotationNonEmptyContext, UpstreamIngestEmptyContext, and UpstreamIngestNonEmptyContext.
/// Arrange: a built Secp256k1Declaration, all seven refused SignatureMessageFormDescriptor variants, and SignatureMessageFormDescriptor::ALL.
/// Act: evaluate admits_message_form across all seven refused forms and partition SignatureMessageFormDescriptor::ALL.
/// Assert: all seven non-Base and rotation message forms return false, each matches form.admits_scheme(Secp256k1), and the admitted partition of SignatureMessageFormDescriptor::ALL equals member_declaration().accepted_message_forms().
#[test]
fn admits_message_form_refuses_all_non_base_and_rotation_forms() {
    // Arrange
    let declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let refused_forms = [
        SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        SignatureMessageFormDescriptor::DidRfc9964EmptyContext,
        SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext,
        SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext,
        SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
        SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
        SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
    ];

    // Act
    let mut refused_outcomes = Vec::new();
    for form in refused_forms {
        refused_outcomes.push((form, declaration.admits_message_form(form)));
    }
    let admitted_partition: BTreeSet<SignatureMessageFormDescriptor> =
        SignatureMessageFormDescriptor::ALL
            .into_iter()
            .filter(|&form| declaration.admits_message_form(form))
            .collect();

    // Assert
    for (form, admitted) in refused_outcomes {
        assert!(
            !admitted,
            "expected secp256k1 to refuse message form {form:?}"
        );
        assert_eq!(admitted, form.admits_scheme(SignatureSchemeId::Secp256k1));
        assert!(
            !declaration
                .member_declaration()
                .accepted_message_forms()
                .contains(&form),
        );
    }
    assert_eq!(
        &admitted_partition,
        declaration.member_declaration().accepted_message_forms(),
    );
} // admits_message_form_refuses_all_non_base_and_rotation_forms

/// Covers: CR-03, IW-07, LC-13, X33, BRANCH-DECLARATION-TOTAL-ORDER
/// Contract: Secp256k1DeclarationParams and Secp256k1Declaration provide deterministic derived Ord consistent with Eq, PartialOrd, Hash, BTreeSet, and BTreeMap membership alongside builders with default and explicit settings overrides.
/// Arrange: pairs of Secp256k1DeclarationParams and Secp256k1Declaration constructed via default builders and explicit settings overrides.
/// Act: compare pairs via Ord/PartialOrd/Eq, compute hashes, insert into BTreeSet and BTreeMap, and format Debug output.
/// Assert: both types satisfy Send + Sync + 'static, params is Copy, equal pairs compare Ordering::Equal with identical hashes, collapse to single BTreeSet and BTreeMap entries, and produce non-empty Debug strings.
#[test]
fn declaration_and_params_total_order_hash_and_builders_are_consistent() {
    // Arrange
    assert_send_sync_static::<Secp256k1DeclarationParams>();
    assert_send_sync_static::<Secp256k1Declaration>();
    assert_copy::<Secp256k1DeclarationParams>();
    let settings = build_secp256k1_settings(Secp256k1SettingsOverrides::default());
    let default_params =
        build_secp256k1_declaration_params(Secp256k1DeclarationParamsOverrides::default());
    let override_params = build_secp256k1_declaration_params(Secp256k1DeclarationParamsOverrides {
        settings: Some(settings),
    });
    let default_declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides::default());
    let override_declaration = build_secp256k1_declaration(Secp256k1DeclarationOverrides {
        settings: Some(settings),
    });

    // Act
    let params_cmp = default_params.cmp(&override_params);
    let params_partial = default_params.partial_cmp(&override_params);
    let params_set = BTreeSet::from([default_params, override_params]);
    let params_map = BTreeMap::from([(default_params, "first"), (override_params, "second")]);
    let decl_cmp = default_declaration.cmp(&override_declaration);
    let decl_partial = default_declaration.partial_cmp(&override_declaration);
    let decl_set = BTreeSet::from([default_declaration.clone(), override_declaration.clone()]);
    let decl_map = BTreeMap::from([
        (default_declaration.clone(), 1_u8),
        (override_declaration.clone(), 2_u8),
    ]);

    // Assert
    assert_eq!(default_params, override_params);
    assert_eq!(params_cmp, Ordering::Equal);
    assert_eq!(params_partial, Some(Ordering::Equal));
    assert_eq!(hash_of(&default_params), hash_of(&override_params));
    assert_eq!(params_set.len(), 1);
    assert_eq!(params_map.len(), 1);
    assert_eq!(params_map.get(&default_params), Some(&"second"));
    assert_eq!(default_declaration, override_declaration);
    assert_eq!(decl_cmp, Ordering::Equal);
    assert_eq!(decl_partial, Some(Ordering::Equal));
    assert_eq!(
        hash_of(&default_declaration),
        hash_of(&override_declaration)
    );
    assert_eq!(decl_set.len(), 1);
    assert_eq!(decl_map.len(), 1);
    assert_eq!(decl_map.get(&default_declaration), Some(&2_u8));
    assert!(format!("{default_params:?}").contains("Secp256k1DeclarationParams"));
    assert!(format!("{default_declaration:?}").contains("Secp256k1Declaration"));
} // declaration_and_params_total_order_hash_and_builders_are_consistent
