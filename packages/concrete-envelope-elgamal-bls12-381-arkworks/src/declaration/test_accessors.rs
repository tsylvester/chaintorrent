//! Unit tests proving `ElgamalBls12_381ArkworksDeclaration` static projections, four-operation slot lookup, identity-scope admission, credential-form admission and refusal, and chain-forms admission and `ChainPq` refusal in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use envelope_port::declaration::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeDeclaredEffect, EnvelopeIdentifier,
    EnvelopeInputSlot, EnvelopeOperation,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::settings::{
    ElgamalBls12_381ArkworksSettingsOverrides, build_elgamal_bls12_381_arkworks_settings,
};

use super::mock::{
    ElgamalBls12_381ArkworksDeclarationOverrides, ElgamalBls12_381InnerSelectionsOverrides,
    build_elgamal_bls12_381_arkworks_declaration, build_elgamal_bls12_381_inner_selections,
};

/// Covers: CR-04, LC-08, BRANCH-DECLARATION-STATIC-ACCESSORS
/// Contract: Every static projection accessor on ElgamalBls12_381ArkworksDeclaration returns the exact BLS12-381 arkworks ElGamal identity, form, custody, suite, capability-set, four-operation slot table, inner-selection, and stateless effect descriptors.
/// Arrange: a validated ElgamalBls12_381ArkworksDeclaration alongside expected admitted settings and inner selections.
/// Act: invoke every static projection and four-operation lookup accessor on ElgamalBls12_381ArkworksDeclaration.
/// Assert: all identity, form, custody, suite, capability-set, operation-table, inner-selection, and effect accessors match the declared BLS12-381 arkworks invariants.
#[test]
fn declaration_static_accessors_project_exact_elgamal_bls12_381_arkworks_invariants() {
    // Arrange
    let expected_settings = build_elgamal_bls12_381_arkworks_settings(
        ElgamalBls12_381ArkworksSettingsOverrides::default(),
    );
    let expected_inner = build_elgamal_bls12_381_inner_selections(
        ElgamalBls12_381InnerSelectionsOverrides::default(),
    );
    let decl = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides {
            entropy_member_draw_bounds: None,
            settings: Some(expected_settings),
        },
    );

    // Act
    let member_decl = decl.member_declaration();
    let op_generate = decl.operation_declaration(EnvelopeOperation::GenerateKeys);
    let op_verify_pop = decl.operation_declaration(EnvelopeOperation::VerifyPop);
    let op_wrap = decl.operation_declaration(EnvelopeOperation::Wrap);
    let op_unwrap = decl.operation_declaration(EnvelopeOperation::Unwrap);

    // Assert
    assert_eq!(decl.settings(), expected_settings);
    assert_eq!(
        decl.identifier(),
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(member_decl.identifier(), decl.identifier());
    assert_eq!(decl.channel_role(), EnvelopeChannelRole::RecipientDelivery);
    assert_eq!(
        decl.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
    );
    assert_eq!(
        decl.public_key_form(),
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient
    );
    assert_eq!(
        decl.secret_key_form(),
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
    );
    assert_eq!(
        decl.pop_statement_form(),
        PopStatementFormDescriptor::SchnorrBls12_381Pop
    );
    assert_eq!(
        decl.secret_key_material_kind(),
        SecretMaterialKind::RecipientEnvelopeSecret
    );
    assert_eq!(
        decl.secret_key_custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(
        decl.capability_choice(),
        Some(AlgebraicCapabilityChoice::Bls12_381)
    );
    assert_eq!(
        decl.suite_envelope_construction(),
        Some(SuiteEnvelopeConstructionIdentifier::PairingElGamal)
    );
    assert_eq!(
        decl.compatibility_statement_form(),
        Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch)
    );
    assert_eq!(decl.did_key_agreement_suite(), None);
    assert_eq!(member_decl.pairwise_hpke_kem_id(), None);
    assert_eq!(
        member_decl.accepted_seed_material_kinds(),
        &BTreeSet::from([
            SecretMaterialKind::DerivedKeyMaterial,
            SecretMaterialKind::EntropyDraw,
        ])
    );
    assert!(
        !member_decl
            .accepted_seed_material_kinds()
            .contains(&SecretMaterialKind::HolderSeed)
    );
    assert_eq!(
        member_decl.declared_effect(),
        EnvelopeDeclaredEffect::StatelessInProcess
    );
    assert_eq!(
        member_decl.crash_repetition_policy(),
        EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded
    );
    assert_eq!(
        member_decl.admitted_hash_to_scalars(),
        &BTreeSet::from([SuiteHashToScalarIdentifier::Keccak256])
    );
    assert_eq!(
        decl.hash_to_scalar(),
        SuiteHashToScalarIdentifier::Keccak256
    );
    assert_eq!(
        decl.target_group_encoding(),
        SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537
    );
    assert_eq!(
        decl.compatibility_suite_id_form(),
        CompatibilitySuiteIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        decl.parameter_set_digest_form(),
        ParameterSetDigestFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        decl.admitted_principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        decl.admitted_wrap_commit_scopes(),
        &BTreeSet::from([SingleUseScope::AssetScope, SingleUseScope::EntitlementScope])
    );
    assert_eq!(
        decl.accepted_credential_forms(),
        &BTreeSet::from([
            CredentialForm::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement,
        ])
    );
    assert_eq!(
        decl.accepted_envelope_forms(),
        &BTreeSet::from([
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
        ])
    );
    assert_eq!(
        decl.accepted_wrap_coins_forms(),
        &BTreeSet::from([
            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
        ])
    );
    assert_eq!(
        decl.accepted_wrap_commit_modes(),
        &BTreeSet::from([
            SingleUseCommitMode::OutputEmission,
            SingleUseCommitMode::HolderAssistedGrantEmission,
        ])
    );
    assert_eq!(
        decl.admitted_chain_forms(),
        &BTreeSet::from([SuiteChainFormsIdentifier::Evm])
    );
    assert_eq!(op_generate.operation, EnvelopeOperation::GenerateKeys);
    assert_eq!(op_verify_pop.operation, EnvelopeOperation::VerifyPop);
    assert_eq!(op_wrap.operation, EnvelopeOperation::Wrap);
    assert_eq!(
        op_wrap.single_use_input_slots,
        &[EnvelopeInputSlot::WrapCoins]
    );
    assert_eq!(op_unwrap.operation, EnvelopeOperation::Unwrap);
    assert_eq!(decl.inner_selections(), &expected_inner);
    assert!(!decl.performs_irreversible_effect());
    assert_eq!(decl.finality_mode(), None);
    assert!(!decl.refusal_can_follow_own_effect());
    assert!(decl.can_raise_post_admission_refusal());
} // declaration_static_accessors_project_exact_elgamal_bls12_381_arkworks_invariants

/// Covers: CR-04, BRANCH-DECLARATION-ADMITS-IDENTITY-SCOPE
/// Contract: admits_identity_scope admits both IdentityScope::Asset and IdentityScope::Entitlement via membership of BonehBoyenBls12_381Asset and BonehBoyenBls12_381Entitlement.
/// Arrange: a validated ElgamalBls12_381ArkworksDeclaration and both closed IdentityScope variants.
/// Act: evaluate admits_identity_scope on IdentityScope::Asset and IdentityScope::Entitlement.
/// Assert: both evaluations return true.
#[test]
fn declaration_admits_both_asset_and_entitlement_identity_scopes() {
    // Arrange
    let decl = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );

    // Act
    let asset_admitted = decl.admits_identity_scope(IdentityScope::Asset);
    let entitlement_admitted = decl.admits_identity_scope(IdentityScope::Entitlement);

    // Assert
    assert!(asset_admitted);
    assert!(entitlement_admitted);
} // declaration_admits_both_asset_and_entitlement_identity_scopes

/// Covers: CR-04, BRANCH-DECLARATION-CREDENTIAL-FORM-ADMITTED
/// Contract: admits_credential_form returns true for both BLS12-381 Boneh-Boyen credential forms (BonehBoyenBls12_381Asset and BonehBoyenBls12_381Entitlement).
/// Arrange: a validated ElgamalBls12_381ArkworksDeclaration and both BLS12-381 Boneh-Boyen CredentialForm variants.
/// Act: evaluate admits_credential_form on BonehBoyenBls12_381Asset and BonehBoyenBls12_381Entitlement.
/// Assert: both evaluations return true.
#[test]
fn declaration_admits_bls12_381_boneh_boyen_credential_forms() {
    // Arrange
    let decl = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );
    let admitted_forms = [
        CredentialForm::BonehBoyenBls12_381Asset,
        CredentialForm::BonehBoyenBls12_381Entitlement,
    ];

    // Act
    let results = admitted_forms.map(|form| decl.admits_credential_form(form));

    // Assert
    assert_eq!(results, [true, true]);
} // declaration_admits_bls12_381_boneh_boyen_credential_forms

/// Covers: CR-04, BRANCH-DECLARATION-CREDENTIAL-FORM-REFUSED
/// Contract: admits_credential_form refuses every non-BLS12-381 Boneh-Boyen CredentialForm (C12MpCat5Asset, C12MpCat3Asset, BonehBoyenBn254Asset, BonehBoyenBn254Entitlement, and AlternativeDDualEntitlement).
/// Arrange: a validated ElgamalBls12_381ArkworksDeclaration and all five non-BLS12-381 Boneh-Boyen CredentialForm variants.
/// Act: evaluate admits_credential_form across all five foreign credential forms.
/// Assert: every evaluation returns false.
#[test]
fn declaration_refuses_all_non_bls12_381_boneh_boyen_credential_forms() {
    // Arrange
    let decl = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );
    let refused_forms = [
        CredentialForm::C12MpCat5Asset,
        CredentialForm::C12MpCat3Asset,
        CredentialForm::BonehBoyenBn254Asset,
        CredentialForm::BonehBoyenBn254Entitlement,
        CredentialForm::AlternativeDDualEntitlement,
    ];

    // Act
    let results = refused_forms.map(|form| decl.admits_credential_form(form));

    // Assert
    assert_eq!(results, [false, false, false, false, false]);
} // declaration_refuses_all_non_bls12_381_boneh_boyen_credential_forms

/// Covers: LC-08, BRANCH-DECLARATION-CHAIN-FORMS-ADMITTED
/// Contract: admits_chain_forms admits SuiteChainFormsIdentifier::Evm for classical BLS12-381 ElGamal launch suites.
/// Arrange: a validated ElgamalBls12_381ArkworksDeclaration.
/// Act: evaluate admits_chain_forms(SuiteChainFormsIdentifier::Evm).
/// Assert: evaluation returns true.
#[test]
fn declaration_admits_evm_chain_forms() {
    // Arrange
    let decl = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );

    // Act
    let admitted = decl.admits_chain_forms(SuiteChainFormsIdentifier::Evm);

    // Assert
    assert!(admitted);
} // declaration_admits_evm_chain_forms

/// Covers: LC-08, BRANCH-DECLARATION-CHAIN-FORMS-REFUSED-PQ
/// Contract: admits_chain_forms refuses SuiteChainFormsIdentifier::ChainPq so purely classical BLS12-381 ElGamal never runs on Chain_PQ.
/// Arrange: a validated ElgamalBls12_381ArkworksDeclaration.
/// Act: evaluate admits_chain_forms(SuiteChainFormsIdentifier::ChainPq).
/// Assert: evaluation returns false.
#[test]
fn declaration_refuses_chain_pq_chain_forms() {
    // Arrange
    let decl = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );

    // Act
    let admitted = decl.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq);

    // Assert
    assert!(!admitted);
} // declaration_refuses_chain_pq_chain_forms
