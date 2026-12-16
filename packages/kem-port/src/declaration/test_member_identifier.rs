//! Unit tests covering `KemIdentifier` static capability/suite/collaborator/scope/geometry/hop-bound projections, cross-family compatibility predicates, credential-form resolution, and canonical member declarations.

use std::error::Error;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
};
use protocol_products::delivery_statements::VerifierForm;

use super::interface::{
    KemCapsuleGeometry, KemCollaboratorProfile, KemCollaboratorSet, KemCrashRepetition,
    KemDeclarationError, KemEffectPosture, KemIdentifier, KemReissueHopBound,
    KemRuntimeFailurePosture, KemSupportedScopes,
};

/// Covers: CR-08, R01, R09, S32, BRANCH-KEM-IDENTIFIER-STATIC-PROJECTIONS
/// Contract: every closed KemIdentifier variant projects its exact algebraic capability choice, suite KEM construction, compatibility-statement form, collaborator set and profile, supported scopes, admitted credential forms, O(1) capsule geometry, and unbounded reissue hop bound.
/// Arrange: independent expected projection table for all seven closed KemIdentifier variants.
/// Act: evaluate capability_choice, kem_construction, compatibility_statement_form, collaborator_set, collaborator_profile, supported_scopes, admitted_credential_forms, capsule_geometry, and reissue_hop_bound on every KemIdentifier variant.
/// Assert: all nine static projections on each of the seven KemIdentifier variants match their independent expected descriptors and slices.
#[test]
fn kem_identifier_projects_static_capability_suite_collaborator_scope_geometry_and_hop_bounds() {
    // Arrange
    let dual_profile = KemCollaboratorProfile::DualCombiner {
        hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };
    let bls_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };
    let bn_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
    };
    let bls_forms = &[
        CredentialForm::BonehBoyenBls12_381Asset,
        CredentialForm::BonehBoyenBls12_381Entitlement,
    ][..];
    let bn_forms = &[
        CredentialForm::BonehBoyenBn254Asset,
        CredentialForm::BonehBoyenBn254Entitlement,
    ][..];
    let cases = [
        (
            KemIdentifier::C12MpCat5,
            AlgebraicCapabilityChoice::ModuleLweCat5,
            SuiteKemConstructionIdentifier::C12Mp,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            KemCollaboratorSet::LatticeXof,
            KemCollaboratorProfile::LatticeXofOnly,
            KemSupportedScopes::AssetOnly,
            &[CredentialForm::C12MpCat5Asset][..],
        ),
        (
            KemIdentifier::C12MpCat3,
            AlgebraicCapabilityChoice::ModuleLweCat3,
            SuiteKemConstructionIdentifier::C12Mp,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            KemCollaboratorSet::LatticeXof,
            KemCollaboratorProfile::LatticeXofOnly,
            KemSupportedScopes::AssetOnly,
            &[CredentialForm::C12MpCat3Asset][..],
        ),
        (
            KemIdentifier::DualC12Bls12_381,
            AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            KemCollaboratorSet::DualLatticeAndPairing,
            dual_profile,
            KemSupportedScopes::EntitlementOnly,
            &[CredentialForm::AlternativeDDualEntitlement][..],
        ),
        (
            KemIdentifier::Bb1Bls12_381Arkworks,
            AlgebraicCapabilityChoice::Bls12_381,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            KemCollaboratorSet::PairingAndHashToScalar,
            bls_profile,
            KemSupportedScopes::AssetAndEntitlement,
            bls_forms,
        ),
        (
            KemIdentifier::Bb1Bls12_381Halo2curves,
            AlgebraicCapabilityChoice::Bls12_381,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            KemCollaboratorSet::PairingAndHashToScalar,
            bls_profile,
            KemSupportedScopes::AssetAndEntitlement,
            bls_forms,
        ),
        (
            KemIdentifier::Bb1Bn254Arkworks,
            AlgebraicCapabilityChoice::Bn254,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            KemCollaboratorSet::PairingAndHashToScalar,
            bn_profile,
            KemSupportedScopes::AssetAndEntitlement,
            bn_forms,
        ),
        (
            KemIdentifier::Bb1Bn254Halo2curves,
            AlgebraicCapabilityChoice::Bn254,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            KemCollaboratorSet::PairingAndHashToScalar,
            bn_profile,
            KemSupportedScopes::AssetAndEntitlement,
            bn_forms,
        ),
    ];

    // Act
    let evaluated_count = cases.len();

    // Assert
    assert_eq!(evaluated_count, KemIdentifier::ALL.len());
    for (
        member,
        capability,
        construction,
        statement_form,
        collaborator_set,
        collaborator_profile,
        scopes,
        forms,
    ) in cases
    {
        let label = member.name();
        assert_eq!(member.capability_choice(), capability, "{label}");
        assert_eq!(member.kem_construction(), construction, "{label}");
        assert_eq!(
            member.compatibility_statement_form(),
            statement_form,
            "{label}"
        );
        assert_eq!(member.collaborator_set(), collaborator_set, "{label}");
        assert_eq!(
            member.collaborator_profile(),
            collaborator_profile,
            "{label}"
        );
        assert_eq!(member.supported_scopes(), scopes, "{label}");
        assert_eq!(member.admitted_credential_forms(), forms, "{label}");
        assert_eq!(
            member.capsule_geometry(),
            KemCapsuleGeometry::SupplyIndependentConstant,
            "{label}"
        );
        assert_eq!(
            member.reissue_hop_bound(),
            KemReissueHopBound::Unbounded,
            "{label}"
        );
    }
} // kem_identifier_projects_static_capability_suite_collaborator_scope_geometry_and_hop_bounds

/// Covers: CD-08, CR-08, S32, BRANCH-KEM-IDENTIFIER-COMPATIBILITY-ADMITTED, BRANCH-KEM-IDENTIFIER-COMPATIBILITY-REFUSED
/// Contract: KemIdentifier admits compatible identity scopes, credential forms, suite KDFs, sidecar wrap suites, chain-forms profiles, and verifier forms, and fails closed on foreign, cross-category, or sub-Category-3 combinations.
/// Arrange: all seven KemIdentifier variants paired with Asset/Entitlement scopes, all seven CredentialForm variants, Kmac256/Blake3Keyed KDFs, Kmac256OptionH1/Blake3KeyedClassical wrap suites, Evm/ChainPq chain forms, and all eight VerifierForm variants.
/// Act: evaluate admits_identity_scope, admits_credential_form, admits_suite_kdf, admits_sidecar_wrap_suite, admits_chain_forms, and admits_verifier_form across admitted and refused pairs.
/// Assert: every algebra-aligned and category-aligned combination returns true while every unsupported scope, foreign/cross-category form, lattice+Blake3 pair, classical+ChainPq pair, and mismatched verifier form returns false.
#[test]
fn kem_identifier_compatibility_predicates_admit_matching_and_refuse_mismatched_forms_and_suites() {
    // Arrange
    let cat5 = KemIdentifier::C12MpCat5;
    let cat3 = KemIdentifier::C12MpCat3;
    let dual = KemIdentifier::DualC12Bls12_381;
    let bls_ark = KemIdentifier::Bb1Bls12_381Arkworks;
    let bn_halo = KemIdentifier::Bb1Bn254Halo2curves;

    // Act
    let cat5_admits_cat3_form = cat5.admits_credential_form(CredentialForm::C12MpCat3Asset);
    let cat5_foreign_wrap = cat5.admits_sidecar_wrap_suite(
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        CredentialForm::BonehBoyenBls12_381Asset,
    );
    let cat5_foreign_verifier = cat5.admits_verifier_form(
        VerifierForm::SchnorrG2Direct,
        CredentialForm::BonehBoyenBls12_381Asset,
    );

    // Assert
    assert!(cat5.admits_identity_scope(IdentityScope::Asset));
    assert!(!cat5.admits_identity_scope(IdentityScope::Entitlement));
    assert!(cat3.admits_identity_scope(IdentityScope::Asset));
    assert!(!cat3.admits_identity_scope(IdentityScope::Entitlement));
    assert!(!dual.admits_identity_scope(IdentityScope::Asset));
    assert!(dual.admits_identity_scope(IdentityScope::Entitlement));
    assert!(bls_ark.admits_identity_scope(IdentityScope::Asset));
    assert!(bls_ark.admits_identity_scope(IdentityScope::Entitlement));

    assert!(cat5.admits_credential_form(CredentialForm::C12MpCat5Asset));
    assert!(!cat5_admits_cat3_form);
    assert!(cat3.admits_credential_form(CredentialForm::C12MpCat3Asset));
    assert!(!cat3.admits_credential_form(CredentialForm::C12MpCat5Asset));
    assert!(dual.admits_credential_form(CredentialForm::AlternativeDDualEntitlement));
    assert!(!dual.admits_credential_form(CredentialForm::BonehBoyenBls12_381Entitlement));
    assert!(bls_ark.admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset));
    assert!(bls_ark.admits_credential_form(CredentialForm::BonehBoyenBls12_381Entitlement));
    assert!(!bls_ark.admits_credential_form(CredentialForm::BonehBoyenBn254Asset));
    assert!(bn_halo.admits_credential_form(CredentialForm::BonehBoyenBn254Asset));
    assert!(bn_halo.admits_credential_form(CredentialForm::BonehBoyenBn254Entitlement));

    for member in KemIdentifier::ALL {
        assert!(member.admits_suite_kdf(SuiteKdfIdentifier::Kmac256));
        assert!(member.admits_chain_forms(SuiteChainFormsIdentifier::Evm));
    }
    assert!(!cat5.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));
    assert!(!cat3.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));
    assert!(!dual.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));
    assert!(bls_ark.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));
    assert!(bn_halo.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));

    assert!(cat5.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert!(cat3.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert!(dual.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert!(!bls_ark.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert!(
        !KemIdentifier::Bb1Bls12_381Halo2curves
            .admits_chain_forms(SuiteChainFormsIdentifier::ChainPq)
    );
    assert!(
        !KemIdentifier::Bb1Bn254Arkworks.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq)
    );
    assert!(!bn_halo.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));

    assert!(cat5.admits_sidecar_wrap_suite(
        SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(!cat5.admits_sidecar_wrap_suite(
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(!cat5_foreign_wrap);
    assert!(!dual.admits_sidecar_wrap_suite(
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        CredentialForm::AlternativeDDualEntitlement,
    ));
    assert!(bls_ark.admits_sidecar_wrap_suite(
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        CredentialForm::BonehBoyenBls12_381Entitlement,
    ));

    assert!(cat5.admits_verifier_form(
        VerifierForm::Lnp22VeCat5RegimeB,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(cat5.admits_verifier_form(
        VerifierForm::Lnp22VeCat5RegimeA,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(!cat5.admits_verifier_form(
        VerifierForm::Lnp22VeCat3RegimeB,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(!cat5_foreign_verifier);
    assert!(cat3.admits_verifier_form(
        VerifierForm::Lnp22VeCat3RegimeA,
        CredentialForm::C12MpCat3Asset,
    ));
    assert!(dual.admits_verifier_form(
        VerifierForm::AlternativeDConjunctiveRegimeB,
        CredentialForm::AlternativeDDualEntitlement,
    ));
    assert!(bls_ark.admits_verifier_form(
        VerifierForm::SchnorrG2Direct,
        CredentialForm::BonehBoyenBls12_381Asset,
    ));
    assert!(bn_halo.admits_verifier_form(
        VerifierForm::SchnorrBn254G2FirstMessage,
        CredentialForm::BonehBoyenBn254Entitlement,
    ));
    assert!(!bn_halo.admits_verifier_form(
        VerifierForm::SchnorrG2Direct,
        CredentialForm::BonehBoyenBn254Entitlement,
    ));
} // kem_identifier_compatibility_predicates_admit_matching_and_refuse_mismatched_forms_and_suites

/// Covers: CD-08, CR-08, S32, BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-ADMITTED, BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-UNSUPPORTED-SCOPE
/// Contract: KemIdentifier::resolve_credential_form resolves the unique CredentialForm for all eleven supported (member, scope) pairs and refuses the three unsupported pairs with UnsupportedIdentityScopeForMember ahead of upstream resolution.
/// Arrange: all fourteen (KemIdentifier, IdentityScope) combinations across the seven closed members and two scopes.
/// Act: invoke resolve_credential_form on every pair.
/// Assert: eleven supported pairs return Ok(expected_form) and three unsupported pairs return Err(UnsupportedIdentityScopeForMember).
#[test]
fn kem_identifier_resolve_credential_form_admits_supported_scopes_and_refuses_unsupported_scopes() {
    use CredentialForm::{
        AlternativeDDualEntitlement, BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement,
        BonehBoyenBn254Asset, BonehBoyenBn254Entitlement, C12MpCat3Asset, C12MpCat5Asset,
    };
    use IdentityScope::{Asset, Entitlement};
    use KemIdentifier::{
        Bb1Bls12_381Arkworks, Bb1Bls12_381Halo2curves, Bb1Bn254Arkworks, Bb1Bn254Halo2curves,
        C12MpCat3, C12MpCat5, DualC12Bls12_381,
    };

    // Arrange
    let admitted_cases = [
        (C12MpCat5, Asset, C12MpCat5Asset),
        (C12MpCat3, Asset, C12MpCat3Asset),
        (DualC12Bls12_381, Entitlement, AlternativeDDualEntitlement),
        (Bb1Bls12_381Arkworks, Asset, BonehBoyenBls12_381Asset),
        (
            Bb1Bls12_381Arkworks,
            Entitlement,
            BonehBoyenBls12_381Entitlement,
        ),
        (Bb1Bls12_381Halo2curves, Asset, BonehBoyenBls12_381Asset),
        (
            Bb1Bls12_381Halo2curves,
            Entitlement,
            BonehBoyenBls12_381Entitlement,
        ),
        (Bb1Bn254Arkworks, Asset, BonehBoyenBn254Asset),
        (Bb1Bn254Arkworks, Entitlement, BonehBoyenBn254Entitlement),
        (Bb1Bn254Halo2curves, Asset, BonehBoyenBn254Asset),
        (Bb1Bn254Halo2curves, Entitlement, BonehBoyenBn254Entitlement),
    ];
    let refused_cases = [
        (C12MpCat5, Entitlement, KemSupportedScopes::AssetOnly),
        (C12MpCat3, Entitlement, KemSupportedScopes::AssetOnly),
        (DualC12Bls12_381, Asset, KemSupportedScopes::EntitlementOnly),
    ];

    // Act
    let first_refusal = C12MpCat5.resolve_credential_form(Entitlement);

    // Assert
    assert_eq!(
        first_refusal,
        Err(KemDeclarationError::UnsupportedIdentityScopeForMember {
            identifier: C12MpCat5,
            attempted_scope: Entitlement,
            supported_scopes: KemSupportedScopes::AssetOnly,
        })
    );
    for (member, scope, expected_form) in admitted_cases {
        assert_eq!(member.resolve_credential_form(scope), Ok(expected_form));
    }
    for (member, attempted_scope, supported_scopes) in refused_cases {
        assert_eq!(
            member.resolve_credential_form(attempted_scope),
            Err(KemDeclarationError::UnsupportedIdentityScopeForMember {
                identifier: member,
                attempted_scope,
                supported_scopes,
            })
        );
    }
} // kem_identifier_resolve_credential_form_admits_supported_scopes_and_refuses_unsupported_scopes

/// Covers: CD-08, CR-08, S32, BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-UPSTREAM-REFUSAL
/// Contract: upstream CredentialForm::resolve refusals surface intact inside KemDeclarationError::CredentialForms with full Error::source downcasting fidelity.
/// Arrange: one admitted (ModuleLweCat5, Asset) control pair and the three upstream-refused pairs (ModuleLweCat5, Entitlement), (ModuleLweCat3, Entitlement), and (DualModuleLweBls12_381, Asset).
/// Act: invoke super::identifiers::resolve_upstream_credential_form across the admitted control and all three refused pairs.
/// Assert: admitted control returns Ok(C12MpCat5Asset) while all three refused pairs return Err(KemDeclarationError::CredentialForms(UnsupportedCapabilityScopeCombination)) whose Error::source downcasts to the exact inner CredentialFormsError.
#[test]
fn resolve_upstream_credential_form_surfaces_credential_forms_error_intact() {
    // Arrange
    let refused_pairs = [
        (
            AlgebraicCapabilityChoice::ModuleLweCat5,
            IdentityScope::Entitlement,
        ),
        (
            AlgebraicCapabilityChoice::ModuleLweCat3,
            IdentityScope::Entitlement,
        ),
        (
            AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            IdentityScope::Asset,
        ),
    ];

    // Act
    let admitted = super::identifiers::resolve_upstream_credential_form(
        AlgebraicCapabilityChoice::ModuleLweCat5,
        IdentityScope::Asset,
    );

    // Assert
    assert_eq!(admitted, Ok(CredentialForm::C12MpCat5Asset));
    for (capability_choice, identity_scope) in refused_pairs {
        let expected_inner = CredentialFormsError::UnsupportedCapabilityScopeCombination {
            capability_choice,
            identity_scope,
        };
        let actual =
            super::identifiers::resolve_upstream_credential_form(capability_choice, identity_scope);
        assert_eq!(
            actual,
            Err(KemDeclarationError::CredentialForms(expected_inner.clone()))
        );
        let err = actual.expect_err("incompatible capability-scope pair is refused upstream");
        let recovered = err
            .source()
            .and_then(|source| source.downcast_ref::<CredentialFormsError>());
        assert_eq!(recovered, Some(&expected_inner));
    }
} // resolve_upstream_credential_form_surfaces_credential_forms_error_intact

/// Covers: CR-08, R01, R09, S32, BRANCH-KEM-IDENTIFIER-CANONICAL-DECLARATION@v2
/// Contract: KemIdentifier::canonical_declaration constructs a validated KemMemberDeclaration for every closed member identifier.
/// Arrange: independent seven-row literal expectation table across all seven closed KemIdentifier variants and all seven projected declaration fields.
/// Act: invoke canonical_declaration() on each variant.
/// Assert: every call succeeds with a KemMemberDeclaration matching its independent literal capability, construction, statement form, collaborator set and profile, supported scopes, admitted credential forms, O(1) geometry, unbounded hop bound, and execution postures.
#[test]
fn kem_identifier_canonical_declaration_constructs_valid_declaration_for_every_member() {
    use AlgebraicCapabilityChoice::{
        Bls12_381, Bn254, DualModuleLweBls12_381, ModuleLweCat3, ModuleLweCat5,
    };
    use CompatibilityStatementFormDescriptor::{
        ClassicalPairingLaunch, HybridDualCombiner, PurePostQuantumLattice,
    };
    use CredentialForm::{
        AlternativeDDualEntitlement, BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement,
        BonehBoyenBn254Asset, BonehBoyenBn254Entitlement, C12MpCat3Asset, C12MpCat5Asset,
    };
    use KemCollaboratorSet::{DualLatticeAndPairing, LatticeXof, PairingAndHashToScalar};
    use KemIdentifier::{
        Bb1Bls12_381Arkworks, Bb1Bls12_381Halo2curves, Bb1Bn254Arkworks, Bb1Bn254Halo2curves,
        C12MpCat3, C12MpCat5, DualC12Bls12_381,
    };
    use KemSupportedScopes::{AssetAndEntitlement, AssetOnly, EntitlementOnly};
    use SuiteKemConstructionIdentifier::{AlternativeDDualC12MpBb1, Bb1DepthOne, C12Mp};
    use std::collections::BTreeSet;

    // Arrange
    let dual_profile = KemCollaboratorProfile::DualCombiner {
        hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };
    let bls_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };
    let bn_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
    };
    let bls_forms = &[BonehBoyenBls12_381Asset, BonehBoyenBls12_381Entitlement][..];
    let bn_forms = &[BonehBoyenBn254Asset, BonehBoyenBn254Entitlement][..];
    let expected_rows = [
        (
            (C12MpCat5, ModuleLweCat5, C12Mp),
            (
                PurePostQuantumLattice,
                LatticeXof,
                KemCollaboratorProfile::LatticeXofOnly,
            ),
            (AssetOnly, &[C12MpCat5Asset][..]),
        ),
        (
            (C12MpCat3, ModuleLweCat3, C12Mp),
            (
                PurePostQuantumLattice,
                LatticeXof,
                KemCollaboratorProfile::LatticeXofOnly,
            ),
            (AssetOnly, &[C12MpCat3Asset][..]),
        ),
        (
            (
                DualC12Bls12_381,
                DualModuleLweBls12_381,
                AlternativeDDualC12MpBb1,
            ),
            (HybridDualCombiner, DualLatticeAndPairing, dual_profile),
            (EntitlementOnly, &[AlternativeDDualEntitlement][..]),
        ),
        (
            (Bb1Bls12_381Arkworks, Bls12_381, Bb1DepthOne),
            (ClassicalPairingLaunch, PairingAndHashToScalar, bls_profile),
            (AssetAndEntitlement, bls_forms),
        ),
        (
            (Bb1Bls12_381Halo2curves, Bls12_381, Bb1DepthOne),
            (ClassicalPairingLaunch, PairingAndHashToScalar, bls_profile),
            (AssetAndEntitlement, bls_forms),
        ),
        (
            (Bb1Bn254Arkworks, Bn254, Bb1DepthOne),
            (ClassicalPairingLaunch, PairingAndHashToScalar, bn_profile),
            (AssetAndEntitlement, bn_forms),
        ),
        (
            (Bb1Bn254Halo2curves, Bn254, Bb1DepthOne),
            (ClassicalPairingLaunch, PairingAndHashToScalar, bn_profile),
            (AssetAndEntitlement, bn_forms),
        ),
    ];

    // Act
    let declarations: Vec<_> = KemIdentifier::ALL
        .into_iter()
        .map(KemIdentifier::canonical_declaration)
        .collect();

    // Assert
    assert_eq!(declarations.len(), 7);
    assert_eq!(expected_rows.map(|row| (row.0).0), KemIdentifier::ALL);
    for (
        (
            (expected_member, expected_capability, expected_construction),
            (expected_statement_form, expected_collaborator_set, expected_collaborator_profile),
            (expected_scopes, expected_forms),
        ),
        result,
    ) in expected_rows.into_iter().zip(declarations)
    {
        let label = expected_member.name();
        let decl =
            result.expect("canonical member projections satisfy KemMemberDeclaration::try_new");
        assert_eq!(decl.identifier(), expected_member, "{label}");
        assert_eq!(decl.capability_choice(), expected_capability, "{label}");
        assert_eq!(decl.kem_construction(), expected_construction, "{label}");
        assert_eq!(
            decl.compatibility_statement_form(),
            expected_statement_form,
            "{label}"
        );
        assert_eq!(
            decl.collaborator_set(),
            expected_collaborator_set,
            "{label}"
        );
        assert_eq!(
            decl.collaborator_profile(),
            expected_collaborator_profile,
            "{label}"
        );
        assert_eq!(decl.supported_scopes(), expected_scopes, "{label}");
        assert_eq!(
            decl.capsule_geometry(),
            KemCapsuleGeometry::SupplyIndependentConstant,
            "{label}"
        );
        assert_eq!(
            decl.reissue_hop_bound(),
            KemReissueHopBound::Unbounded,
            "{label}"
        );
        assert_eq!(
            decl.effect_posture(),
            KemEffectPosture::PureInProcessZeroIrreversibleEffects,
            "{label}"
        );
        assert_eq!(
            decl.crash_repetition(),
            KemCrashRepetition::StatelessSafeRerun,
            "{label}"
        );
        assert_eq!(
            decl.runtime_failure_posture(),
            KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery,
            "{label}"
        );
        assert_eq!(
            decl.admitted_credential_forms(),
            &expected_forms.iter().copied().collect::<BTreeSet<_>>(),
            "{label}"
        );
    }
} // kem_identifier_canonical_declaration_constructs_valid_declaration_for_every_member
