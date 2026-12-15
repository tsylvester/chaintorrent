//! Unit tests covering `KemMemberDeclaration` invariant checking, getters, compatibility predicates, output-slot form computation, and `KemDeclarationError` secret-free formatting and `Error::source` delegation.

use std::error::Error;

use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsDomain, CredentialFormsError,
    IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::ParameterSetDigestFormDescriptor;

use super::interface::{
    KemCapsuleGeometry, KemCollaboratorProfile, KemCollaboratorSet, KemCrashRepetition,
    KemDeclarationDomain, KemDeclarationError, KemEffectPosture, KemIdentifier,
    KemMemberDeclaration, KemOperation, KemOutputSlotForms, KemReissueHopBound,
    KemRuntimeFailurePosture, KemSupportedScopes,
};
use super::mock::{
    KemMemberDeclarationConstructorParamsOverrides, build_kem_member_declaration,
    build_kem_member_declaration_constructor_params,
};

/// Covers: CR-08, S32, BRANCH-MEMBER-DECLARATION-CAPABILITY-OR-SUITE-MISMATCH
/// Contract: KemMemberDeclaration::try_new refuses declarations whose capability_choice, kem_construction, compatibility_statement_form, collaborator_profile, or supported_scopes disagrees with params.identifier.
/// Arrange: five KemMemberDeclarationConstructorParams fixtures built via build_kem_member_declaration_constructor_params, each overriding one suite/capability invariant field.
/// Act: invoke KemMemberDeclaration::try_new on each of the five mismatched constructor-params fixtures.
/// Assert: each call fails with the exact expected CapabilityChoiceMismatch, KemConstructionMismatch, CompatibilityStatementFormMismatch, CollaboratorProfileMismatch, or SupportedScopesMismatch variant.
#[test]
fn kem_member_declaration_try_new_refuses_capability_construction_statement_collaborator_and_scope_mismatches()
 {
    // Arrange
    let bad_capability = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            capability_choice: Some(AlgebraicCapabilityChoice::Bn254),
            ..Default::default()
        },
    );
    let bad_construction = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
            ..Default::default()
        },
    );
    let bad_statement_form = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
            ),
            ..Default::default()
        },
    );
    let mismatched_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
    };
    let bad_collaborator = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            collaborator_profile: Some(mismatched_profile),
            ..Default::default()
        },
    );
    let bad_scopes = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            identifier: Some(KemIdentifier::DualC12Bls12_381),
            supported_scopes: Some(KemSupportedScopes::AssetOnly),
            ..Default::default()
        },
    );

    // Act
    let capability_res = KemMemberDeclaration::try_new(bad_capability);
    let construction_res = KemMemberDeclaration::try_new(bad_construction);
    let statement_res = KemMemberDeclaration::try_new(bad_statement_form);
    let collaborator_res = KemMemberDeclaration::try_new(bad_collaborator);
    let scopes_res = KemMemberDeclaration::try_new(bad_scopes);

    // Assert
    assert_eq!(
        capability_res,
        Err(KemDeclarationError::CapabilityChoiceMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: AlgebraicCapabilityChoice::ModuleLweCat5,
            actual: AlgebraicCapabilityChoice::Bn254,
        })
    );
    assert_eq!(
        construction_res,
        Err(KemDeclarationError::KemConstructionMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: SuiteKemConstructionIdentifier::C12Mp,
            actual: SuiteKemConstructionIdentifier::Bb1DepthOne,
        })
    );
    assert_eq!(
        statement_res,
        Err(KemDeclarationError::CompatibilityStatementFormMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            actual: CompatibilityStatementFormDescriptor::HybridDualCombiner,
        })
    );
    assert_eq!(
        collaborator_res,
        Err(KemDeclarationError::CollaboratorProfileMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: KemCollaboratorProfile::LatticeXofOnly,
            actual: mismatched_profile,
        })
    );
    assert_eq!(
        scopes_res,
        Err(KemDeclarationError::SupportedScopesMismatch {
            identifier: KemIdentifier::DualC12Bls12_381,
            expected: KemSupportedScopes::EntitlementOnly,
            actual: KemSupportedScopes::AssetOnly,
        })
    );
} // kem_member_declaration_try_new_refuses_capability_construction_statement_collaborator_and_scope_mismatches

/// Covers: CR-08, R01, R09, S32, BRANCH-MEMBER-DECLARATION-GEOMETRY-POSTURE-OR-FORMS-MISMATCH
/// Contract: KemMemberDeclaration::try_new refuses declarations whose ordered admitted_credential_forms slice disagrees with params.identifier.admitted_credential_forms().
/// Arrange: empty, foreign-form, and reversed-order admitted_credential_forms fixtures built via build_kem_member_declaration_constructor_params.
/// Act: invoke KemMemberDeclaration::try_new on each mismatched credential-forms fixture.
/// Assert: all three calls fail with Err(AdmittedCredentialFormsMismatch) carrying the exact expected and actual CredentialForm vectors.
#[test]
fn kem_member_declaration_try_new_refuses_mismatched_admitted_credential_forms() {
    // Arrange
    let empty_forms = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            admitted_credential_forms: Some(vec![]),
            ..Default::default()
        },
    );
    let wrong_form = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            admitted_credential_forms: Some(vec![CredentialForm::C12MpCat3Asset]),
            ..Default::default()
        },
    );
    let reversed_forms = build_kem_member_declaration_constructor_params(
        KemMemberDeclarationConstructorParamsOverrides {
            identifier: Some(KemIdentifier::Bb1Bls12_381Arkworks),
            admitted_credential_forms: Some(vec![
                CredentialForm::BonehBoyenBls12_381Entitlement,
                CredentialForm::BonehBoyenBls12_381Asset,
            ]),
            ..Default::default()
        },
    );

    // Act
    let empty_res = KemMemberDeclaration::try_new(empty_forms);
    let wrong_res = KemMemberDeclaration::try_new(wrong_form);
    let reversed_res = KemMemberDeclaration::try_new(reversed_forms);

    // Assert
    assert_eq!(
        empty_res,
        Err(KemDeclarationError::AdmittedCredentialFormsMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: vec![CredentialForm::C12MpCat5Asset],
            actual: vec![],
        })
    );
    assert_eq!(
        wrong_res,
        Err(KemDeclarationError::AdmittedCredentialFormsMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: vec![CredentialForm::C12MpCat5Asset],
            actual: vec![CredentialForm::C12MpCat3Asset],
        })
    );
    assert_eq!(
        reversed_res,
        Err(KemDeclarationError::AdmittedCredentialFormsMismatch {
            identifier: KemIdentifier::Bb1Bls12_381Arkworks,
            expected: vec![
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ],
            actual: vec![
                CredentialForm::BonehBoyenBls12_381Entitlement,
                CredentialForm::BonehBoyenBls12_381Asset,
            ],
        })
    );
} // kem_member_declaration_try_new_refuses_mismatched_admitted_credential_forms

/// Covers: CD-08, CR-08, R01, R09, S32, BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID, BRANCH-MEMBER-DECLARATION-ACCESSORS-AND-COMPUTE-OUTPUTS
/// Contract: validated KemMemberDeclaration instances expose read-only getters, compatibility predicates, credential-form resolution, and per-operation output slot form computation while refusing mismatched suites and unsupported scopes.
/// Arrange: C12MpCat5, DualC12Bls12_381, and Bb1Bn254Halo2curves declarations built via build_kem_member_declaration.
/// Act: query getters, admits_* predicates across admitted and counterfactual refused inputs, resolve_credential_form, and compute_output_slot_forms across supported and unsupported scopes.
/// Assert: getters match canonical member invariants, compatibility queries admit valid and refuse counterfactual mismatched inputs, supported resolve_credential_form and compute_output_slot_forms calls return exact descriptors, and unsupported scopes return Err(UnsupportedIdentityScopeForMember).
#[test]
fn kem_member_declaration_try_new_constructs_valid_declarations_and_computes_outputs() {
    // Arrange
    let cat5 =
        build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides::default());
    let dual = build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides {
        identifier: Some(KemIdentifier::DualC12Bls12_381),
        ..Default::default()
    });
    let bn254 = build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides {
        identifier: Some(KemIdentifier::Bb1Bn254Halo2curves),
        ..Default::default()
    });

    // Act
    let cat5_decapsulate =
        cat5.compute_output_slot_forms(KemOperation::Decapsulate, IdentityScope::Asset);
    let cat5_unsupported_resolve = cat5.resolve_credential_form(IdentityScope::Entitlement);
    let cat5_unsupported =
        cat5.compute_output_slot_forms(KemOperation::Issue, IdentityScope::Entitlement);
    let dual_unsupported =
        dual.compute_output_slot_forms(KemOperation::Reissue, IdentityScope::Asset);
    let bn254_entitlement_setup =
        bn254.compute_output_slot_forms(KemOperation::Setup, IdentityScope::Entitlement);

    // Assert
    assert_eq!(cat5.identifier(), KemIdentifier::C12MpCat5);
    assert_eq!(
        cat5.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat5
    );
    assert_eq!(
        cat5.kem_construction(),
        SuiteKemConstructionIdentifier::C12Mp
    );
    assert_eq!(
        cat5.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert_eq!(cat5.collaborator_set(), KemCollaboratorSet::LatticeXof);
    assert_eq!(
        cat5.collaborator_profile(),
        KemCollaboratorProfile::LatticeXofOnly
    );
    assert_eq!(cat5.supported_scopes(), KemSupportedScopes::AssetOnly);
    assert_eq!(
        cat5.capsule_geometry(),
        KemCapsuleGeometry::SupplyIndependentConstant
    );
    assert_eq!(cat5.reissue_hop_bound(), KemReissueHopBound::Unbounded);
    assert_eq!(
        cat5.effect_posture(),
        KemEffectPosture::PureInProcessZeroIrreversibleEffects
    );
    assert_eq!(
        cat5.crash_repetition(),
        KemCrashRepetition::StatelessSafeRerun
    );
    assert_eq!(
        cat5.runtime_failure_posture(),
        KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery
    );
    assert_eq!(
        cat5.admitted_credential_forms(),
        &[CredentialForm::C12MpCat5Asset]
    );
    assert!(cat5.admits_identity_scope(IdentityScope::Asset));
    assert!(!cat5.admits_identity_scope(IdentityScope::Entitlement));
    assert!(cat5.admits_credential_form(CredentialForm::C12MpCat5Asset));
    assert!(!cat5.admits_credential_form(CredentialForm::C12MpCat3Asset));
    assert!(cat5.admits_suite_kdf(SuiteKdfIdentifier::Kmac256));
    assert!(!cat5.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));
    assert!(cat5.admits_sidecar_wrap_suite(
        SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(!cat5.admits_sidecar_wrap_suite(
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(cat5.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert!(bn254.admits_chain_forms(SuiteChainFormsIdentifier::Evm));
    assert!(!bn254.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));
    assert!(cat5.admits_verifier_form(
        VerifierForm::Lnp22VeCat5RegimeB,
        CredentialForm::C12MpCat5Asset,
    ));
    assert!(!cat5.admits_verifier_form(
        VerifierForm::Lnp22VeCat3RegimeB,
        CredentialForm::C12MpCat5Asset,
    ));
    assert_eq!(
        cat5.resolve_credential_form(IdentityScope::Asset),
        Ok(CredentialForm::C12MpCat5Asset)
    );
    assert_eq!(
        cat5_unsupported_resolve,
        Err(KemDeclarationError::UnsupportedIdentityScopeForMember {
            identifier: KemIdentifier::C12MpCat5,
            attempted_scope: IdentityScope::Entitlement,
            supported_scopes: KemSupportedScopes::AssetOnly,
        })
    );
    assert_eq!(
        cat5_decapsulate,
        Ok(KemOutputSlotForms::Decapsulate {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
    );
    assert_eq!(
        cat5_unsupported,
        Err(KemDeclarationError::UnsupportedIdentityScopeForMember {
            identifier: KemIdentifier::C12MpCat5,
            attempted_scope: IdentityScope::Entitlement,
            supported_scopes: KemSupportedScopes::AssetOnly,
        })
    );
    assert_eq!(
        dual_unsupported,
        Err(KemDeclarationError::UnsupportedIdentityScopeForMember {
            identifier: KemIdentifier::DualC12Bls12_381,
            attempted_scope: IdentityScope::Asset,
            supported_scopes: KemSupportedScopes::EntitlementOnly,
        })
    );
    assert_eq!(
        bn254_entitlement_setup,
        Ok(KemOutputSlotForms::Setup {
            parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
            issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
    );
} // kem_member_declaration_try_new_constructs_valid_declarations_and_computes_outputs

fn assert_send_sync_static_error<E: Error + Send + Sync + 'static>() {}

/// Covers: CR-08, R01, R09, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE
/// Contract: KemDeclarationError satisfies Send + Sync + 'static, renders secret-free Display diagnostics from canonical spellings and wire codes without echoing raw untrusted boundary text, and returns Some(inner) from Error::source solely on CredentialForms(inner).
/// Arrange: all fifteen closed KemDeclarationError variants, including UnknownIdentifierName carrying marker "RAW_BOUNDARY_SECRET_MARKER" and CredentialForms carrying CredentialFormsError::UnknownWireCode.
/// Act: format every variant via std::fmt::Display and inspect std::error::Error::source across all fifteen variants.
/// Assert: every formatted message is non-empty, omits "RAW_BOUNDARY_SECRET_MARKER", names canonical spellings, returns None from source() on all fourteen direct variants, and downcasts source() to the exact inner CredentialFormsError on CredentialForms.
#[test]
fn kem_declaration_error_formats_secret_free_display_and_delegates_error_source() {
    // Arrange
    assert_send_sync_static_error::<KemDeclarationError>();
    let inner_credential_err = CredentialFormsError::UnknownWireCode {
        domain: CredentialFormsDomain::CredentialForm,
        wire_code: 99_u8,
    };
    let direct_errors = [
        KemDeclarationError::UnknownIdentifierName {
            domain: KemDeclarationDomain::MemberIdentifier,
            unrecognized_name: "RAW_BOUNDARY_SECRET_MARKER".to_owned(),
        },
        KemDeclarationError::UnknownWireCode {
            domain: KemDeclarationDomain::Operation,
            wire_code: 0_u8,
        },
        KemDeclarationError::CapabilityChoiceMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: AlgebraicCapabilityChoice::ModuleLweCat5,
            actual: AlgebraicCapabilityChoice::Bn254,
        },
        KemDeclarationError::KemConstructionMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: SuiteKemConstructionIdentifier::C12Mp,
            actual: SuiteKemConstructionIdentifier::Bb1DepthOne,
        },
        KemDeclarationError::CompatibilityStatementFormMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            actual: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        },
        KemDeclarationError::CollaboratorProfileMismatch {
            identifier: KemIdentifier::DualC12Bls12_381,
            expected: KemCollaboratorProfile::DualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            actual: KemCollaboratorProfile::LatticeXofOnly,
        },
        KemDeclarationError::SupportedScopesMismatch {
            identifier: KemIdentifier::DualC12Bls12_381,
            expected: KemSupportedScopes::EntitlementOnly,
            actual: KemSupportedScopes::AssetOnly,
        },
        KemDeclarationError::CapsuleGeometryMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: KemCapsuleGeometry::SupplyIndependentConstant,
            actual: KemCapsuleGeometry::SupplyIndependentConstant,
        },
        KemDeclarationError::ReissueHopBoundMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: KemReissueHopBound::Unbounded,
            actual: KemReissueHopBound::Unbounded,
        },
        KemDeclarationError::EffectPostureMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: KemEffectPosture::PureInProcessZeroIrreversibleEffects,
            actual: KemEffectPosture::PureInProcessZeroIrreversibleEffects,
        },
        KemDeclarationError::CrashRepetitionMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: KemCrashRepetition::StatelessSafeRerun,
            actual: KemCrashRepetition::StatelessSafeRerun,
        },
        KemDeclarationError::RuntimeFailurePostureMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery,
            actual: KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery,
        },
        KemDeclarationError::AdmittedCredentialFormsMismatch {
            identifier: KemIdentifier::C12MpCat5,
            expected: vec![CredentialForm::C12MpCat5Asset],
            actual: vec![CredentialForm::C12MpCat3Asset],
        },
        KemDeclarationError::UnsupportedIdentityScopeForMember {
            identifier: KemIdentifier::DualC12Bls12_381,
            attempted_scope: IdentityScope::Asset,
            supported_scopes: KemSupportedScopes::EntitlementOnly,
        },
    ];
    let wrapped_error = KemDeclarationError::CredentialForms(inner_credential_err.clone());

    // Act
    let unknown_name_text = direct_errors[0].to_string();
    let wrapped_text = wrapped_error.to_string();
    let wrapped_source = wrapped_error
        .source()
        .and_then(|source| source.downcast_ref::<CredentialFormsError>());

    // Assert
    assert!(!unknown_name_text.contains("RAW_BOUNDARY_SECRET_MARKER"));
    assert!(unknown_name_text.contains("kem_identifier"));
    for err in &direct_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("RAW_BOUNDARY_SECRET_MARKER"));
        assert!(err.source().is_none());
    }
    assert!(wrapped_text.contains("credential_form"));
    assert_eq!(wrapped_source, Some(&inner_credential_err));
} // kem_declaration_error_formats_secret_free_display_and_delegates_error_source
