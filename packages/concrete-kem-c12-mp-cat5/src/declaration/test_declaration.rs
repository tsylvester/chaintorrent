//! Unit tests for [`super::C12MpCat5Declaration`] construction, static projections, per-operation slot forms, stage-plan admission, and suite-compatibility predicates.

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use hashing_port::declaration::HashingIdentifier;
use kem_port::declaration::{
    KemCapsuleGeometry, KemCollaboratorProfile, KemCollaboratorSet, KemCrashRepetition,
    KemCrossSlotRelation, KemDeclarationError, KemEffectPosture, KemIdentifier,
    KemIdentityBindingForm, KemInputSlotForms, KemMemberDeclarationConstructorParamsOverrides,
    KemOperation, KemOutputSlotForms, KemReissueHopBound, KemRuntimeFailurePosture,
    KemStagePlanParamsOverrides, KemSupportedScopes, build_kem_member_declaration,
    build_kem_stage_plan_params,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};

use super::{
    C12MpCat5Declaration, C12MpCat5DeclarationConstructorParamsOverrides,
    C12MpCat5DeclarationError, build_c12_mp_cat5_declaration,
    build_c12_mp_cat5_declaration_constructor_params,
};

/// Covers: CR-08, BRANCH-DECLARATION-TRY-NEW-REFUSE-MEMBER-MISMATCH
/// Contract: C12MpCat5Declaration::try_new refuses every foreign KemMemberDeclaration whose identifier is not KemIdentifier::C12MpCat5 with MemberSelectionMismatch while admitting C12MpCat5.
/// Arrange: canonical C12MpCat5 constructor params alongside constructor params for all six foreign KemIdentifier variants.
/// Act: invoke C12MpCat5Declaration::try_new on the canonical C12MpCat5 baseline and each foreign member declaration.
/// Assert: canonical baseline succeeds and every foreign KemMemberDeclaration returns Err(MemberSelectionMismatch { expected: C12MpCat5, actual }).
#[test]
fn declaration_try_new_refuses_foreign_kem_member_declarations() {
    // Arrange
    let canonical_params = build_c12_mp_cat5_declaration_constructor_params(
        C12MpCat5DeclarationConstructorParamsOverrides::default(),
    );
    let foreign_identifiers = [
        KemIdentifier::C12MpCat3,
        KemIdentifier::DualC12Bls12_381,
        KemIdentifier::Bb1Bls12_381Arkworks,
        KemIdentifier::Bb1Bls12_381Halo2curves,
        KemIdentifier::Bb1Bn254Arkworks,
        KemIdentifier::Bb1Bn254Halo2curves,
    ];

    // Act & Assert
    assert!(C12MpCat5Declaration::try_new(canonical_params).is_ok());
    for foreign in foreign_identifiers {
        let params = build_c12_mp_cat5_declaration_constructor_params(
            C12MpCat5DeclarationConstructorParamsOverrides {
                kem_declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(foreign),
                        ..KemMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                ..C12MpCat5DeclarationConstructorParamsOverrides::default()
            },
        );
        assert_eq!(
            C12MpCat5Declaration::try_new(params),
            Err(C12MpCat5DeclarationError::MemberSelectionMismatch {
                expected: KemIdentifier::C12MpCat5,
                actual: foreign,
            }),
            "foreign member {} must be refused",
            foreign.name()
        );
    }
} // declaration_try_new_refuses_foreign_kem_member_declarations

/// Covers: CD-08, CR-08, BRANCH-DECLARATION-TRY-NEW-ADMIT-VALID, BRANCH-DECLARATION-STATIC-PROJECTIONS
/// Contract: C12MpCat5Declaration::try_new seals valid Category 5 C12-MP settings, kem_declaration, and inner_selections and projects all nineteen read-only static metadata properties.
/// Arrange: canonical C12MpCat5DeclarationConstructorParams from build_c12_mp_cat5_declaration_constructor_params.
/// Act: construct C12MpCat5Declaration via try_new and inspect all nineteen projection methods.
/// Assert: every projection matches Category 5 Module-LWE C12-MP Asset-only O(1) capsule, unbounded reissue hops, pure stateless posture, LatticeXofOnly collaborators, and uses_pairing_collaborators == false.
#[test]
fn declaration_try_new_admits_c12_mp_cat5_and_projects_static_metadata() {
    // Arrange
    let params = build_c12_mp_cat5_declaration_constructor_params(
        C12MpCat5DeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let declaration = C12MpCat5Declaration::try_new(params)
        .expect("canonical C12MpCat5DeclarationConstructorParams must succeed");

    // Assert
    assert_eq!(
        declaration.settings().member_identifier(),
        KemIdentifier::C12MpCat5
    );
    assert_eq!(
        declaration.kem_declaration().identifier(),
        KemIdentifier::C12MpCat5
    );
    assert_eq!(
        declaration.inner_selections().hashing_member(),
        HashingIdentifier::CtMerkle
    );
    assert_eq!(declaration.member_identifier(), KemIdentifier::C12MpCat5);
    assert_eq!(
        declaration.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat5
    );
    assert_eq!(declaration.identity_scope(), IdentityScope::Asset);
    assert_eq!(declaration.single_use_scope(), SingleUseScope::AssetScope);
    assert_eq!(
        declaration.credential_form(),
        CredentialForm::C12MpCat5Asset
    );
    assert_eq!(
        declaration.kem_construction(),
        SuiteKemConstructionIdentifier::C12Mp
    );
    assert_eq!(
        declaration.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert_eq!(
        declaration.collaborator_set(),
        KemCollaboratorSet::LatticeXof
    );
    assert_eq!(
        declaration.collaborator_profile(),
        KemCollaboratorProfile::LatticeXofOnly
    );
    assert_eq!(
        declaration.supported_scopes(),
        KemSupportedScopes::AssetOnly
    );
    assert_eq!(
        declaration.capsule_geometry(),
        KemCapsuleGeometry::SupplyIndependentConstant
    );
    assert_eq!(
        declaration.reissue_hop_bound(),
        KemReissueHopBound::Unbounded
    );
    assert_eq!(
        declaration.effect_posture(),
        KemEffectPosture::PureInProcessZeroIrreversibleEffects
    );
    assert_eq!(
        declaration.crash_repetition(),
        KemCrashRepetition::StatelessSafeRerun
    );
    assert_eq!(
        declaration.runtime_failure_posture(),
        KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery
    );
    assert!(!declaration.uses_pairing_collaborators());
} // declaration_try_new_admits_c12_mp_cat5_and_projects_static_metadata

/// Covers: CD-08, CR-08, BRANCH-DECLARATION-ACCEPTED-INPUT-FORMS-AND-RELATIONS
/// Contract: accepted_input_slot_forms and required_cross_slot_relation map Setup, Issue, Reissue, Encapsulate, and Decapsulate to their exact C12MpCat5Asset AssetScope input slot forms and cross-slot relations.
/// Arrange: validated C12MpCat5Declaration and expected (operation, input_forms, cross_slot_relation) table across all five KemOperation variants.
/// Act: evaluate accepted_input_slot_forms and required_cross_slot_relation on every operation.
/// Assert: every operation yields its exact C12MpCat5Asset AssetDeployment KemInputSlotForms and matching KemCrossSlotRelation.
#[test]
fn declaration_accepted_input_slot_forms_and_cross_slot_relations_cover_all_five_operations() {
    // Arrange
    let declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let cases = [
        (
            KemOperation::Setup,
            KemInputSlotForms::Setup,
            KemCrossSlotRelation::NoneRequired,
        ),
        (
            KemOperation::Issue,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
            KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
        ),
        (
            KemOperation::Reissue,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
            KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
        ),
        (
            KemOperation::Encapsulate,
            KemInputSlotForms::Encapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            KemCrossSlotRelation::CredentialFormAndDeploymentBinding,
        ),
        (
            KemOperation::Decapsulate,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
            KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
        ),
    ];

    // Act & Assert
    for (operation, expected_forms, expected_relation) in cases {
        assert_eq!(
            declaration.accepted_input_slot_forms(operation),
            expected_forms,
            "accepted_input_slot_forms mismatch for {}",
            operation.name()
        );
        assert_eq!(
            declaration.required_cross_slot_relation(operation),
            expected_relation,
            "required_cross_slot_relation mismatch for {}",
            operation.name()
        );
    }
} // declaration_accepted_input_slot_forms_and_cross_slot_relations_cover_all_five_operations

/// Covers: CD-08, CR-08, BRANCH-DECLARATION-COMPUTE-OUTPUT-FORMS-ADMIT-ASSET-SCOPE, BRANCH-DECLARATION-COMPUTE-OUTPUT-FORMS-REFUSE-ENTITLEMENT-SCOPE
/// Contract: compute_output_slot_forms computes canonical C12MpCat5Asset KemOutputSlotForms under IdentityScope::Asset across all five operations and surfaces KemDeclarationError::UnsupportedIdentityScopeForMember intact under IdentityScope::Entitlement.
/// Arrange: validated C12MpCat5Declaration and expected C12MpCat5Asset KemOutputSlotForms table across Setup, Issue, Reissue, Encapsulate, and Decapsulate.
/// Act: evaluate compute_output_slot_forms under IdentityScope::Asset and IdentityScope::Entitlement for every operation, and recover std::error::Error::source on each refusal.
/// Assert: Asset scope returns exact C12MpCat5Asset output forms (with Mint and Transfer witness forms and expected provenance slices), while Entitlement scope returns Err(KemDeclaration(UnsupportedIdentityScopeForMember)) recoverable by reference via source().
#[test]
fn declaration_compute_output_slot_forms_admits_asset_scope_and_refuses_entitlement_scope() {
    // Arrange
    let declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let expected_upstream_error = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: KemIdentifier::C12MpCat5,
        attempted_scope: IdentityScope::Entitlement,
        supported_scopes: KemSupportedScopes::AssetOnly,
    };
    let asset_cases = [
        (
            KemOperation::Setup,
            KemOutputSlotForms::Setup {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
            true,
        ),
        (
            KemOperation::Issue,
            KemOutputSlotForms::Issue {
                retained_issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                issued_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            },
            false,
        ),
        (
            KemOperation::Reissue,
            KemOutputSlotForms::Reissue {
                reissued_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            },
            false,
        ),
        (
            KemOperation::Encapsulate,
            KemOutputSlotForms::Encapsulate {
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            },
            false,
        ),
        (
            KemOperation::Decapsulate,
            KemOutputSlotForms::Decapsulate {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            },
            false,
        ),
    ];

    // Act & Assert
    for (operation, expected_outputs, empty_provenance) in asset_cases {
        let outputs = declaration
            .compute_output_slot_forms(operation, IdentityScope::Asset)
            .expect("Asset scope must compute output slot forms");
        assert_eq!(outputs, expected_outputs);
        assert_eq!(outputs.inheritance_rules().is_empty(), empty_provenance);

        let refusal = declaration
            .compute_output_slot_forms(operation, IdentityScope::Entitlement)
            .expect_err("Entitlement scope must be refused on C12MpCat5");
        assert_eq!(
            refusal,
            C12MpCat5DeclarationError::KemDeclaration(expected_upstream_error.clone())
        );
        let recovered_source = refusal
            .source()
            .expect("KemDeclaration variant must expose Error::source")
            .downcast_ref::<KemDeclarationError>()
            .expect("Error::source must downcast to KemDeclarationError");
        assert_eq!(recovered_source, &expected_upstream_error);
    }
} // declaration_compute_output_slot_forms_admits_asset_scope_and_refuses_entitlement_scope

/// Covers: CD-08, BRANCH-STAGE-PLAN-REFUSE-HOLDER-GRANT-UNDER-ENTITLEMENT-SCOPE, BRANCH-STAGE-PLAN-REFUSE-UNSUPPORTED-IDENTITY-SCOPE, BRANCH-STAGE-PLAN-REFUSE-INCOMPATIBLE-OPERATION-PURPOSE, BRANCH-STAGE-PLAN-ADMIT-ASSET-OPERATION-AND-COMMIT-MODE
/// Contract: admit_stage_plan_params refuses DeliveryPurpose::Grant under IdentityScope::Entitlement ahead of generic scope and purpose checks, refuses all other Entitlement-scope requests with UnsupportedIdentityScope, refuses invalid Asset-scope (operation, delivery_purpose) pairings with IncompatibleOperationDeliveryPurpose, and admits valid Asset-scope stage plans with exact SingleUseCommitMode resolution.
/// Arrange: validated C12MpCat5Declaration, Entitlement-grant stage plans, non-grant Entitlement stage plans, incompatible Asset stage plans, and all seven valid Asset stage plans built via build_kem_stage_plan_params.
/// Act: invoke admit_stage_plan_params across every stage plan fixture.
/// Assert: Entitlement grants return Err(HolderAssistedGrantRefusedForEntitlementScope), other Entitlement plans return Err(UnsupportedIdentityScope), mismatched Asset purpose plans return Err(IncompatibleOperationDeliveryPurpose), and valid Asset plans return Ok(None), Ok(Some(OutputEmission)), or Ok(Some(HolderAssistedGrantEmission)).
#[test]
fn declaration_admit_stage_plan_params_enforces_grant_scope_operation_purpose_and_commit_modes() {
    // Arrange
    let declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let entitlement_grant_cases = [
        (
            "reissue_grant_entitlement",
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Reissue),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
            }),
        ),
        (
            "setup_grant_entitlement_precedes_scope_and_purpose",
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
            }),
        ),
    ];
    let unsupported_scope_cases = [
        (
            "setup_entitlement",
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(None),
            }),
        ),
        (
            "issue_mint_entitlement",
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Issue),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            }),
        ),
        (
            "reissue_resale_entitlement",
            build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Reissue),
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(Some(DeliveryPurpose::Resale)),
            }),
        ),
    ];
    let incompatible_purpose_cases = [
        (KemOperation::Issue, None),
        (KemOperation::Reissue, None),
        (KemOperation::Setup, Some(DeliveryPurpose::Mint)),
        (KemOperation::Encapsulate, Some(DeliveryPurpose::Resale)),
        (
            KemOperation::Decapsulate,
            Some(DeliveryPurpose::Replacement),
        ),
        (KemOperation::Issue, Some(DeliveryPurpose::Resale)),
        (KemOperation::Issue, Some(DeliveryPurpose::Grant)),
        (KemOperation::Reissue, Some(DeliveryPurpose::Mint)),
        (KemOperation::Reissue, Some(DeliveryPurpose::Replacement)),
    ];
    let valid_asset_cases = [
        (KemOperation::Setup, None, None),
        (KemOperation::Encapsulate, None, None),
        (KemOperation::Decapsulate, None, None),
        (
            KemOperation::Issue,
            Some(DeliveryPurpose::Mint),
            Some(SingleUseCommitMode::OutputEmission),
        ),
        (
            KemOperation::Issue,
            Some(DeliveryPurpose::Replacement),
            Some(SingleUseCommitMode::OutputEmission),
        ),
        (
            KemOperation::Reissue,
            Some(DeliveryPurpose::Resale),
            Some(SingleUseCommitMode::OutputEmission),
        ),
        (
            KemOperation::Reissue,
            Some(DeliveryPurpose::Grant),
            Some(SingleUseCommitMode::HolderAssistedGrantEmission),
        ),
    ];

    // Act & Assert
    for (case_name, stage_plan) in entitlement_grant_cases {
        assert_eq!(
            declaration.admit_stage_plan_params(stage_plan),
            Err(C12MpCat5DeclarationError::HolderAssistedGrantRefusedForEntitlementScope),
            "case {case_name} must refuse holder-assisted grant under Entitlement scope"
        );
    }

    for (case_name, stage_plan) in unsupported_scope_cases {
        assert_eq!(
            declaration.admit_stage_plan_params(stage_plan),
            Err(C12MpCat5DeclarationError::UnsupportedIdentityScope {
                attempted_scope: IdentityScope::Entitlement,
            }),
            "case {case_name} must refuse Entitlement scope"
        );
    }

    for (operation, delivery_purpose) in incompatible_purpose_cases {
        let stage_plan = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(operation),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(delivery_purpose),
        });
        assert_eq!(
            declaration.admit_stage_plan_params(stage_plan),
            Err(
                C12MpCat5DeclarationError::IncompatibleOperationDeliveryPurpose {
                    operation,
                    delivery_purpose,
                }
            ),
            "incompatible ({}, {:?}) must fail closed",
            operation.name(),
            delivery_purpose
        );
    }

    for (operation, delivery_purpose, expected_commit_mode) in valid_asset_cases {
        let stage_plan = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(operation),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(delivery_purpose),
        });
        assert_eq!(
            declaration.admit_stage_plan_params(stage_plan),
            Ok(expected_commit_mode),
            "valid Asset stage plan ({}, {:?}) must be admitted",
            operation.name(),
            delivery_purpose
        );
    }
} // declaration_admit_stage_plan_params_enforces_grant_scope_operation_purpose_and_commit_modes

/// Covers: CR-08, BRANCH-SUITE-COMPATIBILITY-ADMITTED, BRANCH-SUITE-COMPATIBILITY-REFUSED
/// Contract: admits_suite_kdf, admits_sidecar_wrap_suite, admits_chain_forms, admits_verifier_form, and admits_statement_version admit Option H1 Kmac256, Evm/ChainPq, Category 5 LNP22 Regime B/A verifiers, and UnchainedLnp22 statements while refusing classical Blake3Keyed, Schnorr/Alternative D/Category 3 verifiers, and ChainedSchnorr/AlternativeDConjunctive statement versions.
/// Arrange: validated C12MpCat5Declaration and complete closed variant tables across SuiteKdfIdentifier, SidecarWrapSuiteIdentifier, SuiteChainFormsIdentifier, VerifierForm, and DeliveryStatementVersion.
/// Act: evaluate each suite-compatibility predicate on every closed variant of its target identifier enum.
/// Assert: every Category 5 pure-PQ compatible variant returns true and every classical, hybrid, or Category 3 variant returns false.
#[test]
fn declaration_suite_compatibility_predicates_admit_cat5_pq_suites_and_refuse_classical_or_mismatched_suites()
 {
    // Arrange
    let declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let verifier_cases = [
        (VerifierForm::Lnp22VeCat5RegimeB, true),
        (VerifierForm::Lnp22VeCat5RegimeA, true),
        (VerifierForm::SchnorrG2Direct, false),
        (VerifierForm::SchnorrBn254G2FirstMessage, false),
        (VerifierForm::AlternativeDConjunctiveRegimeB, false),
        (VerifierForm::AlternativeDConjunctiveRegimeA, false),
        (VerifierForm::Lnp22VeCat3RegimeB, false),
        (VerifierForm::Lnp22VeCat3RegimeA, false),
    ];
    let statement_version_cases = [
        (DeliveryStatementVersion::UnchainedLnp22, true),
        (DeliveryStatementVersion::ChainedSchnorr, false),
        (DeliveryStatementVersion::AlternativeDConjunctive, false),
    ];

    // Act & Assert
    assert!(declaration.admits_suite_kdf(SuiteKdfIdentifier::Kmac256));
    assert!(!declaration.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed));

    assert!(declaration.admits_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Kmac256OptionH1));
    assert!(
        !declaration.admits_sidecar_wrap_suite(SidecarWrapSuiteIdentifier::Blake3KeyedClassical)
    );

    assert!(declaration.admits_chain_forms(SuiteChainFormsIdentifier::Evm));
    assert!(declaration.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq));

    for (verifier_form, expected) in verifier_cases {
        assert_eq!(
            declaration.admits_verifier_form(verifier_form),
            expected,
            "verifier compatibility mismatch for {}",
            verifier_form.name()
        );
    }

    for (version, expected) in statement_version_cases {
        assert_eq!(
            declaration.admits_statement_version(version),
            expected,
            "statement version compatibility mismatch for {}",
            version.name()
        );
    }
} // declaration_suite_compatibility_predicates_admit_cat5_pq_suites_and_refuse_classical_or_mismatched_suites
