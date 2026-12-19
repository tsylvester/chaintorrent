//! Unit tests for [`SidecarStageMemberDeclaration::try_new`], declaration getters, and non-irreversible effect-posture predicates.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::{
    MAX_SIDECAR_GROUPS_PER_BUILD, SidecarCrossSlotRelation, SidecarDeclarationSetField,
    SidecarInnerCapabilityExpectationsOverrides, SidecarRequiredInnerFamily,
    SidecarStageDeclarationError, SidecarStageIdentifier, SidecarStageMemberDeclaration,
    SidecarStageMemberDeclarationConstructorParamsOverrides, SidecarStageOperationKind,
    build_sidecar_inner_capability_expectations, build_sidecar_stage_member_declaration,
    build_sidecar_stage_member_declaration_constructor_params,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-MEMBER-DECLARATION-EMPTY-SET-OR-BOUNDS-REFUSAL
/// Contract: SidecarStageMemberDeclaration::try_new refuses any empty BTreeSet across all eighteen SidecarDeclarationSetField sets, out-of-bounds max_groups_per_build, and Option-H1-unsatisfiable (credential_form, wrap_suite) declarations.
/// Arrange: eighteen constructor parameter instances each emptying one SidecarDeclarationSetField set, two out-of-bounds max_groups_per_build cases (0 and MAX + 1), and a C12MpCat5Asset declaration paired solely with Blake3KeyedClassical.
/// Act: invoke SidecarStageMemberDeclaration::try_new across all twenty-one cases.
/// Assert: each case returns Err equal to the exact EmptyAcceptedDeclarationSet, MaxGroupsPerBuildOutOfBounds, or DeclarationAdmitsDisallowedOptionH1Combination error.
#[test]
fn member_declaration_refuses_empty_sets_bounds_violations_and_unsatisfiable_option_h1() {
    // Arrange
    let empty_field_cases = SidecarDeclarationSetField::ALL.map(|field| {
        let params = match field {
            SidecarDeclarationSetField::Operations => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_operations: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::CredentialForms => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_credential_forms: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::WrapSuites => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_wrap_suites: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::CounterLayouts => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_counter_layouts: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::CommitmentSchemes => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_commitment_schemes: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::PlaintextDisclosureModes => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_plaintext_disclosure_modes: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::AuthorityPostures => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_authority_postures: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::HashCardForms => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_hash_card_forms: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::ReleaseSetForms => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_release_set_forms: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::MerkleCodecs => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_merkle_codecs: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::GeometryWireEncodings => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_geometry_wire_encodings: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::ExtentWireWidths => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_extent_wire_widths: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::SwarmLocatorKinds => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        accepted_swarm_locator_kinds: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::RequiredInnerFamilies => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                            SidecarInnerCapabilityExpectationsOverrides {
                                required_inner_families: Some(BTreeSet::new()),
                                ..SidecarInnerCapabilityExpectationsOverrides::default()
                            },
                        )),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::CrossSlotRelations => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        required_cross_slot_relations: Some(BTreeSet::new()),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::KemConstructions => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                            SidecarInnerCapabilityExpectationsOverrides {
                                supported_kem_constructions: Some(BTreeSet::new()),
                                ..SidecarInnerCapabilityExpectationsOverrides::default()
                            },
                        )),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::SuiteKdfs => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                            SidecarInnerCapabilityExpectationsOverrides {
                                supported_kdfs: Some(BTreeSet::new()),
                                ..SidecarInnerCapabilityExpectationsOverrides::default()
                            },
                        )),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
            SidecarDeclarationSetField::PayloadCiphers => {
                build_sidecar_stage_member_declaration_constructor_params(
                    SidecarStageMemberDeclarationConstructorParamsOverrides {
                        inner_capabilities: Some(build_sidecar_inner_capability_expectations(
                            SidecarInnerCapabilityExpectationsOverrides {
                                supported_payload_ciphers: Some(BTreeSet::new()),
                                ..SidecarInnerCapabilityExpectationsOverrides::default()
                            },
                        )),
                        ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
                    },
                )
            }
        };
        (field, params)
    });

    let zero_groups = build_sidecar_stage_member_declaration_constructor_params(
        SidecarStageMemberDeclarationConstructorParamsOverrides {
            max_groups_per_build: Some(0),
            ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let over_max_groups = build_sidecar_stage_member_declaration_constructor_params(
        SidecarStageMemberDeclarationConstructorParamsOverrides {
            max_groups_per_build: Some(MAX_SIDECAR_GROUPS_PER_BUILD + 1),
            ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let disallowed_h1 = build_sidecar_stage_member_declaration_constructor_params(
        SidecarStageMemberDeclarationConstructorParamsOverrides {
            accepted_credential_forms: Some(BTreeSet::from([CredentialForm::C12MpCat5Asset])),
            accepted_wrap_suites: Some(BTreeSet::from([
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            ])),
            ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
        },
    );

    // Act
    let empty_results: Vec<_> = empty_field_cases
        .into_iter()
        .map(|(field, params)| (field, SidecarStageMemberDeclaration::try_new(params)))
        .collect();
    let r_zero_groups = SidecarStageMemberDeclaration::try_new(zero_groups);
    let r_over_max_groups = SidecarStageMemberDeclaration::try_new(over_max_groups);
    let r_disallowed_h1 = SidecarStageMemberDeclaration::try_new(disallowed_h1);

    // Assert
    for (field, actual) in empty_results {
        assert_eq!(
            actual,
            Err(SidecarStageDeclarationError::EmptyAcceptedDeclarationSet { set_field: field }),
            "empty field {}",
            field.name()
        );
    }
    assert_eq!(
        r_zero_groups,
        Err(SidecarStageDeclarationError::MaxGroupsPerBuildOutOfBounds {
            declared_groups: 0,
            max_groups: MAX_SIDECAR_GROUPS_PER_BUILD,
        })
    );
    assert_eq!(
        r_over_max_groups,
        Err(SidecarStageDeclarationError::MaxGroupsPerBuildOutOfBounds {
            declared_groups: MAX_SIDECAR_GROUPS_PER_BUILD + 1,
            max_groups: MAX_SIDECAR_GROUPS_PER_BUILD,
        })
    );
    assert_eq!(
        r_disallowed_h1,
        Err(
            SidecarStageDeclarationError::DeclarationAdmitsDisallowedOptionH1Combination {
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            }
        )
    );
} // member_declaration_refuses_empty_sets_bounds_violations_and_unsatisfiable_option_h1

/// Covers: CR-06, CR-11, EC-01, BRANCH-MEMBER-DECLARATION-VALID-AND-PROJECTIONS
/// Contract: SidecarStageMemberDeclaration::try_new stores private ordered BTreeSets and projects all getters alongside non-irreversible effect-posture predicates.
/// Arrange: a built SidecarStageMemberDeclaration with max_groups_per_build = 128.
/// Act: read every getter and effect-posture predicate on &SidecarStageMemberDeclaration.
/// Assert: every getter returns the declared ordered BTreeSet or scalar and effect-posture flags equal (false, false, true, false).
#[test]
fn member_declaration_admits_valid_sets_and_projects_non_irreversible_posture() {
    // Arrange
    let decl = build_sidecar_stage_member_declaration(
        SidecarStageMemberDeclarationConstructorParamsOverrides {
            max_groups_per_build: Some(128),
            ..SidecarStageMemberDeclarationConstructorParamsOverrides::default()
        },
    );

    // Act
    let posture = (
        decl.performs_irreversible_effect(),
        decl.repeats_external_effect_after_crash(),
        decl.can_raise_post_admission_refusal(),
        decl.can_refuse_after_own_irreversible_effect(),
    );

    // Assert
    assert_eq!(decl.identifier(), SidecarStageIdentifier::SidecarStage);
    assert_eq!(
        decl.accepted_operations(),
        &BTreeSet::from(SidecarStageOperationKind::ALL)
    );
    assert_eq!(
        decl.accepted_credential_forms(),
        &BTreeSet::from(CredentialForm::ALL)
    );
    assert_eq!(
        decl.accepted_wrap_suites(),
        &BTreeSet::from(SidecarWrapSuiteIdentifier::ALL)
    );
    assert_eq!(
        decl.accepted_counter_layouts(),
        &BTreeSet::from(CounterLayout::ALL)
    );
    assert_eq!(
        decl.accepted_commitment_schemes(),
        &BTreeSet::from(CommitmentSchemeId::ALL)
    );
    assert_eq!(
        decl.accepted_plaintext_disclosure_modes(),
        &BTreeSet::from(PlaintextRootDisclosureMode::ALL)
    );
    assert_eq!(
        decl.accepted_authority_postures(),
        &BTreeSet::from(DeploymentAuthorityPosture::ALL)
    );
    assert_eq!(
        decl.accepted_hash_card_forms(),
        &BTreeSet::from(DeploymentHashCardFormDescriptor::ALL)
    );
    assert_eq!(
        decl.accepted_release_set_forms(),
        &BTreeSet::from(ReleaseCompatibilitySetFormDescriptor::ALL)
    );
    assert_eq!(
        decl.accepted_merkle_codecs(),
        &BTreeSet::from(MerkleCodecKind::ALL)
    );
    assert_eq!(
        decl.accepted_geometry_wire_encodings(),
        &BTreeSet::from(PieceGeometryWireEncoding::ALL)
    );
    assert_eq!(
        decl.accepted_extent_wire_widths(),
        &BTreeSet::from(ExtentWireWidth::ALL)
    );
    assert_eq!(
        decl.accepted_swarm_locator_kinds(),
        &BTreeSet::from(SwarmLocatorKind::ALL)
    );
    assert_eq!(
        decl.required_cross_slot_relations(),
        &BTreeSet::from(SidecarCrossSlotRelation::ALL)
    );
    assert_eq!(
        decl.inner_capabilities().required_inner_families,
        BTreeSet::from(SidecarRequiredInnerFamily::ALL)
    );
    assert_eq!(
        decl.inner_capabilities().supported_kem_constructions,
        BTreeSet::from(SuiteKemConstructionIdentifier::ALL)
    );
    assert_eq!(
        decl.inner_capabilities().supported_kdfs,
        BTreeSet::from(SuiteKdfIdentifier::ALL)
    );
    assert_eq!(
        decl.inner_capabilities().supported_payload_ciphers,
        BTreeSet::from(SuitePayloadCipherIdentifier::ALL)
    );
    assert_eq!(decl.max_groups_per_build(), 128);
    assert_eq!(posture, (false, false, true, false));
} // member_declaration_admits_valid_sets_and_projects_non_irreversible_posture
