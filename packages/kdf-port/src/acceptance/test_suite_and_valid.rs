//! Unit tests for `accept_kdf` cross-suite slot/layout drift and accepted `KdfAcceptedForms` projections.

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KdfContextFormDescriptor, KdfDomainProfile,
    KdfIdentifier, KdfInheritedSlotProperty, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode, KdfOutputFormDescriptor,
    KdfOutputSlotInheritance, KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides,
    KdfSlotFormsOverrides, build_kdf_member_declaration, build_kdf_plan_params,
    build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceFn, KdfAcceptanceParamsOverrides,
    KdfAcceptancePayloadOverrides, KdfAcceptedFormsOverrides, KdfCompositionRefusal,
    KdfSuitePostureOverrides, accept_kdf, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload, build_kdf_accepted_forms, build_kdf_suite_posture,
    mock_accept_kdf,
};

/// Covers: IC-05, CR-05, CR-11, BRANCH-SUITE-SLOT-OR-LAYOUT-MISMATCH
/// Contract: accept_kdf refuses CredentialForm, IdentityScope, and stream-cipher CounterLayout drift between stage slot/output descriptors and KdfSuitePosture.
/// Arrange: AlternativeDDualKem paired with a pure-lattice C12MpCat5Asset posture, KemEncapsulatedKey C12MpCat3Asset output paired with C12MpCat5Asset posture, HolderCustodySubkey EntitlementScoped single-use slots paired with ExplicitPublisher C12MpCat5Asset posture, and PublisherPieceGroupKey SixtyFourIvSixtyFour paired with NinetySixIvThirtyTwo posture.
/// Act: evaluate accept_kdf across all four suite slot/layout drift cases.
/// Assert: each case returns SuiteSlotBindingMismatch naming posture expectations alongside conflicting stage bindings.
#[test]
fn accept_kdf_refuses_suite_slot_credential_scope_and_counter_layout_drift() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let cat5_posture = build_kdf_suite_posture(KdfSuitePostureOverrides::default());
    let cases = [
        (
            "BRANCH-SUITE-SLOT-OR-LAYOUT-MISMATCH: alternative_d_dual_kem_with_pure_lattice_posture",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        operation_mode: Some(KdfOperationMode::DualPrfCombine),
                        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(cat5_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                    }),
                    secondary_key: Some(Some(
                        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                            encapsulated_key_form:
                                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                        },
                    )),
                    derivation_context: Some(KdfContextFormDescriptor::DualKemCapsuleTranscript {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                    }),
                })),
            }),
            KdfCompositionRefusal::SuiteSlotBindingMismatch {
                posture_credential_form: CredentialForm::C12MpCat5Asset,
                posture_counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                bound_credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                bound_identity_scope: Some(IdentityScope::Entitlement),
                bound_counter_layout: None,
            },
        ),
        (
            "BRANCH-SUITE-SLOT-OR-LAYOUT-MISMATCH: kem_encapsulated_cat3_output_drifts_from_cat5_posture",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(cat5_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::SuiteSlotBindingMismatch {
                posture_credential_form: CredentialForm::C12MpCat5Asset,
                posture_counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                bound_credential_form: Some(CredentialForm::C12MpCat3Asset),
                bound_identity_scope: Some(IdentityScope::Asset),
                bound_counter_layout: None,
            },
        ),
        (
            "BRANCH-SUITE-SLOT-OR-LAYOUT-MISMATCH: holder_custody_entitlement_scope_drifts_from_explicit_publisher_asset_posture",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::HolderCustodySubkey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
                            single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                                secret_form: SecretFormDescriptor::HolderSeed {
                                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                                },
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(cat5_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                            secret_form: SecretFormDescriptor::HolderSeed {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        },
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::SuiteSlotBindingMismatch {
                posture_credential_form: CredentialForm::C12MpCat5Asset,
                posture_counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                bound_credential_form: None,
                bound_identity_scope: Some(IdentityScope::Entitlement),
                bound_counter_layout: None,
            },
        ),
        (
            "BRANCH-SUITE-SLOT-OR-LAYOUT-MISMATCH: piece_group_counter_layout_drifts_from_posture_counter_layout",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    counter_layout: Some(Some(CounterLayout::NinetySixIvThirtyTwo)),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::DeploymentPieceGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::SuiteSlotBindingMismatch {
                posture_credential_form: CredentialForm::C12MpCat5Asset,
                posture_counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                bound_credential_form: None,
                bound_identity_scope: None,
                bound_counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_suite_slot_credential_scope_and_counter_layout_drift

/// Covers: IC-05, CR-05, CR-11, BRANCH-ACCEPT-KDF-VALID
/// Contract: accept_kdf projects KdfAcceptedForms custody class, single-use scope, inherited_slot_provenance, and agreed bound_* descriptors across standalone, pairwise, FirstFinderEscrow, classical Blake3Keyed, and Alternative D dual-KEM stages, and matches KdfAcceptanceFn alongside mock_accept_kdf.
/// Arrange: valid stages covering standalone PublisherRoot, FirstFinderEscrow SidecarWrappingMask, classical Blake3Keyed PublisherPieceGroupKey, AlternativeDDualKem under HybridDualCombiner posture, and Q17gHybridKem pairwise combiner.
/// Act: invoke accept_kdf (and mock_accept_kdf via KdfAcceptanceFn) across all five valid plans.
/// Assert: every call returns Ok(expected_accepted_forms) with exact provenance slices and agreed bound_* descriptors.
#[test]
fn accept_kdf_projects_accepted_forms_and_provenance_across_valid_single_and_dual_key_profiles() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let real_fn: KdfAcceptanceFn = accept_kdf;
    let substitute_fn: KdfAcceptanceFn = mock_accept_kdf;
    let sidecar_output = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
    };
    let piece_key_output = KdfOutputFormDescriptor::SingleUsePieceGroupKey {
        piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
    };
    let dual_kem_output = KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
    };
    let q17g_output = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
    };
    let cases = [
        (
            "BRANCH-ACCEPT-KDF-VALID: standalone_publisher_root",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides::default()),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            build_kdf_accepted_forms(KdfAcceptedFormsOverrides::default()),
        ),
        (
            "BRANCH-ACCEPT-KDF-VALID: first_finder_escrow_sidecar_wrapping_mask_single_use",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(sidecar_output),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    authority_posture: Some(Some(DeploymentAuthorityPosture::FirstFinderEscrow)),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                    }),
                    derivation_context: Some(KdfContextFormDescriptor::SidecarParameterSetGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        credential_form: CredentialForm::C12MpCat5Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            build_kdf_accepted_forms(KdfAcceptedFormsOverrides {
                domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                output_form: Some(sidecar_output),
                output_custody_class: Some(SecretCustodyClass::MemoryOnly),
                output_single_use_scope: Some(Some(SingleUseScope::AssetScope)),
                inherited_slot_provenance: Some(&[KdfOutputSlotInheritance {
                    source_slot: KdfInputSlot::PrimaryKey,
                    property: KdfInheritedSlotProperty::SingleUseIdentityScope,
                }]),
                bound_deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
                bound_parameter_set_digest_form: Some(Some(
                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                )),
                bound_group_index_form: Some(Some(GroupIndexForm::EvmAbi)),
                bound_counter_layout: Some(Some(CounterLayout::SixtyFourIvSixtyFour)),
                bound_credential_form: Some(Some(CredentialForm::C12MpCat5Asset)),
                bound_capability_choice: Some(Some(AlgebraicCapabilityChoice::ModuleLweCat5)),
                bound_identity_scope: Some(Some(IdentityScope::Asset)),
                bound_wrap_suite: Some(Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1)),
                ..KdfAcceptedFormsOverrides::default()
            }),
        ),
        (
            "BRANCH-ACCEPT-KDF-VALID: classical_blake3_publisher_piece_group_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        member: Some(KdfIdentifier::Blake3Keyed),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(piece_key_output),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    suite_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
                    capability_choice: Some(AlgebraicCapabilityChoice::Bls12_381),
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    counter_layout: Some(Some(CounterLayout::NinetySixIvThirtyTwo)),
                    ..KdfSuitePostureOverrides::default()
                }))),
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::DeploymentPieceGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::FieldFrame,
                        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            build_kdf_accepted_forms(KdfAcceptedFormsOverrides {
                member: Some(KdfIdentifier::Blake3Keyed),
                domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                output_form: Some(piece_key_output),
                output_custody_class: Some(SecretCustodyClass::MemoryOnly),
                output_single_use_scope: Some(Some(SingleUseScope::Unscoped)),
                inherited_slot_provenance: Some(&[KdfOutputSlotInheritance {
                    source_slot: KdfInputSlot::DerivationContext,
                    property: KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity,
                }]),
                bound_deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
                bound_group_index_form: Some(Some(GroupIndexForm::FieldFrame)),
                bound_counter_layout: Some(Some(CounterLayout::NinetySixIvThirtyTwo)),
                bound_credential_form: Some(Some(CredentialForm::BonehBoyenBls12_381Asset)),
                bound_capability_choice: Some(Some(AlgebraicCapabilityChoice::Bls12_381)),
                bound_identity_scope: Some(Some(IdentityScope::Asset)),
                ..KdfAcceptedFormsOverrides::default()
            }),
        ),
        (
            "BRANCH-ACCEPT-KDF-VALID: alternative_d_dual_kem_under_hybrid_posture",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        operation_mode: Some(KdfOperationMode::DualPrfCombine),
                        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                        target_output_form: Some(dual_kem_output),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    statement_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                    capability_choice: Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381),
                    credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    counter_layout: Some(None),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
                    }),
                    secondary_key: Some(Some(
                        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                            encapsulated_key_form:
                                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                        },
                    )),
                    derivation_context: Some(KdfContextFormDescriptor::DualKemCapsuleTranscript {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                    }),
                })),
            }),
            build_kdf_accepted_forms(KdfAcceptedFormsOverrides {
                operation_mode: Some(KdfOperationMode::DualPrfCombine),
                domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                output_form: Some(dual_kem_output),
                output_custody_class: Some(SecretCustodyClass::MemoryOnly),
                output_single_use_scope: Some(Some(SingleUseScope::EntitlementScope)),
                inherited_slot_provenance: Some(&[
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
                ]),
                bound_deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
                bound_parameter_set_digest_form: Some(Some(
                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                )),
                bound_group_index_form: Some(Some(GroupIndexForm::EvmAbi)),
                bound_credential_form: Some(Some(CredentialForm::AlternativeDDualEntitlement)),
                bound_capability_choice: Some(Some(
                    AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                )),
                bound_identity_scope: Some(Some(IdentityScope::Entitlement)),
                ..KdfAcceptedFormsOverrides::default()
            }),
        ),
        (
            "BRANCH-ACCEPT-KDF-VALID: q17g_hybrid_kem_pairwise_session",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        operation_mode: Some(KdfOperationMode::DualPrfCombine),
                        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(q17g_output),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::Unscoped {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        },
                    }),
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::Unscoped {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_384_BYTES,
                            },
                        },
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            build_kdf_accepted_forms(KdfAcceptedFormsOverrides {
                operation_mode: Some(KdfOperationMode::DualPrfCombine),
                domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                output_form: Some(q17g_output),
                output_custody_class: Some(SecretCustodyClass::MemoryOnly),
                output_single_use_scope: Some(Some(SingleUseScope::Unscoped)),
                ..KdfAcceptedFormsOverrides::default()
            }),
        ),
    ];

    // Act
    let mock_outcome = substitute_fn(
        &deps,
        build_kdf_acceptance_params(KdfAcceptanceParamsOverrides::default()),
        build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
    );

    // Assert
    assert_eq!(
        mock_outcome,
        Ok(build_kdf_accepted_forms(
            KdfAcceptedFormsOverrides::default()
        ))
    );

    for (case_name, params, payload, expected_accepted) in cases {
        // Act
        let outcome = real_fn(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Ok(expected_accepted), "{case_name}");
    }
} // accept_kdf_projects_accepted_forms_and_provenance_across_valid_single_and_dual_key_profiles
