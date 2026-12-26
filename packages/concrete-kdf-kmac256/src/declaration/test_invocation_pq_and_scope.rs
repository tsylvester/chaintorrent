//! Unit tests for `Kmac256ValidatedInvocationForms::try_new` and `Kmac256StaticDeclaration::validate_declared_invocation_forms` across post-quantum KEM, dual-PRF combiner, inherited single-use `IdentityScope`, and admitted Option H1 provenance branches.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor,
    KdfDomainProfile, KdfInheritedSlotProperty, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputSlotInheritance, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides, build_kdf_plan_params,
    build_kdf_slot_forms,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use super::{
    Kmac256DeclarationError, Kmac256StaticDeclarationConstructorParamsOverrides,
    Kmac256ValidateInvocationFormsParamsOverrides, Kmac256ValidatedInvocationForms,
    build_kmac256_static_declaration, build_kmac256_validate_invocation_forms_params,
};

/// Covers: CR-11, BRANCH-VALIDATE-INVOCATION-LATTICE-FO-SEED-WIDTH-MISMATCH
/// Contract: KemEncapsulatedKey enforces a 64-byte (C12_MP_ENCAPSULATED_KEY_BYTES) FO pre-key seed width on primary_key and refuses 32-byte primary keys with LatticeFoSeedWidthMismatch.
/// Arrange: KemEncapsulatedKey plan parameters targeting C12MpCat5Asset paired with a 32-byte MultiUseSecret primary key.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new.
/// Assert: returns Err(LatticeFoSeedWidthMismatch { expected_bytes: 64, actual_bytes: 32 }).
#[test]
fn validate_invocation_forms_refuses_non_64_byte_lattice_fo_seed_width() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        }),
        ..Default::default()
    });
    let slot_forms = build_kdf_slot_forms(KdfSlotFormsOverrides {
        primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(slot_forms),
        },
    );

    // Act
    let outcome = Kmac256ValidatedInvocationForms::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256DeclarationError::LatticeFoSeedWidthMismatch {
            expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
            actual_bytes: KDF_OUTPUT_256_BYTES,
        })
    );
} // validate_invocation_forms_refuses_non_64_byte_lattice_fo_seed_width

/// Covers: CR-11, BRANCH-VALIDATE-INVOCATION-DUAL-KEM-HALF-FORM-MISMATCH
/// Contract: AlternativeDDualKem refuses dual-KEM key pairs unless primary_key is C12MpCat5Asset or C12MpCat3Asset and secondary_key is BonehBoyenBls12_381Entitlement.
/// Arrange: AlternativeDDualKem plan parameters paired with (1) swapped pairing primary + lattice secondary halves and (2) asset-scoped BonehBoyenBls12_381Asset secondary half.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new on both mismatched dual-KEM pairs.
/// Assert: both return Err(DualKemHalfFormMismatch) naming the exact primary and secondary CredentialForm projections.
#[test]
fn validate_invocation_forms_refuses_invalid_alternative_d_dual_kem_halves() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..Default::default()
    });
    let dual_context = KdfContextFormDescriptor::DualKemCapsuleTranscript {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
    };
    let swapped_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params.clone()),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form:
                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                }),
                secondary_key: Some(Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                })),
                derivation_context: Some(dual_context),
            })),
        },
    );
    let wrong_secondary_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                }),
                secondary_key: Some(Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                })),
                derivation_context: Some(dual_context),
            })),
        },
    );

    // Act
    let swapped_refusal = Kmac256ValidatedInvocationForms::try_new(swapped_params);
    let secondary_refusal = Kmac256ValidatedInvocationForms::try_new(wrong_secondary_params);

    // Assert
    assert_eq!(
        swapped_refusal,
        Err(Kmac256DeclarationError::DualKemHalfFormMismatch {
            primary_credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
            secondary_credential_form: Some(CredentialForm::C12MpCat5Asset),
        })
    );
    assert_eq!(
        secondary_refusal,
        Err(Kmac256DeclarationError::DualKemHalfFormMismatch {
            primary_credential_form: Some(CredentialForm::C12MpCat5Asset),
            secondary_credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
        })
    );
} // validate_invocation_forms_refuses_invalid_alternative_d_dual_kem_halves

/// Covers: CR-11, BRANCH-VALIDATE-INVOCATION-Q17G-HALF-WIDTH-MISMATCH
/// Contract: Q17gHybridKem enforces (32, 48)-byte ML-KEM-1024 and P-384 shared-secret widths and refuses swapped (48, 32) widths with Q17gHybridHalfWidthMismatch.
/// Arrange: Q17gHybridKem plan parameters paired with swapped 48-byte primary and 32-byte secondary secret slot forms over PairwiseSessionTranscript.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new.
/// Assert: returns Err(Q17gHybridHalfWidthMismatch { primary_bytes: 48, secondary_bytes: 32 }).
#[test]
fn validate_invocation_forms_refuses_q17g_hybrid_half_width_mismatch() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        }),
        ..Default::default()
    });
    let slot_forms = build_kdf_slot_forms(KdfSlotFormsOverrides {
        primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: KDF_OUTPUT_384_BYTES,
            },
        }),
        secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        })),
        derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
    });
    let params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(slot_forms),
        },
    );

    // Act
    let outcome = Kmac256ValidatedInvocationForms::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256DeclarationError::Q17gHybridHalfWidthMismatch {
            primary_bytes: KDF_OUTPUT_384_BYTES,
            secondary_bytes: KDF_OUTPUT_256_BYTES,
        })
    );
} // validate_invocation_forms_refuses_q17g_hybrid_half_width_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-VALIDATE-INVOCATION-INHERITED-SCOPE-MISMATCH
/// Contract: scoped SingleUseSecret outputs refuse unscoped or cross-scope PrimaryKey inputs with InheritedIdentityScopeMismatch.
/// Arrange: AssetSeed plan parameters targeting AssetScoped SingleUseSecret paired with (1) an unscoped MultiUseSecret primary key and (2) an EntitlementScoped SingleUseSecret primary key.
/// Act: invoke Kmac256ValidatedInvocationForms::try_new on both scope-escalating inputs.
/// Assert: unscoped input returns Err(InheritedIdentityScopeMismatch { primary_scope: None, output_scope: Asset }) and cross-scope input returns Err(InheritedIdentityScopeMismatch { primary_scope: Some(Entitlement), output_scope: Asset }).
#[test]
fn validate_invocation_forms_refuses_inherited_single_use_identity_scope_mismatch() {
    // Arrange
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::AssetSeed),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                },
            },
        }),
        ..Default::default()
    });
    let unscoped_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params.clone()),
            ..Default::default()
        },
    );
    let cross_scope_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(plan_params),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                    single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                        secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                            declared_byte_length: KDF_OUTPUT_512_BYTES,
                        },
                    },
                }),
                ..Default::default()
            })),
        },
    );

    // Act
    let unscoped_refusal = Kmac256ValidatedInvocationForms::try_new(unscoped_params);
    let cross_scope_refusal = Kmac256ValidatedInvocationForms::try_new(cross_scope_params);

    // Assert
    assert_eq!(
        unscoped_refusal,
        Err(Kmac256DeclarationError::InheritedIdentityScopeMismatch {
            primary_scope: None,
            output_scope: IdentityScope::Asset,
        })
    );
    assert_eq!(
        cross_scope_refusal,
        Err(Kmac256DeclarationError::InheritedIdentityScopeMismatch {
            primary_scope: Some(IdentityScope::Entitlement),
            output_scope: IdentityScope::Asset,
        })
    );
} // validate_invocation_forms_refuses_inherited_single_use_identity_scope_mismatch

/// Covers: CR-05@v2, CR-11, BRANCH-VALIDATE-INVOCATION-ADMITTED
/// Contract: aligned single-key, sidecar, lattice KEM, Alternative D Cat3/Cat5 dual-KEM, Q17g hybrid, and scoped single-use forms succeed via both Kmac256ValidatedInvocationForms::try_new and Kmac256StaticDeclaration::validate_declared_invocation_forms with exact provenance and compatible statement forms.
/// Arrange: a built Kmac256StaticDeclaration alongside valid invocation-form bundles for PublisherRoot single-key derivation, SidecarWrappingMask Option H1 wrapping, KemEncapsulatedKey (64-byte FO seed), AlternativeDDualKem (both C12MpCat3Asset and C12MpCat5Asset paired with BonehBoyenBls12_381Entitlement), and Q17gHybridKem ((32, 48) shared secrets with AssetScoped SingleUseSecret derivation).
/// Act: validate each bundle via Kmac256StaticDeclaration::validate_declared_invocation_forms and Kmac256ValidatedInvocationForms::try_new.
/// Assert: every call returns Ok with matching plan_params, slot_forms, inherited_provenance, and narrowest compatible_statement_forms.
#[test]
fn validate_invocation_forms_admits_aligned_option_h1_profiles_and_resolves_provenance() {
    // Arrange
    let static_decl = build_kmac256_static_declaration(
        Kmac256StaticDeclarationConstructorParamsOverrides::default(),
    );
    let single_key_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides::default(),
    );
    let sidecar_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(build_kdf_plan_params(
                KdfPlanParamsConstructorParamsOverrides {
                    domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
                    output_width: Some(KdfOutputWidthDescriptor::Bits256),
                    target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::WrappingKey {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    ..Default::default()
                },
            )),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                }),
                derivation_context: Some(KdfContextFormDescriptor::SidecarParameterSetGroup {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    group_index_form: GroupIndexForm::EvmAbi,
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                    wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                }),
                ..Default::default()
            })),
        },
    );
    let dual_kem_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..Default::default()
    });
    let dual_kem_context = KdfContextFormDescriptor::DualKemCapsuleTranscript {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
    };
    let dual_kem_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(dual_kem_plan.clone()),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
                }),
                secondary_key: Some(Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form:
                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                })),
                derivation_context: Some(dual_kem_context),
            })),
        },
    );
    let dual_kem_cat5_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(dual_kem_plan),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                }),
                secondary_key: Some(Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form:
                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                })),
                derivation_context: Some(dual_kem_context),
            })),
        },
    );
    let kem_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(build_kdf_plan_params(
                KdfPlanParamsConstructorParamsOverrides {
                    domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
                    output_width: Some(KdfOutputWidthDescriptor::Bits512),
                    target_output_form: Some(KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let q17g_params = build_kmac256_validate_invocation_forms_params(
        Kmac256ValidateInvocationFormsParamsOverrides {
            plan_params: Some(build_kdf_plan_params(
                KdfPlanParamsConstructorParamsOverrides {
                    operation_mode: Some(KdfOperationMode::DualPrfCombine),
                    domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
                    output_width: Some(KdfOutputWidthDescriptor::Bits512),
                    target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::AssetScoped {
                            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: KDF_OUTPUT_512_BYTES,
                            },
                        },
                    }),
                    ..Default::default()
                },
            )),
            slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                    single_use_form: SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    },
                }),
                secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                        declared_byte_length: KDF_OUTPUT_384_BYTES,
                    },
                })),
                derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
            })),
        },
    );

    // Act
    let single_key_validated = static_decl
        .validate_declared_invocation_forms(single_key_params.clone())
        .unwrap();
    let sidecar_validated = static_decl
        .validate_declared_invocation_forms(sidecar_params.clone())
        .unwrap();
    let dual_via_decl = static_decl
        .validate_declared_invocation_forms(dual_kem_params.clone())
        .unwrap();
    let dual_via_type = Kmac256ValidatedInvocationForms::try_new(dual_kem_params.clone()).unwrap();
    let dual_cat5_validated = static_decl
        .validate_declared_invocation_forms(dual_kem_cat5_params.clone())
        .unwrap();
    let kem_validated = static_decl
        .validate_declared_invocation_forms(kem_params)
        .unwrap();
    let q17g_validated = static_decl
        .validate_declared_invocation_forms(q17g_params)
        .unwrap();

    // Assert
    assert_eq!(
        single_key_validated.plan_params(),
        &single_key_params.plan_params
    );
    assert_eq!(
        single_key_validated.slot_forms(),
        single_key_params.slot_forms
    );
    assert!(single_key_validated.inherited_provenance().is_empty());
    assert_eq!(
        single_key_validated.compatible_statement_forms(),
        &BTreeSet::from(CompatibilityStatementFormDescriptor::ALL)
    );
    assert_eq!(sidecar_validated.plan_params(), &sidecar_params.plan_params);
    assert_eq!(sidecar_validated.slot_forms(), sidecar_params.slot_forms);
    assert!(sidecar_validated.inherited_provenance().is_empty());
    assert_eq!(
        sidecar_validated.compatible_statement_forms(),
        &BTreeSet::from([CompatibilityStatementFormDescriptor::ClassicalPairingLaunch])
    );
    assert_eq!(dual_via_decl, dual_via_type);
    assert_eq!(dual_via_decl.plan_params(), &dual_kem_params.plan_params);
    assert_eq!(dual_via_decl.slot_forms(), dual_kem_params.slot_forms);
    assert_eq!(dual_via_decl.inherited_provenance().len(), 3);
    assert_eq!(
        dual_via_decl.compatible_statement_forms(),
        &BTreeSet::from([CompatibilityStatementFormDescriptor::HybridDualCombiner])
    );
    assert_eq!(
        dual_cat5_validated.plan_params(),
        &dual_kem_cat5_params.plan_params
    );
    assert_eq!(
        dual_cat5_validated.slot_forms(),
        dual_kem_cat5_params.slot_forms
    );
    assert_eq!(dual_cat5_validated.inherited_provenance().len(), 3);
    assert_eq!(
        dual_cat5_validated.compatible_statement_forms(),
        &BTreeSet::from([CompatibilityStatementFormDescriptor::HybridDualCombiner])
    );
    assert_eq!(
        kem_validated.inherited_provenance(),
        &[KdfOutputSlotInheritance {
            source_slot: KdfInputSlot::DerivationContext,
            property: KdfInheritedSlotProperty::ParameterSetDigestBinding,
        }]
    );
    assert_eq!(
        kem_validated.compatible_statement_forms(),
        &BTreeSet::from([CompatibilityStatementFormDescriptor::PurePostQuantumLattice])
    );
    assert_eq!(
        q17g_validated.inherited_provenance(),
        &[KdfOutputSlotInheritance {
            source_slot: KdfInputSlot::PrimaryKey,
            property: KdfInheritedSlotProperty::SingleUseIdentityScope,
        }]
    );
    assert_eq!(
        q17g_validated.compatible_statement_forms(),
        &BTreeSet::from(CompatibilityStatementFormDescriptor::ALL)
    );
} // validate_invocation_forms_admits_aligned_option_h1_profiles_and_resolves_provenance
