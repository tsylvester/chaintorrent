//! Unit tests for `accept_kdf` Fujisaki–Okamoto lattice KEM relations and `Alternative D` dual-KEM halves.

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor,
    KdfDomainProfile, KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfOperationMode,
    KdfOutputFormDescriptor, KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides,
    build_kdf_plan_params, build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides,
    KdfCompositionRefusal, accept_kdf, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload,
};

/// Covers: CR-11, BRANCH-KEM-ENCAPSULATED-LATTICE-SLOT-MISMATCH
/// Contract: accept_kdf refuses KemEncapsulatedKey plans whose PrimaryKey is CustodyProtected, EntitlementScoped, outside {32, 64} bytes, or whose SidecarParameterSetGroup credential_form disagrees with target_output_form.
/// Arrange: five KemEncapsulatedKey cases testing CustodyProtected PrimaryKey, EntitlementScope PrimaryKey, 48-byte PrimaryKey, C12MpCat3Asset sidecar context against C12MpCat5Asset output, and BonehBoyenBls12_381Asset sidecar context against raw MultiUseSecret output.
/// Act: evaluate accept_kdf across all five lattice KEM relation violations.
/// Assert: each case returns KemEncapsulatedLatticeRelationViolation with exact projected PrimaryKey, output, and context metadata.
#[test]
fn accept_kdf_refuses_kem_encapsulated_lattice_slot_relation_violations() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let cat5_output_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let raw_secret_output_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let cases = [
        (
            "BRANCH-KEM-ENCAPSULATED-LATTICE-SLOT-MISMATCH: custody_protected_primary_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(cat5_output_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation {
                primary_key_kind: KdfKeyInputKind::MultiUseSecret,
                primary_key_bytes: KDF_OUTPUT_512_BYTES,
                primary_key_custody_class: Some(SecretCustodyClass::CustodyProtected),
                primary_key_scope: None,
                output_encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                context_credential_form: None,
            },
        ),
        (
            "BRANCH-KEM-ENCAPSULATED-LATTICE-SLOT-MISMATCH: entitlement_scoped_single_use_primary_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(cat5_output_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        },
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation {
                primary_key_kind: KdfKeyInputKind::SingleUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                primary_key_custody_class: Some(SecretCustodyClass::MemoryOnly),
                primary_key_scope: Some(SingleUseScope::EntitlementScope),
                output_encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                context_credential_form: None,
            },
        ),
        (
            "BRANCH-KEM-ENCAPSULATED-LATTICE-SLOT-MISMATCH: non_256_or_512_bit_primary_key_width",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(cat5_output_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: KDF_OUTPUT_384_BYTES,
                        },
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation {
                primary_key_kind: KdfKeyInputKind::MultiUseSecret,
                primary_key_bytes: KDF_OUTPUT_384_BYTES,
                primary_key_custody_class: Some(SecretCustodyClass::MemoryOnly),
                primary_key_scope: None,
                output_encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                context_credential_form: None,
            },
        ),
        (
            "BRANCH-KEM-ENCAPSULATED-LATTICE-SLOT-MISMATCH: sidecar_context_credential_form_disagrees_with_encapsulated_output",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(cat5_output_plan),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    derivation_context: Some(KdfContextFormDescriptor::SidecarParameterSetGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        credential_form: CredentialForm::C12MpCat3Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation {
                primary_key_kind: KdfKeyInputKind::MultiUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                primary_key_custody_class: Some(SecretCustodyClass::MemoryOnly),
                primary_key_scope: None,
                output_encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                context_credential_form: Some(CredentialForm::C12MpCat3Asset),
            },
        ),
        (
            "BRANCH-KEM-ENCAPSULATED-LATTICE-SLOT-MISMATCH: sidecar_context_pairing_credential_form_with_secret_output",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(raw_secret_output_plan),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    derivation_context: Some(KdfContextFormDescriptor::SidecarParameterSetGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation {
                primary_key_kind: KdfKeyInputKind::MultiUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                primary_key_custody_class: Some(SecretCustodyClass::MemoryOnly),
                primary_key_scope: None,
                output_encapsulated_key_form: None,
                context_credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_kem_encapsulated_lattice_slot_relation_violations

/// Covers: CR-11, BRANCH-DUAL-KEM-HALVES-MISMATCH
/// Contract: accept_kdf enforces canonical (C12-MP lattice half, Boneh-Boyen BLS12-381 entitlement half) slot order and refuses AssetScope single-use outputs on AlternativeDDualKem.
/// Arrange: swapped (BLS12-381, C12-MP) dual-KEM halves, asset-scoped BLS12-381 secondary half, and valid dual-KEM halves targeting SingleUseScope::AssetScope output.
/// Act: evaluate accept_kdf across all three AlternativeDDualKem violations.
/// Assert: returns DualKemHalvesRelationViolation recording primary_key, secondary_key, capsule_form, and output_scope.
#[test]
fn accept_kdf_refuses_swapped_or_non_entitlement_dual_kem_halves_and_asset_scoped_outputs() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let lattice_half = KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
    };
    let bls_entitlement_half = KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
    };
    let bls_asset_half = KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
    };
    let dual_context = KdfContextFormDescriptor::DualKemCapsuleTranscript {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
    };
    let dual_enc_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let dual_asset_secret_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: KDF_OUTPUT_512_BYTES,
                },
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let cases = [
        (
            "BRANCH-DUAL-KEM-HALVES-MISMATCH: swapped_dual_kem_halves",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(dual_enc_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(bls_entitlement_half),
                    secondary_key: Some(Some(lattice_half)),
                    derivation_context: Some(dual_context),
                })),
            }),
            KdfCompositionRefusal::DualKemHalvesRelationViolation {
                primary_key: bls_entitlement_half,
                secondary_key: lattice_half,
                capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                output_scope: Some(SingleUseScope::EntitlementScope),
            },
        ),
        (
            "BRANCH-DUAL-KEM-HALVES-MISMATCH: asset_scoped_bls12_381_secondary_half",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(dual_enc_plan),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(lattice_half),
                    secondary_key: Some(Some(bls_asset_half)),
                    derivation_context: Some(dual_context),
                })),
            }),
            KdfCompositionRefusal::DualKemHalvesRelationViolation {
                primary_key: lattice_half,
                secondary_key: bls_asset_half,
                capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                output_scope: Some(SingleUseScope::EntitlementScope),
            },
        ),
        (
            "BRANCH-DUAL-KEM-HALVES-MISMATCH: asset_scoped_single_use_secret_output",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(dual_asset_secret_plan),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(lattice_half),
                    secondary_key: Some(Some(bls_entitlement_half)),
                    derivation_context: Some(dual_context),
                })),
            }),
            KdfCompositionRefusal::DualKemHalvesRelationViolation {
                primary_key: lattice_half,
                secondary_key: bls_entitlement_half,
                capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                output_scope: Some(SingleUseScope::AssetScope),
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_swapped_or_non_entitlement_dual_kem_halves_and_asset_scoped_outputs
