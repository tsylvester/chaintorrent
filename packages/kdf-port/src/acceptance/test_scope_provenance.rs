//! Unit tests for `accept_kdf` `Q17g` hybrid halves, single-use grant-scope inheritance, and custom dual-PRF scope conflicts.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    CustomDomainLabelConstructorParamsOverrides, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES,
    KdfContextFormDescriptor, KdfCustomizationPolicy, KdfDomainProfile, KdfKeyInputFormDescriptor,
    KdfKeyInputKind, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides, build_custom_domain_label,
    build_kdf_plan_params, build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides,
    KdfCompositionRefusal, accept_kdf, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload,
};

/// Covers: CR-05, CR-11, BRANCH-Q17G-HYBRID-HALVES-MISMATCH, BRANCH-SINGLE-USE-SCOPE-INHERITANCE-MISMATCH, BRANCH-CUSTOM-DUAL-PRF-SCOPE-CONFLICT
/// Contract: accept_kdf fixes (32 B ML-KEM-1024, 48 B P-384) unscoped MemoryOnly halves on Q17gHybridKem, enforces PrimaryKey single-use grant-scope inheritance on scoped SingleUseSecret outputs, and forbids cross-scope Asset/Entitlement dual-PRF combining on CustomDualPrfLabel.
/// Arrange: Q17gHybridKem plans with 32-byte secondary half, CustodyProtected primary half, and scoped secondary half; HolderCustodySubkey / SidecarWrappingMask scoped outputs with unscoped or differently scoped PrimaryKey; and CustomDualPrfLabel combining Asset and Entitlement halves.
/// Act: evaluate accept_kdf across all seven relation and provenance violations.
/// Assert: returns Q17gHybridHalvesRelationViolation, SingleUseScopeInheritanceMismatch, or CustomDualPrfScopeConflict with exact fields.
#[test]
fn accept_kdf_enforces_q17g_hybrid_halves_single_use_scope_inheritance_and_custom_dual_prf_scope_rules()
 {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let q17g_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let custom_dual_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::CustomDualPrfLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(build_custom_domain_label(
            CustomDomainLabelConstructorParamsOverrides {
                label: Some("app.custom-dual-prf.v1".to_owned()),
            },
        ))),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let cases = [
        (
            "BRANCH-Q17G-HYBRID-HALVES-MISMATCH: q17g_32_byte_classical_secondary_key_refused",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(q17g_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::Q17gHybridHalvesRelationViolation {
                primary_key_kind: KdfKeyInputKind::MultiUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                secondary_key_kind: KdfKeyInputKind::MultiUseSecret,
                secondary_key_bytes: KDF_OUTPUT_256_BYTES,
            },
        ),
        (
            "BRANCH-Q17G-HYBRID-HALVES-MISMATCH: q17g_custody_protected_primary_half_refused",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(q17g_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::WrappingKey {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: KDF_OUTPUT_384_BYTES,
                        },
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::Q17gHybridHalvesRelationViolation {
                primary_key_kind: KdfKeyInputKind::MultiUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                secondary_key_kind: KdfKeyInputKind::MultiUseSecret,
                secondary_key_bytes: KDF_OUTPUT_384_BYTES,
            },
        ),
        (
            "BRANCH-Q17G-HYBRID-HALVES-MISMATCH: q17g_scoped_single_use_secondary_half_refused",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(q17g_plan),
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
                        single_use_form: SingleUseFormDescriptor::AssetScoped {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_384_BYTES,
                            },
                        },
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::Q17gHybridHalvesRelationViolation {
                primary_key_kind: KdfKeyInputKind::SingleUseSecret,
                primary_key_bytes: KDF_OUTPUT_256_BYTES,
                secondary_key_kind: KdfKeyInputKind::SingleUseSecret,
                secondary_key_bytes: KDF_OUTPUT_384_BYTES,
            },
        ),
        (
            "BRANCH-SINGLE-USE-SCOPE-INHERITANCE-MISMATCH: asset_scoped_output_from_unscoped_primary_key_refused",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::HolderCustodySubkey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
                            single_use_form: SingleUseFormDescriptor::AssetScoped {
                                secret_form: SecretFormDescriptor::HolderSeed {
                                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                                },
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::SingleUseScopeInheritanceMismatch {
                expected_output_scope: SingleUseScope::AssetScope,
                primary_key_scope: None,
            },
        ),
        (
            "BRANCH-SINGLE-USE-SCOPE-INHERITANCE-MISMATCH: entitlement_scoped_output_from_asset_scoped_primary_key_refused",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
                            single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                                },
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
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
            KdfCompositionRefusal::SingleUseScopeInheritanceMismatch {
                expected_output_scope: SingleUseScope::EntitlementScope,
                primary_key_scope: Some(SingleUseScope::AssetScope),
            },
        ),
        (
            "BRANCH-CUSTOM-DUAL-PRF-SCOPE-CONFLICT: custom_dual_prf_asset_and_entitlement_halves_refused",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(custom_dual_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                    }),
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                        encapsulated_key_form:
                            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::CustomDualPrfScopeConflict {
                primary_scope: IdentityScope::Asset,
                secondary_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "BRANCH-CUSTOM-DUAL-PRF-SCOPE-CONFLICT: custom_dual_prf_entitlement_and_asset_halves_refused",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(custom_dual_plan),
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
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::AssetScoped {
                            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        },
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::CustomDualPrfScopeConflict {
                primary_scope: IdentityScope::Entitlement,
                secondary_scope: IdentityScope::Asset,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_enforces_q17g_hybrid_halves_single_use_scope_inheritance_and_custom_dual_prf_scope_rules
