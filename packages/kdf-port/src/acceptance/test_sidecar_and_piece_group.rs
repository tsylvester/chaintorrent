//! Unit tests for `accept_kdf` classical `Blake3Keyed` post-quantum exclusions, sidecar wrap-suite and credential agreement, and piece-group counter-layout bindings.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    CustomDomainLabelConstructorParamsOverrides, KDF_OUTPUT_256_BYTES, KdfContextFormDescriptor,
    KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier, KdfKeyInputFormDescriptor,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides,
    build_custom_domain_label, build_kdf_member_declaration, build_kdf_plan_params,
    build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides,
    KdfCompositionRefusal, accept_kdf, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload,
};

/// Covers: CR-05, CR-11, BRANCH-CLASSICAL-KDF-POST-QUANTUM-CAPABILITY-REFUSED, BRANCH-SIDECAR-WRAP-SUITE-MISMATCH, BRANCH-SIDECAR-PRIMARY-KEY-CREDENTIAL-MISMATCH, BRANCH-PIECE-GROUP-DEPLOYMENT-AND-LAYOUT-MISMATCH
/// Contract: accept_kdf refuses post-quantum/hybrid algebraic capabilities on classical Blake3Keyed, enforces member-to-sidecar wrap-suite agreement, enforces SidecarWrappingMask PrimaryKey-to-context CredentialForm agreement, and enforces PieceGroupKey output-to-context CounterLayout agreement.
/// Arrange: table covering Blake3Keyed with ModuleLweCat5, ModuleLweCat3, and DualModuleLweBls12_381 forms; Kmac256 and Blake3Keyed sidecar wrap-suite mismatches; SidecarWrappingMask missing or mismatched PrimaryKey CredentialForm; and PublisherPieceGroupKey / CustomDerivationLabel piece-group counter-layout mismatches.
/// Act: evaluate accept_kdf across all nine cross-slot refusal cases.
/// Assert: each case returns its exact ClassicalMemberPostQuantumCapabilityRefused, SidecarWrapSuiteMismatch, SidecarCredentialFormMismatch, or PieceGroupLayoutBindingViolation refusal.
#[test]
fn accept_kdf_enforces_classical_pq_exclusion_sidecar_agreement_and_piece_group_layout_binding() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let blake3_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..KdfMemberDeclarationConstructorParamsOverrides::default()
        });
    let blake3_custom_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(build_custom_domain_label(
            CustomDomainLabelConstructorParamsOverrides::default(),
        ))),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let sidecar_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let cases = [
        (
            "BRANCH-CLASSICAL-KDF-POST-QUANTUM-CAPABILITY-REFUSED: blake3_refuses_module_lwe_cat5_primary_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(blake3_decl.clone()),
                plan_params: Some(blake3_custom_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused {
                member: KdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        ),
        (
            "BRANCH-CLASSICAL-KDF-POST-QUANTUM-CAPABILITY-REFUSED: blake3_refuses_module_lwe_cat3_sidecar_context",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(blake3_decl.clone()),
                plan_params: Some(blake3_custom_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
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
            KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused {
                member: KdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat3,
            },
        ),
        (
            "BRANCH-CLASSICAL-KDF-POST-QUANTUM-CAPABILITY-REFUSED: blake3_refuses_dual_module_lwe_bls12_381_primary_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(blake3_decl.clone()),
                plan_params: Some(blake3_custom_plan),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                        encapsulated_key_form:
                            EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused {
                member: KdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            },
        ),
        (
            "BRANCH-SIDECAR-WRAP-SUITE-MISMATCH: kmac256_refuses_blake3_classical_sidecar_wrap_suite",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(sidecar_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                        encapsulated_key_form:
                            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                    }),
                    derivation_context: Some(KdfContextFormDescriptor::SidecarParameterSetGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::SidecarWrapSuiteMismatch {
                member: KdfIdentifier::Kmac256,
                expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
        ),
        (
            "BRANCH-SIDECAR-WRAP-SUITE-MISMATCH: blake3_refuses_kmac256_option_h1_sidecar_wrap_suite",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(blake3_decl),
                plan_params: Some(sidecar_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                        encapsulated_key_form:
                            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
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
            KdfCompositionRefusal::SidecarWrapSuiteMismatch {
                member: KdfIdentifier::Blake3Keyed,
                expected_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                actual_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            },
        ),
        (
            "BRANCH-SIDECAR-PRIMARY-KEY-CREDENTIAL-MISMATCH: sidecar_wrapping_mask_refuses_raw_secret_primary_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(sidecar_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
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
            KdfCompositionRefusal::SidecarCredentialFormMismatch {
                context_credential_form: CredentialForm::C12MpCat5Asset,
                primary_key_credential_form: None,
            },
        ),
        (
            "BRANCH-SIDECAR-PRIMARY-KEY-CREDENTIAL-MISMATCH: sidecar_wrapping_mask_refuses_mismatched_primary_key_credential_form",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(sidecar_plan),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                        encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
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
            KdfCompositionRefusal::SidecarCredentialFormMismatch {
                context_credential_form: CredentialForm::C12MpCat5Asset,
                primary_key_credential_form: Some(CredentialForm::C12MpCat3Asset),
            },
        ),
        (
            "BRANCH-PIECE-GROUP-DEPLOYMENT-AND-LAYOUT-MISMATCH: publisher_piece_group_key_refuses_mismatched_counter_layout",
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
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::DeploymentPieceGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::PieceGroupLayoutBindingViolation {
                domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                context_counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            },
        ),
        (
            "BRANCH-PIECE-GROUP-DEPLOYMENT-AND-LAYOUT-MISMATCH: custom_derivation_piece_group_key_refuses_unstructured_public_transcript",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
                        customization_policy: Some(KdfCustomizationPolicy::Custom(
                            build_custom_domain_label(
                                CustomDomainLabelConstructorParamsOverrides::default(),
                            ),
                        )),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::SingleUsePieceGroupKey {
                            piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::PieceGroupLayoutBindingViolation {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
                piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                context_counter_layout: None,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_enforces_classical_pq_exclusion_sidecar_agreement_and_piece_group_layout_binding
