//! Unit tests for `accept_kdf` slot-descriptor validation, decrypted-credential exclusion, operation-mode and domain-profile capability sets, customization and output-width bounds, and secondary-key presence.

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{CapsuleFormDescriptor, SidecarWrapSuiteIdentifier};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    BoundedStreamWidthConstructorParamsOverrides, CustomDomainLabelConstructorParamsOverrides,
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfCustomizationPolicy,
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfKeyInputKind, KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides,
    KdfSlotFormsOverrides, MAX_KDF_KEY_BYTES, MIN_KDF_KEY_BYTES, build_bounded_stream_width,
    build_custom_domain_label, build_kdf_member_declaration, build_kdf_plan_params,
    build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides,
    KdfCompositionRefusal, accept_kdf, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload,
};

/// Covers: CR-05, CR-11, BRANCH-INVALID-SLOT-DESCRIPTOR
/// Contract: accept_kdf validates PrimaryKey, optional SecondaryKey, and DerivationContext in order and surfaces KdfDeclarationError intact via KdfCompositionRefusal::Declaration.
/// Arrange: four cases invalidating PrimaryKey (PublicUnscoped single-use), SecondaryKey (8-byte short key), DerivationContext (non-AlternativeD dual capsule and incompatible Blake3/Cat5 sidecar wrap suite), and combined PrimaryKey+SecondaryKey invalidation to prove PrimaryKey-first order.
/// Act: evaluate accept_kdf across all four invalid slot-descriptor cases.
/// Assert: each case returns Err(KdfCompositionRefusal::Declaration(expected)) and Error::source downcasts to &expected.
#[test]
fn accept_kdf_refuses_invalid_slot_descriptors_in_slot_order_and_preserves_declaration_source() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-INVALID-SLOT-DESCRIPTOR: public_primary_key",
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::SignedIntent,
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 8,
                        },
                    })),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfDeclarationError::PublicSingleUseKeyMaterialForbidden {
                slot_kind: KdfKeyInputKind::SingleUseSecret,
            },
        ),
        (
            "BRANCH-INVALID-SLOT-DESCRIPTOR: short_secondary_key",
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 8,
                        },
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::DualKemCapsuleTranscript {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfDeclarationError::KeyLengthOutOfBounds {
                actual_bytes: 8,
                min_bytes: MIN_KDF_KEY_BYTES,
                max_bytes: MAX_KDF_KEY_BYTES,
            },
        ),
        (
            "BRANCH-INVALID-SLOT-DESCRIPTOR: non_dual_capsule_context",
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::DualKemCapsuleTranscript {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfDeclarationError::InvalidDualKemCapsuleForm {
                actual_form: CapsuleFormDescriptor::C12MpCat5Asset,
            },
        ),
        (
            "BRANCH-INVALID-SLOT-DESCRIPTOR: incompatible_sidecar_wrap_suite_context",
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::SidecarParameterSetGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        credential_form: CredentialForm::C12MpCat5Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfDeclarationError::IncompatibleSidecarWrapSuite {
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
        ),
    ];

    for (case_name, payload, expected_inner) in cases {
        let params = build_kdf_acceptance_params(KdfAcceptanceParamsOverrides::default());

        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        let expected = KdfCompositionRefusal::Declaration(expected_inner.clone());
        assert_eq!(outcome, Err(expected.clone()), "{case_name}");
        if let Err(actual_refusal) = outcome {
            let downcast = actual_refusal
                .source()
                .and_then(|src| src.downcast_ref::<KdfDeclarationError>());
            assert_eq!(downcast, Some(&expected_inner), "{case_name} source");
        }
    }
} // accept_kdf_refuses_invalid_slot_descriptors_in_slot_order_and_preserves_declaration_source

/// Covers: CR-05, BRANCH-DECRYPTED-CREDENTIAL-KEY-FORBIDDEN
/// Contract: accept_kdf refuses SecretMaterialKind::DecryptedCredential on PrimaryKey and SecondaryKey (evaluating PrimaryKey ahead of SecondaryKey).
/// Arrange: MultiUseSecret and SingleUseSecret DecryptedCredential forms placed on PrimaryKey alone, SecondaryKey alone, and both slots together.
/// Act: invoke accept_kdf for each arrangement.
/// Assert: returns Err(KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden { slot }) attributing PrimaryKey ahead of SecondaryKey.
#[test]
fn accept_kdf_refuses_decrypted_credential_material_on_primary_and_secondary_key_slots() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let decrypted_multi = KdfKeyInputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };
    let decrypted_single = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
    };
    let cases = [
        (
            "BRANCH-DECRYPTED-CREDENTIAL-KEY-FORBIDDEN: primary_multi_use_decrypted_credential",
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(decrypted_multi),
                    secondary_key: Some(Some(decrypted_single)),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfInputSlot::PrimaryKey,
        ),
        (
            "BRANCH-DECRYPTED-CREDENTIAL-KEY-FORBIDDEN: primary_single_use_decrypted_credential",
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(decrypted_single),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfInputSlot::PrimaryKey,
        ),
        (
            "BRANCH-DECRYPTED-CREDENTIAL-KEY-FORBIDDEN: secondary_single_use_decrypted_credential",
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    secondary_key: Some(Some(decrypted_single)),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfInputSlot::SecondaryKey,
        ),
    ];

    for (case_name, payload, expected_slot) in cases {
        let params = build_kdf_acceptance_params(KdfAcceptanceParamsOverrides::default());

        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
                    slot: expected_slot,
                }
            ),
            "{case_name}"
        );
    }
} // accept_kdf_refuses_decrypted_credential_material_on_primary_and_secondary_key_slots

/// Covers: CR-05, CR-11, BRANCH-UNACCEPTED-OPERATION-MODE, BRANCH-UNACCEPTED-DOMAIN-PROFILE
/// Contract: accept_kdf refuses operation modes and domain profiles absent from declaration.accepted_operation_modes() and declaration.accepted_domain_profiles().
/// Arrange: canonical Blake3Keyed declaration paired with DualPrfCombine (Q17gHybridKem) and with post-quantum single-key profiles (KemEncapsulatedKey and HolderCustodySubkey).
/// Act: invoke accept_kdf for each Blake3Keyed mode and profile exclusion case.
/// Assert: DualPrfCombine returns OperationModeNotAdmitted, and post-quantum single-key profiles return DomainProfileNotAdmitted.
#[test]
fn accept_kdf_refuses_unaccepted_operation_modes_and_domain_profiles() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-UNACCEPTED-OPERATION-MODE: blake3_dual_prf_mode",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        member: Some(KdfIdentifier::Blake3Keyed),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        operation_mode: Some(KdfOperationMode::DualPrfCombine),
                        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            KdfCompositionRefusal::OperationModeNotAdmitted {
                member: KdfIdentifier::Blake3Keyed,
                operation_mode: KdfOperationMode::DualPrfCombine,
            },
        ),
        (
            "BRANCH-UNACCEPTED-DOMAIN-PROFILE: blake3_kem_encapsulated_key_profile",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        member: Some(KdfIdentifier::Blake3Keyed),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: KDF_OUTPUT_512_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            KdfCompositionRefusal::DomainProfileNotAdmitted {
                member: KdfIdentifier::Blake3Keyed,
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
            },
        ),
        (
            "BRANCH-UNACCEPTED-DOMAIN-PROFILE: blake3_holder_custody_subkey_profile",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        member: Some(KdfIdentifier::Blake3Keyed),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::HolderCustodySubkey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::HolderSeed {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            KdfCompositionRefusal::DomainProfileNotAdmitted {
                member: KdfIdentifier::Blake3Keyed,
                domain_profile: KdfDomainProfile::HolderCustodySubkey,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload = build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default());

        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_unaccepted_operation_modes_and_domain_profiles

/// Covers: CR-05, BRANCH-CUSTOMIZATION-LENGTH-OUT-OF-MEMBER-BOUNDS, BRANCH-OUTPUT-WIDTH-OUT-OF-MEMBER-BOUNDS
/// Contract: accept_kdf enforces member min/max customization byte bounds and min/max output byte bounds.
/// Arrange: narrowed KdfMemberDeclaration windows testing below-minimum and above-maximum customization lengths and output widths.
/// Act: invoke accept_kdf across all four member byte-window violation cases.
/// Assert: returns CustomizationLengthOutOfMemberBounds or OutputWidthOutOfMemberBounds with exact actual, min, and max bounds.
#[test]
fn accept_kdf_refuses_customization_lengths_and_output_widths_outside_member_bounds() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let stream_128 = KdfOutputWidthDescriptor::BoundedStream(build_bounded_stream_width(
        BoundedStreamWidthConstructorParamsOverrides {
            byte_length: Some(128),
        },
    ));
    let cases = [
        (
            "BRANCH-CUSTOMIZATION-LENGTH-OUT-OF-MEMBER-BOUNDS: customization_below_member_minimum",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        min_customization_bytes: Some(24),
                        max_customization_bytes: Some(64),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                actual_bytes: 20,
                min_bytes: 24,
                max_bytes: 64,
            },
        ),
        (
            "BRANCH-CUSTOMIZATION-LENGTH-OUT-OF-MEMBER-BOUNDS: customization_above_member_maximum",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        min_customization_bytes: Some(1),
                        max_customization_bytes: Some(12),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
                        customization_policy: Some(KdfCustomizationPolicy::Custom(
                            build_custom_domain_label(
                                CustomDomainLabelConstructorParamsOverrides {
                                    label: Some("app.oversized-domain".to_owned()),
                                },
                            ),
                        )),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                actual_bytes: 20,
                min_bytes: 1,
                max_bytes: 12,
            },
        ),
        (
            "BRANCH-OUTPUT-WIDTH-OUT-OF-MEMBER-BOUNDS: output_width_below_member_minimum",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        min_output_bytes: Some(64),
                        max_output_bytes: Some(128),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::HolderCustodySubkey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::HolderSeed {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            KdfCompositionRefusal::OutputWidthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                output_width: KdfOutputWidthDescriptor::Bits256,
                min_bytes: 64,
                max_bytes: 128,
            },
        ),
        (
            "BRANCH-OUTPUT-WIDTH-OUT-OF-MEMBER-BOUNDS: output_width_above_member_maximum",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        min_output_bytes: Some(32),
                        max_output_bytes: Some(64),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::EnvelopeStreamMask),
                        output_width: Some(stream_128),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::CipherState {
                                declared_byte_length: 128,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            KdfCompositionRefusal::OutputWidthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                output_width: stream_128,
                min_bytes: 32,
                max_bytes: 64,
            },
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        let payload = build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default());

        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_customization_lengths_and_output_widths_outside_member_bounds

/// Covers: CR-05, CR-11, BRANCH-SECONDARY-KEY-PRESENCE-MISMATCH
/// Contract: accept_kdf refuses unexpected SecondaryKey presence on DomainSeparatedDerivation and missing SecondaryKey on DualPrfCombine.
/// Arrange: one single-key PublisherRoot call with SecondaryKey populated and one DualPrfCombine Q17gHybridKem call with SecondaryKey absent.
/// Act: invoke accept_kdf on both arrangements.
/// Assert: returns SecondaryKeyPresenceMismatch with operation_mode and secondary_key_present matching each mismatch.
#[test]
fn accept_kdf_refuses_secondary_key_presence_mismatch_across_modes() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let single_key_params = build_kdf_acceptance_params(KdfAcceptanceParamsOverrides::default());
    let single_key_with_secondary = build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
        slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
            secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            })),
            ..KdfSlotFormsOverrides::default()
        })),
    });
    let dual_prf_params = build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                operation_mode: Some(KdfOperationMode::DualPrfCombine),
                domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
                output_width: Some(KdfOutputWidthDescriptor::Bits256),
                target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                    secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                        declared_byte_length: KDF_OUTPUT_256_BYTES,
                    },
                }),
                ..KdfPlanParamsConstructorParamsOverrides::default()
            },
        )),
        ..KdfAcceptanceParamsOverrides::default()
    });
    let dual_prf_without_secondary =
        build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default());

    // Act
    let unexpected_secondary = accept_kdf(&deps, single_key_params, single_key_with_secondary);
    let missing_secondary = accept_kdf(&deps, dual_prf_params, dual_prf_without_secondary);

    // Assert
    assert_eq!(
        unexpected_secondary,
        Err(KdfCompositionRefusal::SecondaryKeyPresenceMismatch {
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
            secondary_key_present: true,
        })
    );
    assert_eq!(
        missing_secondary,
        Err(KdfCompositionRefusal::SecondaryKeyPresenceMismatch {
            operation_mode: KdfOperationMode::DualPrfCombine,
            secondary_key_present: false,
        })
    );
} // accept_kdf_refuses_secondary_key_presence_mismatch_across_modes
