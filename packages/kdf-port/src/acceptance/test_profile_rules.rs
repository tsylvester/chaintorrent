//! Unit tests for `accept_kdf` profile context, output-kind, memory-only custody, and encapsulated-key input rules.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfContextKind,
    KdfDomainProfile, KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputKind, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides, build_kdf_plan_params,
    build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides,
    KdfCompositionRefusal, accept_kdf, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload,
};

/// Covers: CR-05, CR-11, BRANCH-DOMAIN-PROFILE-CONTEXT-MISMATCH, BRANCH-PROFILE-OUTPUT-KIND-DISALLOWED
/// Contract: accept_kdf confines DualKemCapsuleTranscript to AlternativeDDualKem, restricts KemEncapsulatedKey to public or sidecar transcripts, enforces mandatory profile context kinds, and restricts EncapsulatedKey and PieceGroupKey outputs to their permitted profiles.
/// Arrange: table of context-kind mismatches (PublisherPieceGroupKey, PublisherRoot with DualKemCapsuleTranscript, KemEncapsulatedKey with DeploymentPieceGroup) and disallowed output-kind plans (EncapsulatedKey on ParameterSetIssuanceSeed, PieceGroupKey on SidecarWrappingMask).
/// Act: evaluate accept_kdf over each profile context and output-kind violation.
/// Assert: returns ProfileContextKindMismatch or OutputKindDisallowedForProfile with exact expected fields.
#[test]
fn accept_kdf_refuses_profile_context_kind_mismatches_and_disallowed_output_kinds() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-DOMAIN-PROFILE-CONTEXT-MISMATCH: piece_group_profile_missing_deployment_piece_group_context",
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
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::ProfileContextKindMismatch {
                domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
                expected_context_kind: Some(KdfContextKind::DeploymentPieceGroup),
                actual_context_kind: KdfContextKind::BoundedPublicTranscript,
            },
        ),
        (
            "BRANCH-DOMAIN-PROFILE-CONTEXT-MISMATCH: dual_kem_capsule_transcript_on_non_dual_profile",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides::default()),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::DualKemCapsuleTranscript {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::ProfileContextKindMismatch {
                domain_profile: KdfDomainProfile::PublisherRoot,
                expected_context_kind: None,
                actual_context_kind: KdfContextKind::DualKemCapsuleTranscript,
            },
        ),
        (
            "BRANCH-DOMAIN-PROFILE-CONTEXT-MISMATCH: kem_encapsulated_key_with_deployment_piece_group_context",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                            },
                        ),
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
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::ProfileContextKindMismatch {
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                expected_context_kind: None,
                actual_context_kind: KdfContextKind::DeploymentPieceGroup,
            },
        ),
        (
            "BRANCH-PROFILE-OUTPUT-KIND-DISALLOWED: encapsulated_key_output_on_issuance_seed_profile",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::ParameterSetIssuanceSeed),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::OutputKindDisallowedForProfile {
                domain_profile: KdfDomainProfile::ParameterSetIssuanceSeed,
                output_kind: KdfOutputKind::SingleUseEncapsulatedKey,
            },
        ),
        (
            "BRANCH-PROFILE-OUTPUT-KIND-DISALLOWED: piece_group_key_output_on_sidecar_wrapping_mask_profile",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::SingleUsePieceGroupKey {
                            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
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
            KdfCompositionRefusal::OutputKindDisallowedForProfile {
                domain_profile: KdfDomainProfile::SidecarWrappingMask,
                output_kind: KdfOutputKind::SingleUsePieceGroupKey,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_profile_context_kind_mismatches_and_disallowed_output_kinds

/// Covers: CR-05, CR-11, BRANCH-EPHEMERAL-PROFILE-CUSTODY-PROTECTED-OUTPUT-FORBIDDEN, BRANCH-ENCAPSULATED-KEY-INPUT-DISALLOWED-FOR-PROFILE
/// Contract: accept_kdf refuses CustodyProtected outputs on ephemeral encryption/KEM/mask/pairing profiles and refuses EncapsulatedKey input wrappers outside SidecarWrappingMask, AlternativeDDualKem, CustomDerivationLabel, and CustomDualPrfLabel.
/// Arrange: ephemeral profiles targeting CustodyProtected MultiUseSecret/SingleUseSecret outputs and non-encapsulated-input profiles (KemEncapsulatedKey and Q17gHybridKem) receiving EncapsulatedKey inputs.
/// Act: invoke accept_kdf across each custody and encapsulated-input violation.
/// Assert: returns CustodyProtectedOutputForbiddenForProfile or EncapsulatedKeyInputDisallowedForProfile.
#[test]
fn accept_kdf_refuses_custody_protected_ephemeral_outputs_and_disallowed_encapsulated_key_inputs() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-EPHEMERAL-PROFILE-CUSTODY-PROTECTED-OUTPUT-FORBIDDEN: capsule_coins_custody_protected_multi_use_output",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::PieceGroupCapsuleCoins),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                                declared_byte_length: KDF_OUTPUT_512_BYTES,
                            },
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
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile {
                domain_profile: KdfDomainProfile::PieceGroupCapsuleCoins,
                material_kind: SecretMaterialKind::PublisherDerivationSeed,
            },
        ),
        (
            "BRANCH-EPHEMERAL-PROFILE-CUSTODY-PROTECTED-OUTPUT-FORBIDDEN: q17g_envelope_wrap_custody_protected_single_use_output",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::Q17gEnvelopeWrapKey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
                            single_use_form: SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::WrappingKey {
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
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile {
                domain_profile: KdfDomainProfile::Q17gEnvelopeWrapKey,
                material_kind: SecretMaterialKind::WrappingKey,
            },
        ),
        (
            "BRANCH-ENCAPSULATED-KEY-INPUT-DISALLOWED-FOR-PROFILE: kem_encapsulated_key_profile_with_encapsulated_primary_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                            },
                        ),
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
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile {
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                key_kind: KdfKeyInputKind::MultiUseEncapsulatedKey,
            },
        ),
        (
            "BRANCH-ENCAPSULATED-KEY-INPUT-DISALLOWED-FOR-PROFILE: q17g_hybrid_kem_with_encapsulated_secondary_key",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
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
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    secondary_key: Some(Some(
                        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                        },
                    )),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
                key_kind: KdfKeyInputKind::SingleUseEncapsulatedKey,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_custody_protected_ephemeral_outputs_and_disallowed_encapsulated_key_inputs
