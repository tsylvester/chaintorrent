//! Unit tests for `accept_kdf` input-key kind/length member bounds, context-kind membership, and deterministic context-capacity ceilings.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::piece_geometry::{
    CounterLayout, GROUP_INDEX_MAX_ENCODED_BYTES, GroupIndexForm,
};

use crate::declaration::{
    CustomDomainLabelConstructorParamsOverrides, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES,
    KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfContextKind, KdfCustomizationPolicy,
    KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfKeyInputFormDescriptor, KdfKeyInputKind,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides,
    build_custom_domain_label, build_kdf_member_declaration, build_kdf_plan_params,
    build_kdf_slot_forms,
};

use super::{
    BOUNDED_PUBLIC_TRANSCRIPT_MIN_CONTEXT_BYTES, DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES,
    DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES, KdfAcceptanceDepsOverrides,
    KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides, KdfCompositionRefusal,
    PAIRWISE_SESSION_TRANSCRIPT_MIN_CONTEXT_BYTES, SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES,
    accept_kdf, build_kdf_acceptance_deps, build_kdf_acceptance_params,
    build_kdf_acceptance_payload,
};

/// Covers: CR-05, BRANCH-UNACCEPTED-KEY-INPUT-KIND, BRANCH-KEY-LENGTH-OUT-OF-MEMBER-BOUNDS
/// Contract: accept_kdf enforces member primary and secondary key-kind capability sets and key byte bounds in PrimaryKey-before-SecondaryKey order.
/// Arrange: DualPrfCombine Q17gHybridKem plans with narrowed member declarations restricting accepted key kinds and key byte lengths on PrimaryKey and SecondaryKey.
/// Act: invoke accept_kdf across primary and secondary key-kind and key-length boundary violations.
/// Assert: returns KeyKindNotAdmitted or KeyLengthOutOfMemberBounds naming the exact offending KdfInputSlot and bounds.
#[test]
fn accept_kdf_refuses_unaccepted_key_kinds_and_out_of_bounds_key_lengths_in_slot_order() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let multi_only: BTreeSet<KdfKeyInputKind> =
        [KdfKeyInputKind::MultiUseSecret].into_iter().collect();
    let single_32 = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
    };
    let single_48 = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: KDF_OUTPUT_384_BYTES,
            },
        },
    };
    let multi_32 = KdfKeyInputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };
    let multi_64 = KdfKeyInputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: KDF_OUTPUT_512_BYTES,
        },
    };
    let cases = [
        (
            "BRANCH-UNACCEPTED-KEY-INPUT-KIND: primary_key_kind_not_admitted_takes_precedence",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        accepted_primary_key_kinds: Some(multi_only.clone()),
                        accepted_secondary_key_kinds: Some(multi_only.clone()),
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
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(single_32),
                    secondary_key: Some(Some(single_48)),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::KeyKindNotAdmitted {
                member: KdfIdentifier::Kmac256,
                slot: KdfInputSlot::PrimaryKey,
                key_kind: KdfKeyInputKind::SingleUseSecret,
            },
        ),
        (
            "BRANCH-UNACCEPTED-KEY-INPUT-KIND: secondary_key_kind_not_admitted",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        accepted_secondary_key_kinds: Some(multi_only),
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
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(multi_32),
                    secondary_key: Some(Some(single_48)),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::KeyKindNotAdmitted {
                member: KdfIdentifier::Kmac256,
                slot: KdfInputSlot::SecondaryKey,
                key_kind: KdfKeyInputKind::SingleUseSecret,
            },
        ),
        (
            "BRANCH-KEY-LENGTH-OUT-OF-MEMBER-BOUNDS: primary_key_length_below_member_minimum_takes_precedence",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        min_key_bytes: Some(40),
                        max_key_bytes: Some(48),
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
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(multi_32),
                    secondary_key: Some(Some(multi_64)),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::KeyLengthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                slot: KdfInputSlot::PrimaryKey,
                actual_bytes: 32,
                min_bytes: 40,
                max_bytes: 48,
            },
        ),
        (
            "BRANCH-KEY-LENGTH-OUT-OF-MEMBER-BOUNDS: secondary_key_length_above_member_maximum",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        min_key_bytes: Some(32),
                        max_key_bytes: Some(48),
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
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(multi_32),
                    secondary_key: Some(Some(multi_64)),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::KeyLengthOutOfMemberBounds {
                member: KdfIdentifier::Kmac256,
                slot: KdfInputSlot::SecondaryKey,
                actual_bytes: 64,
                min_bytes: 32,
                max_bytes: 48,
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_refuses_unaccepted_key_kinds_and_out_of_bounds_key_lengths_in_slot_order

/// Covers: CR-05, CR-11, BRANCH-UNACCEPTED-CONTEXT-KIND, BRANCH-CONTEXT-EXCEEDS-MEMBER-CAPACITY
/// Contract: accept_kdf verifies context-capacity constants from upstream product ceilings, refuses unaccepted context kinds, and refuses context forms whose deterministic minimum byte capacity exceeds max_context_bytes.
/// Arrange: Blake3Keyed CustomDerivationLabel over PairwiseSessionTranscript (unaccepted context kind) and narrowed Kmac256 max_context_bytes ceilings one byte below DeploymentPieceGroup (98), SidecarParameterSetGroup (163), and DualKemCapsuleTranscript (136_292).
/// Act: evaluate constant arithmetic identities and invoke accept_kdf across all four context-kind and capacity-ceiling cases.
/// Assert: constants equal (0, 1, 98, 163, 136_292) via checked addition, unaccepted context returns ContextKindNotAdmitted, and over-ceiling contexts return ContextFormExceedsMemberCeiling.
#[test]
fn accept_kdf_enforces_context_kind_membership_and_deterministic_context_capacity_ceilings() {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let custom_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(build_custom_domain_label(
            CustomDomainLabelConstructorParamsOverrides::default(),
        ))),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let cases = [
        (
            "BRANCH-UNACCEPTED-CONTEXT-KIND: blake3_unaccepted_pairwise_session_context",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        member: Some(KdfIdentifier::Blake3Keyed),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(custom_plan.clone()),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::ContextKindNotAdmitted {
                member: KdfIdentifier::Blake3Keyed,
                context_kind: KdfContextKind::PairwiseSessionTranscript,
            },
        ),
        (
            "BRANCH-CONTEXT-EXCEEDS-MEMBER-CAPACITY: piece_group_context_exceeds_97_byte_ceiling",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        max_context_bytes: Some(97),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(custom_plan.clone()),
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
            KdfCompositionRefusal::ContextFormExceedsMemberCeiling {
                member: KdfIdentifier::Kmac256,
                context_kind: KdfContextKind::DeploymentPieceGroup,
                required_capacity_bytes: 98,
                max_context_bytes: 97,
            },
        ),
        (
            "BRANCH-CONTEXT-EXCEEDS-MEMBER-CAPACITY: sidecar_context_exceeds_162_byte_ceiling",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        max_context_bytes: Some(162),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(custom_plan),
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
            KdfCompositionRefusal::ContextFormExceedsMemberCeiling {
                member: KdfIdentifier::Kmac256,
                context_kind: KdfContextKind::SidecarParameterSetGroup,
                required_capacity_bytes: 163,
                max_context_bytes: 162,
            },
        ),
        (
            "BRANCH-CONTEXT-EXCEEDS-MEMBER-CAPACITY: dual_kem_capsule_context_exceeds_136291_byte_ceiling",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                declaration: Some(build_kdf_member_declaration(
                    KdfMemberDeclarationConstructorParamsOverrides {
                        max_context_bytes: Some(136_291),
                        ..KdfMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        operation_mode: Some(KdfOperationMode::DualPrfCombine),
                        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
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
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: KDF_OUTPUT_512_BYTES,
                        },
                    })),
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
            KdfCompositionRefusal::ContextFormExceedsMemberCeiling {
                member: KdfIdentifier::Kmac256,
                context_kind: KdfContextKind::DualKemCapsuleTranscript,
                required_capacity_bytes: 136_292,
                max_context_bytes: 136_291,
            },
        ),
    ];

    // Act
    let computed_piece_group_bytes =
        VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES.checked_add(GROUP_INDEX_MAX_ENCODED_BYTES);
    let computed_sidecar_bytes = DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES
        .checked_add(VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES);
    let computed_dual_kem_bytes = SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES
        .checked_add(MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES);

    // Assert
    assert_eq!(BOUNDED_PUBLIC_TRANSCRIPT_MIN_CONTEXT_BYTES, 0);
    assert_eq!(PAIRWISE_SESSION_TRANSCRIPT_MIN_CONTEXT_BYTES, 1);
    assert_eq!(
        computed_piece_group_bytes,
        Some(DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES)
    );
    assert_eq!(DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES, 98);
    assert_eq!(
        computed_sidecar_bytes,
        Some(SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES)
    );
    assert_eq!(SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES, 163);
    assert_eq!(
        computed_dual_kem_bytes,
        Some(DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES)
    );
    assert_eq!(DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES, 136_292);

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_enforces_context_kind_membership_and_deterministic_context_capacity_ceilings
