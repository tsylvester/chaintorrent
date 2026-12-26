//! Unit tests for `KdfInvocationKind` and `KdfPortParams`.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, BN254_GT_ENCAPSULATED_KEY_BYTES,
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;

use crate::declaration::{
    BoundedStreamWidthConstructorParamsOverrides, CustomDomainLabelConstructorParamsOverrides,
    KDF_OUTPUT_256_BYTES, KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, PUBLISHER_ROOT_CUSTOMIZATION,
    build_bounded_stream_width, build_custom_domain_label, build_kdf_plan_params,
};

use super::{KdfInvocationKind, KdfPortParamsOverrides, build_kdf_port_params};

/// Covers: CR-05@v2, CR-11, BRANCH-INVOCATION-KIND-METADATA-AND-ORDER
/// Contract: KdfInvocationKind exposes canonical snake-case spellings and strictly ascending nonzero u8 wire codes across ALL and BTreeSet, and KdfPortParams orders deterministically by plan_params.
/// Arrange: KdfInvocationKind::ALL and two distinct KdfPortParams values built for PublisherRoot and AssetSeed.
/// Act: inspect name(), wire_code(), ALL ordering, BTreeSet ordering, and KdfPortParams::cmp.
/// Assert: Fresh maps to ("fresh", 1_u8), ResumeByKey maps to ("resume_by_key", 2_u8), 0_u8 is absent, ALL and BTreeSet ascend strictly, and KdfPortParams orders PublisherRoot before AssetSeed.
#[test]
fn invocation_kind_metadata_wire_codes_and_closed_set_ordering() {
    // Arrange
    let publisher_params = build_kdf_port_params(KdfPortParamsOverrides::default());
    let asset_params = build_kdf_port_params(KdfPortParamsOverrides {
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                domain_profile: Some(KdfDomainProfile::AssetSeed),
                ..KdfPlanParamsConstructorParamsOverrides::default()
            },
        )),
    });

    // Act
    let ordered_kinds: BTreeSet<KdfInvocationKind> = KdfInvocationKind::ALL.into_iter().collect();
    let ordered_params: BTreeSet<_> = [asset_params.clone(), publisher_params.clone()]
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        KdfInvocationKind::ALL,
        [KdfInvocationKind::Fresh, KdfInvocationKind::ResumeByKey]
    );
    assert_eq!(KdfInvocationKind::Fresh.name(), "fresh");
    assert_eq!(KdfInvocationKind::ResumeByKey.name(), "resume_by_key");
    assert_eq!(KdfInvocationKind::Fresh.wire_code(), 1_u8);
    assert_eq!(KdfInvocationKind::ResumeByKey.wire_code(), 2_u8);
    assert!(
        KdfInvocationKind::ALL
            .iter()
            .all(|kind| kind.wire_code() != 0_u8)
    );
    assert!(KdfInvocationKind::Fresh < KdfInvocationKind::ResumeByKey);
    assert!(KdfInvocationKind::Fresh.wire_code() < KdfInvocationKind::ResumeByKey.wire_code());
    assert_eq!(
        ordered_kinds.into_iter().collect::<Vec<_>>(),
        KdfInvocationKind::ALL.to_vec()
    );
    assert_eq!(
        ordered_params.into_iter().collect::<Vec<_>>(),
        vec![publisher_params, asset_params]
    );
} // invocation_kind_metadata_wire_codes_and_closed_set_ordering

/// Covers: CR-05@v2, CR-11, BRANCH-PORT-PARAMS-PROJECTIONS-AND-KMAC256-ADMISSION
/// Contract: KdfPortParams delegates every plan-parameter accessor to plan_params and admits Kmac256 / SuiteKdfIdentifier::Kmac256 across single-key, custom-label, post-quantum, and dual-PRF plans.
/// Arrange: KdfPortParams instances for PublisherRoot, CustomDerivationLabel with a bounded stream width, and AlternativeDDualKem dual-PRF combining.
/// Act: evaluate plan-parameter projections, admits_member(Kmac256), and admits_suite_kdf(SuiteKdfIdentifier::Kmac256) on each instance.
/// Assert: every projection matches its independent expected plan-parameter value and Kmac256 is admitted on all three plans.
#[test]
fn port_params_projects_plan_parameters_and_admits_kmac256_on_all_plans() {
    // Arrange
    let default_params = build_kdf_port_params(KdfPortParamsOverrides::default());
    let custom_label = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some("app.stream-derivation.v1".to_owned()),
    });
    let stream_width = build_bounded_stream_width(BoundedStreamWidthConstructorParamsOverrides {
        byte_length: Some(96_usize),
    });
    let custom_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DomainSeparatedDerivation),
        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(custom_label)),
        output_width: Some(KdfOutputWidthDescriptor::BoundedStream(stream_width)),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 96_usize,
            },
        }),
    });
    let custom_params = build_kdf_port_params(KdfPortParamsOverrides {
        plan_params: Some(custom_plan),
    });
    let expected_custom_policy = KdfCustomizationPolicy::Custom(build_custom_domain_label(
        CustomDomainLabelConstructorParamsOverrides {
            label: Some("app.stream-derivation.v1".to_owned()),
        },
    ));
    let expected_custom_target_form = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 96_usize,
        },
    };
    let dual_params = build_kdf_port_params(KdfPortParamsOverrides {
        plan_params: Some(build_kdf_plan_params(
            KdfPlanParamsConstructorParamsOverrides {
                operation_mode: Some(KdfOperationMode::DualPrfCombine),
                domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                customization_policy: Some(KdfCustomizationPolicy::ProtocolDefault),
                output_width: Some(KdfOutputWidthDescriptor::Bits512),
                target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form:
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                }),
            },
        )),
    });

    // Act
    let kmac_admissions = [&default_params, &custom_params, &dual_params].map(|params| {
        (
            params.admits_member(KdfIdentifier::Kmac256),
            params.admits_suite_kdf(SuiteKdfIdentifier::Kmac256),
        )
    });

    // Assert
    assert_eq!(
        default_params.operation_mode(),
        KdfOperationMode::DomainSeparatedDerivation
    );
    assert_eq!(
        default_params.domain_profile(),
        KdfDomainProfile::PublisherRoot
    );
    assert_eq!(
        default_params.customization_policy(),
        &KdfCustomizationPolicy::ProtocolDefault
    );
    assert_eq!(
        default_params.effective_customization_label(),
        PUBLISHER_ROOT_CUSTOMIZATION
    );
    assert_eq!(
        default_params.effective_customization_bytes(),
        PUBLISHER_ROOT_CUSTOMIZATION.as_bytes()
    );
    assert_eq!(
        default_params.output_width(),
        KdfOutputWidthDescriptor::Bits512
    );
    assert_eq!(
        custom_params.customization_policy(),
        &expected_custom_policy
    );
    assert_eq!(
        custom_params.effective_customization_label(),
        "app.stream-derivation.v1"
    );
    assert_eq!(
        custom_params.effective_customization_bytes(),
        b"app.stream-derivation.v1"
    );
    assert_eq!(
        custom_params.target_output_form(),
        expected_custom_target_form
    );
    assert_eq!(kmac_admissions, [(true, true), (true, true), (true, true)]);
} // port_params_projects_plan_parameters_and_admits_kmac256_on_all_plans

/// Covers: CR-05@v2, CR-11, BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT
/// Contract: KdfPortParams admits Blake3Keyed and SuiteKdfIdentifier::Blake3Keyed strictly on classical-eligible single-key plans with None or classical pairing output capability, refusing DualPrfCombine, post-quantum profiles, and lattice/hybrid output forms.
/// Arrange: a table of KdfPortParams covering PublisherPieceGroupKey, BLS12-381 and BN254 custom derivations, KemEncapsulatedKey, HolderCustodySubkey, ModuleLweCat5 custom derivation, and AlternativeDDualKem.
/// Act: evaluate admits_member(Blake3Keyed) and admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed) across every row.
/// Assert: every classical single-key row returns true and every post-quantum, dual-PRF, or lattice/hybrid output row returns false.
#[test]
fn port_params_confines_classical_blake3_to_classical_single_key_plans() {
    // Arrange
    let cases = [
        (
            "BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT: classical piece-group key",
            build_kdf_port_params(KdfPortParamsOverrides {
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
            }),
            true,
        ),
        (
            "BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT: classical BLS12-381 output",
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
                        customization_policy: Some(KdfCustomizationPolicy::Custom(
                            build_custom_domain_label(
                                CustomDomainLabelConstructorParamsOverrides::default(),
                            ),
                        )),
                        output_width: Some(KdfOutputWidthDescriptor::BoundedStream(
                            build_bounded_stream_width(
                                BoundedStreamWidthConstructorParamsOverrides {
                                    byte_length: Some(BLS12_381_GT_ENCAPSULATED_KEY_BYTES),
                                },
                            ),
                        )),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
            }),
            true,
        ),
        (
            "BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT: classical BN254 output",
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
                        customization_policy: Some(KdfCustomizationPolicy::Custom(
                            build_custom_domain_label(
                                CustomDomainLabelConstructorParamsOverrides::default(),
                            ),
                        )),
                        output_width: Some(KdfOutputWidthDescriptor::BoundedStream(
                            build_bounded_stream_width(
                                BoundedStreamWidthConstructorParamsOverrides {
                                    byte_length: Some(BN254_GT_ENCAPSULATED_KEY_BYTES),
                                },
                            ),
                        )),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
            }),
            true,
        ),
        (
            "BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT: post-quantum profile KemEncapsulatedKey",
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits512),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
            }),
            false,
        ),
        (
            "BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT: post-quantum profile HolderCustodySubkey",
            build_kdf_port_params(KdfPortParamsOverrides {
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
            }),
            false,
        ),
        (
            "BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT: lattice output under CustomDerivationLabel",
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
                        customization_policy: Some(KdfCustomizationPolicy::Custom(
                            build_custom_domain_label(
                                CustomDomainLabelConstructorParamsOverrides::default(),
                            ),
                        )),
                        output_width: Some(KdfOutputWidthDescriptor::Bits512),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
            }),
            false,
        ),
        (
            "BRANCH-PORT-PARAMS-CLASSICAL-BLAKE3-CONFINEMENT: dual-PRF AlternativeDDualKem",
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        operation_mode: Some(KdfOperationMode::DualPrfCombine),
                        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
                        output_width: Some(KdfOutputWidthDescriptor::Bits512),
                        target_output_form: Some(
                            KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                                encapsulated_key_form:
                                    EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                            },
                        ),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
            }),
            false,
        ),
    ];

    // Act
    let evaluated = cases.map(|(case_name, params, expected)| {
        (
            case_name,
            params.admits_member(KdfIdentifier::Blake3Keyed),
            params.admits_suite_kdf(SuiteKdfIdentifier::Blake3Keyed),
            expected,
        )
    });

    // Assert
    for (case_name, member_admitted, suite_admitted, expected) in evaluated {
        assert_eq!(member_admitted, expected, "{case_name}");
        assert_eq!(suite_admitted, expected, "{case_name}");
    }
} // port_params_confines_classical_blake3_to_classical_single_key_plans
