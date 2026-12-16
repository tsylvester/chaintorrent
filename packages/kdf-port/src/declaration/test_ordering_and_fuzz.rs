//! Unit tests for `BRANCH-CLOSED-SET-ORDER` across all closed sets and value/descriptor bundles, plus persisted regression replay and seeded `proptest` malformed boundary-intake checks.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use super::{
    ALL_KEY_INPUT_KINDS, BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS,
    BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES, BLAKE3_KEYED_ACCEPTED_OPERATION_MODES,
    BLAKE3_KEYED_CROSS_SLOT_RELATIONS, BoundedStreamWidth,
    BoundedStreamWidthConstructorParamsOverrides, CustomDomainLabel,
    CustomDomainLabelConstructorParamsOverrides, KMAC256_ACCEPTED_CONTEXT_KINDS,
    KMAC256_ACCEPTED_DOMAIN_PROFILES, KMAC256_ACCEPTED_OPERATION_MODES,
    KMAC256_CROSS_SLOT_RELATIONS, KdfContextFormDescriptor, KdfContextKind, KdfCrashRepetition,
    KdfCrossSlotRelation, KdfCustomizationPolicy, KdfDeclarationDomain, KdfDomainProfile,
    KdfFinalityDeclaration, KdfIdentifier, KdfInheritedSlotProperty, KdfInputSlot,
    KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfMemberDeclarationConstructorParamsOverrides,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputKind, KdfOutputSlotInheritanceOverrides,
    KdfOutputWidthDescriptor, KdfOutputWidthKind, KdfPlanParamsConstructorParamsOverrides,
    KdfSlotFormsOverrides, arb_malformed_custom_domain_label, arb_malformed_identifier_name,
    arb_malformed_stream_width_bytes, arb_malformed_wire_code, build_bounded_stream_width,
    build_bounded_stream_width_constructor_params, build_custom_domain_label,
    build_custom_domain_label_constructor_params, build_kdf_member_declaration,
    build_kdf_output_slot_inheritance, build_kdf_plan_params, build_kdf_slot_forms,
    malformed_custom_domain_label_regression_fixtures,
    malformed_identifier_name_regression_fixtures, malformed_stream_width_regression_fixtures,
    malformed_wire_code_regression_fixtures,
};

fn assert_strictly_ascending_closed_set<T>(label: &str, all: &[T], code_of: fn(T) -> u8)
where
    T: Copy + std::fmt::Debug + Ord,
{
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must be strictly ascending under Ord ({:?} vs {:?})",
            pair[0],
            pair[1]
        );
        assert!(
            code_of(pair[0]) < code_of(pair[1]),
            "{label}: wire_code must be strictly ascending ({:?} vs {:?})",
            pair[0],
            pair[1]
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().collect();
    let collected_vec: Vec<T> = collected.into_iter().collect();
    assert_eq!(
        collected_vec.as_slice(),
        all,
        "{label}: BTreeSet iteration must match ALL"
    );
}

fn assert_strictly_ascending_slice<T: std::fmt::Debug + Ord>(label: &str, slice: &[T]) {
    for pair in slice.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: slice must be strictly ascending under Ord ({:?} vs {:?})",
            pair[0],
            pair[1]
        );
    }
}

/// Covers: CR-05, CR-11, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set enum, static capability slice, parameterized form descriptor, and ordered declaration/plan record in declaration orders strictly in declared variant and field order agreeing with ALL and wire_code.
/// Arrange: ALL slices for all thirteen closed identifier sets, all nine canonical static capability slices, and ordered variant/field sequences for parameterized descriptors and structs.
/// Act: compare adjacent elements through PartialOrd/Ord, BTreeSet collection, and wire_code projections.
/// Assert: every ALL slice and static capability slice is strictly ascending in Ord and wire_code, BTreeSet order matches ALL, and parameterized variants/records order by variant then by declared field.
#[test]
fn closed_sets_and_form_descriptors_order_strictly_by_all_wire_code_and_fields() {
    // Arrange
    let label_a = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some("alpha.v1".to_owned()),
    });
    let label_b = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some("beta.v1".to_owned()),
    });
    let width_96 = build_bounded_stream_width(BoundedStreamWidthConstructorParamsOverrides {
        byte_length: Some(96),
    });
    let width_128 = build_bounded_stream_width(BoundedStreamWidthConstructorParamsOverrides {
        byte_length: Some(128),
    });
    let key_variants = [
        KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 16,
            },
        },
        KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
        KdfKeyInputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            },
        },
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
    ];
    let context_variants = [
        KdfContextFormDescriptor::BoundedPublicTranscript,
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        },
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        },
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        },
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
        },
        KdfContextFormDescriptor::PairwiseSessionTranscript,
    ];
    let output_variants = [
        KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32,
            },
        },
        KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 64,
            },
        },
        KdfOutputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: 32,
                },
            },
        },
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
        KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
    ];
    let inh_a = build_kdf_output_slot_inheritance(KdfOutputSlotInheritanceOverrides {
        source_slot: Some(KdfInputSlot::PrimaryKey),
        property: Some(KdfInheritedSlotProperty::SingleUseIdentityScope),
    });
    let inh_b = build_kdf_output_slot_inheritance(KdfOutputSlotInheritanceOverrides {
        source_slot: Some(KdfInputSlot::DerivationContext),
        property: Some(KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity),
    });
    let slots_single = build_kdf_slot_forms(KdfSlotFormsOverrides {
        secondary_key: Some(None),
        ..Default::default()
    });
    let slots_dual = build_kdf_slot_forms(KdfSlotFormsOverrides {
        secondary_key: Some(Some(key_variants[0])),
        ..Default::default()
    });
    let plan_root = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PublisherRoot),
        ..Default::default()
    });
    let plan_asset = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::AssetSeed),
        ..Default::default()
    });
    let decl_kmac = build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        ..Default::default()
    });
    let decl_blake3 =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..Default::default()
        });

    // Act
    let inh_ordered = inh_a < inh_b;
    let slots_ordered = slots_single < slots_dual;
    let plan_ordered = plan_root < plan_asset;
    let decl_ordered = decl_kmac < decl_blake3;

    // Assert
    assert_strictly_ascending_closed_set(
        "KdfDeclarationDomain",
        &KdfDeclarationDomain::ALL,
        KdfDeclarationDomain::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfIdentifier",
        &KdfIdentifier::ALL,
        KdfIdentifier::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfOperationMode",
        &KdfOperationMode::ALL,
        KdfOperationMode::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfInputSlot",
        &KdfInputSlot::ALL,
        KdfInputSlot::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfDomainProfile",
        &KdfDomainProfile::ALL,
        KdfDomainProfile::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfOutputWidthKind",
        &KdfOutputWidthKind::ALL,
        KdfOutputWidthKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfKeyInputKind",
        &KdfKeyInputKind::ALL,
        KdfKeyInputKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfContextKind",
        &KdfContextKind::ALL,
        KdfContextKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfOutputKind",
        &KdfOutputKind::ALL,
        KdfOutputKind::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfFinalityDeclaration",
        &KdfFinalityDeclaration::ALL,
        KdfFinalityDeclaration::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfCrashRepetition",
        &KdfCrashRepetition::ALL,
        KdfCrashRepetition::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfCrossSlotRelation",
        &KdfCrossSlotRelation::ALL,
        KdfCrossSlotRelation::wire_code,
    );
    assert_strictly_ascending_closed_set(
        "KdfInheritedSlotProperty",
        &KdfInheritedSlotProperty::ALL,
        KdfInheritedSlotProperty::wire_code,
    );

    assert_strictly_ascending_slice(
        "KMAC256_ACCEPTED_OPERATION_MODES",
        KMAC256_ACCEPTED_OPERATION_MODES,
    );
    assert_strictly_ascending_slice(
        "BLAKE3_KEYED_ACCEPTED_OPERATION_MODES",
        BLAKE3_KEYED_ACCEPTED_OPERATION_MODES,
    );
    assert_strictly_ascending_slice(
        "KMAC256_ACCEPTED_DOMAIN_PROFILES",
        KMAC256_ACCEPTED_DOMAIN_PROFILES,
    );
    assert_strictly_ascending_slice(
        "BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES",
        BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES,
    );
    assert_strictly_ascending_slice("ALL_KEY_INPUT_KINDS", ALL_KEY_INPUT_KINDS);
    assert_strictly_ascending_slice(
        "KMAC256_ACCEPTED_CONTEXT_KINDS",
        KMAC256_ACCEPTED_CONTEXT_KINDS,
    );
    assert_strictly_ascending_slice(
        "BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS",
        BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS,
    );
    assert_strictly_ascending_slice("KMAC256_CROSS_SLOT_RELATIONS", KMAC256_CROSS_SLOT_RELATIONS);
    assert_strictly_ascending_slice(
        "BLAKE3_KEYED_CROSS_SLOT_RELATIONS",
        BLAKE3_KEYED_CROSS_SLOT_RELATIONS,
    );
    assert_strictly_ascending_slice(
        "KdfCustomizationPolicy",
        &[
            KdfCustomizationPolicy::ProtocolDefault,
            KdfCustomizationPolicy::Custom(label_a),
            KdfCustomizationPolicy::Custom(label_b),
        ],
    );
    assert_strictly_ascending_slice(
        "KdfOutputWidthDescriptor",
        &[
            KdfOutputWidthDescriptor::Bits256,
            KdfOutputWidthDescriptor::Bits384,
            KdfOutputWidthDescriptor::Bits512,
            KdfOutputWidthDescriptor::BoundedStream(width_96),
            KdfOutputWidthDescriptor::BoundedStream(width_128),
        ],
    );
    assert_strictly_ascending_slice("KdfKeyInputFormDescriptor", &key_variants);
    assert_strictly_ascending_slice("KdfContextFormDescriptor", &context_variants);
    assert_strictly_ascending_slice("KdfOutputFormDescriptor", &output_variants);
    assert!(inh_ordered);
    assert!(slots_ordered);
    assert!(plan_ordered);
    assert!(decl_ordered);
} // closed_sets_and_form_descriptors_order_strictly_by_all_wire_code_and_fields

fn assert_unknown_name_rejected_across_all_domains(candidate: &str) {
    assert!(KdfDeclarationDomain::try_from_name(candidate).is_err());
    assert!(KdfIdentifier::try_from_name(candidate).is_err());
    assert!(KdfOperationMode::try_from_name(candidate).is_err());
    assert!(KdfInputSlot::try_from_name(candidate).is_err());
    assert!(KdfDomainProfile::try_from_name(candidate).is_err());
    assert!(KdfOutputWidthKind::try_from_name(candidate).is_err());
    assert!(KdfKeyInputKind::try_from_name(candidate).is_err());
    assert!(KdfContextKind::try_from_name(candidate).is_err());
    assert!(KdfOutputKind::try_from_name(candidate).is_err());
    assert!(KdfFinalityDeclaration::try_from_name(candidate).is_err());
    assert!(KdfCrashRepetition::try_from_name(candidate).is_err());
    assert!(KdfCrossSlotRelation::try_from_name(candidate).is_err());
    assert!(KdfInheritedSlotProperty::try_from_name(candidate).is_err());
}

fn assert_wire_code_rejected_for_domain(domain: KdfDeclarationDomain, wire_code: u8) {
    let rejected = match domain {
        KdfDeclarationDomain::Domain => {
            KdfDeclarationDomain::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::Member => KdfIdentifier::try_from_wire_code(wire_code).is_err(),
        KdfDeclarationDomain::OperationMode => {
            KdfOperationMode::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::InputSlot => KdfInputSlot::try_from_wire_code(wire_code).is_err(),
        KdfDeclarationDomain::DomainProfile => {
            KdfDomainProfile::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::OutputWidthKind => {
            KdfOutputWidthKind::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::KeyInputKind => {
            KdfKeyInputKind::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::ContextKind => KdfContextKind::try_from_wire_code(wire_code).is_err(),
        KdfDeclarationDomain::OutputKind => KdfOutputKind::try_from_wire_code(wire_code).is_err(),
        KdfDeclarationDomain::Finality => {
            KdfFinalityDeclaration::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::CrashRepetition => {
            KdfCrashRepetition::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::CrossSlotRelation => {
            KdfCrossSlotRelation::try_from_wire_code(wire_code).is_err()
        }
        KdfDeclarationDomain::InheritedProperty => {
            KdfInheritedSlotProperty::try_from_wire_code(wire_code).is_err()
        }
    };
    assert!(
        rejected,
        "expected wire_code {wire_code} refused on {domain:?}"
    );
}

/// Covers: CR-05, CR-11, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CUSTOM-DOMAIN-INVALID-ASCII, BRANCH-STREAM-WIDTH-BELOW-MINIMUM
/// Contract: persisted minimal malformed boundary-intake regression fixtures and deterministic seeded proptest malformed generators are refused across every boundary intake in declaration.
/// Arrange: persisted regression fixture slices and deterministic ChaCha-seeded TestRunner over arb_malformed_identifier_name, arb_malformed_wire_code, arb_malformed_custom_domain_label, and arb_malformed_stream_width_bytes.
/// Act: replay every persisted regression fixture first, then sample 32 deterministic proptest cases per malformed intake strategy.
/// Assert: every persisted fixture and every generated malformed candidate returns Err across try_from_name, try_from_wire_code, CustomDomainLabel::try_new, and BoundedStreamWidth::try_new.
#[test]
fn persisted_regression_fixtures_and_seeded_malformed_intakes_fail_closed() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 32,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4B_u8; 32]),
    );
    let name_strategy = arb_malformed_identifier_name();
    let label_strategy = arb_malformed_custom_domain_label();
    let width_strategy = arb_malformed_stream_width_bytes();

    // Act
    let regression_label_results: Vec<(&str, bool)> =
        malformed_custom_domain_label_regression_fixtures()
            .iter()
            .map(|&bad_label| {
                let params = build_custom_domain_label_constructor_params(
                    CustomDomainLabelConstructorParamsOverrides {
                        label: Some(bad_label.to_owned()),
                    },
                );
                (bad_label, CustomDomainLabel::try_new(params).is_err())
            })
            .collect();
    let regression_width_results: Vec<(usize, bool)> = malformed_stream_width_regression_fixtures()
        .iter()
        .map(|&bad_width| {
            let params = build_bounded_stream_width_constructor_params(
                BoundedStreamWidthConstructorParamsOverrides {
                    byte_length: Some(bad_width),
                },
            );
            (bad_width, BoundedStreamWidth::try_new(params).is_err())
        })
        .collect();

    // Assert
    for &fixture in malformed_identifier_name_regression_fixtures() {
        assert_unknown_name_rejected_across_all_domains(fixture);
    }
    for domain in KdfDeclarationDomain::ALL {
        for &bad_code in malformed_wire_code_regression_fixtures(domain) {
            assert_wire_code_rejected_for_domain(domain, bad_code);
        }
    }
    for (bad_label, failed_closed) in regression_label_results {
        assert!(
            failed_closed,
            "regression label {bad_label:?} must fail closed"
        );
    }
    for (bad_width, failed_closed) in regression_width_results {
        assert!(
            failed_closed,
            "regression width {bad_width} must fail closed"
        );
    }

    for _ in 0..32 {
        let bad_name = name_strategy
            .new_tree(&mut runner)
            .expect("malformed identifier name tree")
            .current();
        assert_unknown_name_rejected_across_all_domains(&bad_name);

        let bad_label = label_strategy
            .new_tree(&mut runner)
            .expect("malformed custom domain label tree")
            .current();
        assert!(
            CustomDomainLabel::try_new(build_custom_domain_label_constructor_params(
                CustomDomainLabelConstructorParamsOverrides {
                    label: Some(bad_label),
                },
            ))
            .is_err()
        );

        let bad_width = width_strategy
            .new_tree(&mut runner)
            .expect("malformed stream width tree")
            .current();
        assert!(
            BoundedStreamWidth::try_new(build_bounded_stream_width_constructor_params(
                BoundedStreamWidthConstructorParamsOverrides {
                    byte_length: Some(bad_width),
                },
            ))
            .is_err()
        );
    }

    for domain in KdfDeclarationDomain::ALL {
        let code_strategy = arb_malformed_wire_code(domain);
        for _ in 0..8 {
            let bad_code = code_strategy
                .new_tree(&mut runner)
                .expect("malformed wire code tree")
                .current();
            assert_wire_code_rejected_for_domain(domain, bad_code);
        }
    }
} // persisted_regression_fixtures_and_seeded_malformed_intakes_fail_closed
