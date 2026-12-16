//! Coverage-guided `libfuzzer-sys` fuzz target for `kdf_port::declaration` untrusted boundary intakes (`CR-05`, `CR-11`).

#![no_main]

use std::sync::Once;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use kdf_port::declaration::{
    BoundedStreamWidth, BoundedStreamWidthConstructorParams, CustomDomainLabel,
    CustomDomainLabelConstructorParams, KdfContextFormDescriptor, KdfContextKind,
    KdfCrashRepetition, KdfCrossSlotRelation, KdfCustomizationPolicy, KdfDeclarationDomain,
    KdfDomainProfile, KdfFinalityDeclaration, KdfIdentifier, KdfInheritedSlotProperty,
    KdfInputSlot, KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfMemberDeclaration,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode, KdfOutputFormDescriptor,
    KdfOutputKind, KdfOutputWidthDescriptor, KdfOutputWidthKind, KdfPlanParams,
    KdfPlanParamsConstructorParams, MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_OUTPUT_BYTES,
    MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_OUTPUT_BYTES, PLAINTEXT_ROOT_KEY_CUSTOMIZATION,
    RESERVED_PROTOCOL_DOMAIN_PREFIX, arb_malformed_custom_domain_label,
    arb_malformed_identifier_name, arb_malformed_stream_width_bytes, arb_malformed_wire_code,
    build_kdf_member_declaration_constructor_params,
    malformed_custom_domain_label_regression_fixtures,
    malformed_identifier_name_regression_fixtures, malformed_stream_width_regression_fixtures,
    malformed_wire_code_regression_fixtures,
};
use libfuzzer_sys::fuzz_target;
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

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn assert_unknown_name_rejected(candidate: &str) {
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

fn assert_bad_wire_code_rejected(domain: KdfDeclarationDomain, wire_code: u8) {
    let rejected = match domain {
        KdfDeclarationDomain::Domain => KdfDeclarationDomain::try_from_wire_code(wire_code).is_err(),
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
    assert!(rejected);
}

fn verify_regression_fixtures_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        for &fixture in malformed_identifier_name_regression_fixtures() {
            assert_unknown_name_rejected(fixture);
        }
        for domain in KdfDeclarationDomain::ALL {
            for &bad_code in malformed_wire_code_regression_fixtures(domain) {
                assert_bad_wire_code_rejected(domain, bad_code);
            }
        }
        for &bad_label in malformed_custom_domain_label_regression_fixtures() {
            assert!(
                CustomDomainLabel::try_new(CustomDomainLabelConstructorParams {
                    label: bad_label.to_owned(),
                })
                .is_err()
            );
        }
        for &bad_width in malformed_stream_width_regression_fixtures() {
            assert!(
                BoundedStreamWidth::try_new(BoundedStreamWidthConstructorParams {
                    byte_length: bad_width,
                })
                .is_err()
            );
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

fn exercise_identifiers_and_value_intakes(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(v) = KdfDeclarationDomain::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfIdentifier::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfOperationMode::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfInputSlot::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfDomainProfile::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfOutputWidthKind::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfKeyInputKind::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfContextKind::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfOutputKind::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfFinalityDeclaration::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfCrashRepetition::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfCrossSlotRelation::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = KdfInheritedSlotProperty::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(v) = KdfDeclarationDomain::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfIdentifier::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfOperationMode::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfInputSlot::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfDomainProfile::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfOutputWidthKind::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfKeyInputKind::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfContextKind::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfOutputKind::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfFinalityDeclaration::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfCrashRepetition::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfCrossSlotRelation::try_from_name(text) {
            assert_eq!(v.name(), text);
        }
        if let Ok(v) = KdfInheritedSlotProperty::try_from_name(text) {
            assert_eq!(v.name(), text);
        }

        if let Ok(label) = CustomDomainLabel::try_new(CustomDomainLabelConstructorParams {
            label: text.to_owned(),
        }) {
            assert!(
                (MIN_KDF_CUSTOMIZATION_BYTES..=MAX_KDF_CUSTOMIZATION_BYTES)
                    .contains(&label.as_bytes().len())
            );
            assert!(!label.as_str().starts_with(RESERVED_PROTOCOL_DOMAIN_PREFIX));
            assert_ne!(label.as_str(), PLAINTEXT_ROOT_KEY_CUSTOMIZATION);
        }
    }

    let raw_width = usize::try_from(u64::from_le_bytes(read_fixed_array::<8>(data, 0)))
        .unwrap_or(usize::MAX);
    if let Ok(width) = BoundedStreamWidth::try_new(BoundedStreamWidthConstructorParams {
        byte_length: raw_width,
    }) {
        assert!((MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES).contains(&width.byte_length()));
        assert_eq!(Some(width.bit_length()), width.byte_length().checked_mul(8));
    }
}

fn exercise_forms_plans_and_declarations(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let s3 = data.get(3).copied().unwrap_or(0);
    let raw_len = usize::from(u16::from_le_bytes(read_fixed_array::<2>(data, 4)));

    let key_form = match s0.checked_rem(4).unwrap_or(0) {
        0 => KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: raw_len,
            },
        },
        1 => KdfKeyInputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: raw_len,
            },
        },
        2 => KdfKeyInputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: raw_len,
                },
            },
        },
        _ => KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: select_from_slice(
                &EncapsulatedKeyFormDescriptor::ALL,
                s1,
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            ),
        },
    };
    let _ = key_form.validate();

    let cred = select_from_slice(&CredentialForm::ALL, s1, CredentialForm::C12MpCat5Asset);
    let wrap = select_from_slice(
        &SidecarWrapSuiteIdentifier::ALL,
        s2,
        SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    );
    let capsule = select_from_slice(
        &CapsuleFormDescriptor::ALL,
        s3,
        CapsuleFormDescriptor::AlternativeDDualEntitlement,
    );
    let ctx_form = if s0.checked_rem(2) == Some(0) {
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            credential_form: cred,
            wrap_suite: wrap,
        }
    } else {
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::EvmAbi,
            capsule_form: capsule,
        }
    };
    let _ = ctx_form.validate();

    let out_form = match s2.checked_rem(4).unwrap_or(0) {
        0 => KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: raw_len,
            },
        },
        1 => KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: raw_len,
            },
        },
        2 => KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: select_from_slice(
                &PieceGroupKeyFormDescriptor::ALL,
                s3,
                PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            ),
        },
        _ => KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: select_from_slice(
                &EncapsulatedKeyFormDescriptor::ALL,
                s1,
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            ),
        },
    };
    let _ = out_form.validate();

    let mode = select_from_slice(
        &KdfOperationMode::ALL,
        s0,
        KdfOperationMode::DomainSeparatedDerivation,
    );
    let profile = select_from_slice(
        &KdfDomainProfile::ALL,
        s1,
        KdfDomainProfile::PublisherRoot,
    );
    let width = match s3.checked_rem(3).unwrap_or(0) {
        0 => KdfOutputWidthDescriptor::Bits256,
        1 => KdfOutputWidthDescriptor::Bits384,
        _ => KdfOutputWidthDescriptor::Bits512,
    };
    let _ = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: mode,
        domain_profile: profile,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: width,
        target_output_form: out_form,
    });

    let member = select_from_slice(&KdfIdentifier::ALL, s0, KdfIdentifier::Kmac256);
    let finality = select_from_slice(
        &KdfFinalityDeclaration::ALL,
        s2,
        KdfFinalityDeclaration::NoIrreversibleEffect,
    );
    let crash = select_from_slice(
        &KdfCrashRepetition::ALL,
        s3,
        KdfCrashRepetition::StatelessDeterministic,
    );
    let decl_params = build_kdf_member_declaration_constructor_params(
        KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(member),
            min_key_bytes: Some(raw_len),
            finality: Some(finality),
            crash_repetition: Some(crash),
            ..Default::default()
        },
    );
    if let Ok(decl) = KdfMemberDeclaration::try_new(decl_params) {
        assert_eq!(decl.finality(), KdfFinalityDeclaration::NoIrreversibleEffect);
        assert_eq!(
            decl.crash_repetition(),
            KdfCrashRepetition::StatelessDeterministic
        );
    }
}

fn exercise_seeded_malformed_intakes(data: &[u8], seed: &[u8; 32]) {
    let selector = data.first().copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    if let Ok(tree) = arb_malformed_identifier_name().new_tree(&mut runner) {
        assert_unknown_name_rejected(&tree.current());
    }
    let domain = select_from_slice(
        &KdfDeclarationDomain::ALL,
        selector,
        KdfDeclarationDomain::Domain,
    );
    if let Ok(tree) = arb_malformed_wire_code(domain).new_tree(&mut runner) {
        assert_bad_wire_code_rejected(domain, tree.current());
    }
    if let Ok(tree) = arb_malformed_custom_domain_label().new_tree(&mut runner) {
        assert!(
            CustomDomainLabel::try_new(CustomDomainLabelConstructorParams {
                label: tree.current(),
            })
            .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_stream_width_bytes().new_tree(&mut runner) {
        assert!(
            BoundedStreamWidth::try_new(BoundedStreamWidthConstructorParams {
                byte_length: tree.current(),
            })
            .is_err()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    verify_regression_fixtures_once();
    let seed = derive_seed_32(data);
    exercise_identifiers_and_value_intakes(data);
    exercise_forms_plans_and_declarations(data);
    exercise_seeded_malformed_intakes(data, &seed);
});
