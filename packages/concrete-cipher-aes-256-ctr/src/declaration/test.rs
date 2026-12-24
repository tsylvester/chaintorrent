//! Unit tests for static `AES-256-CTR` `64/64` payload-cipher member declaration (`CR-01`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use cipher_port::declaration::{
    AES_256_KEY_BYTES, AES_CTR_64_64_MAX_COUNTER_VALUE, AES_CTR_COUNTER_BLOCK_BYTES,
    CIPHER_BLOCK_BYTES, CIPHER_IV_64_ENCODED_BYTES, CipherCrashRepetitionBehavior,
    CipherCrossSlotRelation, CipherEffectPosture, CipherIdentifier, CipherInheritedProperty,
    CipherInnerSelectionPolicy, CipherInputSlot, CipherIvFormDescriptor,
    CipherIvSlotFormDescriptor, CipherKeySlotFormDescriptor, CipherOutputInheritanceRuleOverrides,
    CipherOutputSlot, CipherSliceFormDescriptor, MAX_CIPHER_SLICE_BYTES,
    build_cipher_output_inheritance_rule,
};
use protocol_products::capsule_and_key_forms::AES_256_PIECE_GROUP_KEY_BYTES;
use protocol_products::compatibility_suite::{AES_CTR_64_IV_BYTES, SuitePayloadCipherIdentifier};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    CounterLayout, ExtentWireWidth, PieceGeometryForm,
};

use crate::settings::{Aes256CtrSettingsOverrides, build_aes_256_ctr_settings};

use super::{
    AES_256_CTR_BLOCK_BYTES, AES_256_CTR_COUNTER_BLOCK_BYTES, AES_256_CTR_COUNTER_LAYOUT,
    AES_256_CTR_CRASH_REPETITION, AES_256_CTR_EFFECT_POSTURE, AES_256_CTR_INNER_SELECTION_POLICY,
    AES_256_CTR_IV_BYTES, AES_256_CTR_IV_ENCODED_BYTES, AES_256_CTR_KEY_BYTES,
    AES_256_CTR_KEY_CUSTODY_CLASS, AES_256_CTR_KEY_MATERIAL_KIND,
    AES_256_CTR_MAX_ADDRESSABLE_BYTES, AES_256_CTR_MAX_BLOCKS, AES_256_CTR_MAX_COUNTER_VALUE,
    AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES, AES_256_CTR_MEMBER_IDENTIFIER,
    AES_256_CTR_SINGLE_USE_IV_FORM, AES_256_CTR_SINGLE_USE_IV_MATERIAL_KIND,
    AES_256_CTR_SINGLE_USE_IV_SCOPE, AES_256_CTR_SUITE_PAYLOAD_CIPHER,
    Aes256CtrDeclarationOverrides, DeclareAes256CtrDepsOverrides, DeclareAes256CtrFn,
    DeclareAes256CtrParamsOverrides, DeclareAes256CtrPayloadOverrides,
    DeclareAes256CtrSuccessReturnOverrides, build_aes_256_ctr_declaration,
    build_declare_aes_256_ctr_deps, build_declare_aes_256_ctr_params,
    build_declare_aes_256_ctr_payload, build_declare_aes_256_ctr_success_return,
    declare_aes_256_ctr, mock_declare_aes_256_ctr,
};

/// Covers: CR-01, BRANCH-DECLARE-AES-256-CTR-VALID
/// Contract: every exported AES_256_CTR_* constant matches its fixed CR-01 64/64 upstream identity, width, counter-extent, custody, and posture definition.
/// Arrange: fixed upstream CR-01 constants from cipher-port, protocol-products, and boundary-wrappers.
/// Act: compare all twenty exported AES_256_CTR_* constants against their upstream definitions and exact numeric widths.
/// Assert: every identity, layout, byte width, counter ceiling, custody classification, single-use IV descriptor, and posture constant matches exactly.
#[test]
fn fixed_constants_match_cr01_upstream_widths_custody_and_posture() {
    // Arrange
    let expected_single_use_iv_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
    };

    // Act
    let identity_and_layout = (
        AES_256_CTR_MEMBER_IDENTIFIER,
        AES_256_CTR_SUITE_PAYLOAD_CIPHER,
        AES_256_CTR_COUNTER_LAYOUT,
    );
    let widths_and_bounds = (
        AES_256_CTR_KEY_BYTES,
        AES_256_CTR_IV_BYTES,
        AES_256_CTR_COUNTER_BLOCK_BYTES,
        AES_256_CTR_BLOCK_BYTES,
        AES_256_CTR_MAX_BLOCKS,
        AES_256_CTR_MAX_COUNTER_VALUE,
        AES_256_CTR_MAX_ADDRESSABLE_BYTES,
        AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES,
        AES_256_CTR_IV_ENCODED_BYTES,
    );
    let custody = (
        AES_256_CTR_KEY_MATERIAL_KIND,
        AES_256_CTR_KEY_CUSTODY_CLASS,
        AES_256_CTR_SINGLE_USE_IV_MATERIAL_KIND,
        AES_256_CTR_SINGLE_USE_IV_SCOPE,
        AES_256_CTR_SINGLE_USE_IV_FORM,
    );
    let posture = (
        AES_256_CTR_INNER_SELECTION_POLICY,
        AES_256_CTR_EFFECT_POSTURE,
        AES_256_CTR_CRASH_REPETITION,
    );

    // Assert
    assert_eq!(
        identity_and_layout,
        (
            CipherIdentifier::Aes256Ctr,
            SuitePayloadCipherIdentifier::Aes256Ctr,
            CounterLayout::SixtyFourIvSixtyFour,
        )
    );
    assert_eq!(
        widths_and_bounds,
        (
            AES_256_PIECE_GROUP_KEY_BYTES,
            AES_CTR_64_IV_BYTES,
            AES_CTR_COUNTER_BLOCK_BYTES,
            AES_CTR_BLOCK_BYTES,
            AES_CTR_64_64_MAX_BLOCKS,
            AES_CTR_64_64_MAX_COUNTER_VALUE,
            AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
            MAX_CIPHER_SLICE_BYTES,
            CIPHER_IV_64_ENCODED_BYTES,
        )
    );
    assert_eq!(AES_256_CTR_KEY_BYTES, AES_256_KEY_BYTES);
    assert_eq!(AES_256_CTR_KEY_BYTES, 32);
    assert_eq!(AES_256_CTR_IV_BYTES, 8);
    assert_eq!(AES_256_CTR_COUNTER_BLOCK_BYTES, 16);
    assert_eq!(AES_256_CTR_BLOCK_BYTES, CIPHER_BLOCK_BYTES);
    assert_eq!(AES_256_CTR_BLOCK_BYTES, 16);
    assert_eq!(AES_256_CTR_MAX_BLOCKS, 1_u128 << 64);
    assert_eq!(AES_256_CTR_MAX_COUNTER_VALUE, u64::MAX);
    assert_eq!(AES_256_CTR_MAX_ADDRESSABLE_BYTES, 1_u128 << 68);
    assert_eq!(AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES, 4_194_304);
    assert_eq!(AES_256_CTR_IV_ENCODED_BYTES, 75);
    assert_eq!(
        custody,
        (
            SecretMaterialKind::PieceGroupKey,
            SecretCustodyClass::MemoryOnly,
            PublicSingleUseMaterialKind::PayloadCipherIv,
            SingleUseScope::Unscoped,
            expected_single_use_iv_form,
        )
    );
    assert_eq!(
        posture,
        (
            CipherInnerSelectionPolicy::None,
            CipherEffectPosture::PureInProcessTransform,
            CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation,
        )
    );
} // fixed_constants_match_cr01_upstream_widths_custody_and_posture

/// Covers: CR-01, BRANCH-DECLARE-AES-256-CTR-VALID
/// Contract: declare_aes_256_ctr validates and binds admitted Aes256CtrSettings to the canonical 64/64 CipherMemberDeclaration for CipherIdentifier::Aes256Ctr with all capability sets, cross-slot relations, output inheritance rules, and posture fields intact.
/// Arrange: direct builder calls for DeclareAes256CtrDeps, DeclareAes256CtrParams, DeclareAes256CtrPayload, and expected DeclareAes256CtrSuccessReturn alongside DeclareAes256CtrFn coercion.
/// Act: invoke declare_aes_256_ctr through DeclareAes256CtrFn and inspect the returned Aes256CtrDeclaration and inner CipherMemberDeclaration.
/// Assert: returns Ok matching the built success return, settings and member match payload.settings, member_declaration equals CipherIdentifier::Aes256Ctr.declaration(), and every capability set, cross-slot relation, inheritance rule, and post-admission refusal flag matches CR-01.
#[test]
fn declare_aes_256_ctr_returns_canonical_validated_64_64_member_declaration() {
    // Arrange
    let deps = build_declare_aes_256_ctr_deps(DeclareAes256CtrDepsOverrides::default());
    let params = build_declare_aes_256_ctr_params(DeclareAes256CtrParamsOverrides::default());
    let payload = build_declare_aes_256_ctr_payload(DeclareAes256CtrPayloadOverrides::default());
    let expected_return =
        build_declare_aes_256_ctr_success_return(DeclareAes256CtrSuccessReturnOverrides::default());
    let declare_fn: DeclareAes256CtrFn = declare_aes_256_ctr;
    let expected_piece_geometry_forms = BTreeSet::from([
        PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
        PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
    ]);
    let expected_inheritance_rules = BTreeSet::from([
        build_cipher_output_inheritance_rule(CipherOutputInheritanceRuleOverrides {
            output_slot: Some(CipherOutputSlot::OutputSlice),
            property: Some(CipherInheritedProperty::CounterLayout),
            source_input_slot: Some(CipherInputSlot::InputSlice),
        }),
        build_cipher_output_inheritance_rule(CipherOutputInheritanceRuleOverrides {
            output_slot: Some(CipherOutputSlot::OutputSlice),
            property: Some(CipherInheritedProperty::DeploymentIdentity),
            source_input_slot: Some(CipherInputSlot::InputSlice),
        }),
        build_cipher_output_inheritance_rule(CipherOutputInheritanceRuleOverrides {
            output_slot: Some(CipherOutputSlot::OutputSlice),
            property: Some(CipherInheritedProperty::GroupSliceSpan),
            source_input_slot: Some(CipherInputSlot::InputSlice),
        }),
        build_cipher_output_inheritance_rule(CipherOutputInheritanceRuleOverrides {
            output_slot: Some(CipherOutputSlot::CommittedInitializationVector),
            property: Some(CipherInheritedProperty::CounterLayout),
            source_input_slot: Some(CipherInputSlot::InitializationVector),
        }),
        build_cipher_output_inheritance_rule(CipherOutputInheritanceRuleOverrides {
            output_slot: Some(CipherOutputSlot::CommittedInitializationVector),
            property: Some(CipherInheritedProperty::DeploymentIdentity),
            source_input_slot: Some(CipherInputSlot::InitializationVector),
        }),
    ]);

    // Act
    let outcome = declare_fn(&deps, params, payload);

    // Assert
    assert_eq!(outcome, Ok(expected_return));
    let declaration = outcome
        .expect("admitted Aes256CtrSettings must produce a valid Aes256CtrDeclaration")
        .declaration;
    assert_eq!(declaration.settings(), payload.settings);
    assert_eq!(declaration.member(), CipherIdentifier::Aes256Ctr);
    assert_eq!(
        declaration.counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
    let member_decl = declaration.member_declaration();
    assert_eq!(member_decl, &CipherIdentifier::Aes256Ctr.declaration());
    assert_eq!(member_decl.identifier(), CipherIdentifier::Aes256Ctr);
    assert_eq!(
        member_decl.suite_payload_cipher(),
        SuitePayloadCipherIdentifier::Aes256Ctr
    );
    assert_eq!(member_decl.key_byte_length(), AES_256_CTR_KEY_BYTES);
    assert_eq!(member_decl.block_byte_length(), AES_256_CTR_BLOCK_BYTES);
    assert_eq!(member_decl.max_blocks(), AES_256_CTR_MAX_BLOCKS);
    assert_eq!(
        member_decl.max_counter_value(),
        AES_256_CTR_MAX_COUNTER_VALUE
    );
    assert_eq!(
        member_decl.max_addressable_bytes(),
        AES_256_CTR_MAX_ADDRESSABLE_BYTES
    );
    assert_eq!(
        member_decl.max_slice_payload_bytes(),
        AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES
    );
    assert_eq!(
        member_decl.accepted_piece_geometry_forms(),
        &expected_piece_geometry_forms
    );
    assert_eq!(
        member_decl.accepted_iv_forms(),
        &BTreeSet::from([CipherIvFormDescriptor::SixtyFourBit])
    );
    assert_eq!(
        member_decl.accepted_encrypt_iv_slot_forms(),
        &BTreeSet::from([
            CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
        ])
    );
    assert_eq!(
        member_decl.accepted_decrypt_iv_slot_forms(),
        &BTreeSet::from([CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour])
    );
    assert_eq!(
        member_decl.accepted_key_slot_forms(),
        &BTreeSet::from([
            CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
        ])
    );
    assert_eq!(
        member_decl.accepted_encrypt_input_slice_forms(),
        &BTreeSet::from([CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour])
    );
    assert_eq!(
        member_decl.accepted_decrypt_input_slice_forms(),
        &BTreeSet::from([CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour])
    );
    assert_eq!(
        member_decl.required_cross_slot_relations(),
        &CipherCrossSlotRelation::ALL.into_iter().collect()
    );
    assert_eq!(
        member_decl.output_inheritance_rules(),
        &expected_inheritance_rules
    );
    assert!(member_decl.can_raise_post_admission_refusal());
} // declare_aes_256_ctr_returns_canonical_validated_64_64_member_declaration

/// Covers: CR-01, BRANCH-DECLARATION-ACCESSORS
/// Contract: every read-only scalar, custody, posture, and declaration accessor on Aes256CtrDeclaration returns the exact bound settings, CR-01 constants, and validated CipherMemberDeclaration.
/// Arrange: admitted Aes256CtrSettings from build_aes_256_ctr_settings and bound Aes256CtrDeclaration from build_aes_256_ctr_declaration.
/// Act: invoke settings(), member(), suite_payload_cipher(), member_declaration(), counter_layout(), key_material_kind(), key_custody_class(), single_use_iv_form(), inner_selection_policy(), effect_posture(), crash_repetition(), and into_member_declaration().
/// Assert: all twelve accessors return the exact bound settings, CR-01 custody and posture constants, and canonical CipherIdentifier::Aes256Ctr.declaration().
#[test]
fn declaration_accessors_return_bound_settings_posture_custody_and_owned_member_declaration() {
    // Arrange
    let settings = build_aes_256_ctr_settings(Aes256CtrSettingsOverrides::default());
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides {
        settings: Some(settings),
    });
    let expected_member_decl = CipherIdentifier::Aes256Ctr.declaration();

    // Act
    let actual_settings = declaration.settings();
    let actual_member = declaration.member();
    let actual_suite_cipher = declaration.suite_payload_cipher();
    let borrowed_member_decl = declaration.member_declaration().clone();
    let actual_layout = declaration.counter_layout();
    let actual_key_kind = declaration.key_material_kind();
    let actual_key_custody = declaration.key_custody_class();
    let actual_single_use_iv_form = declaration.single_use_iv_form();
    let actual_inner_policy = declaration.inner_selection_policy();
    let actual_effect_posture = declaration.effect_posture();
    let actual_crash_repetition = declaration.crash_repetition();
    let owned_member_decl = declaration.into_member_declaration();

    // Assert
    assert_eq!(actual_settings, settings);
    assert_eq!(actual_member, CipherIdentifier::Aes256Ctr);
    assert_eq!(actual_suite_cipher, SuitePayloadCipherIdentifier::Aes256Ctr);
    assert_eq!(borrowed_member_decl, expected_member_decl);
    assert_eq!(actual_layout, CounterLayout::SixtyFourIvSixtyFour);
    assert_eq!(actual_key_kind, SecretMaterialKind::PieceGroupKey);
    assert_eq!(actual_key_custody, SecretCustodyClass::MemoryOnly);
    assert_eq!(actual_single_use_iv_form, AES_256_CTR_SINGLE_USE_IV_FORM);
    assert_eq!(actual_inner_policy, CipherInnerSelectionPolicy::None);
    assert_eq!(
        actual_effect_posture,
        CipherEffectPosture::PureInProcessTransform
    );
    assert_eq!(
        actual_crash_repetition,
        CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation
    );
    assert_eq!(owned_member_decl, expected_member_decl);
} // declaration_accessors_return_bound_settings_posture_custody_and_owned_member_declaration

/// Covers: CR-01, BRANCH-DECLARE-AES-256-CTR-VALID, BRANCH-DECLARATION-ACCESSORS
/// Contract: mock_declare_aes_256_ctr implements DeclareAes256CtrFn returning the canonical DeclareAes256CtrSuccessReturn, and Aes256CtrDeclaration satisfies deterministic Clone, Debug, Eq, Ord, and Hash value semantics.
/// Arrange: direct builder calls for deps, params, payload, and explicit declaration override alongside DeclareAes256CtrFn coercion for mock_declare_aes_256_ctr.
/// Act: invoke mock_declare_aes_256_ctr and declare_aes_256_ctr, compare via Eq/Ord, hash both declarations, and format Debug.
/// Assert: mock and production return identical Ok values, cloned declarations compare Equal with identical hashes, and Debug includes "Aes256CtrDeclaration".
#[test]
fn mock_declare_aes_256_ctr_matches_production_signature_and_value_traits() {
    // Arrange
    let deps = build_declare_aes_256_ctr_deps(DeclareAes256CtrDepsOverrides::default());
    let params = build_declare_aes_256_ctr_params(DeclareAes256CtrParamsOverrides::default());
    let payload = build_declare_aes_256_ctr_payload(DeclareAes256CtrPayloadOverrides::default());
    let built_decl = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let expected_return =
        build_declare_aes_256_ctr_success_return(DeclareAes256CtrSuccessReturnOverrides {
            declaration: Some(built_decl.clone()),
        });
    let mock_fn: DeclareAes256CtrFn = mock_declare_aes_256_ctr;

    // Act
    let mock_outcome = mock_fn(&deps, params, payload);
    let prod_outcome = declare_aes_256_ctr(&deps, params, payload);
    let mut left_hasher = DefaultHasher::new();
    built_decl.hash(&mut left_hasher);
    let mut right_hasher = DefaultHasher::new();
    let cloned_decl = built_decl.clone();
    cloned_decl.hash(&mut right_hasher);
    let debug_rendered = format!("{built_decl:?}");

    // Assert
    assert_eq!(mock_outcome, Ok(expected_return));
    assert_eq!(mock_outcome, prod_outcome);
    assert_eq!(built_decl.cmp(&cloned_decl), Ordering::Equal);
    assert_eq!(built_decl.partial_cmp(&cloned_decl), Some(Ordering::Equal));
    assert_eq!(left_hasher.finish(), right_hasher.finish());
    assert!(debug_rendered.contains("Aes256CtrDeclaration"));
} // mock_declare_aes_256_ctr_matches_production_signature_and_value_traits
