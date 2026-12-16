//! Unit tests for closed bounded form descriptors, `CipherPlanParams`, and `CipherMemberDeclaration` (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, CounterLayout, ExtentWireWidth,
    PieceGeometryForm,
};

use super::interface::{
    AES_256_KEY_BYTES, AES_CTR_64_64_MAX_COUNTER_VALUE, CIPHER_BLOCK_BYTES,
    CIPHER_IV_64_ENCODED_BYTES, CIPHER_IV_96_ENCODED_BYTES, CipherCrashRepetitionBehavior,
    CipherCrossSlotRelation, CipherDeclarationDomain, CipherDeclarationError,
    CipherDeclarationInvariantViolation, CipherEffectPosture, CipherIdentifier,
    CipherInnerSelectionPolicy, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvSlotFormDescriptor, CipherKeyCustodyMode, CipherKeySlotFormDescriptor,
    CipherMemberDeclaration, CipherMemberDeclarationTryNewReturn, CipherOperation,
    CipherPlanParams, CipherSliceFormDescriptor, MAX_CIPHER_SLICE_BYTES,
};
use super::mock::{
    CipherMemberDeclarationConstructorParamsOverrides, CipherPlanParamsOverrides,
    build_cipher_member_declaration_constructor_params, build_cipher_plan_params,
};

/// Covers: CR-01, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN
/// Contract: closed bounded form descriptors and `CipherPlanParams` project layout, byte widths, custody metadata, and expected/emitted slot forms without reading runtime payloads, admit declared names/wire codes, and refuse unknown names/wire codes.
/// Arrange: all variants of `CipherIvFormDescriptor`, `CipherIvSlotFormDescriptor`, `CipherKeySlotFormDescriptor`, `CipherSliceFormDescriptor`, and `Encrypt`/`Decrypt` `CipherPlanParams` combinations.
/// Act: evaluate projections, `resolve` constructors, `CipherPlanParams` expected/emitted forms, and `try_from_name`/`try_from_wire_code` valid and invalid admissions.
/// Assert: projections match `8`/`12`-byte IVs, `75`/`79`-byte encodings, `PublicSingleUseMaterialKind::PayloadCipherIv`, `PieceGroupKey`/`MemoryOnly`/`32`-byte keys, `MAX_CIPHER_SLICE_BYTES`, and `Some` committed IV solely on `Encrypt` + `SingleUseAllocation`; declared names and wire codes round-trip to `Ok`; unknown names and wire codes return `Err(UnknownIdentifierName)` and `Err(UnknownWireCode)`.
#[test]
fn form_descriptors_and_plan_params_project_metadata_and_admit_or_refuse_boundaries() {
    // Arrange
    let encrypt_su_plan: CipherPlanParams = build_cipher_plan_params(CipherPlanParamsOverrides {
        operation: Some(CipherOperation::Encrypt),
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
        key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
    });
    let decrypt_su_plan: CipherPlanParams = build_cipher_plan_params(CipherPlanParamsOverrides {
        operation: Some(CipherOperation::Decrypt),
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
        key_custody_mode: Some(CipherKeyCustodyMode::MultiUseInMemory),
    });
    let decrypt_multi_plan: CipherPlanParams =
        build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Decrypt),
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            iv_custody_mode: Some(CipherIvCustodyMode::MultiUseDeployment),
            key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
        });

    // Act
    let bad_iv_name = CipherIvFormDescriptor::try_from_name("unknown");
    let bad_iv_code = CipherIvFormDescriptor::try_from_wire_code(3_u8);
    let bad_iv_slot_code = CipherIvSlotFormDescriptor::try_from_wire_code(0_u8);
    let bad_key_slot_code = CipherKeySlotFormDescriptor::try_from_wire_code(5_u8);
    let bad_slice_name = CipherSliceFormDescriptor::try_from_name("bad_slice");
    let bad_slice_code = CipherSliceFormDescriptor::try_from_wire_code(0_u8);

    // Assert
    assert_eq!(
        CipherIvFormDescriptor::from_counter_layout(CounterLayout::SixtyFourIvSixtyFour),
        CipherIvFormDescriptor::SixtyFourBit
    );
    assert_eq!(
        CipherIvFormDescriptor::from_counter_layout(CounterLayout::NinetySixIvThirtyTwo),
        CipherIvFormDescriptor::NinetySixBit
    );
    assert_eq!(CipherIvFormDescriptor::SixtyFourBit.iv_byte_length(), 8);
    assert_eq!(
        CipherIvFormDescriptor::SixtyFourBit.encoded_byte_length(),
        CIPHER_IV_64_ENCODED_BYTES
    );
    assert_eq!(CipherIvFormDescriptor::NinetySixBit.iv_byte_length(), 12);
    assert_eq!(
        CipherIvFormDescriptor::NinetySixBit.encoded_byte_length(),
        CIPHER_IV_96_ENCODED_BYTES
    );
    assert_eq!(
        CipherIvFormDescriptor::SixtyFourBit.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
            declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
        }
    );

    for iv_slot in CipherIvSlotFormDescriptor::ALL {
        assert_eq!(
            CipherIvSlotFormDescriptor::resolve(iv_slot.custody_mode(), iv_slot.iv_form()),
            iv_slot
        );
        assert_eq!(iv_slot.counter_layout(), iv_slot.iv_form().counter_layout());
        assert_eq!(iv_slot.iv_byte_length(), iv_slot.iv_form().iv_byte_length());
        assert_eq!(
            iv_slot.encoded_byte_length(),
            iv_slot.iv_form().encoded_byte_length()
        );
        assert_eq!(
            iv_slot.expected_single_use_form().is_some(),
            iv_slot.custody_mode().is_single_use()
        );
        assert_eq!(
            CipherIvSlotFormDescriptor::try_from_name(iv_slot.name()),
            Ok(iv_slot)
        );
        assert_eq!(
            CipherIvSlotFormDescriptor::try_from_wire_code(iv_slot.wire_code()),
            Ok(iv_slot)
        );
    }

    for key_slot in CipherKeySlotFormDescriptor::ALL {
        assert_eq!(
            CipherKeySlotFormDescriptor::resolve(
                key_slot.custody_mode(),
                key_slot.piece_group_key_form()
            ),
            key_slot
        );
        assert_eq!(
            key_slot.counter_layout(),
            key_slot.piece_group_key_form().counter_layout()
        );
        assert_eq!(
            key_slot.secret_material_kind(),
            SecretMaterialKind::PieceGroupKey
        );
        assert_eq!(
            key_slot.secret_custody_class(),
            SecretCustodyClass::MemoryOnly
        );
        assert_eq!(key_slot.key_byte_length(), AES_256_KEY_BYTES);
        assert_eq!(
            CipherKeySlotFormDescriptor::try_from_name(key_slot.name()),
            Ok(key_slot)
        );
        assert_eq!(
            CipherKeySlotFormDescriptor::try_from_wire_code(key_slot.wire_code()),
            Ok(key_slot)
        );
    }
    assert_eq!(
        CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour.piece_group_key_form(),
        PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour
    );

    for slice_form in CipherSliceFormDescriptor::ALL {
        assert_eq!(
            CipherSliceFormDescriptor::resolve(
                slice_form.payload_kind(),
                slice_form.counter_layout()
            ),
            slice_form
        );
        assert_eq!(slice_form.max_slice_payload_bytes(), MAX_CIPHER_SLICE_BYTES);
        assert_eq!(
            CipherSliceFormDescriptor::try_from_name(slice_form.name()),
            Ok(slice_form)
        );
        assert_eq!(
            CipherSliceFormDescriptor::try_from_wire_code(slice_form.wire_code()),
            Ok(slice_form)
        );
    }

    for iv_form in CipherIvFormDescriptor::ALL {
        assert_eq!(
            CipherIvFormDescriptor::try_from_name(iv_form.name()),
            Ok(iv_form)
        );
        assert_eq!(
            CipherIvFormDescriptor::try_from_wire_code(iv_form.wire_code()),
            Ok(iv_form)
        );
    }

    assert!(encrypt_su_plan.admits_operation_iv_custody());
    assert_eq!(
        encrypt_su_plan.expected_iv_form(),
        CipherIvFormDescriptor::SixtyFourBit
    );
    assert_eq!(
        encrypt_su_plan.expected_iv_slot_form(),
        CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour
    );
    assert_eq!(
        encrypt_su_plan.expected_iv_single_use_form(),
        Some(CipherIvFormDescriptor::SixtyFourBit.single_use_form_descriptor())
    );
    assert_eq!(
        encrypt_su_plan.expected_key_slot_form(),
        CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour
    );
    assert_eq!(
        encrypt_su_plan.expected_input_slice_form(),
        CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour
    );
    assert_eq!(
        encrypt_su_plan.emitted_output_slice_form(),
        CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour
    );
    assert_eq!(
        encrypt_su_plan.emitted_committed_iv_form(),
        Some(CipherIvFormDescriptor::SixtyFourBit)
    );

    assert!(!decrypt_su_plan.admits_operation_iv_custody());
    assert_eq!(decrypt_su_plan.emitted_committed_iv_form(), None);
    assert!(decrypt_multi_plan.admits_operation_iv_custody());
    assert_eq!(decrypt_multi_plan.expected_iv_single_use_form(), None);
    assert_eq!(
        decrypt_multi_plan.expected_input_slice_form(),
        CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour
    );
    assert_eq!(
        decrypt_multi_plan.emitted_output_slice_form(),
        CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour
    );
    assert_eq!(decrypt_multi_plan.emitted_committed_iv_form(), None);

    assert_eq!(
        bad_iv_name,
        Err(CipherDeclarationError::UnknownIdentifierName {
            domain: CipherDeclarationDomain::IvForm,
            unrecognized_name: String::from("unknown"),
        })
    );
    assert_eq!(
        bad_iv_code,
        Err(CipherDeclarationError::UnknownWireCode {
            domain: CipherDeclarationDomain::IvForm,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        bad_iv_slot_code,
        Err(CipherDeclarationError::UnknownWireCode {
            domain: CipherDeclarationDomain::IvSlotForm,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        bad_key_slot_code,
        Err(CipherDeclarationError::UnknownWireCode {
            domain: CipherDeclarationDomain::KeySlotForm,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        bad_slice_name,
        Err(CipherDeclarationError::UnknownIdentifierName {
            domain: CipherDeclarationDomain::SliceForm,
            unrecognized_name: String::from("bad_slice"),
        })
    );
    assert_eq!(
        bad_slice_code,
        Err(CipherDeclarationError::UnknownWireCode {
            domain: CipherDeclarationDomain::SliceForm,
            wire_code: 0_u8,
        })
    );
} // form_descriptors_and_plan_params_project_metadata_and_admit_or_refuse_boundaries

/// Covers: CR-01, BRANCH-MEMBER-DECLARATION-VALID-AND-ADMITS, BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED
/// Contract: `CipherIdentifier::Aes256Ctr.declaration()` and `CipherMemberDeclaration::try_new` enforce all static `64/64` `2^68`-byte bounds, operation IV-custody rules, cross-slot relations, and output inheritance rules, rejecting every violated invariant with its exact `CipherDeclarationInvariantViolation`.
/// Arrange: canonical `Aes256Ctr` declaration alongside thirteen mutated `CipherMemberDeclarationConstructorParams` cases covering each violation class.
/// Act: inspect canonical `declaration()` accessors and `admits_*` predicates, and evaluate `CipherMemberDeclaration::try_new` over each invalid case.
/// Assert: canonical `Aes256Ctr` admits solely `SixtyFourIvSixtyFour` forms (with `SingleUseSixtyFourIvSixtyFour` admitted on `Encrypt` and refused on `Decrypt`) and `1..=MAX_CIPHER_SLICE_BYTES` slice byte lengths, and each mutated case returns `Err(InvalidMemberDeclaration { reason })`.
#[test]
fn member_declaration_enforces_invariants_and_operation_slot_admissions() {
    // Arrange
    struct InvalidCaseOutcome<'a> {
        case_name: &'a str,
        outcome: CipherMemberDeclarationTryNewReturn,
        expected_reason: CipherDeclarationInvariantViolation,
    }

    let canonical = CipherIdentifier::Aes256Ctr.declaration();
    let constructed =
        CipherMemberDeclaration::try_new(build_cipher_member_declaration_constructor_params(
            CipherMemberDeclarationConstructorParamsOverrides::default(),
        ))
        .expect("default builder params match canonical Aes256Ctr declaration");

    let invalid_cases: &[(
        &str,
        CipherMemberDeclarationConstructorParamsOverrides,
        CipherDeclarationInvariantViolation,
    )] = &[
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: key_length",
            CipherMemberDeclarationConstructorParamsOverrides {
                key_byte_length: Some(16),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::KeyLengthMismatch,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: block_length",
            CipherMemberDeclarationConstructorParamsOverrides {
                block_byte_length: Some(32),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::BlockLengthMismatch,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: max_blocks",
            CipherMemberDeclarationConstructorParamsOverrides {
                max_blocks: Some(1024),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::MaxBlocksMismatch,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: max_counter",
            CipherMemberDeclarationConstructorParamsOverrides {
                max_counter_value: Some(u64::from(u32::MAX)),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::MaxCounterMismatch,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: max_addressable_bytes",
            CipherMemberDeclarationConstructorParamsOverrides {
                max_addressable_bytes: Some(1_u128 << 36),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::MaxAddressableBytesMismatch,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: slice_ceiling_below_block",
            CipherMemberDeclarationConstructorParamsOverrides {
                max_slice_payload_bytes: Some(8),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::SliceCeilingOutOfBounds,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: slice_ceiling_above_max",
            CipherMemberDeclarationConstructorParamsOverrides {
                max_slice_payload_bytes: Some(MAX_CIPHER_SLICE_BYTES + 16),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::SliceCeilingOutOfBounds,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: empty_accepted_forms",
            CipherMemberDeclarationConstructorParamsOverrides {
                accepted_iv_forms: Some(BTreeSet::new()),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::EmptyAcceptedForms,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: accepted_form_layout_mismatch",
            CipherMemberDeclarationConstructorParamsOverrides {
                accepted_iv_forms: Some(BTreeSet::from([CipherIvFormDescriptor::NinetySixBit])),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::AcceptedFormLayoutMismatch,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: decrypt_single_use_iv_disallowed",
            CipherMemberDeclarationConstructorParamsOverrides {
                accepted_decrypt_iv_slot_forms: Some(BTreeSet::from([
                    CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                    CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
                ])),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::InvalidOperationIvCustodyAdmission,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: missing_cross_slot_relation",
            CipherMemberDeclarationConstructorParamsOverrides {
                required_cross_slot_relations: Some(BTreeSet::from([
                    CipherCrossSlotRelation::UniformCounterLayout,
                ])),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::MissingRequiredCrossSlotRelation,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: missing_output_inheritance",
            CipherMemberDeclarationConstructorParamsOverrides {
                output_inheritance_rules: Some(BTreeSet::new()),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::MissingRequiredOutputInheritance,
        ),
        (
            "BRANCH-MEMBER-DECLARATION-INVARIANT-REFUSED: inconsistent_post_admission_refusal",
            CipherMemberDeclarationConstructorParamsOverrides {
                can_raise_post_admission_refusal: Some(false),
                ..CipherMemberDeclarationConstructorParamsOverrides::default()
            },
            CipherDeclarationInvariantViolation::InconsistentEffectPosture,
        ),
    ];

    // Act
    let invalid_outcomes: Vec<InvalidCaseOutcome<'_>> = invalid_cases
        .iter()
        .map(|(case_name, overrides, expected_reason)| {
            let params = build_cipher_member_declaration_constructor_params(overrides.clone());
            InvalidCaseOutcome {
                case_name,
                outcome: CipherMemberDeclaration::try_new(params),
                expected_reason: *expected_reason,
            }
        })
        .collect();

    // Assert
    assert_eq!(canonical, constructed);
    assert_eq!(canonical.identifier(), CipherIdentifier::Aes256Ctr);
    assert_eq!(
        canonical.suite_payload_cipher(),
        SuitePayloadCipherIdentifier::Aes256Ctr
    );
    assert_eq!(canonical.key_byte_length(), AES_256_KEY_BYTES);
    assert_eq!(canonical.block_byte_length(), CIPHER_BLOCK_BYTES);
    assert_eq!(
        canonical.counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
    assert_eq!(canonical.max_blocks(), AES_CTR_64_64_MAX_BLOCKS);
    assert_eq!(
        canonical.max_counter_value(),
        AES_CTR_64_64_MAX_COUNTER_VALUE
    );
    assert_eq!(
        canonical.max_addressable_bytes(),
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES
    );
    assert_eq!(canonical.max_slice_payload_bytes(), MAX_CIPHER_SLICE_BYTES);
    assert_eq!(canonical.accepted_piece_geometry_forms().len(), 4);
    assert_eq!(canonical.accepted_iv_forms().len(), 1);
    assert_eq!(canonical.accepted_encrypt_iv_slot_forms().len(), 2);
    assert_eq!(canonical.accepted_decrypt_iv_slot_forms().len(), 1);
    assert_eq!(canonical.accepted_key_slot_forms().len(), 2);
    assert_eq!(canonical.accepted_encrypt_input_slice_forms().len(), 1);
    assert_eq!(canonical.accepted_decrypt_input_slice_forms().len(), 1);
    assert_eq!(canonical.required_cross_slot_relations().len(), 7);
    assert_eq!(canonical.output_inheritance_rules().len(), 5);
    assert_eq!(
        canonical.inner_selection_policy(),
        CipherInnerSelectionPolicy::None
    );
    assert_eq!(
        canonical.effect_posture(),
        CipherEffectPosture::PureInProcessTransform
    );
    assert_eq!(
        canonical.crash_repetition_behavior(),
        CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation
    );
    assert!(canonical.can_raise_post_admission_refusal());

    assert!(canonical.admits_counter_layout(CounterLayout::SixtyFourIvSixtyFour));
    assert!(!canonical.admits_counter_layout(CounterLayout::NinetySixIvThirtyTwo));
    assert!(
        canonical.admits_piece_geometry_form(PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::TwoFiftySix,
        })
    );
    assert!(
        !canonical.admits_piece_geometry_form(PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            extent_width: ExtentWireWidth::SixtyFour,
        })
    );
    assert!(canonical.admits_iv_form(CipherIvFormDescriptor::SixtyFourBit));
    assert!(!canonical.admits_iv_form(CipherIvFormDescriptor::NinetySixBit));
    assert!(canonical.admits_iv_slot_form(
        CipherOperation::Encrypt,
        CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
    ));
    assert!(!canonical.admits_iv_slot_form(
        CipherOperation::Decrypt,
        CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
    ));
    assert!(
        canonical.admits_key_slot_form(CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour)
    );
    assert!(
        !canonical.admits_key_slot_form(CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo)
    );
    assert!(canonical.admits_input_slice_form(
        CipherOperation::Encrypt,
        CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
    ));
    assert!(!canonical.admits_input_slice_form(
        CipherOperation::Encrypt,
        CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
    ));
    assert!(canonical.admits_slice_payload_byte_length(1));
    assert!(canonical.admits_slice_payload_byte_length(MAX_CIPHER_SLICE_BYTES));
    assert!(!canonical.admits_slice_payload_byte_length(0));

    for item in invalid_outcomes {
        assert_eq!(
            item.outcome,
            Err(CipherDeclarationError::InvalidMemberDeclaration {
                reason: item.expected_reason,
            }),
            "case {}",
            item.case_name
        );
    }
} // member_declaration_enforces_invariants_and_operation_slot_admissions
