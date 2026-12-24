//! Capability admission predicate unit tests for `Aes256CtrDeclaration` (`CR-01`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use cipher_port::declaration::{
    CIPHER_IV_64_ENCODED_BYTES, CIPHER_IV_96_ENCODED_BYTES, CipherIvFormDescriptor,
    CipherIvSlotFormDescriptor, CipherKeySlotFormDescriptor, CipherOperation,
    CipherSliceFormDescriptor,
};
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use super::{
    AES_256_CTR_IV_BYTES, AES_256_CTR_KEY_BYTES, AES_256_CTR_SINGLE_USE_IV_FORM,
    Aes256CtrDeclarationOverrides, build_aes_256_ctr_declaration,
};

/// Covers: CR-01, BRANCH-ADMITS-COUNTER-LAYOUT-64-64, BRANCH-REFUSES-COUNTER-LAYOUT-96-32
/// Contract: admits_counter_layout returns true for CounterLayout::SixtyFourIvSixtyFour and false for CounterLayout::NinetySixIvThirtyTwo.
/// Arrange: bound Aes256CtrDeclaration from build_aes_256_ctr_declaration and a two-row table covering CounterLayout::ALL.
/// Act: evaluate admits_counter_layout on each closed CounterLayout variant.
/// Assert: SixtyFourIvSixtyFour returns true and NinetySixIvThirtyTwo returns false.
#[test]
fn admits_counter_layout_admits_64_64_and_refuses_96_32() {
    // Arrange
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let cases = [
        (
            "BRANCH-ADMITS-COUNTER-LAYOUT-64-64",
            CounterLayout::SixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-REFUSES-COUNTER-LAYOUT-96-32",
            CounterLayout::NinetySixIvThirtyTwo,
            false,
        ),
    ];
    assert_eq!(cases.len(), CounterLayout::ALL.len());

    for (case_label, layout, expected) in cases {
        // Act
        let admitted = declaration.admits_counter_layout(layout);

        // Assert
        assert_eq!(admitted, expected, "case `{case_label}`");
    }
} // admits_counter_layout_admits_64_64_and_refuses_96_32

/// Covers: CR-01, BRANCH-ADMITS-PIECE-GEOMETRY-FORM-64-64, BRANCH-REFUSES-PIECE-GEOMETRY-FORM-96-32
/// Contract: admits_piece_geometry_form returns true for all four 64/64 PieceGeometryForm variants and false for all four 96/32 variants.
/// Arrange: bound Aes256CtrDeclaration from build_aes_256_ctr_declaration and an eight-row table covering every PieceGeometryForm::ALL variant.
/// Act: evaluate admits_piece_geometry_form on each closed PieceGeometryForm variant.
/// Assert: every 64/64 variant returns true and every 96/32 variant returns false.
#[test]
fn admits_piece_geometry_form_admits_only_64_64_variants() {
    // Arrange
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let cases = [
        (
            "BRANCH-ADMITS-PIECE-GEOMETRY-FORM-64-64:field_frame_u64",
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            },
            true,
        ),
        (
            "BRANCH-ADMITS-PIECE-GEOMETRY-FORM-64-64:field_frame_u256",
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
            true,
        ),
        (
            "BRANCH-ADMITS-PIECE-GEOMETRY-FORM-64-64:evm_abi_u64",
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            },
            true,
        ),
        (
            "BRANCH-ADMITS-PIECE-GEOMETRY-FORM-64-64:evm_abi_u256",
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
            true,
        ),
        (
            "BRANCH-REFUSES-PIECE-GEOMETRY-FORM-96-32:field_frame_u64",
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::SixtyFour,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-PIECE-GEOMETRY-FORM-96-32:field_frame_u256",
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-PIECE-GEOMETRY-FORM-96-32:evm_abi_u64",
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::SixtyFour,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-PIECE-GEOMETRY-FORM-96-32:evm_abi_u256",
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
            false,
        ),
    ];
    let covered: BTreeSet<PieceGeometryForm> = cases.iter().map(|(_, form, _)| *form).collect();
    assert_eq!(covered, PieceGeometryForm::ALL.into_iter().collect());

    for (case_label, form, expected) in cases {
        // Act
        let admitted = declaration.admits_piece_geometry_form(form);

        // Assert
        assert_eq!(admitted, expected, "case `{case_label}`");
    }
} // admits_piece_geometry_form_admits_only_64_64_variants

/// Covers: CR-01, BRANCH-ADMITS-IV-FORM-64-BIT, BRANCH-REFUSES-IV-FORM-96-BIT
/// Contract: admits_iv_form returns true for CipherIvFormDescriptor::SixtyFourBit and false for CipherIvFormDescriptor::NinetySixBit.
/// Arrange: bound Aes256CtrDeclaration from build_aes_256_ctr_declaration and a two-row table covering CipherIvFormDescriptor::ALL.
/// Act: evaluate admits_iv_form on both closed CipherIvFormDescriptor variants.
/// Assert: SixtyFourBit returns true and NinetySixBit returns false.
#[test]
fn admits_iv_form_admits_64_bit_and_refuses_96_bit() {
    // Arrange
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let cases = [
        (
            "BRANCH-ADMITS-IV-FORM-64-BIT",
            CipherIvFormDescriptor::SixtyFourBit,
            true,
        ),
        (
            "BRANCH-REFUSES-IV-FORM-96-BIT",
            CipherIvFormDescriptor::NinetySixBit,
            false,
        ),
    ];
    assert_eq!(cases.len(), CipherIvFormDescriptor::ALL.len());

    for (case_label, form, expected) in cases {
        // Act
        let admitted = declaration.admits_iv_form(form);

        // Assert
        assert_eq!(admitted, expected, "case `{case_label}`");
    }
} // admits_iv_form_admits_64_bit_and_refuses_96_bit

/// Covers: CR-01, BRANCH-ADMITS-IV-SLOT-FORM-ENCRYPT, BRANCH-ADMITS-IV-SLOT-FORM-DECRYPT, BRANCH-REFUSES-IV-SLOT-FORM
/// Contract: admits_iv_slot_form admits both 64/64 IV slot forms on Encrypt, only MultiUseSixtyFourIvSixtyFour on Decrypt, and refuses SingleUseSixtyFourIvSixtyFour on Decrypt plus every 96/32 IV slot form on either operation.
/// Arrange: bound Aes256CtrDeclaration from build_aes_256_ctr_declaration and an eight-row exhaustive table over CipherOperation::ALL x CipherIvSlotFormDescriptor::ALL.
/// Act: evaluate admits_iv_slot_form for every (operation, form) pair.
/// Assert: Encrypt admits MultiUseSixtyFourIvSixtyFour and SingleUseSixtyFourIvSixtyFour, Decrypt admits MultiUseSixtyFourIvSixtyFour alone, and all other five pairs return false.
#[test]
fn admits_iv_slot_form_enforces_operation_custody_and_64_64_layout() {
    // Arrange
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let cases = [
        (
            "BRANCH-ADMITS-IV-SLOT-FORM-ENCRYPT:multi_use_64_64",
            CipherOperation::Encrypt,
            CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-ADMITS-IV-SLOT-FORM-ENCRYPT:single_use_64_64",
            CipherOperation::Encrypt,
            CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-REFUSES-IV-SLOT-FORM:encrypt_multi_use_96_32",
            CipherOperation::Encrypt,
            CipherIvSlotFormDescriptor::MultiUseNinetySixIvThirtyTwo,
            false,
        ),
        (
            "BRANCH-REFUSES-IV-SLOT-FORM:encrypt_single_use_96_32",
            CipherOperation::Encrypt,
            CipherIvSlotFormDescriptor::SingleUseNinetySixIvThirtyTwo,
            false,
        ),
        (
            "BRANCH-ADMITS-IV-SLOT-FORM-DECRYPT:multi_use_64_64",
            CipherOperation::Decrypt,
            CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-REFUSES-IV-SLOT-FORM:decrypt_single_use_64_64",
            CipherOperation::Decrypt,
            CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            false,
        ),
        (
            "BRANCH-REFUSES-IV-SLOT-FORM:decrypt_multi_use_96_32",
            CipherOperation::Decrypt,
            CipherIvSlotFormDescriptor::MultiUseNinetySixIvThirtyTwo,
            false,
        ),
        (
            "BRANCH-REFUSES-IV-SLOT-FORM:decrypt_single_use_96_32",
            CipherOperation::Decrypt,
            CipherIvSlotFormDescriptor::SingleUseNinetySixIvThirtyTwo,
            false,
        ),
    ];
    let expected_pair_count = CipherOperation::ALL
        .len()
        .checked_mul(CipherIvSlotFormDescriptor::ALL.len())
        .expect("closed enum cardinality product fits usize");
    assert_eq!(cases.len(), expected_pair_count);

    for (case_label, operation, form, expected) in cases {
        // Act
        let admitted = declaration.admits_iv_slot_form(operation, form);

        // Assert
        assert_eq!(admitted, expected, "case `{case_label}`");
    }
} // admits_iv_slot_form_enforces_operation_custody_and_64_64_layout

/// Covers: CR-01, BRANCH-ADMITS-SINGLE-USE-IV-FORM-ENCRYPT, BRANCH-REFUSES-SINGLE-USE-IV-FORM
/// Contract: admits_single_use_iv_form admits exclusively AES_256_CTR_SINGLE_USE_IV_FORM on CipherOperation::Encrypt and refuses Decrypt, 96/32 79-byte IV forms, wrong lengths, wrong public material kinds, and every secret-backed SingleUseFormDescriptor.
/// Arrange: bound Aes256CtrDeclaration from build_aes_256_ctr_declaration and a bounded table covering the valid Encrypt form plus Decrypt and every distinct refusal shape.
/// Act: evaluate admits_single_use_iv_form on every (operation, form) row.
/// Assert: only (Encrypt, AES_256_CTR_SINGLE_USE_IV_FORM) returns true; every Decrypt row and every mismatched SingleUseFormDescriptor returns false.
#[test]
fn admits_single_use_iv_form_admits_only_64_bit_public_unscoped_iv_on_encrypt() {
    // Arrange
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let secret_key_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: AES_256_CTR_KEY_BYTES,
    };
    let cases = [
        (
            "BRANCH-ADMITS-SINGLE-USE-IV-FORM-ENCRYPT:valid_75_byte_iv",
            CipherOperation::Encrypt,
            AES_256_CTR_SINGLE_USE_IV_FORM,
            true,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:decrypt_valid_75_byte_iv",
            CipherOperation::Decrypt,
            AES_256_CTR_SINGLE_USE_IV_FORM,
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:encrypt_96_32_79_byte_iv",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                declared_byte_length: CIPHER_IV_96_ENCODED_BYTES,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:decrypt_96_32_79_byte_iv",
            CipherOperation::Decrypt,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                declared_byte_length: CIPHER_IV_96_ENCODED_BYTES,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:raw_8_byte_length",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
                declared_byte_length: AES_256_CTR_IV_BYTES,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:wrong_public_kind_deployment_id",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:wrong_public_kind_signed_intent",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:wrong_public_kind_claim_voucher",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:wrong_public_kind_presence_nonce",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:secret_unscoped",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::Unscoped {
                secret_form: secret_key_form,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:secret_asset_scoped",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::AssetScoped {
                secret_form: secret_key_form,
            },
            false,
        ),
        (
            "BRANCH-REFUSES-SINGLE-USE-IV-FORM:secret_entitlement_scoped",
            CipherOperation::Encrypt,
            SingleUseFormDescriptor::EntitlementScoped {
                secret_form: secret_key_form,
            },
            false,
        ),
    ];

    for (case_label, operation, form, expected) in cases {
        // Act
        let admitted = declaration.admits_single_use_iv_form(operation, form);

        // Assert
        assert_eq!(admitted, expected, "case `{case_label}`");
    }
} // admits_single_use_iv_form_admits_only_64_bit_public_unscoped_iv_on_encrypt

/// Covers: CR-01, BRANCH-ADMITS-KEY-FORM-AND-CUSTODY-64-64, BRANCH-REFUSES-KEY-FORM-OR-CUSTODY
/// Contract: admits_piece_group_key_form, admits_key_slot_form, and admits_key_custody admit exclusively 64/64 piece-group key forms and (PieceGroupKey, MemoryOnly) custody while failing closed on 96/32 forms, CustodyProtected, and non-PieceGroupKey secret kinds.
/// Arrange: bound Aes256CtrDeclaration from build_aes_256_ctr_declaration and exhaustive tables over PieceGroupKeyFormDescriptor::ALL, CipherKeySlotFormDescriptor::ALL, and SecretMaterialKind::ALL x SecretCustodyClass::ALL.
/// Act: evaluate admits_piece_group_key_form, admits_key_slot_form, and admits_key_custody across every variant and pair.
/// Assert: only 64/64 key forms and (PieceGroupKey, MemoryOnly) return true; every 96/32 key form and all 31 other (SecretMaterialKind, SecretCustodyClass) pairs return false.
#[test]
fn admits_piece_group_key_form_key_slot_form_and_key_custody_enforce_64_64_memory_only() {
    // Arrange
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let key_form_cases = [
        (
            "BRANCH-ADMITS-KEY-FORM-AND-CUSTODY-64-64:piece_group_key_64_64",
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-REFUSES-KEY-FORM-OR-CUSTODY:piece_group_key_96_32",
            PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            false,
        ),
    ];
    let key_slot_cases = [
        (
            "BRANCH-ADMITS-KEY-FORM-AND-CUSTODY-64-64:key_slot_multi_use_64_64",
            CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-ADMITS-KEY-FORM-AND-CUSTODY-64-64:key_slot_single_use_64_64",
            CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-REFUSES-KEY-FORM-OR-CUSTODY:key_slot_multi_use_96_32",
            CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo,
            false,
        ),
        (
            "BRANCH-REFUSES-KEY-FORM-OR-CUSTODY:key_slot_single_use_96_32",
            CipherKeySlotFormDescriptor::SingleUseNinetySixIvThirtyTwo,
            false,
        ),
    ];
    assert_eq!(key_form_cases.len(), PieceGroupKeyFormDescriptor::ALL.len());
    assert_eq!(key_slot_cases.len(), CipherKeySlotFormDescriptor::ALL.len());

    // Act
    let key_form_outcomes: Vec<_> = key_form_cases
        .into_iter()
        .map(|(label, form, expected)| {
            (
                label,
                declaration.admits_piece_group_key_form(form),
                expected,
            )
        })
        .collect();
    let key_slot_outcomes: Vec<_> = key_slot_cases
        .into_iter()
        .map(|(label, form, expected)| (label, declaration.admits_key_slot_form(form), expected))
        .collect();
    let mut custody_outcomes = Vec::new();
    for kind in SecretMaterialKind::ALL {
        for custody in SecretCustodyClass::ALL {
            let expected = kind == SecretMaterialKind::PieceGroupKey
                && custody == SecretCustodyClass::MemoryOnly;
            custody_outcomes.push((
                kind,
                custody,
                declaration.admits_key_custody(kind, custody),
                expected,
            ));
        }
    }

    // Assert
    for (case_label, actual, expected) in key_form_outcomes {
        assert_eq!(actual, expected, "case `{case_label}`");
    }
    for (case_label, actual, expected) in key_slot_outcomes {
        assert_eq!(actual, expected, "case `{case_label}`");
    }
    let admitted_custody_count = custody_outcomes
        .iter()
        .filter(|(_, _, actual, _)| *actual)
        .count();
    for (kind, custody, actual, expected) in custody_outcomes {
        assert_eq!(actual, expected, "case `key_custody:{kind:?}:{custody:?}`");
    }
    assert_eq!(admitted_custody_count, 1);
} // admits_piece_group_key_form_key_slot_form_and_key_custody_enforce_64_64_memory_only

/// Covers: CR-01, BRANCH-ADMITS-INPUT-SLICE-FORM-MATCHING-OPERATION, BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH
/// Contract: admits_input_slice_form admits PlaintextSixtyFourIvSixtyFour on Encrypt and CiphertextSixtyFourIvSixtyFour on Decrypt, refusing swapped payload kinds and every 96/32 slice form.
/// Arrange: bound Aes256CtrDeclaration from build_aes_256_ctr_declaration and an eight-row exhaustive table over CipherOperation::ALL x CipherSliceFormDescriptor::ALL.
/// Act: evaluate admits_input_slice_form on every (operation, form) pair.
/// Assert: only (Encrypt, PlaintextSixtyFourIvSixtyFour) and (Decrypt, CiphertextSixtyFourIvSixtyFour) return true; all six other pairs return false.
#[test]
fn admits_input_slice_form_matches_operation_payload_kind_and_64_64_layout() {
    // Arrange
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let cases = [
        (
            "BRANCH-ADMITS-INPUT-SLICE-FORM-MATCHING-OPERATION:encrypt_plaintext_64_64",
            CipherOperation::Encrypt,
            CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH:encrypt_plaintext_96_32",
            CipherOperation::Encrypt,
            CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo,
            false,
        ),
        (
            "BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH:encrypt_ciphertext_64_64",
            CipherOperation::Encrypt,
            CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            false,
        ),
        (
            "BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH:encrypt_ciphertext_96_32",
            CipherOperation::Encrypt,
            CipherSliceFormDescriptor::CiphertextNinetySixIvThirtyTwo,
            false,
        ),
        (
            "BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH:decrypt_plaintext_64_64",
            CipherOperation::Decrypt,
            CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            false,
        ),
        (
            "BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH:decrypt_plaintext_96_32",
            CipherOperation::Decrypt,
            CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo,
            false,
        ),
        (
            "BRANCH-ADMITS-INPUT-SLICE-FORM-MATCHING-OPERATION:decrypt_ciphertext_64_64",
            CipherOperation::Decrypt,
            CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            true,
        ),
        (
            "BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH:decrypt_ciphertext_96_32",
            CipherOperation::Decrypt,
            CipherSliceFormDescriptor::CiphertextNinetySixIvThirtyTwo,
            false,
        ),
    ];
    let expected_pair_count = CipherOperation::ALL
        .len()
        .checked_mul(CipherSliceFormDescriptor::ALL.len())
        .expect("closed enum cardinality product fits usize");
    assert_eq!(cases.len(), expected_pair_count);

    for (case_label, operation, form, expected) in cases {
        // Act
        let admitted = declaration.admits_input_slice_form(operation, form);

        // Assert
        assert_eq!(admitted, expected, "case `{case_label}`");
    }
} // admits_input_slice_form_matches_operation_payload_kind_and_64_64_layout
