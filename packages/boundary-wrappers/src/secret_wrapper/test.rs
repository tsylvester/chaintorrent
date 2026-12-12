//! Unit tests proving classification, form-descriptor, construction, borrow, and custody-gating branches of [`super`].

use std::cell::RefCell;
use std::collections::BTreeSet;

use super::interface::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretFormDescriptor,
    SecretMaterialKind, SecretWrapper, SecretWrapperError,
};
use super::mock::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
    build_secret_wrapper_constructor_params,
};

thread_local! {
    static SCRUBBED_SNAPSHOTS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn observe_scrubbed_slice(bytes: &[u8]) {
    SCRUBBED_SNAPSHOTS.with(|snapshots| {
        snapshots.borrow_mut().push(bytes.to_vec());
    });
}

pub(super) fn clear_scrubbed_snapshots() {
    SCRUBBED_SNAPSHOTS.with(|snapshots| {
        snapshots.borrow_mut().clear();
    });
}

pub(super) fn take_scrubbed_snapshots() -> Vec<Vec<u8>> {
    SCRUBBED_SNAPSHOTS.with(|snapshots| std::mem::take(&mut *snapshots.borrow_mut()))
}

const ALL_MATERIAL_KINDS: [SecretMaterialKind; 16] = [
    SecretMaterialKind::IdentitySigningKey,
    SecretMaterialKind::PostQuantumAnchorKey,
    SecretMaterialKind::RecipientEnvelopeSecret,
    SecretMaterialKind::IssuanceSecret,
    SecretMaterialKind::HolderSeed,
    SecretMaterialKind::PublisherDerivationSeed,
    SecretMaterialKind::WrappingKey,
    SecretMaterialKind::DecryptedCredential,
    SecretMaterialKind::PieceGroupKey,
    SecretMaterialKind::VerificationSecret,
    SecretMaterialKind::CipherState,
    SecretMaterialKind::EphemeralPairingSecret,
    SecretMaterialKind::TrapdoorSetupIntermediate,
    SecretMaterialKind::ProtocolWitness,
    SecretMaterialKind::DerivedKeyMaterial,
    SecretMaterialKind::EntropyDraw,
];

/// Covers: CR-07, BRANCH-CUSTODY-CLASS-SPELLING
/// Contract: SecretCustodyClass::name maps every closed variant to its distinct canonical snake-case spelling.
/// Arrange: both closed SecretCustodyClass variants.
/// Act: evaluate SecretCustodyClass::name on CustodyProtected and MemoryOnly.
/// Assert: exact canonical spellings are returned and both spellings are distinct.
#[test]
fn custody_class_name_returns_distinct_canonical_spellings() {
    // Arrange
    let variants = [
        SecretCustodyClass::CustodyProtected,
        SecretCustodyClass::MemoryOnly,
    ];

    // Act
    let spellings = [variants[0].name(), variants[1].name()];

    // Assert
    assert_eq!(spellings, ["custody_protected", "memory_only"]);
    let unique: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique.len(), 2);
} // custody_class_name_returns_distinct_canonical_spellings

/// Covers: CR-07, BRANCH-CUSTODY-CLASS-TAG
/// Contract: SecretCustodyClass::tag maps CustodyProtected to 1_u8 and MemoryOnly to 2_u8.
/// Arrange: both closed SecretCustodyClass variants.
/// Act: evaluate SecretCustodyClass::tag on CustodyProtected and MemoryOnly.
/// Assert: tags equal [1_u8, 2_u8] and are nonzero and distinct.
#[test]
fn custody_class_tag_returns_distinct_nonzero_tags() {
    // Arrange
    let variants = [
        SecretCustodyClass::CustodyProtected,
        SecretCustodyClass::MemoryOnly,
    ];

    // Act
    let tags = [variants[0].tag(), variants[1].tag()];

    // Assert
    assert_eq!(tags, [1_u8, 2_u8]);
} // custody_class_tag_returns_distinct_nonzero_tags

/// Covers: CR-07, BRANCH-MATERIAL-KIND-SPELLING
/// Contract: SecretMaterialKind::name maps all 16 variants to distinct canonical snake-case spellings.
/// Arrange: all 16 closed SecretMaterialKind variants.
/// Act: evaluate SecretMaterialKind::name across all 16 variants.
/// Assert: every variant matches its exact canonical snake-case spelling and all 16 spellings are distinct.
#[test]
fn material_kind_name_returns_distinct_canonical_spellings_for_all_variants() {
    // Arrange
    let expected = [
        "identity_signing_key",
        "post_quantum_anchor_key",
        "recipient_envelope_secret",
        "issuance_secret",
        "holder_seed",
        "publisher_derivation_seed",
        "wrapping_key",
        "decrypted_credential",
        "piece_group_key",
        "verification_secret",
        "cipher_state",
        "ephemeral_pairing_secret",
        "trapdoor_setup_intermediate",
        "protocol_witness",
        "derived_key_material",
        "entropy_draw",
    ];

    // Act
    let actual: Vec<&'static str> = ALL_MATERIAL_KINDS
        .into_iter()
        .map(SecretMaterialKind::name)
        .collect();

    // Assert
    assert_eq!(actual, expected);
    let unique: BTreeSet<&'static str> = actual.into_iter().collect();
    assert_eq!(unique.len(), 16);
} // material_kind_name_returns_distinct_canonical_spellings_for_all_variants

/// Covers: CR-07, BRANCH-MATERIAL-KIND-TAG
/// Contract: SecretMaterialKind::tag maps each of the 16 variants to its distinct nonzero u8 framing tag in 1_u8..=16_u8.
/// Arrange: all 16 closed SecretMaterialKind variants.
/// Act: evaluate SecretMaterialKind::tag across all 16 variants.
/// Assert: tags equal 1_u8..=16_u8 in variant order with zero duplicates and no zero tag.
#[test]
fn material_kind_tag_returns_distinct_nonzero_framing_tags() {
    // Arrange
    let expected: Vec<u8> = (1_u8..=16_u8).collect();

    // Act
    let actual: Vec<u8> = ALL_MATERIAL_KINDS
        .into_iter()
        .map(SecretMaterialKind::tag)
        .collect();

    // Assert
    assert_eq!(actual, expected);
    let unique: BTreeSet<u8> = actual.into_iter().collect();
    assert_eq!(unique.len(), 16);
    assert!(!unique.contains(&0_u8));
} // material_kind_tag_returns_distinct_nonzero_framing_tags

/// Covers: CR-07, BRANCH-MATERIAL-KIND-CUSTODY-PROTECTED
/// Contract: custody-eligible SecretMaterialKind variants map to SecretCustodyClass::CustodyProtected.
/// Arrange: the 7 custody-protected SecretMaterialKind variants plus a memory-only counterfactual.
/// Act: evaluate SecretMaterialKind::custody_class on each variant.
/// Assert: all 7 custody-eligible variants return CustodyProtected while the counterfactual does not.
#[test]
fn material_kind_custody_class_classifies_custody_protected_variants() {
    // Arrange
    let protected_kinds = [
        SecretMaterialKind::IdentitySigningKey,
        SecretMaterialKind::PostQuantumAnchorKey,
        SecretMaterialKind::RecipientEnvelopeSecret,
        SecretMaterialKind::IssuanceSecret,
        SecretMaterialKind::HolderSeed,
        SecretMaterialKind::PublisherDerivationSeed,
        SecretMaterialKind::WrappingKey,
    ];
    let counterfactual = SecretMaterialKind::DecryptedCredential;

    // Act
    let protected_classes: Vec<SecretCustodyClass> = protected_kinds
        .into_iter()
        .map(SecretMaterialKind::custody_class)
        .collect();
    let counterfactual_class = counterfactual.custody_class();

    // Assert
    assert_eq!(
        protected_classes,
        vec![SecretCustodyClass::CustodyProtected; 7]
    );
    assert_ne!(counterfactual_class, SecretCustodyClass::CustodyProtected);
} // material_kind_custody_class_classifies_custody_protected_variants

/// Covers: CR-07, BRANCH-MATERIAL-KIND-MEMORY-ONLY
/// Contract: decrypt-capable and ephemeral SecretMaterialKind variants map to SecretCustodyClass::MemoryOnly.
/// Arrange: the 9 memory-only SecretMaterialKind variants plus a custody-protected counterfactual.
/// Act: evaluate SecretMaterialKind::custody_class on each variant.
/// Assert: all 9 memory-only variants return MemoryOnly while the counterfactual does not.
#[test]
fn material_kind_custody_class_classifies_memory_only_variants() {
    // Arrange
    let memory_only_kinds = [
        SecretMaterialKind::DecryptedCredential,
        SecretMaterialKind::PieceGroupKey,
        SecretMaterialKind::VerificationSecret,
        SecretMaterialKind::CipherState,
        SecretMaterialKind::EphemeralPairingSecret,
        SecretMaterialKind::TrapdoorSetupIntermediate,
        SecretMaterialKind::ProtocolWitness,
        SecretMaterialKind::DerivedKeyMaterial,
        SecretMaterialKind::EntropyDraw,
    ];
    let counterfactual = SecretMaterialKind::IdentitySigningKey;

    // Act
    let memory_only_classes: Vec<SecretCustodyClass> = memory_only_kinds
        .into_iter()
        .map(SecretMaterialKind::custody_class)
        .collect();
    let counterfactual_class = counterfactual.custody_class();

    // Assert
    assert_eq!(memory_only_classes, vec![SecretCustodyClass::MemoryOnly; 9]);
    assert_ne!(counterfactual_class, SecretCustodyClass::MemoryOnly);
} // material_kind_custody_class_classifies_memory_only_variants

/// Covers: CR-07, BRANCH-FORM-DESCRIPTOR-MATERIAL-KIND
/// Contract: SecretFormDescriptor::material_kind maps all 16 form descriptor variants to their matching SecretMaterialKind.
/// Arrange: all 16 SecretFormDescriptor variants.
/// Act: evaluate SecretFormDescriptor::material_kind on each descriptor.
/// Assert: returned list equals all 16 SecretMaterialKind variants in exact correspondence.
#[test]
fn form_descriptor_material_kind_maps_all_sixteen_variants() {
    // Arrange
    let descriptors = [
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 64,
        },
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 48,
        },
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::CipherState {
            declared_byte_length: 64,
        },
        SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: 96,
        },
        SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 128,
        },
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        },
    ];

    // Act
    let kinds: Vec<SecretMaterialKind> = descriptors
        .into_iter()
        .map(SecretFormDescriptor::material_kind)
        .collect();

    // Assert
    assert_eq!(kinds, ALL_MATERIAL_KINDS);
} // form_descriptor_material_kind_maps_all_sixteen_variants

/// Covers: CR-07, IW-04, BRANCH-FORM-DESCRIPTOR-CUSTODY-CLASS
/// Contract: SecretFormDescriptor::custody_class delegates to SecretMaterialKind::custody_class for each variant.
/// Arrange: one custody-protected descriptor (WrappingKey) and two memory-only descriptors (DecryptedCredential, PieceGroupKey).
/// Act: evaluate SecretFormDescriptor::custody_class on each descriptor.
/// Assert: WrappingKey yields CustodyProtected while DecryptedCredential and PieceGroupKey yield MemoryOnly.
#[test]
fn form_descriptor_custody_class_delegates_to_material_kind() {
    // Arrange
    let wrapping = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let credential = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 64,
    };
    let piece_key = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };

    // Act
    let wrapping_class = wrapping.custody_class();
    let credential_class = credential.custody_class();
    let piece_key_class = piece_key.custody_class();

    // Assert
    assert_eq!(wrapping_class, SecretCustodyClass::CustodyProtected);
    assert_eq!(credential_class, SecretCustodyClass::MemoryOnly);
    assert_eq!(piece_key_class, SecretCustodyClass::MemoryOnly);
} // form_descriptor_custody_class_delegates_to_material_kind

/// Covers: CR-07, IW-04, BRANCH-FORM-DESCRIPTOR-DECLARED-BYTE-LENGTH
/// Contract: SecretFormDescriptor::declared_byte_length extracts declared_byte_length across all 16 variants.
/// Arrange: all 16 SecretFormDescriptor variants carrying distinct declared_byte_length values 101..=116.
/// Act: extract declared_byte_length from every variant.
/// Assert: extracted lengths equal 101..=116 in order.
#[test]
fn form_descriptor_declared_byte_length_extracts_each_variants_length() {
    // Arrange
    let descriptors = [
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 101,
        },
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 102,
        },
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 103,
        },
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 104,
        },
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 105,
        },
        SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 106,
        },
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 107,
        },
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 108,
        },
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 109,
        },
        SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 110,
        },
        SecretFormDescriptor::CipherState {
            declared_byte_length: 111,
        },
        SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 112,
        },
        SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: 113,
        },
        SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 114,
        },
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 115,
        },
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 116,
        },
    ];
    let expected: Vec<usize> = (101_usize..=116_usize).collect();

    // Act
    let actual: Vec<usize> = descriptors
        .into_iter()
        .map(SecretFormDescriptor::declared_byte_length)
        .collect();

    // Assert
    assert_eq!(actual, expected);
} // form_descriptor_declared_byte_length_extracts_each_variants_length

/// Covers: CR-07, IW-04, BRANCH-FORM-DESCRIPTOR-DISPLAY
/// Contract: Display on SecretFormDescriptor writes <material_kind>:<custody_class>:<declared_byte_length>B.
/// Arrange: CustodyProtected PostQuantumAnchorKey (64B) and MemoryOnly DecryptedCredential (128B) descriptors.
/// Act: format both descriptors with std::fmt::Display.
/// Assert: formatted outputs equal exact canonical "<kind>:<class>:<len>B" literals.
#[test]
fn form_descriptor_display_renders_canonical_summary() {
    // Arrange
    let anchor = SecretFormDescriptor::PostQuantumAnchorKey {
        declared_byte_length: 64,
    };
    let credential = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 128,
    };

    // Act
    let anchor_text = format!("{anchor}");
    let credential_text = format!("{credential}");

    // Assert
    assert_eq!(anchor_text, "post_quantum_anchor_key:custody_protected:64B");
    assert_eq!(credential_text, "decrypted_credential:memory_only:128B");
} // form_descriptor_display_renders_canonical_summary

/// Covers: CR-07, BRANCH-TRY-NEW-ZERO-DECLARED-LENGTH
/// Contract: SecretWrapper::try_new rejects declared_byte_length == 0 and zeroizes params.secret_bytes in place before returning Err(ZeroDeclaredByteLength).
/// Arrange: built constructor params overridden with declared_byte_length 0 and non-zero secret_bytes [0xDE, 0xAD, 0xBE, 0xEF].
/// Act: call SecretWrapper::try_new.
/// Assert: returns Err(SecretWrapperError::ZeroDeclaredByteLength) and scrubbed snapshot equals [0, 0, 0, 0].
#[test]
fn try_new_rejects_zero_declared_byte_length_and_zeroizes_payload() {
    // Arrange
    clear_scrubbed_snapshots();
    let params = build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 0,
        }),
        secret_bytes: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
    });

    // Act
    let result = SecretWrapper::try_new(params);

    // Assert
    assert_eq!(result, Err(SecretWrapperError::ZeroDeclaredByteLength));
    assert_eq!(take_scrubbed_snapshots(), vec![vec![0_u8; 4]]);
} // try_new_rejects_zero_declared_byte_length_and_zeroizes_payload

/// Covers: CR-07, BRANCH-TRY-NEW-DECLARED-LENGTH-EXCEEDS-MAXIMUM
/// Contract: SecretWrapper::try_new rejects declared_byte_length > MAX_SECRET_BYTE_LENGTH and zeroizes params.secret_bytes before error return.
/// Arrange: built constructor params overridden with declared_byte_length MAX_SECRET_BYTE_LENGTH + 1 and non-zero secret_bytes.
/// Act: call SecretWrapper::try_new.
/// Assert: returns Err(DeclaredByteLengthExceedsMaximum) with exact bounds and scrubbed snapshot equals all zeros.
#[test]
fn try_new_rejects_declared_byte_length_exceeding_maximum_and_zeroizes_payload() {
    // Arrange
    clear_scrubbed_snapshots();
    let oversized = MAX_SECRET_BYTE_LENGTH + 1;
    let params = build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: oversized,
        }),
        secret_bytes: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
    });

    // Act
    let result = SecretWrapper::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(SecretWrapperError::DeclaredByteLengthExceedsMaximum {
            declared_byte_length: oversized,
            max_byte_length: MAX_SECRET_BYTE_LENGTH,
        })
    );
    assert_eq!(take_scrubbed_snapshots(), vec![vec![0_u8; 4]]);
} // try_new_rejects_declared_byte_length_exceeding_maximum_and_zeroizes_payload

/// Covers: CR-07, BRANCH-TRY-NEW-BYTE-LENGTH-MISMATCH
/// Contract: SecretWrapper::try_new rejects payloads whose actual length disagrees with declared_byte_length and zeroizes params.secret_bytes.
/// Arrange: built constructor params keeping default 32-byte declared length but overriding secret_bytes with 5 non-zero bytes.
/// Act: call SecretWrapper::try_new.
/// Assert: returns Err(ByteLengthMismatch { declared_byte_length: 32, actual_byte_length: 5 }) and scrubs all 5 bytes to zero.
#[test]
fn try_new_rejects_mismatched_secret_byte_length_and_zeroizes_payload() {
    // Arrange
    clear_scrubbed_snapshots();
    let params = build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
        secret_bytes: Some(vec![0x11, 0x22, 0x33, 0x44, 0x55]),
        ..Default::default()
    });

    // Act
    let result = SecretWrapper::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(SecretWrapperError::ByteLengthMismatch {
            declared_byte_length: 32,
            actual_byte_length: 5,
        })
    );
    assert_eq!(take_scrubbed_snapshots(), vec![vec![0_u8; 5]]);
} // try_new_rejects_mismatched_secret_byte_length_and_zeroizes_payload

/// Covers: CR-07, BRANCH-TRY-NEW-VALID
/// Contract: SecretWrapper::try_new admits valid bounds [MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH] and moves secret_bytes without reallocating.
/// Arrange: constructor params at MIN_SECRET_BYTE_LENGTH (1 byte) tracking its initial heap allocation pointer.
/// Act: call SecretWrapper::try_new.
/// Assert: returns Ok(SecretWrapper) preserving the exact heap allocation pointer and byte content.
#[test]
fn try_new_admits_valid_payload_and_moves_allocation_in_place() {
    // Arrange
    let params = build_secret_wrapper_constructor_params(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: MIN_SECRET_BYTE_LENGTH,
        }),
        secret_bytes: Some(vec![0x7F]),
    });
    let original_ptr = params.secret_bytes.as_ptr();

    // Act
    let wrapper = SecretWrapper::try_new(params).expect("minimum length 1-byte secret is valid");

    // Assert
    assert_eq!(wrapper.expose_secret_bytes(), &[0x7F]);
    assert_eq!(wrapper.expose_secret_bytes().as_ptr(), original_ptr);
} // try_new_admits_valid_payload_and_moves_allocation_in_place

/// Covers: CR-07, BRANCH-INSPECT-FORM-DESCRIPTOR
/// Contract: SecretWrapper::form_descriptor returns the wrapper's closed SecretFormDescriptor by value.
/// Arrange: built SecretWrapper overridden with PublisherDerivationSeed of length 48.
/// Act: call SecretWrapper::form_descriptor.
/// Assert: returned descriptor equals SecretFormDescriptor::PublisherDerivationSeed { declared_byte_length: 48 }.
#[test]
fn form_descriptor_returns_stored_descriptor_by_value() {
    // Arrange
    let expected = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 48,
    };
    let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected),
        ..Default::default()
    });

    // Act
    let actual = wrapper.form_descriptor();

    // Assert
    assert_eq!(actual, expected);
} // form_descriptor_returns_stored_descriptor_by_value

/// Covers: CR-07, BRANCH-EXPOSE-SECRET-BYTES-BORROW
/// Contract: SecretWrapper::expose_secret_bytes borrows the private secret slice in place with exact declared length and zero reallocation.
/// Arrange: built SecretWrapper with 6 distinct secret bytes.
/// Act: call expose_secret_bytes twice on the shared wrapper reference.
/// Assert: both borrows return the exact 6-byte slice at the identical memory address.
#[test]
fn expose_secret_bytes_borrows_private_slice_in_place() {
    // Arrange
    let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::CipherState {
            declared_byte_length: 6,
        }),
        secret_bytes: Some(vec![0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F]),
    });

    // Act
    let first_borrow = wrapper.expose_secret_bytes();
    let second_borrow = wrapper.expose_secret_bytes();

    // Assert
    assert_eq!(first_borrow, &[0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F]);
    assert_eq!(
        first_borrow.len(),
        wrapper.form_descriptor().declared_byte_length()
    );
    assert_eq!(first_borrow.as_ptr(), second_borrow.as_ptr());
} // expose_secret_bytes_borrows_private_slice_in_place

/// Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY
/// Contract: SecretWrapper::expose_for_custody refuses persistence exposure on every MemoryOnly material kind.
/// Arrange: 9 SecretWrapper instances spanning every MemoryOnly SecretFormDescriptor variant (including DecryptedCredential and PieceGroupKey).
/// Act: call expose_for_custody on each memory-only wrapper.
/// Assert: every call returns Err(MemoryOnlySecretPersistenceRefused { material_kind }) matching that wrapper's kind.
#[test]
fn expose_for_custody_refuses_all_memory_only_secret_kinds() {
    // Arrange
    let memory_only_descriptors = [
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::CipherState {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::TrapdoorSetupIntermediate {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 16,
        },
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        },
    ];
    let wrappers: Vec<SecretWrapper> = memory_only_descriptors
        .into_iter()
        .map(|descriptor| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(descriptor),
                ..Default::default()
            })
        })
        .collect();

    // Act
    let outcomes: Vec<Result<&[u8], SecretWrapperError>> = wrappers
        .iter()
        .map(SecretWrapper::expose_for_custody)
        .collect();

    // Assert
    for (wrapper, outcome) in wrappers.iter().zip(outcomes) {
        assert_eq!(
            outcome,
            Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: wrapper.form_descriptor().material_kind(),
            })
        );
    }
} // expose_for_custody_refuses_all_memory_only_secret_kinds

/// Covers: CR-07, BRANCH-EXPOSE-FOR-CUSTODY-ADMITTED
/// Contract: SecretWrapper::expose_for_custody admits every CustodyProtected material kind and borrows the private slice in place.
/// Arrange: 7 SecretWrapper instances spanning every CustodyProtected SecretFormDescriptor variant with 4 known bytes.
/// Act: call expose_for_custody on each custody-protected wrapper.
/// Assert: every call returns Ok(&[0x31, 0x32, 0x33, 0x34]) borrowing the identical pointer as expose_secret_bytes.
#[test]
fn expose_for_custody_admits_all_custody_protected_secret_kinds() {
    // Arrange
    let protected_descriptors = [
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 4,
        },
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 4,
        },
    ];
    let wrappers: Vec<SecretWrapper> = protected_descriptors
        .into_iter()
        .map(|descriptor| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(descriptor),
                secret_bytes: Some(vec![0x31, 0x32, 0x33, 0x34]),
            })
        })
        .collect();

    // Act
    let outcomes: Vec<Result<&[u8], SecretWrapperError>> = wrappers
        .iter()
        .map(SecretWrapper::expose_for_custody)
        .collect();

    // Assert
    for (wrapper, outcome) in wrappers.iter().zip(outcomes) {
        let slice = outcome.expect("custody-protected material is admitted");
        assert_eq!(slice, &[0x31, 0x32, 0x33, 0x34]);
        assert_eq!(slice.as_ptr(), wrapper.expose_secret_bytes().as_ptr());
    }
} // expose_for_custody_admits_all_custody_protected_secret_kinds
