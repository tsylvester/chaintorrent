//! Unit tests proving classification and form-descriptor branches of [`super`].

use std::cell::RefCell;
use std::collections::BTreeSet;

use super::interface::{SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind};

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

/// Covers: CR-07, BRANCH-CLOSED-SET-ORDER
/// Contract: SecretCustodyClass::ALL and SecretMaterialKind::ALL satisfy strictly ascending Ord and tag order, and SecretFormDescriptor compares deterministically in BTreeSet.
/// Arrange: SecretCustodyClass::ALL, SecretMaterialKind::ALL, and four out-of-order SecretFormDescriptor values varying variant and declared_byte_length.
/// Act: check pairwise Ord and tag monotonicity across ALL, collect ALL into BTreeSet, and insert SecretFormDescriptor samples into BTreeSet.
/// Assert: ALL windows are strictly ascending in Ord and tag, BTreeSet sequences match ALL, and SecretFormDescriptor BTreeSet iteration is deterministic by variant then declared_byte_length.
#[test]
fn closed_sets_satisfy_canonical_ord_tag_and_btreeset_ordering() {
    // Arrange
    let descriptors = [
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 64,
        },
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 48,
        },
        SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    ];

    // Act
    let custody_set: BTreeSet<SecretCustodyClass> = SecretCustodyClass::ALL.into_iter().collect();
    let material_set: BTreeSet<SecretMaterialKind> = SecretMaterialKind::ALL.into_iter().collect();
    let descriptor_set: BTreeSet<SecretFormDescriptor> = descriptors.into_iter().collect();

    // Assert
    assert!(SecretCustodyClass::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        SecretCustodyClass::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_eq!(custody_set.len(), SecretCustodyClass::ALL.len());
    assert!(custody_set.into_iter().eq(SecretCustodyClass::ALL));

    assert!(SecretMaterialKind::ALL.windows(2).all(|w| w[0] < w[1]));
    assert!(
        SecretMaterialKind::ALL
            .windows(2)
            .all(|w| w[0].tag() < w[1].tag())
    );
    assert_eq!(material_set.len(), SecretMaterialKind::ALL.len());
    assert!(material_set.into_iter().eq(SecretMaterialKind::ALL));

    let ordered_descriptors: Vec<SecretFormDescriptor> = descriptor_set.into_iter().collect();
    assert_eq!(
        ordered_descriptors,
        vec![
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 48,
            },
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 64,
            },
        ]
    );
} // closed_sets_satisfy_canonical_ord_tag_and_btreeset_ordering
