//! Unit tests proving `CR-03@v3` narrowed input-slot closed sets, narrowed scheme signing-key and accepted-message form closed sets, `SignatureSchemeDeclarationForms`, and `BRANCH-CLOSED-SET-ORDER@v2`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::{
    CompositeMlDsa65P384SigningKeyForm, CompositeMlDsa87P384SigningKeyForm,
    CompositeP384AcceptedMessageForm, DeclaredComponentExclusionsConstructorParamsOverrides,
    EcdsaNistAcceptedMessageForm, Ed25519AcceptedMessageForm, MlDsa65AcceptedMessageForm,
    MlDsa65SigningKeyForm, MlDsa87AcceptedMessageForm, MlDsa87SigningKeyForm,
    NonEmptyDomainContextBoundsConstructorParamsOverrides, Secp256k1AcceptedMessageForm,
    SignatureContextPolicyBounds, SignatureInputSlot, SignatureSchemeDeclarationForms,
    SignatureSignInputSlot, SignatureSignInputSlotNarrowing, SignatureVerifyInputSlot,
    SignatureVerifyInputSlotNarrowing, build_declared_component_exclusions,
    build_non_empty_domain_context_bounds,
};

fn assert_narrowed_closed_set<T, W>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    widen_fn: fn(T) -> W,
    wide_name_fn: fn(W) -> &'static str,
    wide_code_fn: fn(W) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
    W: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}::ALL must be non-empty");
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}::ALL must ascend strictly under Ord"
        );
        let wide_left = widen_fn(pair[0]);
        let wide_right = widen_fn(pair[1]);
        assert!(
            wide_left < wide_right,
            "{label} widened counterparts must ascend strictly under Ord"
        );
        assert!(
            wide_code_fn(wide_left) < wide_code_fn(wide_right),
            "{label} widened counterparts must ascend strictly by wire_code"
        );
    }
    for &item in all {
        let wide = widen_fn(item);
        assert_eq!(
            name_fn(item),
            wide_name_fn(wide),
            "{label}::name must match widened canonical spelling"
        );
        assert!(
            seen_names.insert(name_fn(item)),
            "{label}::name must be distinct across ALL"
        );
    }
    let collected: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(
        ordered.as_slice(),
        all,
        "{label} BTreeSet order must match ALL"
    );
}

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every CR-03@v3 narrowed input-slot closed set, narrowing sum, non-empty context bounds struct, context-policy bounds enum, declared component-exclusions struct, narrowed scheme signing-key and accepted-message form closed set, and eight-scheme declaration sum ascends strictly under Ord across ALL slices, widened counterparts, distinct variants, and single-field variations.
/// Arrange: ALL slices for all twelve narrowed unit closed sets and ordered variant/single-field instances for SignatureSignInputSlotNarrowing, SignatureVerifyInputSlotNarrowing, NonEmptyDomainContextBounds, SignatureContextPolicyBounds, DeclaredComponentExclusions, and SignatureSchemeDeclarationForms.
/// Act: evaluate Ord comparisons, widened wire_code monotonicity, and BTreeSet collection from reversed slices.
/// Assert: every ALL slice is non-empty with distinct spellings matching widened canonical spellings and ascends strictly in declaration and widened wire_code order, BTreeSet reproduces ALL, and parameterized variants order by variant then declared fields.
#[test]
fn narrowed_closed_sets_and_scheme_declaration_forms_ascend_deterministically() {
    // Arrange
    let sign_narrowing_variants = [
        SignatureSignInputSlotNarrowing::Admitted(SignatureSignInputSlot::SigningKey),
        SignatureSignInputSlotNarrowing::Admitted(SignatureSignInputSlot::MessageTranscript),
        SignatureSignInputSlotNarrowing::Disallowed(SignatureInputSlot::VerifyingKey),
        SignatureSignInputSlotNarrowing::Disallowed(SignatureInputSlot::DigitalSignature),
    ];
    let verify_narrowing_variants = [
        SignatureVerifyInputSlotNarrowing::Admitted(SignatureVerifyInputSlot::VerifyingKey),
        SignatureVerifyInputSlotNarrowing::Admitted(SignatureVerifyInputSlot::MessageTranscript),
        SignatureVerifyInputSlotNarrowing::Admitted(SignatureVerifyInputSlot::DigitalSignature),
        SignatureVerifyInputSlotNarrowing::Disallowed(SignatureInputSlot::SigningKey),
    ];
    let ctx_low = build_non_empty_domain_context_bounds(
        NonEmptyDomainContextBoundsConstructorParamsOverrides {
            min_bytes: Some(1),
            max_bytes: Some(32),
        },
    );
    let ctx_high_max = build_non_empty_domain_context_bounds(
        NonEmptyDomainContextBoundsConstructorParamsOverrides {
            min_bytes: Some(1),
            max_bytes: Some(64),
        },
    );
    let ctx_high_min = build_non_empty_domain_context_bounds(
        NonEmptyDomainContextBoundsConstructorParamsOverrides {
            min_bytes: Some(2),
            max_bytes: Some(32),
        },
    );
    let policy_bounds_seq = [
        SignatureContextPolicyBounds::RequiredNonEmpty {
            declared_bounds: ctx_low,
        },
        SignatureContextPolicyBounds::RequiredNonEmpty {
            declared_bounds: ctx_high_max,
        },
        SignatureContextPolicyBounds::EmptyExternalStandard,
    ];
    let excl_empty = build_declared_component_exclusions(
        DeclaredComponentExclusionsConstructorParamsOverrides::default(),
    );
    let excl_non_empty = build_declared_component_exclusions(
        DeclaredComponentExclusionsConstructorParamsOverrides {
            commitments: Some(BTreeSet::from([[0x11_u8; BYTES64_IDENTIFIER_BYTES]])),
        },
    );
    let scheme_forms_seq = [
        SignatureSchemeDeclarationForms::MlDsa87 {
            primary_signing_key_form: MlDsa87SigningKeyForm::IdentitySeed,
            additional_signing_key_forms: BTreeSet::new(),
            primary_message_form: MlDsa87AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
        SignatureSchemeDeclarationForms::MlDsa65 {
            primary_signing_key_form: MlDsa65SigningKeyForm::Seed,
            additional_signing_key_forms: BTreeSet::new(),
            primary_message_form: MlDsa65AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
        SignatureSchemeDeclarationForms::CompositeMlDsa87EcdsaP384Sha512 {
            primary_signing_key_form: CompositeMlDsa87P384SigningKeyForm::Seed,
            additional_signing_key_forms: BTreeSet::new(),
            primary_message_form:
                CompositeP384AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
        SignatureSchemeDeclarationForms::CompositeMlDsa65EcdsaP384Sha512 {
            primary_signing_key_form: CompositeMlDsa65P384SigningKeyForm::Seed,
            additional_signing_key_forms: BTreeSet::new(),
            primary_message_form:
                CompositeP384AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
        SignatureSchemeDeclarationForms::Ed25519 {
            primary_message_form: Ed25519AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
        SignatureSchemeDeclarationForms::Secp256k1 {
            primary_message_form: Secp256k1AcceptedMessageForm::ClaimVoucherNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
        SignatureSchemeDeclarationForms::EcdsaP256 {
            primary_message_form: EcdsaNistAcceptedMessageForm::ClaimVoucherNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
        SignatureSchemeDeclarationForms::EcdsaP384 {
            primary_message_form: EcdsaNistAcceptedMessageForm::ClaimVoucherNonEmptyContext,
            additional_message_forms: BTreeSet::new(),
        },
    ];
    let mldsa87_higher_field = SignatureSchemeDeclarationForms::MlDsa87 {
        primary_signing_key_form: MlDsa87SigningKeyForm::IdentityExpanded,
        additional_signing_key_forms: BTreeSet::new(),
        primary_message_form: MlDsa87AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
        additional_message_forms: BTreeSet::new(),
    };

    // Act
    assert_narrowed_closed_set(
        "SignatureSignInputSlot",
        &SignatureSignInputSlot::ALL,
        SignatureSignInputSlot::name,
        SignatureSignInputSlot::into_input_slot,
        SignatureInputSlot::name,
        SignatureInputSlot::wire_code,
    );
    assert_narrowed_closed_set(
        "SignatureVerifyInputSlot",
        &SignatureVerifyInputSlot::ALL,
        SignatureVerifyInputSlot::name,
        SignatureVerifyInputSlot::into_input_slot,
        SignatureInputSlot::name,
        SignatureInputSlot::wire_code,
    );
    assert_narrowed_closed_set(
        "MlDsa87SigningKeyForm",
        &MlDsa87SigningKeyForm::ALL,
        MlDsa87SigningKeyForm::name,
        MlDsa87SigningKeyForm::into_form_descriptor,
        super::SigningKeyFormDescriptor::name,
        super::SigningKeyFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "MlDsa65SigningKeyForm",
        &MlDsa65SigningKeyForm::ALL,
        MlDsa65SigningKeyForm::name,
        MlDsa65SigningKeyForm::into_form_descriptor,
        super::SigningKeyFormDescriptor::name,
        super::SigningKeyFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "CompositeMlDsa87P384SigningKeyForm",
        &CompositeMlDsa87P384SigningKeyForm::ALL,
        CompositeMlDsa87P384SigningKeyForm::name,
        CompositeMlDsa87P384SigningKeyForm::into_form_descriptor,
        super::SigningKeyFormDescriptor::name,
        super::SigningKeyFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "CompositeMlDsa65P384SigningKeyForm",
        &CompositeMlDsa65P384SigningKeyForm::ALL,
        CompositeMlDsa65P384SigningKeyForm::name,
        CompositeMlDsa65P384SigningKeyForm::into_form_descriptor,
        super::SigningKeyFormDescriptor::name,
        super::SigningKeyFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "MlDsa87AcceptedMessageForm",
        &MlDsa87AcceptedMessageForm::ALL,
        MlDsa87AcceptedMessageForm::name,
        MlDsa87AcceptedMessageForm::into_form_descriptor,
        super::SignatureMessageFormDescriptor::name,
        super::SignatureMessageFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "MlDsa65AcceptedMessageForm",
        &MlDsa65AcceptedMessageForm::ALL,
        MlDsa65AcceptedMessageForm::name,
        MlDsa65AcceptedMessageForm::into_form_descriptor,
        super::SignatureMessageFormDescriptor::name,
        super::SignatureMessageFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "CompositeP384AcceptedMessageForm",
        &CompositeP384AcceptedMessageForm::ALL,
        CompositeP384AcceptedMessageForm::name,
        CompositeP384AcceptedMessageForm::into_form_descriptor,
        super::SignatureMessageFormDescriptor::name,
        super::SignatureMessageFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "Ed25519AcceptedMessageForm",
        &Ed25519AcceptedMessageForm::ALL,
        Ed25519AcceptedMessageForm::name,
        Ed25519AcceptedMessageForm::into_form_descriptor,
        super::SignatureMessageFormDescriptor::name,
        super::SignatureMessageFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "Secp256k1AcceptedMessageForm",
        &Secp256k1AcceptedMessageForm::ALL,
        Secp256k1AcceptedMessageForm::name,
        Secp256k1AcceptedMessageForm::into_form_descriptor,
        super::SignatureMessageFormDescriptor::name,
        super::SignatureMessageFormDescriptor::wire_code,
    );
    assert_narrowed_closed_set(
        "EcdsaNistAcceptedMessageForm",
        &EcdsaNistAcceptedMessageForm::ALL,
        EcdsaNistAcceptedMessageForm::name,
        EcdsaNistAcceptedMessageForm::into_form_descriptor,
        super::SignatureMessageFormDescriptor::name,
        super::SignatureMessageFormDescriptor::wire_code,
    );

    // Assert
    for pair in sign_narrowing_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in verify_narrowing_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(ctx_low < ctx_high_max);
    assert!(ctx_high_max < ctx_high_min);
    for pair in policy_bounds_seq.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(excl_empty < excl_non_empty);
    for pair in scheme_forms_seq.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(scheme_forms_seq[0] < mldsa87_higher_field);
} // narrowed_closed_sets_and_scheme_declaration_forms_ascend_deterministically

/// Covers: CR-03@v4, BRANCH-INPUT-SLOT-NARROW-FOR-SIGN, BRANCH-INPUT-SLOT-NARROW-FOR-VERIFY
/// Contract: narrow_for_sign and narrow_for_verify partition all four SignatureInputSlot variants into Admitted narrowed slots and Disallowed unchanged slots, and name() and into_input_slot() round-trip across SignatureSignInputSlot and SignatureVerifyInputSlot.
/// Arrange: all four SignatureInputSlot variants and expected narrowing outcomes for Sign and Verify.
/// Act: evaluate narrow_for_sign and narrow_for_verify on every SignatureInputSlot variant and query name() and into_input_slot() on every narrowed variant.
/// Assert: SigningKey and MessageTranscript admit for sign while VerifyingKey and DigitalSignature return Disallowed unchanged; VerifyingKey, MessageTranscript, and DigitalSignature admit for verify while SigningKey returns Disallowed unchanged; and every narrowed slot widens and spells identically.
#[test]
fn input_slots_narrow_for_sign_and_verify_and_round_trip_spellings_and_widenings() {
    // Arrange
    let sign_table = [
        (
            SignatureInputSlot::SigningKey,
            SignatureSignInputSlotNarrowing::Admitted(SignatureSignInputSlot::SigningKey),
        ),
        (
            SignatureInputSlot::VerifyingKey,
            SignatureSignInputSlotNarrowing::Disallowed(SignatureInputSlot::VerifyingKey),
        ),
        (
            SignatureInputSlot::MessageTranscript,
            SignatureSignInputSlotNarrowing::Admitted(SignatureSignInputSlot::MessageTranscript),
        ),
        (
            SignatureInputSlot::DigitalSignature,
            SignatureSignInputSlotNarrowing::Disallowed(SignatureInputSlot::DigitalSignature),
        ),
    ];
    let verify_table = [
        (
            SignatureInputSlot::SigningKey,
            SignatureVerifyInputSlotNarrowing::Disallowed(SignatureInputSlot::SigningKey),
        ),
        (
            SignatureInputSlot::VerifyingKey,
            SignatureVerifyInputSlotNarrowing::Admitted(SignatureVerifyInputSlot::VerifyingKey),
        ),
        (
            SignatureInputSlot::MessageTranscript,
            SignatureVerifyInputSlotNarrowing::Admitted(
                SignatureVerifyInputSlot::MessageTranscript,
            ),
        ),
        (
            SignatureInputSlot::DigitalSignature,
            SignatureVerifyInputSlotNarrowing::Admitted(SignatureVerifyInputSlot::DigitalSignature),
        ),
    ];

    // Act
    let actual_sign = SignatureInputSlot::ALL.map(SignatureInputSlot::narrow_for_sign);
    let actual_verify = SignatureInputSlot::ALL.map(SignatureInputSlot::narrow_for_verify);
    let sign_names = SignatureSignInputSlot::ALL.map(SignatureSignInputSlot::name);
    let sign_in = SignatureSignInputSlot::ALL.map(SignatureSignInputSlot::into_input_slot);
    let verify_names = SignatureVerifyInputSlot::ALL.map(SignatureVerifyInputSlot::name);
    let verify_in = SignatureVerifyInputSlot::ALL.map(SignatureVerifyInputSlot::into_input_slot);

    // Assert
    for (idx, (slot, expected_narrowing)) in sign_table.into_iter().enumerate() {
        assert_eq!(SignatureInputSlot::ALL[idx], slot);
        assert_eq!(actual_sign[idx], expected_narrowing);
    }
    for (idx, (slot, expected_narrowing)) in verify_table.into_iter().enumerate() {
        assert_eq!(SignatureInputSlot::ALL[idx], slot);
        assert_eq!(actual_verify[idx], expected_narrowing);
    }
    assert_eq!(sign_names, ["signing_key", "message_transcript"]);
    assert_eq!(
        sign_in,
        [
            SignatureInputSlot::SigningKey,
            SignatureInputSlot::MessageTranscript,
        ]
    );
    assert_eq!(
        verify_names,
        ["verifying_key", "message_transcript", "digital_signature"]
    );
    assert_eq!(
        verify_in,
        [
            SignatureInputSlot::VerifyingKey,
            SignatureInputSlot::MessageTranscript,
            SignatureInputSlot::DigitalSignature,
        ]
    );
} // input_slots_narrow_for_sign_and_verify_and_round_trip_spellings_and_widenings
