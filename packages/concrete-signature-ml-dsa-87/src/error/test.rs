//! Unit tests for `ML-DSA-87` closed error identifiers, boundary text admission, signing-key encoding narrowings, and canonical `Ord` ordering (`CR-03@v2`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use signature_port::declaration::{MlDsa87SigningKeyForm, SigningKeyFormDescriptor};

use crate::declaration::{ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES, ML_DSA_87_SEED_SIGNING_KEY_BYTES};
use crate::error::{
    MlDsa87ErrorKind, MlDsa87ExpandedSigningKeyForm, MlDsa87IdentifierAdmissionError,
    MlDsa87IdentifierAdmissionErrorParamsOverrides, MlDsa87IdentifierDomain,
    MlDsa87SeedSigningKeyForm, MlDsa87SigningKeyDescriptorNarrowing, MlDsa87SigningKeyEncoding,
    build_ml_dsa_87_identifier_admission_error, build_ml_dsa_87_identifier_admission_error_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY@v2
/// Contract: every closed variant of MlDsa87IdentifierDomain, MlDsa87SeedSigningKeyForm, MlDsa87ExpandedSigningKeyForm, and MlDsa87ErrorKind maps to its distinct static lowercase snake-case spelling and formats identically through Display.
/// Arrange: ALL slices and expected canonical spelling tables for MlDsa87IdentifierDomain (4), MlDsa87SeedSigningKeyForm (2), MlDsa87ExpandedSigningKeyForm (2), and MlDsa87ErrorKind (22).
/// Act: evaluate name() and format!("{variant}") across every member of all four closed sets.
/// Assert: every name() equals its expected canonical spelling, Display matches name() exactly, and all spellings within each closed set are distinct.
#[test]
fn closed_error_identifiers_spell_and_display_distinct_snake_case_names() {
    // Arrange
    let domain_cases = [
        (MlDsa87IdentifierDomain::Domain, "domain"),
        (
            MlDsa87IdentifierDomain::SeedSigningKeyForm,
            "seed_signing_key_form",
        ),
        (
            MlDsa87IdentifierDomain::ExpandedSigningKeyForm,
            "expanded_signing_key_form",
        ),
        (MlDsa87IdentifierDomain::ErrorKind, "error_kind"),
    ];
    let seed_cases = [
        (
            MlDsa87SeedSigningKeyForm::Identity,
            "ml_dsa_87_identity_seed",
        ),
        (
            MlDsa87SeedSigningKeyForm::PqAnchor,
            "ml_dsa_87_pq_anchor_seed",
        ),
    ];
    let expanded_cases = [
        (
            MlDsa87ExpandedSigningKeyForm::Identity,
            "ml_dsa_87_identity_expanded",
        ),
        (
            MlDsa87ExpandedSigningKeyForm::PqAnchor,
            "ml_dsa_87_pq_anchor_expanded",
        ),
    ];
    let kind_cases = [
        (MlDsa87ErrorKind::Entropy, "entropy"),
        (
            MlDsa87ErrorKind::IdempotencyPrimitive,
            "idempotency_primitive",
        ),
        (MlDsa87ErrorKind::EntropyDeclaration, "entropy_declaration"),
        (MlDsa87ErrorKind::EntropyAcceptance, "entropy_acceptance"),
        (
            MlDsa87ErrorKind::SignatureDeclaration,
            "signature_declaration",
        ),
        (
            MlDsa87ErrorKind::SignatureAcceptance,
            "signature_acceptance",
        ),
        (
            MlDsa87ErrorKind::UnexpectedEntropyDrawForm,
            "unexpected_entropy_draw_form",
        ),
        (
            MlDsa87ErrorKind::EntropyDrawByteWidth,
            "entropy_draw_byte_width",
        ),
        (
            MlDsa87ErrorKind::DisallowedLayerRole,
            "disallowed_layer_role",
        ),
        (
            MlDsa87ErrorKind::DisallowedMessageForm,
            "disallowed_message_form",
        ),
        (
            MlDsa87ErrorKind::DisallowedSigningKeyForm,
            "disallowed_signing_key_form",
        ),
        (
            MlDsa87ErrorKind::DisallowedVerifyingKeyForm,
            "disallowed_verifying_key_form",
        ),
        (
            MlDsa87ErrorKind::DisallowedDigitalSignatureForm,
            "disallowed_digital_signature_form",
        ),
        (
            MlDsa87ErrorKind::SigningKeyByteWidth,
            "signing_key_byte_width",
        ),
        (
            MlDsa87ErrorKind::MalformedExpandedSigningKey,
            "malformed_expanded_signing_key",
        ),
        (
            MlDsa87ErrorKind::VerifyingKeyByteWidth,
            "verifying_key_byte_width",
        ),
        (
            MlDsa87ErrorKind::MalformedVerifyingKey,
            "malformed_verifying_key",
        ),
        (
            MlDsa87ErrorKind::DomainContextLengthOutOfBounds,
            "domain_context_length_out_of_bounds",
        ),
        (
            MlDsa87ErrorKind::HedgedSigningRejected,
            "hedged_signing_rejected",
        ),
        (MlDsa87ErrorKind::SignatureByteWidth, "signature_byte_width"),
        (
            MlDsa87ErrorKind::CryptographicVerificationFailed,
            "cryptographic_verification_failed",
        ),
        (
            MlDsa87ErrorKind::KeyCommitmentMismatch,
            "key_commitment_mismatch",
        ),
    ];

    // Act
    let domain_names: Vec<&'static str> = MlDsa87IdentifierDomain::ALL
        .into_iter()
        .map(MlDsa87IdentifierDomain::name)
        .collect();
    let seed_names: Vec<&'static str> = MlDsa87SeedSigningKeyForm::ALL
        .into_iter()
        .map(MlDsa87SeedSigningKeyForm::name)
        .collect();
    let expanded_names: Vec<&'static str> = MlDsa87ExpandedSigningKeyForm::ALL
        .into_iter()
        .map(MlDsa87ExpandedSigningKeyForm::name)
        .collect();
    let kind_names: Vec<&'static str> = MlDsa87ErrorKind::ALL
        .into_iter()
        .map(MlDsa87ErrorKind::name)
        .collect();

    // Assert
    assert_eq!(domain_names.len(), domain_cases.len());
    assert_eq!(BTreeSet::from_iter(domain_names).len(), domain_cases.len());
    for (variant, expected) in domain_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(format!("{variant}"), expected);
    }
    assert_eq!(seed_names.len(), seed_cases.len());
    assert_eq!(BTreeSet::from_iter(seed_names).len(), seed_cases.len());
    for (variant, expected) in seed_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(format!("{variant}"), expected);
    }
    assert_eq!(expanded_names.len(), expanded_cases.len());
    assert_eq!(
        BTreeSet::from_iter(expanded_names).len(),
        expanded_cases.len(),
    );
    for (variant, expected) in expanded_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(format!("{variant}"), expected);
    }
    assert_eq!(kind_names.len(), kind_cases.len());
    assert_eq!(BTreeSet::from_iter(kind_names).len(), kind_cases.len());
    for (variant, expected) in kind_cases {
        assert_eq!(variant.name(), expected);
        assert_eq!(format!("{variant}"), expected);
    }
} // closed_error_identifiers_spell_and_display_distinct_snake_case_names

/// Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME@v2
/// Contract: try_from_name and TryFrom<&str> admit every canonical variant spelling across MlDsa87IdentifierDomain, MlDsa87SeedSigningKeyForm, MlDsa87ExpandedSigningKeyForm, and MlDsa87ErrorKind (including all 22 variants and "key_commitment_mismatch") back to its exact variant.
/// Arrange: ALL slices of MlDsa87IdentifierDomain, MlDsa87SeedSigningKeyForm, MlDsa87ExpandedSigningKeyForm, and MlDsa87ErrorKind (length 22).
/// Act: invoke try_from_name(variant.name()) and TryFrom::try_from(variant.name()) for every variant in each closed set.
/// Assert: MlDsa87ErrorKind::ALL has length 22 and every call returns Ok(variant).
#[test]
fn closed_error_identifiers_admit_every_known_canonical_name_round_trip() {
    // Arrange
    let domains = MlDsa87IdentifierDomain::ALL;
    let seeds = MlDsa87SeedSigningKeyForm::ALL;
    let expanded = MlDsa87ExpandedSigningKeyForm::ALL;
    let kinds = MlDsa87ErrorKind::ALL;
    assert_eq!(kinds.len(), 22);

    for variant in domains {
        // Act
        let via_fn = MlDsa87IdentifierDomain::try_from_name(variant.name());
        let via_trait = MlDsa87IdentifierDomain::try_from(variant.name());

        // Assert
        assert_eq!(via_fn, Ok(variant));
        assert_eq!(via_trait, Ok(variant));
    }
    for variant in seeds {
        // Act
        let via_fn = MlDsa87SeedSigningKeyForm::try_from_name(variant.name());
        let via_trait = MlDsa87SeedSigningKeyForm::try_from(variant.name());

        // Assert
        assert_eq!(via_fn, Ok(variant));
        assert_eq!(via_trait, Ok(variant));
    }
    for variant in expanded {
        // Act
        let via_fn = MlDsa87ExpandedSigningKeyForm::try_from_name(variant.name());
        let via_trait = MlDsa87ExpandedSigningKeyForm::try_from(variant.name());

        // Assert
        assert_eq!(via_fn, Ok(variant));
        assert_eq!(via_trait, Ok(variant));
    }
    for variant in kinds {
        // Act
        let via_fn = MlDsa87ErrorKind::try_from_name(variant.name());
        let via_trait = MlDsa87ErrorKind::try_from(variant.name());

        // Assert
        assert_eq!(via_fn, Ok(variant));
        assert_eq!(via_trait, Ok(variant));
    }
} // closed_error_identifiers_admit_every_known_canonical_name_round_trip

/// Covers: CR-03@v2, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> fail closed on empty text, non-canonical casing, surrounding whitespace, cross-domain spellings, and unrecognized text, returning MlDsa87IdentifierAdmissionError under the target MlDsa87IdentifierDomain.
/// Arrange: invalid boundary strings spanning "", "DOMAIN", " entropy ", "ml_dsa_87_identity_expanded" (for seed), "ml_dsa_87_identity_seed" (for expanded), and "unknown_kind".
/// Act: evaluate try_from_name and TryFrom<&str> across all four closed identifier types.
/// Assert: every call returns Err(MlDsa87IdentifierAdmissionError) carrying the target domain and exact rejected input string.
#[test]
fn closed_error_identifiers_refuse_unknown_and_non_canonical_names() {
    // Arrange
    let bad_domain_names = ["", "DOMAIN", " domain ", "unknown_domain"];
    let bad_seed_names = [
        "",
        "ML_DSA_87_IDENTITY_SEED",
        " ml_dsa_87_identity_seed ",
        "ml_dsa_87_identity_expanded",
    ];
    let bad_expanded_names = [
        "",
        "ML_DSA_87_IDENTITY_EXPANDED",
        " ml_dsa_87_identity_expanded ",
        "ml_dsa_87_identity_seed",
    ];
    let bad_kind_names = ["", "Entropy", " entropy ", "unknown_error_kind"];

    for name in bad_domain_names {
        let expected = build_ml_dsa_87_identifier_admission_error(
            MlDsa87IdentifierAdmissionErrorParamsOverrides {
                domain: Some(MlDsa87IdentifierDomain::Domain),
                unrecognized_name: Some(name.to_owned()),
            },
        );
        // Act
        let via_fn = MlDsa87IdentifierDomain::try_from_name(name);
        let via_trait = MlDsa87IdentifierDomain::try_from(name);

        // Assert
        assert_eq!(via_fn, Err(expected.clone()));
        assert_eq!(via_trait, Err(expected));
    }
    for name in bad_seed_names {
        let expected = build_ml_dsa_87_identifier_admission_error(
            MlDsa87IdentifierAdmissionErrorParamsOverrides {
                domain: Some(MlDsa87IdentifierDomain::SeedSigningKeyForm),
                unrecognized_name: Some(name.to_owned()),
            },
        );
        // Act
        let via_fn = MlDsa87SeedSigningKeyForm::try_from_name(name);
        let via_trait = MlDsa87SeedSigningKeyForm::try_from(name);

        // Assert
        assert_eq!(via_fn, Err(expected.clone()));
        assert_eq!(via_trait, Err(expected));
    }
    for name in bad_expanded_names {
        let expected = build_ml_dsa_87_identifier_admission_error(
            MlDsa87IdentifierAdmissionErrorParamsOverrides {
                domain: Some(MlDsa87IdentifierDomain::ExpandedSigningKeyForm),
                unrecognized_name: Some(name.to_owned()),
            },
        );
        // Act
        let via_fn = MlDsa87ExpandedSigningKeyForm::try_from_name(name);
        let via_trait = MlDsa87ExpandedSigningKeyForm::try_from(name);

        // Assert
        assert_eq!(via_fn, Err(expected.clone()));
        assert_eq!(via_trait, Err(expected));
    }
    for name in bad_kind_names {
        let expected = build_ml_dsa_87_identifier_admission_error(
            MlDsa87IdentifierAdmissionErrorParamsOverrides {
                domain: Some(MlDsa87IdentifierDomain::ErrorKind),
                unrecognized_name: Some(name.to_owned()),
            },
        );
        // Act
        let via_fn = MlDsa87ErrorKind::try_from_name(name);
        let via_trait = MlDsa87ErrorKind::try_from(name);

        // Assert
        assert_eq!(via_fn, Err(expected.clone()));
        assert_eq!(via_trait, Err(expected));
    }
} // closed_error_identifiers_refuse_unknown_and_non_canonical_names

/// Covers: CR-03@v2, BRANCH-IDENTIFIER-ADMISSION-ERROR-CONSTRUCT-AND-INSPECT
/// Contract: MlDsa87IdentifierAdmissionError::new seals domain and unrecognized_name infallibly, projects them via domain() and unrecognized_name(), renders canonical domain.name() and unrecognized_name via Display without Debug identifier text, reports Error::source() == None, and is Send + Sync + 'static.
/// Arrange: built MlDsa87IdentifierAdmissionErrorParams for ErrorKind and "invalid_kind_token", plus default builder values.
/// Act: construct MlDsa87IdentifierAdmissionError::new, inspect domain(), unrecognized_name(), Display, and Error::source(), and verify Send + Sync + 'static.
/// Assert: constructed value equals built error, domain() is ErrorKind, unrecognized_name() is "invalid_kind_token", Display contains "error_kind" and "invalid_kind_token" without "ErrorKind", Error::source() is None, and default built error carries Domain and "unrecognized_identifier".
#[test]
fn identifier_admission_error_constructs_projects_and_displays_canonical_domain() {
    // Arrange
    assert_send_sync_static::<MlDsa87IdentifierAdmissionError>();
    let params = build_ml_dsa_87_identifier_admission_error_params(
        MlDsa87IdentifierAdmissionErrorParamsOverrides {
            domain: Some(MlDsa87IdentifierDomain::ErrorKind),
            unrecognized_name: Some("invalid_kind_token".to_owned()),
        },
    );
    let expected = build_ml_dsa_87_identifier_admission_error(
        MlDsa87IdentifierAdmissionErrorParamsOverrides {
            domain: Some(MlDsa87IdentifierDomain::ErrorKind),
            unrecognized_name: Some("invalid_kind_token".to_owned()),
        },
    );
    let default_built = build_ml_dsa_87_identifier_admission_error(
        MlDsa87IdentifierAdmissionErrorParamsOverrides::default(),
    );

    // Act
    let err = MlDsa87IdentifierAdmissionError::new(params);
    let rendered = format!("{err}");
    let lower_source = err.source();

    // Assert
    assert_eq!(err, expected);
    assert_eq!(err.domain(), MlDsa87IdentifierDomain::ErrorKind);
    assert_eq!(err.unrecognized_name(), "invalid_kind_token");
    assert!(rendered.contains("error_kind"));
    assert!(rendered.contains("invalid_kind_token"));
    assert!(!rendered.contains("ErrorKind"));
    assert!(lower_source.is_none());
    assert_eq!(default_built.domain(), MlDsa87IdentifierDomain::Domain);
    assert_eq!(default_built.unrecognized_name(), "unrecognized_identifier");
} // identifier_admission_error_constructs_projects_and_displays_canonical_domain

/// Covers: CR-03@v2, BRANCH-SIGNING-KEY-ENCODING-SEED-NARROW-AND-PROJECT
/// Contract: ML-DSA-87 seed signing-key forms narrow into MlDsa87SigningKeyEncoding::Seed, project 32 expected bytes, and widen back to MlDsa87SigningKeyForm and SigningKeyFormDescriptor.
/// Arrange: both ML-DSA-87 seed pairs (IdentitySeed / MlDsa87IdentitySeed and PqAnchorSeed / MlDsa87PqAnchorSeed).
/// Act: evaluate from_signing_key_form, narrow_descriptor, expected_key_bytes, into_signing_key_form, and into_form_descriptor on both seed forms.
/// Assert: both narrow to Admitted(Seed(...)), project ML_DSA_87_SEED_SIGNING_KEY_BYTES (32), and widen back to the matching MlDsa87SigningKeyForm and SigningKeyFormDescriptor.
#[test]
fn signing_key_encoding_narrows_and_projects_both_ml_dsa_87_seed_forms() {
    // Arrange
    let cases = [
        (
            MlDsa87SeedSigningKeyForm::Identity,
            MlDsa87SigningKeyForm::IdentitySeed,
            SigningKeyFormDescriptor::MlDsa87IdentitySeed,
        ),
        (
            MlDsa87SeedSigningKeyForm::PqAnchor,
            MlDsa87SigningKeyForm::PqAnchorSeed,
            SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
        ),
    ];

    for (seed_form, key_form, descriptor) in cases {
        // Act
        let encoding = MlDsa87SigningKeyEncoding::from_signing_key_form(key_form);
        let narrowed = MlDsa87SigningKeyEncoding::narrow_descriptor(descriptor);

        // Assert
        assert_eq!(encoding, MlDsa87SigningKeyEncoding::Seed(seed_form));
        assert_eq!(
            narrowed,
            MlDsa87SigningKeyDescriptorNarrowing::Admitted(encoding)
        );
        assert_eq!(
            encoding.expected_key_bytes(),
            ML_DSA_87_SEED_SIGNING_KEY_BYTES
        );
        assert_eq!(encoding.expected_key_bytes(), 32);
        assert_eq!(seed_form.into_signing_key_form(), key_form);
        assert_eq!(seed_form.into_form_descriptor(), descriptor);
        assert_eq!(encoding.into_signing_key_form(), key_form);
        assert_eq!(encoding.into_form_descriptor(), descriptor);
    }
} // signing_key_encoding_narrows_and_projects_both_ml_dsa_87_seed_forms

/// Covers: CR-03@v2, BRANCH-SIGNING-KEY-ENCODING-EXPANDED-NARROW-AND-PROJECT
/// Contract: ML-DSA-87 expanded signing-key forms narrow into MlDsa87SigningKeyEncoding::Expanded, project 4,896 expected bytes, and widen back to MlDsa87SigningKeyForm and SigningKeyFormDescriptor.
/// Arrange: both ML-DSA-87 expanded pairs (IdentityExpanded / MlDsa87IdentityExpanded and PqAnchorExpanded / MlDsa87PqAnchorExpanded).
/// Act: evaluate from_signing_key_form, narrow_descriptor, expected_key_bytes, into_signing_key_form, and into_form_descriptor on both expanded forms.
/// Assert: both narrow to Admitted(Expanded(...)), project ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES (4_896), and widen back to the matching MlDsa87SigningKeyForm and SigningKeyFormDescriptor.
#[test]
fn signing_key_encoding_narrows_and_projects_both_ml_dsa_87_expanded_forms() {
    // Arrange
    let cases = [
        (
            MlDsa87ExpandedSigningKeyForm::Identity,
            MlDsa87SigningKeyForm::IdentityExpanded,
            SigningKeyFormDescriptor::MlDsa87IdentityExpanded,
        ),
        (
            MlDsa87ExpandedSigningKeyForm::PqAnchor,
            MlDsa87SigningKeyForm::PqAnchorExpanded,
            SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded,
        ),
    ];

    for (expanded_form, key_form, descriptor) in cases {
        // Act
        let encoding = MlDsa87SigningKeyEncoding::from_signing_key_form(key_form);
        let narrowed = MlDsa87SigningKeyEncoding::narrow_descriptor(descriptor);

        // Assert
        assert_eq!(encoding, MlDsa87SigningKeyEncoding::Expanded(expanded_form));
        assert_eq!(
            narrowed,
            MlDsa87SigningKeyDescriptorNarrowing::Admitted(encoding)
        );
        assert_eq!(
            encoding.expected_key_bytes(),
            ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES,
        );
        assert_eq!(encoding.expected_key_bytes(), 4_896);
        assert_eq!(expanded_form.into_signing_key_form(), key_form);
        assert_eq!(expanded_form.into_form_descriptor(), descriptor);
        assert_eq!(encoding.into_signing_key_form(), key_form);
        assert_eq!(encoding.into_form_descriptor(), descriptor);
    }
} // signing_key_encoding_narrows_and_projects_both_ml_dsa_87_expanded_forms

/// Covers: CR-03@v2, BRANCH-SIGNING-KEY-DESCRIPTOR-DISALLOWED-FOREIGN-SCHEME
/// Contract: narrow_descriptor refuses all ten non-ML-DSA-87 SigningKeyFormDescriptor variants unchanged as Disallowed(descriptor).
/// Arrange: all ten foreign-scheme SigningKeyFormDescriptor variants.
/// Act: evaluate MlDsa87SigningKeyEncoding::narrow_descriptor on every foreign-scheme descriptor.
/// Assert: every call returns MlDsa87SigningKeyDescriptorNarrowing::Disallowed(descriptor).
#[test]
fn signing_key_descriptor_narrowing_refuses_all_ten_foreign_scheme_forms() {
    // Arrange
    let foreign_descriptors = [
        SigningKeyFormDescriptor::MlDsa65IdentitySeed,
        SigningKeyFormDescriptor::MlDsa65IdentityExpanded,
        SigningKeyFormDescriptor::CompositeMlDsa87P384Seed,
        SigningKeyFormDescriptor::CompositeMlDsa87P384Expanded,
        SigningKeyFormDescriptor::CompositeMlDsa65P384Seed,
        SigningKeyFormDescriptor::CompositeMlDsa65P384Expanded,
        SigningKeyFormDescriptor::Ed25519IdentitySeed,
        SigningKeyFormDescriptor::Secp256k1IdentityScalar,
        SigningKeyFormDescriptor::EcdsaP256IdentityScalar,
        SigningKeyFormDescriptor::EcdsaP384IdentityScalar,
    ];

    for descriptor in foreign_descriptors {
        // Act
        let narrowed = MlDsa87SigningKeyEncoding::narrow_descriptor(descriptor);

        // Assert
        assert_eq!(
            narrowed,
            MlDsa87SigningKeyDescriptorNarrowing::Disallowed(descriptor),
        );
    }
} // signing_key_descriptor_narrowing_refuses_all_ten_foreign_scheme_forms

/// Covers: CR-03@v2, BRANCH-CLOSED-SET-AND-NARROWING-ORDER@v2
/// Contract: derived Ord orders every parameterless closed set strictly ascending matching ALL (including MlDsa87ErrorKind::ALL of length 22), collecting reversed ALL into BTreeSet reproduces ALL, and parameterized MlDsa87SigningKeyEncoding and MlDsa87SigningKeyDescriptorNarrowing order deterministically by variant and payload.
/// Arrange: ALL slices of MlDsa87IdentifierDomain, MlDsa87SeedSigningKeyForm, MlDsa87ExpandedSigningKeyForm, MlDsa87ErrorKind, and ordered sequences of MlDsa87SigningKeyEncoding and MlDsa87SigningKeyDescriptorNarrowing.
/// Act: compare adjacent elements with cmp/partial_cmp and collect reversed arrays into BTreeSet instances.
/// Assert: every adjacent pair satisfies Ordering::Less and every BTreeSet reproduces the exact canonical sequence.
#[test]
fn closed_sets_and_narrowing_types_order_strictly_ascending_under_ord_and_btreeset() {
    // Arrange
    let encodings = [
        MlDsa87SigningKeyEncoding::Seed(MlDsa87SeedSigningKeyForm::Identity),
        MlDsa87SigningKeyEncoding::Seed(MlDsa87SeedSigningKeyForm::PqAnchor),
        MlDsa87SigningKeyEncoding::Expanded(MlDsa87ExpandedSigningKeyForm::Identity),
        MlDsa87SigningKeyEncoding::Expanded(MlDsa87ExpandedSigningKeyForm::PqAnchor),
    ];
    let narrowings = [
        MlDsa87SigningKeyDescriptorNarrowing::Admitted(encodings[0]),
        MlDsa87SigningKeyDescriptorNarrowing::Admitted(encodings[1]),
        MlDsa87SigningKeyDescriptorNarrowing::Admitted(encodings[2]),
        MlDsa87SigningKeyDescriptorNarrowing::Admitted(encodings[3]),
        MlDsa87SigningKeyDescriptorNarrowing::Disallowed(
            SigningKeyFormDescriptor::MlDsa65IdentitySeed,
        ),
        MlDsa87SigningKeyDescriptorNarrowing::Disallowed(
            SigningKeyFormDescriptor::EcdsaP384IdentityScalar,
        ),
    ];

    // Act
    let domain_set: BTreeSet<MlDsa87IdentifierDomain> =
        MlDsa87IdentifierDomain::ALL.into_iter().rev().collect();
    let seed_set: BTreeSet<MlDsa87SeedSigningKeyForm> =
        MlDsa87SeedSigningKeyForm::ALL.into_iter().rev().collect();
    let expanded_set: BTreeSet<MlDsa87ExpandedSigningKeyForm> = MlDsa87ExpandedSigningKeyForm::ALL
        .into_iter()
        .rev()
        .collect();
    let kind_set: BTreeSet<MlDsa87ErrorKind> = MlDsa87ErrorKind::ALL.into_iter().rev().collect();
    let encoding_set: BTreeSet<MlDsa87SigningKeyEncoding> = encodings.into_iter().rev().collect();
    let narrowing_set: BTreeSet<MlDsa87SigningKeyDescriptorNarrowing> =
        narrowings.into_iter().rev().collect();

    // Assert
    assert!(
        MlDsa87IdentifierDomain::ALL
            .windows(2)
            .all(|pair| pair[0].cmp(&pair[1]) == Ordering::Less)
    );
    assert_eq!(
        domain_set.into_iter().collect::<Vec<_>>(),
        MlDsa87IdentifierDomain::ALL.to_vec(),
    );
    assert!(
        MlDsa87SeedSigningKeyForm::ALL
            .windows(2)
            .all(|pair| pair[0].cmp(&pair[1]) == Ordering::Less)
    );
    assert_eq!(
        seed_set.into_iter().collect::<Vec<_>>(),
        MlDsa87SeedSigningKeyForm::ALL.to_vec(),
    );
    assert!(
        MlDsa87ExpandedSigningKeyForm::ALL
            .windows(2)
            .all(|pair| pair[0].cmp(&pair[1]) == Ordering::Less)
    );
    assert_eq!(
        expanded_set.into_iter().collect::<Vec<_>>(),
        MlDsa87ExpandedSigningKeyForm::ALL.to_vec(),
    );
    assert_eq!(MlDsa87ErrorKind::ALL.len(), 22);
    assert!(
        MlDsa87ErrorKind::ALL
            .windows(2)
            .all(|pair| pair[0].cmp(&pair[1]) == Ordering::Less)
    );
    assert_eq!(
        kind_set.into_iter().collect::<Vec<_>>(),
        MlDsa87ErrorKind::ALL.to_vec(),
    );
    assert!(
        encodings
            .windows(2)
            .all(|pair| pair[0].partial_cmp(&pair[1]) == Some(Ordering::Less))
    );
    assert_eq!(
        encoding_set.into_iter().collect::<Vec<_>>(),
        encodings.to_vec()
    );
    assert!(
        narrowings
            .windows(2)
            .all(|pair| pair[0].cmp(&pair[1]) == Ordering::Less)
    );
    assert_eq!(
        narrowing_set.into_iter().collect::<Vec<_>>(),
        narrowings.to_vec(),
    );
} // closed_sets_and_narrowing_types_order_strictly_ascending_under_ord_and_btreeset
