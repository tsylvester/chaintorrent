//! Unit tests for constants, closed identifiers, principal bytes, registration context, and suite declaration.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, ScalarFieldModulusId,
};
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES,
    TargetGroupEncodingIdentifier, WIDE_SCALAR_REDUCTION_BYTES,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::{
    BYTES64_DIGEST_LENGTH, ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG, EVM_PRINCIPAL_BYTE_LENGTH,
    EVM_PRINCIPAL_BYTE_LENGTH_U16, EVM_PRINCIPAL_FRAME_TAG, ElGamalEnvelopeError,
    ElGamalEnvelopeIdentifierDomain, ElGamalEnvelopeSuiteDeclarationOverrides, ElGamalPopContext,
    ElGamalPopContextConstructorParamsOverrides, ElGamalPopContextField, ElGamalPopPrincipalBytes,
    ElGamalSecretSlot, PROTOCOL_PRINCIPAL_BYTE_LENGTH, PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16,
    PROTOCOL_PRINCIPAL_FRAME_TAG, build_elgamal_envelope_suite_declaration,
    build_elgamal_pop_context, build_elgamal_pop_context_constructor_params,
};

/// Covers: CR-04, LC-08, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: ElGamalEnvelopeIdentifierDomain, ElGamalSecretSlot, and ElGamalPopContextField map every variant in ALL to distinct canonical spellings, admit known names via try_from_name/TryFrom<&str>, and refuse unknown names with UnknownIdentifierName.
/// Arrange: ALL slices of ElGamalEnvelopeIdentifierDomain, ElGamalSecretSlot, and ElGamalPopContextField alongside unknown boundary text samples.
/// Act: project name() across all variants, round-trip each spelling via try_from_name and TryFrom<&str>, and evaluate unrecognized strings.
/// Assert: spellings match exact declared snake-case arrays, every known spelling round-trips, unknown names return exact UnknownIdentifierName variants, and owned constants satisfy declared widths and ASCII domain-tag bounds.
#[test]
fn closed_identifiers_map_distinct_spellings_and_admit_or_refuse_boundary_names() {
    // Arrange
    let domain_all = ElGamalEnvelopeIdentifierDomain::ALL;
    let slot_all = ElGamalSecretSlot::ALL;
    let field_all = ElGamalPopContextField::ALL;

    // Act
    let domain_names = domain_all.map(ElGamalEnvelopeIdentifierDomain::name);
    let slot_names = slot_all.map(ElGamalSecretSlot::name);
    let field_names = field_all.map(ElGamalPopContextField::name);
    let refused_domain = ElGamalEnvelopeIdentifierDomain::try_from_name("DOMAIN");
    let refused_slot = ElGamalSecretSlot::try_from("unknown_slot");
    let refused_field = ElGamalPopContextField::try_from_name("");

    // Assert
    assert_eq!(
        ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG,
        "chaintorrent.elgamal-envelope.schnorr-pop.v1"
    );
    assert!(ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG.len() <= MAX_SCALAR_HASH_DOMAIN_TAG_BYTES);
    assert!(
        ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b))
    );
    assert_eq!(BYTES64_DIGEST_LENGTH, 64);
    assert_eq!(EVM_PRINCIPAL_BYTE_LENGTH, 20);
    assert_eq!(EVM_PRINCIPAL_BYTE_LENGTH_U16, 20_u16);
    assert_eq!(PROTOCOL_PRINCIPAL_BYTE_LENGTH, 64);
    assert_eq!(PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16, 64_u16);
    assert_eq!(EVM_PRINCIPAL_FRAME_TAG, 1_u8);
    assert_eq!(PROTOCOL_PRINCIPAL_FRAME_TAG, 2_u8);
    assert_eq!(
        domain_names,
        [
            "domain",
            "secret_slot",
            "pop_context_field",
            "conformance_check"
        ]
    );
    assert_eq!(
        slot_names,
        [
            "recipient_scalar_x",
            "recipient_scalar_y",
            "pop_nonce_k1",
            "pop_nonce_k2",
            "wrap_coin_rho",
            "wrap_coin_sigma",
        ]
    );
    assert_eq!(
        field_names,
        [
            "suite_id",
            "recipient_principal",
            "signer_key_commitment",
            "public_key_digest",
        ]
    );
    for variant in domain_all {
        assert_eq!(
            ElGamalEnvelopeIdentifierDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            ElGamalEnvelopeIdentifierDomain::try_from(variant.name()),
            Ok(variant)
        );
    }
    for variant in slot_all {
        assert_eq!(
            ElGamalSecretSlot::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(ElGamalSecretSlot::try_from(variant.name()), Ok(variant));
    }
    for variant in field_all {
        assert_eq!(
            ElGamalPopContextField::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            ElGamalPopContextField::try_from(variant.name()),
            Ok(variant)
        );
    }
    assert_eq!(
        refused_domain,
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::Domain,
            unrecognized_name: String::from("DOMAIN"),
        })
    );
    assert_eq!(
        refused_slot,
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::SecretSlot,
            unrecognized_name: String::from("unknown_slot"),
        })
    );
    assert_eq!(
        refused_field,
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::PopContextField,
            unrecognized_name: String::new(),
        })
    );
} // closed_identifiers_map_distinct_spellings_and_admit_or_refuse_boundary_names

/// Covers: CR-04, LC-08, BRANCH-SECRET-SLOT-MATERIAL-CLASSIFICATION
/// Contract: ElGamalSecretSlot::canonical_secret_form, canonical_material_kind, expected_seed_secret_form, and admits_seed_secret_form enforce CustodyProtected recipient key custody, MemoryOnly PoP nonces and wrap coins, and exact 32-byte canonical or 64-byte EntropyDraw seed admission.
/// Arrange: all six ElGamalSecretSlot variants alongside 32-byte canonical, 64-byte EntropyDraw, wrong-length 16-byte, and misclassified DecryptedCredential SecretFormDescriptors.
/// Act: evaluate canonical_secret_form, canonical_material_kind, expected_seed_secret_form, and admits_seed_secret_form across all six slots and candidate descriptors.
/// Assert: RecipientScalarX/Y map to CustodyProtected RecipientEnvelopeSecret, PopNonceK1/K2 map to MemoryOnly EphemeralPairingSecret, WrapCoinRho/Sigma map to MemoryOnly ProtocolWitness, and admits_seed_secret_form accepts only width-matched canonical or EntropyDraw descriptors.
#[test]
fn secret_slot_classifies_custody_and_admits_canonical_or_entropy_draw_seed_forms() {
    // Arrange
    let wide_entropy = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
    };
    let canonical_entropy = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };
    let wrong_len = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: 16,
    };
    let wrong_kind = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };

    // Act
    let slot_cases = [
        (
            ElGamalSecretSlot::RecipientScalarX,
            SecretMaterialKind::RecipientEnvelopeSecret,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            ElGamalSecretSlot::RecipientScalarY,
            SecretMaterialKind::RecipientEnvelopeSecret,
            SecretCustodyClass::CustodyProtected,
        ),
        (
            ElGamalSecretSlot::PopNonceK1,
            SecretMaterialKind::EphemeralPairingSecret,
            SecretCustodyClass::MemoryOnly,
        ),
        (
            ElGamalSecretSlot::PopNonceK2,
            SecretMaterialKind::EphemeralPairingSecret,
            SecretCustodyClass::MemoryOnly,
        ),
        (
            ElGamalSecretSlot::WrapCoinRho,
            SecretMaterialKind::ProtocolWitness,
            SecretCustodyClass::MemoryOnly,
        ),
        (
            ElGamalSecretSlot::WrapCoinSigma,
            SecretMaterialKind::ProtocolWitness,
            SecretCustodyClass::MemoryOnly,
        ),
    ];
    let evaluated = slot_cases.map(|(slot, expected_kind, expected_custody)| {
        let canonical_form = slot.canonical_secret_form();
        (
            canonical_form,
            slot.canonical_material_kind(),
            slot.expected_seed_secret_form(false),
            slot.expected_seed_secret_form(true),
            [
                slot.admits_seed_secret_form(false, canonical_form),
                slot.admits_seed_secret_form(false, canonical_entropy),
                slot.admits_seed_secret_form(true, wide_entropy),
                slot.admits_seed_secret_form(false, wide_entropy),
                slot.admits_seed_secret_form(true, canonical_form),
                slot.admits_seed_secret_form(false, wrong_len),
                slot.admits_seed_secret_form(false, wrong_kind),
            ],
            expected_kind,
            expected_custody,
        )
    });

    // Assert
    for (
        canonical_form,
        actual_kind,
        expected_canonical,
        expected_wide,
        verdicts,
        expected_kind,
        expected_custody,
    ) in evaluated
    {
        assert_eq!(
            canonical_form.declared_byte_length(),
            SCALAR_CANONICAL_BYTES
        );
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(canonical_form.custody_class(), expected_custody);
        assert_eq!(expected_canonical, canonical_form);
        assert_eq!(expected_wide, wide_entropy);
        assert_eq!(verdicts, [true, true, true, false, false, false, false]);
    }
} // secret_slot_classifies_custody_and_admits_canonical_or_entropy_draw_seed_forms

/// Covers: CR-04, LC-08, BRANCH-POP-PRINCIPAL-PROJECTIONS, BRANCH-POP-CONTEXT-NON-PAIRING-ALGEBRA, BRANCH-POP-CONTEXT-ZERO-SIGNER-SCHEME-ID, BRANCH-POP-CONTEXT-ZERO-COMPONENT, BRANCH-POP-CONTEXT-VALID-AND-INSPECT
/// Contract: ElGamalPopPrincipalBytes projects nonzero frame tags, widths, slices, and all-zero detection, and ElGamalPopContext::try_new refuses non-pairing algebras, zero signer_scheme_id, and all-zero registration components in deterministic order before constructing a validated context.
/// Arrange: Evm20 and Protocol64 principal values alongside ElGamalPopContextConstructorParams mutated across non-pairing algebras, zero signer_scheme_id, and each all-zero commitment field.
/// Act: inspect principal projections and evaluate ElGamalPopContext::try_new on every refusal case and valid pairing algebras.
/// Assert: refusals return exact NonPairingEnvelopeAlgebra, ZeroPopSignerSchemeId, and ZeroPopContextComponent(SuiteId -> RecipientPrincipal -> SignerKeyCommitment -> PublicKeyDigest) errors, and valid contexts expose exact value accessors.
#[test]
fn pop_principal_and_context_enforce_pairing_algebra_and_nonzero_registration_components() {
    // Arrange
    let evm_nonzero = ElGamalPopPrincipalBytes::Evm20([0xAB_u8; EVM_PRINCIPAL_BYTE_LENGTH]);
    let evm_zero = ElGamalPopPrincipalBytes::Evm20([0_u8; EVM_PRINCIPAL_BYTE_LENGTH]);
    let pq_nonzero =
        ElGamalPopPrincipalBytes::Protocol64([0xCD_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);
    let pq_zero = ElGamalPopPrincipalBytes::Protocol64([0_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH]);

    // Act
    let non_pairing = ElGamalPopContext::try_new(build_elgamal_pop_context_constructor_params(
        ElGamalPopContextConstructorParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
            ..ElGamalPopContextConstructorParamsOverrides::default()
        },
    ));
    let zero_scheme = ElGamalPopContext::try_new(build_elgamal_pop_context_constructor_params(
        ElGamalPopContextConstructorParamsOverrides {
            signer_scheme_id: Some(0_u16),
            ..ElGamalPopContextConstructorParamsOverrides::default()
        },
    ));
    let zero_suite = ElGamalPopContext::try_new(build_elgamal_pop_context_constructor_params(
        ElGamalPopContextConstructorParamsOverrides {
            suite_id_bytes: Some([0_u8; BYTES64_DIGEST_LENGTH]),
            recipient_principal: Some(evm_zero),
            ..ElGamalPopContextConstructorParamsOverrides::default()
        },
    ));
    let zero_principal = ElGamalPopContext::try_new(build_elgamal_pop_context_constructor_params(
        ElGamalPopContextConstructorParamsOverrides {
            recipient_principal: Some(pq_zero),
            ..ElGamalPopContextConstructorParamsOverrides::default()
        },
    ));
    let zero_signer = ElGamalPopContext::try_new(build_elgamal_pop_context_constructor_params(
        ElGamalPopContextConstructorParamsOverrides {
            signer_key_commitment_bytes: Some([0_u8; BYTES64_DIGEST_LENGTH]),
            ..ElGamalPopContextConstructorParamsOverrides::default()
        },
    ));
    let zero_pk_digest = ElGamalPopContext::try_new(build_elgamal_pop_context_constructor_params(
        ElGamalPopContextConstructorParamsOverrides {
            public_key_digest: Some([0_u8; BYTES64_DIGEST_LENGTH]),
            ..ElGamalPopContextConstructorParamsOverrides::default()
        },
    ));
    let valid_ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides {
        envelope_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
        recipient_principal: Some(pq_nonzero),
        signer_scheme_id: Some(7_u16),
        ..ElGamalPopContextConstructorParamsOverrides::default()
    });

    // Assert
    assert_eq!(evm_nonzero.frame_tag(), EVM_PRINCIPAL_FRAME_TAG);
    assert_eq!(evm_nonzero.byte_length_u16(), EVM_PRINCIPAL_BYTE_LENGTH_U16);
    assert_eq!(evm_nonzero.as_bytes().len(), 20);
    assert!(!evm_nonzero.is_all_zero());
    assert!(evm_zero.is_all_zero());
    assert_eq!(pq_nonzero.frame_tag(), PROTOCOL_PRINCIPAL_FRAME_TAG);
    assert_eq!(
        pq_nonzero.byte_length_u16(),
        PROTOCOL_PRINCIPAL_BYTE_LENGTH_U16
    );
    assert_eq!(pq_nonzero.as_bytes().len(), 64);
    assert!(!pq_nonzero.is_all_zero());
    assert!(pq_zero.is_all_zero());

    assert_eq!(
        non_pairing,
        Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        })
    );
    assert_eq!(
        zero_scheme,
        Err(ElGamalEnvelopeError::ZeroPopSignerSchemeId)
    );
    assert_eq!(
        zero_suite,
        Err(ElGamalEnvelopeError::ZeroPopContextComponent {
            field: ElGamalPopContextField::SuiteId,
        })
    );
    assert_eq!(
        zero_principal,
        Err(ElGamalEnvelopeError::ZeroPopContextComponent {
            field: ElGamalPopContextField::RecipientPrincipal,
        })
    );
    assert_eq!(
        zero_signer,
        Err(ElGamalEnvelopeError::ZeroPopContextComponent {
            field: ElGamalPopContextField::SignerKeyCommitment,
        })
    );
    assert_eq!(
        zero_pk_digest,
        Err(ElGamalEnvelopeError::ZeroPopContextComponent {
            field: ElGamalPopContextField::PublicKeyDigest,
        })
    );
    assert_eq!(
        valid_ctx.envelope_algebra(),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
    );
    assert_eq!(valid_ctx.recipient_principal(), pq_nonzero);
    assert_eq!(valid_ctx.signer_scheme_id(), 7_u16);
    assert_ne!(valid_ctx.suite_id_bytes(), [0_u8; BYTES64_DIGEST_LENGTH]);
    assert_ne!(
        valid_ctx.signer_key_commitment_bytes(),
        [0_u8; BYTES64_DIGEST_LENGTH]
    );
    assert_ne!(valid_ctx.public_key_digest(), [0_u8; BYTES64_DIGEST_LENGTH]);
} // pop_principal_and_context_enforce_pairing_algebra_and_nonzero_registration_components

/// Covers: CR-04, LC-08, BRANCH-SUITE-DECLARATION-INSPECT-AND-COMPATIBILITY
/// Contract: ElGamalEnvelopeSuiteDeclaration projects curve, verifier_form, target_group_encoding, scalar_modulus_id, and scalar_hash_algorithm, and admits only curve-compatible pairing algebras and credential forms.
/// Arrange: one BN254 and one BLS12-381 ElGamalEnvelopeSuiteDeclaration.
/// Act: query all five value accessors and evaluate admits_envelope_algebra and admits_credential_form across all seven EnvelopeAlgebraIdentifiers and all seven CredentialForms.
/// Assert: BN254 admits only ElGamalBn254 with BonehBoyenBn254*, BLS12-381 admits only ElGamalBls12_381 with BonehBoyenBls12_381* and DualModuleLweBls12_381 with AlternativeDDualEntitlement, and all lattice/pairwise/cross-curve combinations return false.
#[test]
fn suite_declaration_projects_properties_and_isolates_curve_algebras_and_credential_forms() {
    // Arrange
    let bn_decl =
        build_elgamal_envelope_suite_declaration(ElGamalEnvelopeSuiteDeclarationOverrides {
            curve: Some(PairingCurveIdentifier::Bn254),
            scalar_hash_algorithm: Some(HashToScalarAlgorithmId::Keccak256),
            ..ElGamalEnvelopeSuiteDeclarationOverrides::default()
        });
    let bls_decl =
        build_elgamal_envelope_suite_declaration(ElGamalEnvelopeSuiteDeclarationOverrides {
            curve: Some(PairingCurveIdentifier::Bls12_381),
            scalar_hash_algorithm: Some(HashToScalarAlgorithmId::CShake256Wide),
            ..ElGamalEnvelopeSuiteDeclarationOverrides::default()
        });

    // Act
    let bn_admitted_algebras =
        EnvelopeAlgebraIdentifier::ALL.map(|alg| bn_decl.admits_envelope_algebra(alg));
    let bls_admitted_algebras =
        EnvelopeAlgebraIdentifier::ALL.map(|alg| bls_decl.admits_envelope_algebra(alg));
    let cred_verdicts = [
        bn_decl.admits_credential_form(
            EnvelopeAlgebraIdentifier::ElGamalBn254,
            CredentialForm::BonehBoyenBn254Asset,
        ),
        bn_decl.admits_credential_form(
            EnvelopeAlgebraIdentifier::ElGamalBn254,
            CredentialForm::BonehBoyenBn254Entitlement,
        ),
        bn_decl.admits_credential_form(
            EnvelopeAlgebraIdentifier::ElGamalBn254,
            CredentialForm::C12MpCat5Asset,
        ),
        bn_decl.admits_credential_form(
            EnvelopeAlgebraIdentifier::ElGamalBn254,
            CredentialForm::C12MpCat3Asset,
        ),
        bls_decl.admits_credential_form(
            EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            CredentialForm::BonehBoyenBls12_381Asset,
        ),
        bls_decl.admits_credential_form(
            EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            CredentialForm::AlternativeDDualEntitlement,
        ),
        bls_decl.admits_credential_form(
            EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            CredentialForm::AlternativeDDualEntitlement,
        ),
    ];

    // Assert
    assert_eq!(bn_decl.curve(), PairingCurveIdentifier::Bn254);
    assert_eq!(
        bn_decl.verifier_form(),
        PairingVerifierFormIdentifier::G1ArithmeticOnly
    );
    assert_eq!(
        bn_decl.target_group_encoding(),
        TargetGroupEncodingIdentifier::Bn254Eip197
    );
    assert_eq!(bn_decl.scalar_modulus_id(), ScalarFieldModulusId::Bn254);
    assert_eq!(
        bn_decl.scalar_hash_algorithm(),
        HashToScalarAlgorithmId::Keccak256
    );
    assert_eq!(bls_decl.curve(), PairingCurveIdentifier::Bls12_381);
    assert_eq!(
        bls_decl.verifier_form(),
        PairingVerifierFormIdentifier::BothSourceGroupsMsm
    );
    assert_eq!(
        bls_decl.target_group_encoding(),
        TargetGroupEncodingIdentifier::Bls12_381Cfrg
    );
    assert_eq!(bls_decl.scalar_modulus_id(), ScalarFieldModulusId::Bls12381);
    assert_eq!(
        bls_decl.scalar_hash_algorithm(),
        HashToScalarAlgorithmId::CShake256Wide
    );
    assert_eq!(
        bn_admitted_algebras,
        EnvelopeAlgebraIdentifier::ALL.map(|alg| alg == EnvelopeAlgebraIdentifier::ElGamalBn254)
    );
    assert_eq!(
        bls_admitted_algebras,
        EnvelopeAlgebraIdentifier::ALL.map(|alg| matches!(
            alg,
            EnvelopeAlgebraIdentifier::ElGamalBls12_381
                | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
        ))
    );
    assert_eq!(cred_verdicts, [true, true, false, false, true, true, false]);
} // suite_declaration_projects_properties_and_isolates_curve_algebras_and_credential_forms
