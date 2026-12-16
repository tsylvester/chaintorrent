//! Unit tests proving `DigestBytes64` and `ExpandXof` output-width refusals and accepted output forms for
//! [`super::accept_hashing_forms`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingBoundedField, HashingByteInputFormOverrides,
    HashingByteInputRole, HashingBytes64DigestForm, HashingCustomizationMode,
    HashingDigestOutputForm, HashingDigestSourceForm, HashingDomainTagConstructorParamsOverrides,
    HashingInputForm, HashingMemberDeclarationConstructorParamsOverrides, HashingOutputForm,
    HashingSecretXofOutputForm, HashingSecurityTier, HashingSingleUseInputFormOverrides,
    HashingStagePlanParams, HashingXofOutputEnvelopeForm, HashingXofOutputForm,
    HashingXofOutputTarget, build_hashing_byte_input_form, build_hashing_domain_tag,
    build_hashing_member_declaration, build_hashing_secret_input_form,
    build_hashing_single_use_input_form,
};

use super::{
    HashingAcceptanceParamsOverrides, HashingAcceptancePayloadOverrides, HashingCompositionRefusal,
    accept_hashing_forms, build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload,
};

/// Covers: IC-05, BRANCH-DIGEST-OR-XOF-OUTPUT-WIDTH-REFUSAL
/// Contract: accept_hashing_forms checks SecretXofDeclaredBytes bounds before exact 64-byte SecretDigestWidthMismatch on DigestBytes64 and checks 1..=max_bytes on ExpandXof outputs.
/// Arrange: member declaration capping secret and public XOF outputs at 128 bytes paired with 0-byte, 32-byte, 192-byte, and 256-byte DigestBytes64 and ExpandXof output targets.
/// Act: invoke accept_hashing_forms across all five digest and XOF output-width refusal cases.
/// Assert: returns FormBoundOutOfRange (SecretXofDeclaredBytes or XofOutputByteLength, slot None) or SecretDigestWidthMismatch.
#[test]
fn accept_hashing_forms_refuses_out_of_range_or_non_64_byte_digest_and_xof_output_widths() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let capped_output_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_xof_output_bytes: Some(128),
            max_secret_xof_output_bytes: Some(128),
            ..Default::default()
        });
    let secret_source = HashingDigestSourceForm::SecretMaterial(build_hashing_secret_input_form(
        Default::default(),
    ));
    let public_source =
        HashingDigestSourceForm::PublicBytes(build_hashing_byte_input_form(Default::default()));
    let cases = [
        (
            "digest_secret_output_zero_bytes",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_output_decl.clone()),
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 0,
                    }),
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source: secret_source,
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: None,
                field: HashingBoundedField::SecretXofDeclaredBytes,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: 128,
                actual_bytes: 0,
            },
        ),
        (
            "digest_secret_output_exceeds_member_ceiling_before_width_check",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_output_decl.clone()),
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 256,
                    }),
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source: secret_source,
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: None,
                field: HashingBoundedField::SecretXofDeclaredBytes,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: 128,
                actual_bytes: 256,
            },
        ),
        (
            "digest_secret_output_in_range_non_64_width",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_output_decl.clone()),
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 32,
                    }),
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source: secret_source,
                }),
            }),
            HashingCompositionRefusal::SecretDigestWidthMismatch {
                expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                actual_bytes: 32,
            },
        ),
        (
            "expand_xof_public_output_zero_bytes",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_output_decl.clone()),
                stage_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 0,
                    },
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExpandXof {
                    public_prefix: None,
                    source: public_source,
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: None,
                field: HashingBoundedField::XofOutputByteLength,
                min_bytes: 1,
                max_bytes: 128,
                actual_bytes: 0,
            },
        ),
        (
            "expand_xof_secret_output_exceeds_member_ceiling",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_output_decl),
                stage_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 192,
                        },
                    },
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExpandXof {
                    public_prefix: None,
                    source: secret_source,
                }),
            }),
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: None,
                field: HashingBoundedField::SecretXofDeclaredBytes,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: 128,
                actual_bytes: 192,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let actual = accept_hashing_forms(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected_refusal), "{case_name}");
    }
} // accept_hashing_forms_refuses_out_of_range_or_non_64_byte_digest_and_xof_output_widths

/// Covers: IC-05, CR-02, BRANCH-DIGEST-BYTES64-ACCEPTED
/// Contract: accept_hashing_forms maps non-confidential sources onto PublicDigest and confidential sources onto 64-byte SecretDigest on DigestBytes64.
/// Arrange: PublicBytes with PublicPrefix, PublicUnscoped SingleUseMaterial, and SecretMaterial DigestBytes64 configurations.
/// Act: invoke accept_hashing_forms on all three DigestBytes64 configurations.
/// Assert: returns Ok(HashingOutputForm::DigestBytes64) carrying the exact PublicDigest or SecretDigest form.
#[test]
fn accept_hashing_forms_computes_public_and_secret_digest_bytes64_output_forms() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let separated_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"ct.digest.v1".to_vec()),
    });
    let cases = [
        (
            "public_bytes_with_prefix_to_public_digest",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: separated_tag.clone(),
                    secret_output_form: None,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: Some(build_hashing_byte_input_form(
                        HashingByteInputFormOverrides {
                            input_role: Some(HashingByteInputRole::DomainMessage),
                            max_payload_bytes: Some(512),
                        },
                    )),
                    source: HashingDigestSourceForm::PublicBytes(build_hashing_byte_input_form(
                        Default::default(),
                    )),
                }),
            }),
            HashingOutputForm::DigestBytes64 {
                digest: HashingDigestOutputForm::PublicDigest(HashingBytes64DigestForm {
                    security_tier: HashingSecurityTier::PostQuantumCategory5,
                    customization_mode: HashingCustomizationMode::DomainSeparated,
                }),
            },
        ),
        (
            "public_single_use_to_public_digest",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(
                        HashingDomainTagConstructorParamsOverrides {
                            customization_mode: Some(HashingCustomizationMode::Uncustomized),
                            tag_bytes: None,
                        },
                    ),
                    secret_output_form: None,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceForm::SingleUseMaterial(
                        build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
                            single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                                declared_byte_length: 64,
                            }),
                        }),
                    ),
                }),
            }),
            HashingOutputForm::DigestBytes64 {
                digest: HashingDigestOutputForm::PublicDigest(HashingBytes64DigestForm {
                    security_tier: HashingSecurityTier::PostQuantumCategory5,
                    customization_mode: HashingCustomizationMode::Uncustomized,
                }),
            },
        ),
        (
            "secret_material_to_secret_digest",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: separated_tag,
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
                    }),
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceForm::SecretMaterial(
                        build_hashing_secret_input_form(Default::default()),
                    ),
                }),
            }),
            HashingOutputForm::DigestBytes64 {
                digest: HashingDigestOutputForm::SecretDigest(HashingSecretXofOutputForm {
                    security_tier: HashingSecurityTier::PostQuantumCategory5,
                    customization_mode: HashingCustomizationMode::DomainSeparated,
                    output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    },
                }),
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, payload, expected_output) in cases {
        // Act
        let actual = accept_hashing_forms(&deps, params, payload);

        // Assert
        assert_eq!(actual, Ok(expected_output), "{case_name}");
    }
} // accept_hashing_forms_computes_public_and_secret_digest_bytes64_output_forms

/// Covers: IC-05, CR-02, BRANCH-EXPAND-XOF-ACCEPTED
/// Contract: accept_hashing_forms maps PublicBytes targets onto PublicStream and SecretMaterial targets onto SecretStream on ExpandXof.
/// Arrange: Classical128 Blake3Bao1k public ExpandXof stage and PostQuantumCategory5 CtMerkle512_4kV1 secret SingleUseMaterial ExpandXof stage.
/// Act: invoke accept_hashing_forms on both ExpandXof configurations.
/// Assert: returns Ok(HashingOutputForm::ExpandXof) carrying PublicStream(HashingXofOutputForm) and SecretStream(HashingSecretXofOutputForm).
#[test]
fn accept_hashing_forms_computes_public_and_secret_expand_xof_output_forms() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let blake3_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });

    // Act
    let public_xof = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: Some(blake3_decl),
            stage_params: Some(HashingStagePlanParams::ExpandXof {
                expected_security_tier: HashingSecurityTier::Classical128,
                domain_tag: build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
                    customization_mode: Some(HashingCustomizationMode::Uncustomized),
                    tag_bytes: None,
                }),
                output_target: HashingXofOutputTarget::PublicBytes {
                    output_byte_length: 96,
                },
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::ExpandXof {
                public_prefix: None,
                source: HashingDigestSourceForm::PublicBytes(build_hashing_byte_input_form(
                    Default::default(),
                )),
            }),
        }),
    );
    let secret_xof = accept_hashing_forms(
        &deps,
        build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
            member_declaration: None,
            stage_params: Some(HashingStagePlanParams::ExpandXof {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag: build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
                    customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                    tag_bytes: Some(b"ct.xof.wrap.v1".to_vec()),
                }),
                output_target: HashingXofOutputTarget::SecretMaterial {
                    output_secret_form: SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 48,
                    },
                },
            }),
        }),
        build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
            input_form: Some(HashingInputForm::ExpandXof {
                public_prefix: Some(build_hashing_byte_input_form(
                    HashingByteInputFormOverrides {
                        input_role: Some(HashingByteInputRole::DomainMessage),
                        max_payload_bytes: Some(256),
                    },
                )),
                source: HashingDigestSourceForm::SingleUseMaterial(
                    build_hashing_single_use_input_form(Default::default()),
                ),
            }),
        }),
    );

    // Assert
    assert_eq!(
        public_xof,
        Ok(HashingOutputForm::ExpandXof {
            xof_output: HashingXofOutputEnvelopeForm::PublicStream(HashingXofOutputForm {
                security_tier: HashingSecurityTier::Classical128,
                customization_mode: HashingCustomizationMode::Uncustomized,
                output_byte_length: 96,
            }),
        })
    );
    assert_eq!(
        secret_xof,
        Ok(HashingOutputForm::ExpandXof {
            xof_output: HashingXofOutputEnvelopeForm::SecretStream(HashingSecretXofOutputForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
                output_secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 48,
                },
            }),
        })
    );
} // accept_hashing_forms_computes_public_and_secret_expand_xof_output_forms
