//! Unit tests proving `DigestBytes64` and `ExpandXof` security-tier, domain-tag, source byte-bound, and
//! confidentiality refusals for [`super::accept_hashing_forms`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingBoundedField, HashingCrossSlotRelation,
    HashingCustomizationMode, HashingDigestSourceForm, HashingDomainTagConstructorParamsOverrides,
    HashingInputForm, HashingInputSlot, HashingMemberDeclarationConstructorParamsOverrides,
    HashingOperationKind, HashingSecretInputFormOverrides, HashingSecurityTier,
    HashingSingleUseInputFormOverrides, HashingStagePlanParams, HashingXofOutputTarget,
    build_hashing_byte_input_form, build_hashing_domain_tag, build_hashing_member_declaration,
    build_hashing_secret_input_form, build_hashing_single_use_input_form,
};

use super::{
    HashingAcceptanceParamsOverrides, HashingAcceptancePayloadOverrides, HashingCompositionRefusal,
    accept_hashing_forms, build_hashing_acceptance_deps, build_hashing_acceptance_params,
    build_hashing_acceptance_payload,
};

/// Covers: IC-05, CR-02, BRANCH-DIGEST-OR-XOF-SECURITY-OR-DOMAIN-REFUSAL
/// Contract: accept_hashing_forms enforces HashingSecurityTier equality first, accepted_customization_modes membership second, and MaxDomainTagBytes ceiling third on DigestBytes64 and ExpandXof.
/// Arrange: Classical128 vs PostQuantumCategory5 mismatch, Uncustomized-only declaration paired with DomainSeparated tag, and max_domain_tag_bytes = 8 paired with a 19-byte domain tag.
/// Act: invoke accept_hashing_forms on all three digest/XOF security and domain-tag refusal cases.
/// Assert: returns SecurityTierMismatch, UnacceptedCustomizationMode, and FormBoundOutOfRange (MaxDomainTagBytes, slot None).
#[test]
fn accept_hashing_forms_refuses_digest_and_xof_security_tier_customization_mode_and_domain_tag_bounds()
 {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let separated_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"ct.hashing.stage.v1".to_vec()),
    });
    let uncustomized_only_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_customization_modes: Some(BTreeSet::from([
                HashingCustomizationMode::Uncustomized,
            ])),
            ..Default::default()
        });
    let short_domain_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_domain_tag_bytes: Some(8),
            ..Default::default()
        });
    let public_digest_input = HashingInputForm::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceForm::PublicBytes(build_hashing_byte_input_form(
            Default::default(),
        )),
    };
    let cases = [
        (
            "security_tier_mismatch_on_digest_bytes64",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    secret_output_form: None,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(public_digest_input),
            }),
            HashingCompositionRefusal::SecurityTierMismatch {
                expected_security_tier: HashingSecurityTier::Classical128,
                member_security_tier: HashingSecurityTier::PostQuantumCategory5,
            },
        ),
        (
            "unaccepted_customization_mode_on_digest_bytes64",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(uncustomized_only_decl),
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: separated_tag.clone(),
                    secret_output_form: None,
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(public_digest_input),
            }),
            HashingCompositionRefusal::UnacceptedCustomizationMode {
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
        ),
        (
            "domain_tag_exceeds_member_ceiling_on_expand_xof",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(short_domain_decl),
                stage_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: separated_tag,
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 32,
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
            HashingCompositionRefusal::FormBoundOutOfRange {
                slot: None,
                field: HashingBoundedField::MaxDomainTagBytes,
                min_bytes: 0,
                max_bytes: 8,
                actual_bytes: 19,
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
} // accept_hashing_forms_refuses_digest_and_xof_security_tier_customization_mode_and_domain_tag_bounds

/// Covers: IC-05, BRANCH-DIGEST-SOURCE-SECRET-OR-SINGLE-USE-BOUND-REFUSAL
/// Contract: accept_hashing_forms enforces non-zero and member-capped SecretFormDescriptor and SingleUseFormDescriptor byte lengths on HashingInputSlot::DigestSource.
/// Arrange: member declaration capping secret and single-use inputs at 64 bytes paired with 0-byte and 128-byte SecretMaterial and SingleUseMaterial sources.
/// Act: invoke accept_hashing_forms across all four DigestSource byte-bound refusal cases.
/// Assert: returns FormBoundOutOfRange on Some(HashingInputSlot::DigestSource) for SecretInputDeclaredBytes and SingleUseDeclaredBytes.
#[test]
fn accept_hashing_forms_refuses_digest_and_xof_secret_or_single_use_source_byte_bounds() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let capped_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_secret_input_bytes: Some(64),
            max_single_use_input_bytes: Some(64),
            ..Default::default()
        });
    let secret_digest_stage = HashingStagePlanParams::DigestBytes64 {
        expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
        domain_tag: build_hashing_domain_tag(Default::default()),
        secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
        }),
    };
    let cases = [
        (
            "zero_byte_secret_material_source",
            HashingDigestSourceForm::SecretMaterial(build_hashing_secret_input_form(
                HashingSecretInputFormOverrides {
                    secret_form: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 0,
                    }),
                },
            )),
            HashingBoundedField::SecretInputDeclaredBytes,
            MIN_SECRET_BYTE_LENGTH,
            0,
        ),
        (
            "over_ceiling_secret_material_source",
            HashingDigestSourceForm::SecretMaterial(build_hashing_secret_input_form(
                HashingSecretInputFormOverrides {
                    secret_form: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 128,
                    }),
                },
            )),
            HashingBoundedField::SecretInputDeclaredBytes,
            MIN_SECRET_BYTE_LENGTH,
            128,
        ),
        (
            "zero_byte_single_use_material_source",
            HashingDigestSourceForm::SingleUseMaterial(build_hashing_single_use_input_form(
                HashingSingleUseInputFormOverrides {
                    single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        declared_byte_length: 0,
                    }),
                },
            )),
            HashingBoundedField::SingleUseDeclaredBytes,
            MIN_SINGLE_USE_BYTE_LENGTH,
            0,
        ),
        (
            "over_ceiling_single_use_material_source",
            HashingDigestSourceForm::SingleUseMaterial(build_hashing_single_use_input_form(
                HashingSingleUseInputFormOverrides {
                    single_use_form: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::EntropyDraw {
                            declared_byte_length: 128,
                        },
                    }),
                },
            )),
            HashingBoundedField::SingleUseDeclaredBytes,
            MIN_SINGLE_USE_BYTE_LENGTH,
            128,
        ),
    ];

    // Act & Assert
    for (case_name, source, field, min_bytes, actual_bytes) in cases {
        // Act
        let actual = accept_hashing_forms(
            &deps,
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(capped_decl.clone()),
                stage_params: Some(secret_digest_stage.clone()),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source,
                }),
            }),
        );

        // Assert
        assert_eq!(
            actual,
            Err(HashingCompositionRefusal::FormBoundOutOfRange {
                slot: Some(HashingInputSlot::DigestSource),
                field,
                min_bytes,
                max_bytes: 64,
                actual_bytes,
            }),
            "{case_name}"
        );
    }
} // accept_hashing_forms_refuses_digest_and_xof_secret_or_single_use_source_byte_bounds

/// Covers: IC-05, BRANCH-CONFIDENTIAL-OR-PUBLIC-OUTPUT-MISMATCH
/// Contract: accept_hashing_forms refuses confidential sources targeting public outputs or lacking ConfidentialSourceRequiresSecretOutput and refuses public sources targeting secret outputs.
/// Arrange: SecretMaterial and secret SingleUseMaterial targeting public DigestBytes64/ExpandXof or omitting ConfidentialSourceRequiresSecretOutput, and PublicBytes / PublicUnscoped SingleUseMaterial targeting secret outputs.
/// Act: invoke accept_hashing_forms across all four confidentiality mismatch cases.
/// Assert: returns ConfidentialSourceRequiresSecretOutput, MissingRequiredCrossSlotRelation, or PublicSourceCannotEmitSecretOutput.
#[test]
fn accept_hashing_forms_enforces_confidential_and_public_source_output_custody_alignment() {
    // Arrange
    let deps = build_hashing_acceptance_deps(Default::default());
    let no_conf_relation_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                HashingCrossSlotRelation::CustodyChallengeMatchesScheme,
            ])),
            ..Default::default()
        });
    let secret_output_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
    };
    let cases = [
        (
            "secret_source_targeting_public_digest",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    secret_output_form: None,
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
            HashingCompositionRefusal::ConfidentialSourceRequiresSecretOutput {
                operation: HashingOperationKind::DigestBytes64,
            },
        ),
        (
            "secret_single_use_missing_confidential_cross_slot_relation",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: Some(no_conf_relation_decl),
                stage_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 32,
                        },
                    },
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceForm::SingleUseMaterial(
                        build_hashing_single_use_input_form(Default::default()),
                    ),
                }),
            }),
            HashingCompositionRefusal::MissingRequiredCrossSlotRelation {
                required_relation: HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput,
            },
        ),
        (
            "public_bytes_targeting_secret_digest",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    secret_output_form: Some(secret_output_form),
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceForm::PublicBytes(build_hashing_byte_input_form(
                        Default::default(),
                    )),
                }),
            }),
            HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput {
                operation: HashingOperationKind::DigestBytes64,
            },
        ),
        (
            "public_single_use_targeting_secret_xof",
            build_hashing_acceptance_params(HashingAcceptanceParamsOverrides {
                member_declaration: None,
                stage_params: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: build_hashing_domain_tag(Default::default()),
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 32,
                        },
                    },
                }),
            }),
            build_hashing_acceptance_payload(HashingAcceptancePayloadOverrides {
                input_form: Some(HashingInputForm::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceForm::SingleUseMaterial(
                        build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
                            single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                                declared_byte_length: 32,
                            }),
                        }),
                    ),
                }),
            }),
            HashingCompositionRefusal::PublicSourceCannotEmitSecretOutput {
                operation: HashingOperationKind::ExpandXof,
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
} // accept_hashing_forms_enforces_confidential_and_public_source_output_custody_alignment
