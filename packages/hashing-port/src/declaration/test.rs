//! Unit tests proving canonical `Ord` and `ALL` closed-set ordering across parameterless and parameterized types in
//! [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm, MerkleVerifiedSliceForm,
};

use super::{
    HashingBoundedField, HashingByteInputFormOverrides, HashingByteInputRole,
    HashingBytes64DigestFormOverrides, HashingCrashRepetition, HashingCrossSlotRelation,
    HashingCustodyAuditOutcomeFormOverrides, HashingCustomizationMode, HashingDeclarationSetField,
    HashingDigestOutputForm, HashingDigestSourceForm, HashingDomainTagConstructorParamsOverrides,
    HashingEffectProfile, HashingEncodingVersion, HashingFormConformanceCheck,
    HashingFormInheritanceRuleOverrides, HashingIdentifier, HashingIdentifierCategory,
    HashingInheritedProperty, HashingInputForm, HashingInputSlot,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind, HashingOutputForm,
    HashingPostAdmissionRefusalBehavior, HashingSecretInputFormOverrides,
    HashingSecretXofOutputFormOverrides, HashingSecurityTier, HashingSingleUseInputFormOverrides,
    HashingSliceRangeFormOverrides, HashingStagePlanParams, HashingVerifiedBytesForm,
    HashingXofOutputEnvelopeForm, HashingXofOutputFormOverrides, HashingXofOutputTarget,
    build_hashing_byte_input_form, build_hashing_bytes64_digest_form,
    build_hashing_custody_audit_outcome_form, build_hashing_domain_tag,
    build_hashing_form_inheritance_rule, build_hashing_member_declaration,
    build_hashing_secret_input_form, build_hashing_secret_xof_output_form,
    build_hashing_single_use_input_form, build_hashing_slice_range_form,
    build_hashing_xof_output_form,
};

fn assert_parameterless_closed_set<T: Copy + Ord + std::fmt::Debug>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: Option<fn(T) -> u8>,
) {
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    for window in all.windows(2) {
        assert!(
            window[0] < window[1],
            "{label}: ALL must be strictly ascending under Ord ({:?} >= {:?})",
            window[0],
            window[1]
        );
        if let Some(wf) = wire_fn {
            assert!(
                wf(window[0]) < wf(window[1]),
                "{label}: wire codes must strictly ascend across ALL"
            );
        }
    }
    let mut seen_names = BTreeSet::new();
    for &item in all {
        let spelling = name_fn(item);
        assert!(
            !spelling.is_empty() && seen_names.insert(spelling),
            "{label}: duplicate or empty canonical spelling {spelling}"
        );
        if let Some(wf) = wire_fn {
            assert_ne!(
                wf(item),
                0_u8,
                "{label}: 0_u8 wire code must remain reserved"
            );
        }
    }
    let set: BTreeSet<T> = all.iter().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered, all, "{label}: BTreeSet iteration must match ALL");
}

/// Covers: CR-02, CR-11, PR-02, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-ENCODING-VERSION-METADATA
/// Contract: every parameterless closed set in declaration orders ALL strictly ascending under Ord and nonzero wire_code/wire_tag with distinct snake-case spellings.
/// Arrange: ALL slices across all 16 parameterless closed identifier, descriptor, refusal-target, version, and conformance-check enums.
/// Act: inspect adjacent Ord and wire_code/wire_tag pairs, BTreeSet iteration order, and canonical name() spellings across all 16 ALL slices.
/// Assert: every ALL slice is strictly ascending under Ord and wire_code/wire_tag, reserves 0_u8, has distinct spellings, and matches BTreeSet order.
#[test]
fn closed_set_enums_order_all_strictly_ascending_with_nonzero_wire_codes() {
    // Arrange
    let checks: Vec<fn()> = vec![
        || {
            assert_parameterless_closed_set(
                "HashingIdentifier",
                &HashingIdentifier::ALL,
                HashingIdentifier::name,
                Some(HashingIdentifier::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingSecurityTier",
                &HashingSecurityTier::ALL,
                HashingSecurityTier::name,
                Some(HashingSecurityTier::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingCustomizationMode",
                &HashingCustomizationMode::ALL,
                HashingCustomizationMode::name,
                Some(HashingCustomizationMode::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingByteInputRole",
                &HashingByteInputRole::ALL,
                HashingByteInputRole::name,
                Some(HashingByteInputRole::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingOperationKind",
                &HashingOperationKind::ALL,
                HashingOperationKind::name,
                Some(HashingOperationKind::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingEncodingVersion",
                &HashingEncodingVersion::ALL,
                HashingEncodingVersion::name,
                Some(HashingEncodingVersion::wire_tag),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingInputSlot",
                &HashingInputSlot::ALL,
                HashingInputSlot::name,
                Some(HashingInputSlot::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingInheritedProperty",
                &HashingInheritedProperty::ALL,
                HashingInheritedProperty::name,
                Some(HashingInheritedProperty::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingCrossSlotRelation",
                &HashingCrossSlotRelation::ALL,
                HashingCrossSlotRelation::name,
                Some(HashingCrossSlotRelation::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingEffectProfile",
                &HashingEffectProfile::ALL,
                HashingEffectProfile::name,
                Some(HashingEffectProfile::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingCrashRepetition",
                &HashingCrashRepetition::ALL,
                HashingCrashRepetition::name,
                Some(HashingCrashRepetition::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingPostAdmissionRefusalBehavior",
                &HashingPostAdmissionRefusalBehavior::ALL,
                HashingPostAdmissionRefusalBehavior::name,
                Some(HashingPostAdmissionRefusalBehavior::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingIdentifierCategory",
                &HashingIdentifierCategory::ALL,
                HashingIdentifierCategory::name,
                Some(HashingIdentifierCategory::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingDeclarationSetField",
                &HashingDeclarationSetField::ALL,
                HashingDeclarationSetField::name,
                Some(HashingDeclarationSetField::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingBoundedField",
                &HashingBoundedField::ALL,
                HashingBoundedField::name,
                Some(HashingBoundedField::wire_code),
            );
        },
        || {
            assert_parameterless_closed_set(
                "HashingFormConformanceCheck",
                &HashingFormConformanceCheck::ALL,
                HashingFormConformanceCheck::name,
                None,
            );
        },
    ];

    // Act
    for run_check in &checks {
        run_check();
    }

    // Assert
    assert_eq!(checks.len(), 16);
    assert_eq!(HashingEncodingVersion::V1.name(), "v1");
    assert_eq!(HashingEncodingVersion::V1.wire_tag(), 1_u8);
} // closed_set_enums_order_all_strictly_ascending_with_nonzero_wire_codes

/// Covers: CR-02, CR-11, PR-02, BRANCH-CLOSED-SET-ORDER
/// Contract: every parameterized closed-set form descriptor, stage plan, inheritance rule, and member declaration orders strictly by variant in declared order and then by fields in declared order.
/// Arrange: strictly ascending variant sequences and single-field variations across all parameterized closed-set types in declaration.
/// Act: compare adjacent pairs under Ord and collect into BTreeSet.
/// Assert: every declared variant sequence and single-field variation orders strictly ascending under Ord.
#[test]
fn parameterized_closed_set_forms_and_declarations_order_by_variant_then_fields() {
    // Arrange
    let uncust_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
        tag_bytes: Some(Vec::new()),
    });
    let sep_tag_a = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"a".to_vec()),
    });
    let sep_tag_b = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"b".to_vec()),
    });

    let byte_low = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::AsServedPlaintext),
        max_payload_bytes: Some(128),
    });
    let byte_high = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::AsServedPlaintext),
        max_payload_bytes: Some(256),
    });
    let secret_low = build_hashing_secret_input_form(HashingSecretInputFormOverrides {
        secret_form: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        }),
    });
    let secret_high = build_hashing_secret_input_form(HashingSecretInputFormOverrides {
        secret_form: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
    });
    let su_low = build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
        single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 16,
        }),
    });
    let su_high = build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
        single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 32,
        }),
    });
    let slice_low = build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
        max_slice_bytes: Some(512),
    });
    let slice_high = build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
        max_slice_bytes: Some(1_024),
    });
    let custody_ct =
        build_hashing_custody_audit_outcome_form(HashingCustodyAuditOutcomeFormOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        });
    let custody_bao =
        build_hashing_custody_audit_outcome_form(HashingCustodyAuditOutcomeFormOverrides {
            scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        });
    let digest_pq = build_hashing_bytes64_digest_form(HashingBytes64DigestFormOverrides {
        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
    });
    let digest_cl = build_hashing_bytes64_digest_form(HashingBytes64DigestFormOverrides {
        security_tier: Some(HashingSecurityTier::Classical128),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
    });
    let xof_low = build_hashing_xof_output_form(HashingXofOutputFormOverrides {
        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
        output_byte_length: Some(32),
    });
    let xof_high = build_hashing_xof_output_form(HashingXofOutputFormOverrides {
        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
        output_byte_length: Some(64),
    });
    let sxof_pq = build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
        output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
    });
    let sxof_cl = build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
        security_tier: Some(HashingSecurityTier::Classical128),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
        output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
    });

    let verified_variants = [
        HashingVerifiedBytesForm::PlaintextPublic {
            max_slice_bytes: 1_024,
        },
        HashingVerifiedBytesForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            max_slice_bytes: 1_024,
        },
        HashingVerifiedBytesForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            max_slice_bytes: 1_024,
        },
        HashingVerifiedBytesForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            max_slice_bytes: 1_024,
        },
    ];
    let stage_variants = [
        HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: false,
        },
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 1_024,
        },
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 1_024,
        },
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: MerkleCodecKind::FieldFrame,
        },
        HashingStagePlanParams::AuditCustodyResponse,
        HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: uncust_tag.clone(),
            secret_output_form: None,
        },
        HashingStagePlanParams::ExpandXof {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: uncust_tag.clone(),
            output_target: HashingXofOutputTarget::PublicBytes {
                output_byte_length: 64,
            },
        },
    ];
    let input_variants = [
        HashingInputForm::CommitMerkle {
            payload_bytes: byte_low,
            verification_secret: None,
        },
        HashingInputForm::ExtractVerifiedSlice {
            object_bytes: byte_low,
            outboard: MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            slice_range: slice_low,
            verification_secret: None,
        },
        HashingInputForm::VerifySliceProof {
            expected_root: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            candidate_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            verification_secret: None,
        },
        HashingInputForm::AnswerCustodyChallenge {
            object_bytes: byte_low,
            outboard: None,
            challenge_request: MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            verification_secret: None,
        },
        HashingInputForm::AuditCustodyResponse {
            challenge_request: MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            verification_secret: None,
        },
        HashingInputForm::DigestBytes64 {
            public_prefix: None,
            source: HashingDigestSourceForm::PublicBytes(byte_low),
        },
        HashingInputForm::ExpandXof {
            public_prefix: None,
            source: HashingDigestSourceForm::PublicBytes(byte_low),
        },
    ];
    let output_variants = [
        HashingOutputForm::CommitMerkle {
            root: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            outboard: None,
        },
        HashingOutputForm::ExtractVerifiedSlice {
            verified_slice: MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        HashingOutputForm::VerifySliceProof {
            verified_bytes: verified_variants[0],
        },
        HashingOutputForm::AnswerCustodyChallenge {
            audit_packet: MerkleCustodyChallengeForm::AuditPacket {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        HashingOutputForm::AuditCustodyResponse {
            outcome: custody_ct,
        },
        HashingOutputForm::DigestBytes64 {
            digest: HashingDigestOutputForm::PublicDigest(digest_pq),
        },
        HashingOutputForm::ExpandXof {
            xof_output: HashingXofOutputEnvelopeForm::PublicStream(xof_low),
        },
    ];
    let rule_low = build_hashing_form_inheritance_rule(HashingFormInheritanceRuleOverrides {
        property: Some(HashingInheritedProperty::ObjectRole),
        source_slot: Some(HashingInputSlot::Outboard),
    });
    let rule_high = build_hashing_form_inheritance_rule(HashingFormInheritanceRuleOverrides {
        property: Some(HashingInheritedProperty::CodecKind),
        source_slot: Some(HashingInputSlot::Outboard),
    });
    let decl_ct =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            ..Default::default()
        });
    let decl_bao =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });
    let verified_low = HashingVerifiedBytesForm::PlaintextPublic {
        max_slice_bytes: 512,
    };
    let xof_target_low = HashingXofOutputTarget::PublicBytes {
        output_byte_length: 32,
    };
    let xof_target_high = HashingXofOutputTarget::PublicBytes {
        output_byte_length: 64,
    };
    let stage_emit_true = HashingStagePlanParams::CommitMerkle {
        target_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        emit_outboard: true,
    };
    let input_high = HashingInputForm::CommitMerkle {
        payload_bytes: byte_high,
        verification_secret: None,
    };
    let output_low = HashingOutputForm::VerifySliceProof {
        verified_bytes: verified_low,
    };

    // Act
    let verified_set: Vec<HashingVerifiedBytesForm> =
        BTreeSet::from(verified_variants).into_iter().collect();
    let stage_set: Vec<HashingStagePlanParams> = stage_variants
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let input_set: Vec<HashingInputForm> = BTreeSet::from(input_variants).into_iter().collect();
    let output_set: Vec<HashingOutputForm> = BTreeSet::from(output_variants).into_iter().collect();

    // Assert
    assert!(uncust_tag < sep_tag_a && sep_tag_a < sep_tag_b);
    assert!(byte_low < byte_high);
    assert!(secret_low < secret_high);
    assert!(su_low < su_high);
    assert!(slice_low < slice_high);
    assert!(custody_ct < custody_bao);
    assert!(digest_pq < digest_cl);
    assert!(xof_low < xof_high);
    assert!(sxof_pq < sxof_cl);
    assert!(
        HashingXofOutputTarget::PublicBytes {
            output_byte_length: 64
        } < HashingXofOutputTarget::SecretMaterial {
            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 64
            }
        }
    );
    assert!(
        HashingDigestSourceForm::PublicBytes(byte_low)
            < HashingDigestSourceForm::SecretMaterial(secret_low)
            && HashingDigestSourceForm::SecretMaterial(secret_low)
                < HashingDigestSourceForm::SingleUseMaterial(su_low)
    );
    assert!(
        HashingDigestOutputForm::PublicDigest(digest_pq)
            < HashingDigestOutputForm::SecretDigest(sxof_pq)
    );
    assert!(
        HashingXofOutputEnvelopeForm::PublicStream(xof_low)
            < HashingXofOutputEnvelopeForm::SecretStream(sxof_pq)
    );
    assert_eq!(verified_set, verified_variants);
    assert_eq!(stage_set, stage_variants);
    assert_eq!(input_set, input_variants);
    assert_eq!(output_set, output_variants);
    assert!(verified_low < verified_variants[0]);
    assert!(xof_target_low < xof_target_high);
    assert!(stage_variants[0] < stage_emit_true);
    assert!(
        HashingDigestSourceForm::PublicBytes(byte_low)
            < HashingDigestSourceForm::PublicBytes(byte_high)
    );
    assert!(input_variants[0] < input_high);
    assert!(
        HashingDigestOutputForm::PublicDigest(digest_pq)
            < HashingDigestOutputForm::PublicDigest(digest_cl)
    );
    assert!(
        HashingXofOutputEnvelopeForm::PublicStream(xof_low)
            < HashingXofOutputEnvelopeForm::PublicStream(xof_high)
    );
    assert!(output_low < output_variants[2]);
    assert!(rule_low < rule_high);
    assert!(decl_ct < decl_bao);
} // parameterized_closed_set_forms_and_declarations_order_by_variant_then_fields
