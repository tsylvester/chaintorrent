//! Unit tests proving form projections, operation-kind mappings, single-use recovery, and slot-inheritance rules
//! across `hashing-port` boundary envelopes.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseFormDescriptor,
    build_single_use_commit_params,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProductConstructorParamsOverrides, MerkleObjectRole,
    MerkleOutboardProductConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_custody_challenge_product, build_merkle_outboard_product,
    build_merkle_root_product, build_merkle_verification_secret_product,
    build_merkle_verified_slice_product,
};

use super::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestOutputForm, HashingDigestSourceForm, HashingDigestSourceInput,
    HashingDomainTagConstructorParamsOverrides, HashingFormInheritanceRule,
    HashingInheritedProperty, HashingInput, HashingInputSlot, HashingOperationKind, HashingOutput,
    HashingOutputForm, HashingSecretXofOutputFormOverrides,
    HashingSecretXofOutputProductConstructorParamsOverrides, HashingSecurityTier,
    HashingSingleUseInputFormOverrides, HashingSingleUseInputProductConstructorParamsOverrides,
    HashingStagePlanParams, HashingVerifiedBytesForm, HashingXofOutputEnvelope,
    HashingXofOutputEnvelopeForm, HashingXofOutputTarget, build_hashing_byte_input_form,
    build_hashing_byte_input_product, build_hashing_bytes64_digest_form,
    build_hashing_bytes64_digest_product, build_hashing_custody_audit_outcome_product,
    build_hashing_domain_tag, build_hashing_secret_input_product,
    build_hashing_secret_xof_output_form, build_hashing_secret_xof_output_product,
    build_hashing_single_use_input_form, build_hashing_single_use_input_product,
    build_hashing_slice_range_product, build_hashing_verified_bytes_product,
    build_hashing_xof_output_product,
};

/// Covers: CR-02, CR-11, BRANCH-ENVELOPE-OPERATION-AND-FORM-PROJECTION
/// Contract: HashingVerifiedBytesForm projects closed (role, scheme_id, disclosure_mode, max_slice_bytes, variant_wire_code) metadata across all four variants.
/// Arrange: all four closed HashingVerifiedBytesForm variants including Blake3Bao1k on non-public arms.
/// Act: query role, scheme_id, disclosure_mode, max_slice_bytes, and variant_wire_code on each variant.
/// Assert: PlaintextPublic fixes CtMerkle512_4kV1 and Some(Public), PlaintextKeyed projects Some(Keyed), and Ciphertext/Sidecar project None disclosure_mode with wire codes 1..=4.
#[test]
fn verified_bytes_form_projects_closed_role_scheme_disclosure_and_wire_codes() {
    // Arrange
    let forms = [
        HashingVerifiedBytesForm::PlaintextPublic {
            max_slice_bytes: 4_096,
        },
        HashingVerifiedBytesForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            max_slice_bytes: 1_024,
        },
        HashingVerifiedBytesForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            max_slice_bytes: 8_192,
        },
        HashingVerifiedBytesForm::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            max_slice_bytes: 512,
        },
    ];

    // Act
    let projected = forms.map(|f| {
        (
            f.role(),
            f.scheme_id(),
            f.disclosure_mode(),
            f.max_slice_bytes(),
            f.variant_wire_code(),
        )
    });

    // Assert
    assert_eq!(
        projected,
        [
            (
                MerkleObjectRole::Plaintext,
                CommitmentSchemeId::CtMerkle512_4kV1,
                Some(PlaintextRootDisclosureMode::Public),
                4_096,
                1_u8,
            ),
            (
                MerkleObjectRole::Plaintext,
                CommitmentSchemeId::Blake3Bao1k,
                Some(PlaintextRootDisclosureMode::Keyed),
                1_024,
                2_u8,
            ),
            (
                MerkleObjectRole::Ciphertext,
                CommitmentSchemeId::CtMerkle512_4kV1,
                None,
                8_192,
                3_u8,
            ),
            (
                MerkleObjectRole::Sidecar,
                CommitmentSchemeId::Blake3Bao1k,
                None,
                512,
                4_u8,
            ),
        ]
    );
} // verified_bytes_form_projects_closed_role_scheme_disclosure_and_wire_codes

/// Covers: CR-02, CR-11, BRANCH-ENVELOPE-OPERATION-AND-FORM-PROJECTION
/// Contract: HashingStagePlanParams, HashingInputForm, HashingOutputForm, HashingInput, and HashingOutput map every closed arm to its exact HashingOperationKind, form descriptor, and constant-time test equality.
/// Arrange: all seven HashingOperationKind arms across stage plan params, input products/forms, and output products/forms (including secret and single-use variants).
/// Act: query operation_kind(), form(), and PartialEq::eq across all seven arms.
/// Assert: every arm projects its matching HashingOperationKind and form descriptor, and equal vs unequal secret/single-use envelopes compare accurately.
#[test]
fn stage_input_and_output_envelopes_project_operation_kinds_forms_and_equality() {
    // Arrange
    let domain_tag = build_hashing_domain_tag(HashingDomainTagConstructorParamsOverrides {
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        tag_bytes: Some(b"ct.envelope.test".to_vec()),
    });
    let secret_digest_form =
        build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
            output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
            }),
            ..Default::default()
        });
    let stage_arms = [
        HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: true,
        },
        HashingStagePlanParams::ExtractVerifiedSlice {
            max_slice_bytes: 4_096,
        },
        HashingStagePlanParams::VerifySliceProof {
            max_slice_bytes: 4_096,
        },
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: MerkleCodecKind::FieldFrame,
        },
        HashingStagePlanParams::AuditCustodyResponse,
        HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: domain_tag.clone(),
            secret_output_form: None,
        },
        HashingStagePlanParams::ExpandXof {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag,
            output_target: HashingXofOutputTarget::PublicBytes {
                output_byte_length: 64,
            },
        },
    ];

    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let inputs = [
        HashingInput::CommitMerkle {
            payload_bytes: build_hashing_byte_input_product(Default::default()),
            verification_secret: Some(build_merkle_verification_secret_product(Default::default())),
        },
        HashingInput::ExtractVerifiedSlice {
            object_bytes: build_hashing_byte_input_product(Default::default()),
            outboard: build_merkle_outboard_product(
                MerkleOutboardProductConstructorParamsOverrides::default(),
            ),
            slice_range: build_hashing_slice_range_product(Default::default()),
            verification_secret: None,
        },
        HashingInput::VerifySliceProof {
            expected_root: build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides::default(),
            ),
            candidate_slice: build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides::default(),
            ),
            verification_secret: None,
        },
        HashingInput::AnswerCustodyChallenge {
            object_bytes: build_hashing_byte_input_product(Default::default()),
            outboard: Some(build_merkle_outboard_product(Default::default())),
            challenge_request: build_merkle_custody_challenge_product(
                MerkleCustodyChallengeProductConstructorParamsOverrides {
                    form: Some(req_form),
                    view: None,
                },
            ),
            verification_secret: None,
        },
        HashingInput::AuditCustodyResponse {
            challenge_request: build_merkle_custody_challenge_product(
                MerkleCustodyChallengeProductConstructorParamsOverrides {
                    form: Some(req_form),
                    view: None,
                },
            ),
            audit_packet: build_merkle_custody_challenge_product(
                MerkleCustodyChallengeProductConstructorParamsOverrides {
                    form: Some(audit_form),
                    view: None,
                },
            ),
            verification_secret: None,
        },
        HashingInput::DigestBytes64 {
            public_prefix: Some(build_hashing_byte_input_product(Default::default())),
            source: HashingDigestSourceInput::SecretMaterial(build_hashing_secret_input_product(
                Default::default(),
            )),
        },
        HashingInput::ExpandXof {
            public_prefix: None,
            source: HashingDigestSourceInput::SingleUseMaterial(
                build_hashing_single_use_input_product(Default::default()),
            ),
        },
    ];

    let outputs = [
        HashingOutput::CommitMerkle {
            root: build_merkle_root_product(Default::default()),
            outboard: Some(build_merkle_outboard_product(Default::default())),
        },
        HashingOutput::ExtractVerifiedSlice {
            verified_slice: build_merkle_verified_slice_product(Default::default()),
        },
        HashingOutput::VerifySliceProof {
            verified_bytes: build_hashing_verified_bytes_product(Default::default()),
        },
        HashingOutput::AnswerCustodyChallenge {
            audit_packet: build_merkle_custody_challenge_product(
                MerkleCustodyChallengeProductConstructorParamsOverrides {
                    form: Some(audit_form),
                    view: None,
                },
            ),
        },
        HashingOutput::AuditCustodyResponse {
            outcome: build_hashing_custody_audit_outcome_product(Default::default()),
        },
        HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::SecretDigest(build_hashing_secret_xof_output_product(
                HashingSecretXofOutputProductConstructorParamsOverrides {
                    form: Some(secret_digest_form),
                    view: None,
                },
            )),
        },
        HashingOutput::ExpandXof {
            xof_output: HashingXofOutputEnvelope::PublicStream(build_hashing_xof_output_product(
                Default::default(),
            )),
        },
    ];
    let public_digest_out =
        HashingDigestOutput::PublicDigest(build_hashing_bytes64_digest_product(Default::default()));
    let secret_stream_out = HashingXofOutputEnvelope::SecretStream(
        build_hashing_secret_xof_output_product(Default::default()),
    );

    // Act
    let stage_ops = stage_arms.map(|s| s.operation_kind());
    let input_ops: Vec<HashingOperationKind> =
        inputs.iter().map(|i| i.form().operation_kind()).collect();
    let output_ops: Vec<HashingOperationKind> =
        outputs.iter().map(|o| o.form().operation_kind()).collect();

    // Assert
    assert_eq!(stage_ops, HashingOperationKind::ALL);
    assert_eq!(input_ops, HashingOperationKind::ALL);
    assert_eq!(output_ops, HashingOperationKind::ALL);
    assert_eq!(inputs[6], inputs[6]);
    assert_ne!(inputs[5], inputs[6]);
    assert_eq!(outputs, outputs.clone());
    assert_ne!(outputs[0], outputs[1]);
    let expected_pub_digest = build_hashing_bytes64_digest_form(Default::default());
    let expected_secret_xof = build_hashing_secret_xof_output_form(Default::default());
    let expected_pub_source = build_hashing_byte_input_form(Default::default());
    assert_eq!(
        public_digest_out.form(),
        HashingDigestOutputForm::PublicDigest(expected_pub_digest)
    );
    assert_eq!(
        secret_stream_out.form(),
        HashingXofOutputEnvelopeForm::SecretStream(expected_secret_xof)
    );
    assert_eq!(
        HashingDigestSourceInput::PublicBytes(build_hashing_byte_input_product(Default::default()))
            .form(),
        HashingDigestSourceForm::PublicBytes(expected_pub_source)
    );
} // stage_input_and_output_envelopes_project_operation_kinds_forms_and_equality

/// Covers: CR-11, BRANCH-INPUT-RECOVERY-SINGLE-USE-PRESENT, BRANCH-INPUT-RECOVERY-NO-SINGLE-USE
/// Contract: into_unconsumed_single_use_wrappers extracts the intact SingleUseWrapper from DigestBytes64 and ExpandXof SingleUseMaterial arms and returns an empty Vec on all non-single-use arms.
/// Arrange: DigestBytes64 and ExpandXof inputs carrying SingleUseMaterial alongside CommitMerkle, DigestBytes64(PublicBytes), and ExpandXof(SecretMaterial) inputs.
/// Act: invoke into_unconsumed_single_use_wrappers (and into_unconsumed_single_use_wrapper) across all inputs and commit recovered wrappers.
/// Assert: SingleUseMaterial arms yield exactly one unconsumed SingleUseWrapper committing cleanly under OutputEmission, while non-single-use arms yield empty Vec / None.
#[test]
fn input_envelopes_recover_unconsumed_single_use_wrappers_only_when_present() {
    // Arrange
    let custom_su_form = build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides {
        single_use_form: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 16,
            },
        }),
    });
    let digest_su = HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(
            build_hashing_single_use_input_product(
                HashingSingleUseInputProductConstructorParamsOverrides {
                    form: Some(custom_su_form),
                    view: None,
                },
            ),
        ),
    };
    let xof_su = HashingInput::ExpandXof {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(
            build_hashing_single_use_input_product(Default::default()),
        ),
    };
    let commit_no_su = HashingInput::CommitMerkle {
        payload_bytes: build_hashing_byte_input_product(Default::default()),
        verification_secret: None,
    };
    let digest_pub_no_su = HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::PublicBytes(build_hashing_byte_input_product(
            Default::default(),
        )),
    };
    let secret_source_no_su = HashingDigestSourceInput::SecretMaterial(
        build_hashing_secret_input_product(Default::default()),
    );

    // Act
    let mut recovered_digest = digest_su.into_unconsumed_single_use_wrappers();
    let mut recovered_xof = xof_su.into_unconsumed_single_use_wrappers();
    let empty_commit = commit_no_su.into_unconsumed_single_use_wrappers();
    let empty_digest_pub = digest_pub_no_su.into_unconsumed_single_use_wrappers();
    let none_secret_source = secret_source_no_su.into_unconsumed_single_use_wrapper();

    // Assert
    assert_eq!(recovered_digest.len(), 1);
    let wrapper_a = recovered_digest.pop().expect("one wrapper recovered");
    assert_eq!(wrapper_a.form_descriptor(), custom_su_form.single_use_form);
    let commit_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
        mode: Some(SingleUseCommitMode::OutputEmission),
    });
    assert!(wrapper_a.commit(commit_params).is_ok());
    assert_eq!(recovered_xof.len(), 1);
    assert!(
        recovered_xof
            .pop()
            .expect("one wrapper recovered")
            .commit(commit_params)
            .is_ok()
    );
    assert!(empty_commit.is_empty());
    assert!(empty_digest_pub.is_empty());
    assert!(none_secret_source.is_none());
} // input_envelopes_recover_unconsumed_single_use_wrappers_only_when_present

/// Covers: CR-02, CR-11, BRANCH-OUTPUT-INHERITED-PROPERTIES-FROM-SLOTS, BRANCH-OUTPUT-INHERITED-PROPERTIES-PLAN-FIXED
/// Contract: HashingOutputForm::inherited_properties returns exact slot-provenance rules on slice and custody operations and an empty BTreeSet on plan-fixed CommitMerkle, DigestBytes64, and ExpandXof operations.
/// Arrange: all seven HashingOutputForm arms.
/// Act: evaluate inherited_properties() on each arm.
/// Assert: ExtractVerifiedSlice inherits 4 properties from Outboard, VerifySliceProof inherits 3 from ExpectedRoot, custody operations inherit CommitmentScheme from ChallengeRequest, and plan-fixed arms return empty sets.
#[test]
fn output_form_declares_exact_slot_inheritance_and_plan_fixed_empty_sets() {
    // Arrange
    let extract_out = HashingOutputForm::ExtractVerifiedSlice {
        verified_slice: MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let verify_out = HashingOutputForm::VerifySliceProof {
        verified_bytes: HashingVerifiedBytesForm::PlaintextPublic {
            max_slice_bytes: 4_096,
        },
    };
    let answer_out = HashingOutputForm::AnswerCustodyChallenge {
        audit_packet: MerkleCustodyChallengeForm::AuditPacket {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let audit_out = HashingOutputForm::AuditCustodyResponse {
        outcome: build_hashing_custody_audit_outcome_product(Default::default()).form(),
    };
    let plan_fixed = [
        HashingOutputForm::CommitMerkle {
            root: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            outboard: None,
        },
        HashingOutputForm::DigestBytes64 {
            digest: HashingDigestOutputForm::PublicDigest(
                build_hashing_bytes64_digest_product(Default::default()).form(),
            ),
        },
        HashingOutputForm::ExpandXof {
            xof_output: HashingXofOutputEnvelopeForm::PublicStream(
                build_hashing_xof_output_product(Default::default()).form(),
            ),
        },
    ];

    // Act
    let extract_rules = extract_out.inherited_properties();
    let verify_rules = verify_out.inherited_properties();
    let answer_rules = answer_out.inherited_properties();
    let audit_rules = audit_out.inherited_properties();

    // Assert
    assert_eq!(
        extract_rules,
        BTreeSet::from([
            HashingFormInheritanceRule {
                property: HashingInheritedProperty::ObjectRole,
                source_slot: HashingInputSlot::Outboard,
            },
            HashingFormInheritanceRule {
                property: HashingInheritedProperty::CommitmentScheme,
                source_slot: HashingInputSlot::Outboard,
            },
            HashingFormInheritanceRule {
                property: HashingInheritedProperty::DisclosureMode,
                source_slot: HashingInputSlot::Outboard,
            },
            HashingFormInheritanceRule {
                property: HashingInheritedProperty::CodecKind,
                source_slot: HashingInputSlot::Outboard,
            },
        ])
    );
    assert_eq!(
        verify_rules,
        BTreeSet::from([
            HashingFormInheritanceRule {
                property: HashingInheritedProperty::ObjectRole,
                source_slot: HashingInputSlot::ExpectedRoot,
            },
            HashingFormInheritanceRule {
                property: HashingInheritedProperty::CommitmentScheme,
                source_slot: HashingInputSlot::ExpectedRoot,
            },
            HashingFormInheritanceRule {
                property: HashingInheritedProperty::DisclosureMode,
                source_slot: HashingInputSlot::ExpectedRoot,
            },
        ])
    );
    let expected_challenge_rule = BTreeSet::from([HashingFormInheritanceRule {
        property: HashingInheritedProperty::CommitmentScheme,
        source_slot: HashingInputSlot::ChallengeRequest,
    }]);
    assert_eq!(answer_rules, expected_challenge_rule);
    assert_eq!(audit_rules, expected_challenge_rule);
    for fixed in plan_fixed {
        assert!(fixed.inherited_properties().is_empty());
    }
} // output_form_declares_exact_slot_inheritance_and_plan_fixed_empty_sets
