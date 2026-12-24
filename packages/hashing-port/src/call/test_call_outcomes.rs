//! Unit tests proving [`super::call_hashing`] member-error surfacing, divergent emitted output-form refusal, and
//! multi-member `Fresh` dispatch success.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind, MerkleRootForm,
};

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingByteInputFormOverrides,
    HashingByteInputProductConstructorParamsOverrides, HashingByteInputRole,
    HashingDigestSourceInput, HashingIdentifier, HashingInput,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind, HashingOutput,
    HashingOutputForm, HashingOutputOverrides, HashingSecurityTier,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputView,
    HashingStagePlanParams, build_hashing_byte_input_form, build_hashing_byte_input_product,
    build_hashing_domain_tag, build_hashing_member_declaration, build_hashing_output,
    build_hashing_single_use_input_product,
};
use crate::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingSlotForm,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides,
    build_hashing_synthetic_member_error,
};
use crate::port::{
    HashingInvocationEnvelope, HashingPortPayloadOverrides, SharedHashingPort,
    build_hashing_port_payload,
};

use super::test_call_dispatch::FixedOutcomePort;
use super::test_reference_port::ReferenceTestHashingPort;
use super::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, HashingCallParamsOverrides,
    build_hashing_call_deps, build_hashing_call_member, build_hashing_call_params, call_hashing,
};

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-MEMBER-ERROR-SURFACED@v2
/// Contract: call_hashing surfaces Err(member_error) returned by member.port.invoke unchanged, preserving disposition, reference-downcast opaque member source, and move-recovered SingleUseWrapper inputs.
/// Arrange: CtMerkle declaration wired to FixedOutcomePort raising detail_code 777, and an accepted confidential single-use DigestBytes64 call.
/// Act: invoke call_hashing over the accepted single-use DigestBytes64 call.
/// Assert: returned error equals the whole expected PreEffectMember ValueRefusal error, downcasts by reference to HashingSyntheticMemberError(DigestBytes64, 777), and recovers the unconsumed SingleUseWrapper unchanged by move.
#[test]
fn call_hashing_surfaces_member_error_intact_with_opaque_source_and_single_use_recovery() {
    // Arrange
    let failing_port: SharedHashingPort = Arc::new(FixedOutcomePort {
        output: None,
        member_identifier: HashingIdentifier::CtMerkle,
        error_code: 777,
    });
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(failing_port, Default::default()),
        )])),
    });
    let su_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 17,
    };
    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: su_secret_form,
    };
    let sent_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"member-err-su-key".to_vec()),
            },
        ))),
    });
    let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"member-err-su-key".to_vec()),
            },
        ))),
    });
    let expected_check_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_secret_form),
                secret_bytes: Some(b"member-err-su-key".to_vec()),
            },
        ))),
    });
    let su_prod = build_hashing_single_use_input_product(
        HashingSingleUseInputProductConstructorParamsOverrides {
            form: None,
            view: Some(HashingSingleUseInputView {
                single_use_input: sent_su,
            }),
        },
    );
    let params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: build_hashing_domain_tag(Default::default()),
            secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
            }),
        }),
    });
    let payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
            },
        )),
    });
    let expected_source =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::DigestBytes64),
            detail_code: Some(777),
        });
    let expected_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_source),
            unconsumed_single_use_inputs: vec![expected_check_su],
        },
    });

    // Act
    let err = call_hashing(&deps, params, payload).expect_err("member error must propagate");

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&expected_source)
    );
    assert_eq!(err.into_unconsumed_single_use_inputs(), vec![expected_su]);
} // call_hashing_surfaces_member_error_intact_with_opaque_source_and_single_use_recovery

/// Covers: CR-02@v3, BRANCH-CALL-OUTPUT-FORM-MISMATCH-REFUSAL@v2
/// Contract: call_hashing rejects emitted products whose HashingOutputForm diverges from expected_output_form with ValueRefusal ReceiptFormRefusal on StageOutputEnvelope carrying expected_form Some(StageOutput(expected_output_form)) and received_form StageOutput(output.form()).
/// Arrange: CtMerkle declaration wired to FixedOutcomePort emitting outboard None on a CommitMerkle stage requesting emit_outboard true.
/// Act: invoke call_hashing for CommitMerkle with emit_outboard true.
/// Assert: returns whole-equal ReceiptFormRefusal ValueRefusal on StageOutputEnvelope(CommitMerkle) with expected_form Some(StageOutput(with outboard)) and received_form StageOutput(without outboard).
#[test]
fn call_hashing_refuses_divergent_emitted_output_form_on_stage_output_envelope() {
    // Arrange
    let mismatched_output = build_hashing_output(HashingOutputOverrides::default());
    let received_output_form = mismatched_output.form();
    let port: SharedHashingPort = Arc::new(FixedOutcomePort {
        output: Some(mismatched_output),
        member_identifier: HashingIdentifier::CtMerkle,
        error_code: 0,
    });
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(port, Default::default()),
        )])),
    });
    let params = build_hashing_call_params(Default::default());
    let payload = build_hashing_port_payload(Default::default());
    let expected_output_form = HashingOutputForm::CommitMerkle {
        root: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        outboard: Some(
            protocol_products::merkle_commitment::MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
    };
    let expected_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::StageOutputEnvelope(HashingOperationKind::CommitMerkle),
                expected_form: Some(HashingSlotForm::StageOutput(expected_output_form)),
                received_form: HashingSlotForm::StageOutput(received_output_form),
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });

    // Act
    let err = call_hashing(&deps, params, payload).expect_err("divergent output form must fail");

    // Assert
    assert_eq!(err, expected_err);
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
} // call_hashing_refuses_divergent_emitted_output_form_on_stage_output_envelope

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-DISPATCH-SUCCESS@v2
/// Contract: call_hashing selects the matching member from a multi-member BTreeMap, verifies Fresh receipt acceptance, invokes IHashingPort::invoke, confirms output.form() == expected_output_form, and returns Ok(output).
/// Arrange: a multi-member HashingCallDeps BTreeMap wiring both CtMerkle and Blake3Bao reference ports, a CtMerkle PlaintextPublic CommitMerkle call, and a Blake3Bao Ciphertext CommitMerkle call.
/// Act: invoke call_hashing for CtMerkle and Blake3Bao sequentially against the shared HashingCallDeps map.
/// Assert: both calls return Ok(HashingOutput::CommitMerkle) whose root products decode under CtMerkle512_4kV1 and Blake3Bao1k respectively with distinct canonical root commitments.
#[test]
fn call_hashing_dispatches_accepted_fresh_calls_to_selected_member_and_returns_verified_output() {
    // Arrange
    let ct_decl = build_hashing_member_declaration(Default::default());
    let ct_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: ct_decl.clone(),
    });
    let bao_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });
    let bao_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: bao_decl.clone(),
    });
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([
            (
                HashingIdentifier::CtMerkle,
                build_hashing_call_member(
                    ct_port,
                    HashingCallMemberOverrides {
                        declaration: Some(ct_decl),
                    },
                ),
            ),
            (
                HashingIdentifier::Blake3Bao,
                build_hashing_call_member(
                    bao_port,
                    HashingCallMemberOverrides {
                        declaration: Some(bao_decl),
                    },
                ),
            ),
        ])),
    });
    let ct_root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let ct_params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::CommitMerkle {
            target_root_form: ct_root_form,
            emit_outboard: true,
        }),
    });
    let ct_payload = build_hashing_port_payload(Default::default());

    let bao_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::Blake3Bao),
        plan_params: Some(HashingStagePlanParams::CommitMerkle {
            target_root_form: bao_root_form,
            emit_outboard: true,
        }),
    });
    let bao_byte_form = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::EncryptedPayload),
        max_payload_bytes: Some(2_048),
    });
    let bao_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::Fresh(
            HashingInput::CommitMerkle {
                payload_bytes: build_hashing_byte_input_product(
                    HashingByteInputProductConstructorParamsOverrides {
                        form: Some(bao_byte_form),
                        view: None,
                    },
                ),
                verification_secret: None,
            },
        )),
    });

    // Act
    let ct_out =
        call_hashing(&deps, ct_params, ct_payload).expect("CtMerkle CommitMerkle succeeds");
    let bao_out =
        call_hashing(&deps, bao_params, bao_payload).expect("Blake3Bao CommitMerkle succeeds");

    // Assert
    let HashingOutput::CommitMerkle {
        root: ct_root,
        outboard: Some(_),
    } = ct_out
    else {
        panic!("expected CtMerkle CommitMerkle with outboard");
    };
    let HashingOutput::CommitMerkle {
        root: bao_root,
        outboard: Some(_),
    } = bao_out
    else {
        panic!("expected Blake3Bao CommitMerkle with outboard");
    };
    let ct_decoded = ct_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: ct_root_form,
        })
        .expect("CtMerkle root decodes");
    let bao_decoded = bao_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: bao_root_form,
        })
        .expect("Blake3Bao root decodes");
    assert_ne!(ct_decoded.view, bao_decoded.view);
} // call_hashing_dispatches_accepted_fresh_calls_to_selected_member_and_returns_verified_output
