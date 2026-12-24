//! Unit tests proving [`super::call_hashing`] member selection, pre-dispatch receipt form refusal slot projection,
//! `ResumeByKey` member-refusal propagation and fail-closed rejection, member-error surfacing, output-form mismatch
//! refusal, and multi-member dispatch success.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerifiedSliceForm,
    build_merkle_root_product, build_merkle_verification_secret_product,
    build_merkle_verified_slice_product,
};

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingByteInputFormOverrides,
    HashingByteInputProductConstructorParamsOverrides, HashingByteInputRole,
    HashingDigestSourceInput, HashingIdentifier, HashingInput, HashingInputSlot,
    HashingOperationKind, HashingOutput, HashingOutputOverrides, HashingSecurityTier,
    HashingSingleUseInputProductConstructorParamsOverrides, HashingSingleUseInputView,
    HashingSliceRangeFormOverrides, HashingSliceRangeProductConstructorParamsOverrides,
    HashingStagePlanParams, build_hashing_byte_input_form, build_hashing_byte_input_product,
    build_hashing_domain_tag, build_hashing_member_declaration, build_hashing_output,
    build_hashing_single_use_input_product, build_hashing_slice_range_form,
    build_hashing_slice_range_product,
};
use crate::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingSlotForm,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides,
    build_hashing_synthetic_member_error,
};
use crate::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortPayloadOverrides,
    HashingPortReturn, IHashingPort, SharedHashingPort, build_hashing_port_payload,
};

use super::test_reference_port::ReferenceTestHashingPort;
use super::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, HashingCallParamsOverrides,
    build_hashing_call_deps, build_hashing_call_member, build_hashing_call_params, call_hashing,
};

struct CountingNeverInvokedPort {
    invocations: Arc<AtomicUsize>,
}

impl IHashingPort for CountingNeverInvokedPort {
    fn invoke(
        &self,
        _params: HashingPortParams,
        _payload: HashingPortPayload,
    ) -> HashingPortReturn {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        panic!("pre-dispatch refusal must not invoke IHashingPort")
    }
}

pub(super) struct FixedOutcomePort {
    pub(super) output: Option<HashingOutput>,
    pub(super) member_identifier: HashingIdentifier,
    pub(super) error_code: u16,
}

impl IHashingPort for FixedOutcomePort {
    fn invoke(&self, params: HashingPortParams, payload: HashingPortPayload) -> HashingPortReturn {
        if let Some(ref out) = self.output {
            return Ok(out.clone());
        }
        Err(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: self.member_identifier,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides {
                        operation: Some(params.operation_kind()),
                        detail_code: Some(self.error_code),
                    },
                )),
                unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
            },
        }))
    }
}

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-UNSELECTED-MEMBER@v2
/// Contract: call_hashing refuses with ValueRefusal UnselectedIdentifier without invoking any port and recovers unconsumed SingleUseWrapper inputs by move when the requested HashingIdentifier is absent from deps.members or paired with a mismatched declaration identifier.
/// Arrange: one deps map wiring CtMerkle alone (missing Blake3Bao) and one deps map keying Blake3Bao to a CtMerkle declaration alongside CountingNeverInvokedPort, each fed a single-use DigestBytes64 payload.
/// Act: invoke call_hashing for Blake3Bao against both deps maps.
/// Assert: CountingNeverInvokedPort records 0 calls, both calls return whole-equal UnselectedIdentifier ValueRefusal errors, and both single-use wrappers recover unchanged by move and commit cleanly.
#[test]
fn call_hashing_refuses_missing_or_mismatched_member_without_port_call_and_recovers_single_use() {
    // Arrange
    let counter = Arc::new(AtomicUsize::new(0));
    let counting_port: SharedHashingPort = Arc::new(CountingNeverInvokedPort {
        invocations: Arc::clone(&counter),
    });
    let ct_only_deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(Arc::clone(&counting_port), Default::default()),
        )])),
    });
    let mismatched_key_deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::Blake3Bao,
            build_hashing_call_member(counting_port, HashingCallMemberOverrides::default()),
        )])),
    });
    let secret_out_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
    };
    let call_params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::Blake3Bao),
        plan_params: Some(HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::Classical128,
            domain_tag: build_hashing_domain_tag(Default::default()),
            secret_output_form: Some(secret_out_form),
        }),
    });
    let su_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 18,
    };
    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: su_secret_form,
    };

    for deps in [&ct_only_deps, &mismatched_key_deps] {
        let sent_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_secret_form),
                    secret_bytes: Some(b"unselected-su-key!".to_vec()),
                },
            ))),
        });
        let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_secret_form),
                    secret_bytes: Some(b"unselected-su-key!".to_vec()),
                },
            ))),
        });
        let expected_check_su =
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_secret_form),
                        secret_bytes: Some(b"unselected-su-key!".to_vec()),
                    },
                ))),
            });
        let su_product = build_hashing_single_use_input_product(
            HashingSingleUseInputProductConstructorParamsOverrides {
                form: None,
                view: Some(HashingSingleUseInputView {
                    single_use_input: sent_su,
                }),
            },
        );
        let payload = build_hashing_port_payload(HashingPortPayloadOverrides {
            idempotency_key: None,
            envelope: Some(HashingInvocationEnvelope::Fresh(
                HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(su_product),
                },
            )),
        });
        let expected_err = HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                    identifier: HashingIdentifier::Blake3Bao,
                },
                unconsumed_single_use_inputs: vec![expected_check_su],
            },
        });

        // Act
        let err = call_hashing(deps, call_params.clone(), payload)
            .expect_err("missing or mismatched member must fail");

        // Assert
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert_eq!(err, expected_err);
        let recovered = err.into_unconsumed_single_use_inputs();
        assert_eq!(recovered, vec![expected_su]);
        for wrapper in recovered {
            assert!(
                wrapper
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::OutputEmission,
                    })
                    .is_ok()
            );
        }
    }
} // call_hashing_refuses_missing_or_mismatched_member_without_port_call_and_recovers_single_use

/// Covers: CR-02@v3, CR-11@v2, BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSAL@v2
/// Contract: call_hashing projects slot-identifying HashingCompositionRefusal variants onto HashingReceiptSlot::InputSlot(slot) with the slot's present HashingSlotForm and projects cross-slot or stage-envelope refusals onto HashingReceiptSlot::StageInputEnvelope(operation) with HashingSlotForm::StageInput(input_form), recovering unconsumed SingleUseWrapper inputs without invoking the port.
/// Arrange: CtMerkle declaration paired with CountingNeverInvokedPort, five slot-identifying invalid Fresh calls (PayloadBytes role mismatch, VerificationSecret unexpected on public plaintext, SliceRange exceeding stage limit, ExpectedRoot ClaimSet on VerifySliceProof, CandidateSlice role mismatch), and one confidential single-use DigestBytes64 call targeting public output.
/// Act: invoke call_hashing on each pre-dispatch refusal case.
/// Assert: port invocation count stays 0, every call returns whole-equal ReceiptFormRefusal ValueRefusal carrying expected_form None and the exact projected slot and received_form, and the single-use wrapper recovers unchanged by move.
#[test]
fn call_hashing_projects_slot_and_envelope_receipt_acceptance_refusals_without_port_call() {
    // Arrange
    let counter = Arc::new(AtomicUsize::new(0));
    let counting_port: SharedHashingPort = Arc::new(CountingNeverInvokedPort {
        invocations: Arc::clone(&counter),
    });
    let deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(counting_port, Default::default()),
        )])),
    });

    let bad_role_form = build_hashing_byte_input_form(HashingByteInputFormOverrides {
        input_role: Some(HashingByteInputRole::DomainMessage),
        max_payload_bytes: Some(128),
    });
    let bad_role_prod =
        build_hashing_byte_input_product(HashingByteInputProductConstructorParamsOverrides {
            form: Some(bad_role_form),
            view: None,
        });
    let unexpected_sec = build_merkle_verification_secret_product(Default::default());
    let unexpected_sec_form = unexpected_sec.form();
    let over_range_form = build_hashing_slice_range_form(HashingSliceRangeFormOverrides {
        max_slice_bytes: Some(4_096),
    });
    let over_range_prod =
        build_hashing_slice_range_product(HashingSliceRangeProductConstructorParamsOverrides {
            form: Some(over_range_form),
            view: None,
        });
    let claim_root_form = MerkleRootForm::ClaimSet {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let claim_root_prod = build_merkle_root_product(
        protocol_products::merkle_commitment::MerkleRootProductConstructorParamsOverrides {
            form: Some(claim_root_form),
            view: Some(
                protocol_products::merkle_commitment::MerkleRootView::ClaimSet {
                    root: protocol_products::merkle_commitment::build_merkle_root(
                        Default::default(),
                    ),
                },
            ),
        },
    );
    let cipher_slice_form = MerkleVerifiedSliceForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cipher_slice_prod = build_merkle_verified_slice_product(
        protocol_products::merkle_commitment::MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(cipher_slice_form),
            view: None,
        },
    );

    let slot_cases = vec![
        (
            build_hashing_call_params(Default::default()),
            HashingInput::CommitMerkle {
                payload_bytes: bad_role_prod,
                verification_secret: None,
            },
            HashingReceiptSlot::InputSlot(HashingInputSlot::PayloadBytes),
            HashingSlotForm::ByteInput(bad_role_form),
        ),
        (
            build_hashing_call_params(Default::default()),
            HashingInput::CommitMerkle {
                payload_bytes: build_hashing_byte_input_product(Default::default()),
                verification_secret: Some(unexpected_sec),
            },
            HashingReceiptSlot::InputSlot(HashingInputSlot::VerificationSecret),
            HashingSlotForm::VerificationSecret(unexpected_sec_form),
        ),
        (
            build_hashing_call_params(HashingCallParamsOverrides {
                identifier: Some(HashingIdentifier::CtMerkle),
                plan_params: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 1_024,
                }),
            }),
            HashingInput::ExtractVerifiedSlice {
                object_bytes: build_hashing_byte_input_product(Default::default()),
                outboard: protocol_products::merkle_commitment::build_merkle_outboard_product(
                    Default::default(),
                ),
                slice_range: over_range_prod,
                verification_secret: None,
            },
            HashingReceiptSlot::InputSlot(HashingInputSlot::SliceRange),
            HashingSlotForm::SliceRange(over_range_form),
        ),
        (
            build_hashing_call_params(HashingCallParamsOverrides {
                identifier: Some(HashingIdentifier::CtMerkle),
                plan_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                }),
            }),
            HashingInput::VerifySliceProof {
                expected_root: claim_root_prod,
                candidate_slice: build_merkle_verified_slice_product(Default::default()),
                verification_secret: None,
            },
            HashingReceiptSlot::InputSlot(HashingInputSlot::ExpectedRoot),
            HashingSlotForm::MerkleRoot(claim_root_form),
        ),
        (
            build_hashing_call_params(HashingCallParamsOverrides {
                identifier: Some(HashingIdentifier::CtMerkle),
                plan_params: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                }),
            }),
            HashingInput::VerifySliceProof {
                expected_root: build_merkle_root_product(Default::default()),
                candidate_slice: cipher_slice_prod,
                verification_secret: None,
            },
            HashingReceiptSlot::InputSlot(HashingInputSlot::CandidateSlice),
            HashingSlotForm::MerkleVerifiedSlice(cipher_slice_form),
        ),
    ];

    for (params, input, expected_slot, expected_received_form) in slot_cases {
        let payload = build_hashing_port_payload(HashingPortPayloadOverrides {
            idempotency_key: None,
            envelope: Some(HashingInvocationEnvelope::Fresh(input)),
        });
        let expected_err = HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: expected_slot,
                    expected_form: None,
                    received_form: expected_received_form,
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        });

        // Act
        let err = call_hashing(&deps, params, payload).expect_err("slot refusal expected");

        // Assert
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert_eq!(err, expected_err);
    }

    let env_su_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 19,
    };
    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: env_su_secret_form,
    };
    let sent_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(env_su_secret_form),
                secret_bytes: Some(b"envelope-refusal-su".to_vec()),
            },
        ))),
    });
    let expected_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(env_su_secret_form),
                secret_bytes: Some(b"envelope-refusal-su".to_vec()),
            },
        ))),
    });
    let expected_check_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(env_su_secret_form),
                secret_bytes: Some(b"envelope-refusal-su".to_vec()),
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
    let env_input = HashingInput::DigestBytes64 {
        public_prefix: None,
        source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
    };
    let env_input_form = env_input.form();
    let env_params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag: build_hashing_domain_tag(Default::default()),
            secret_output_form: None,
        }),
    });
    let env_payload = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::Fresh(env_input)),
    });
    let expected_env_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::DigestBytes64),
                expected_form: None,
                received_form: HashingSlotForm::StageInput(env_input_form),
            },
            unconsumed_single_use_inputs: vec![expected_check_su],
        },
    });

    // Act
    let env_err = call_hashing(&deps, env_params, env_payload)
        .expect_err("confidential public digest must fail");

    // Assert
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    assert_eq!(env_err, expected_env_err);
    assert_eq!(
        env_err.into_unconsumed_single_use_inputs(),
        vec![expected_su]
    );
} // call_hashing_projects_slot_and_envelope_receipt_acceptance_refusals_without_port_call

/// Covers: CR-02@v3, BRANCH-CALL-RESUME-BY-KEY-PORT-REFUSAL-OR-FAIL-CLOSED@v2
/// Contract: call_hashing delegates ResumeByKey payloads to the selected member port to propagate opaque member ValueRefusal errors intact, and refuses fail-closed on StageOutputEnvelope(operation) with expected_form None if a non-conforming port returns Ok(output).
/// Arrange: one conforming CtMerkle ReferenceTestHashingPort and one non-conforming FixedOutcomePort returning Ok(CommitMerkle output) on an AuditCustodyResponse ResumeByKey call.
/// Act: invoke call_hashing with HashingInvocationEnvelope::ResumeByKey against both deps configurations.
/// Assert: conforming port error propagates intact with reference downcasting to HashingSyntheticMemberError(AuditCustodyResponse, 400), and non-conforming Ok output is refused fail-closed as ReceiptFormRefusal on StageOutputEnvelope(AuditCustodyResponse) with expected_form None.
#[test]
fn call_hashing_propagates_resume_by_key_member_refusal_and_fails_closed_on_rogue_ok_output() {
    // Arrange
    let ct_decl = build_hashing_member_declaration(Default::default());
    let ct_port: SharedHashingPort = Arc::new(ReferenceTestHashingPort {
        declaration: ct_decl.clone(),
    });
    let conforming_deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(
                ct_port,
                HashingCallMemberOverrides {
                    declaration: Some(ct_decl.clone()),
                },
            ),
        )])),
    });
    let rogue_output = build_hashing_output(HashingOutputOverrides::default());
    let rogue_output_form = rogue_output.form();
    let rogue_port: SharedHashingPort = Arc::new(FixedOutcomePort {
        output: Some(rogue_output),
        member_identifier: HashingIdentifier::CtMerkle,
        error_code: 0,
    });
    let rogue_deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            build_hashing_call_member(
                rogue_port,
                HashingCallMemberOverrides {
                    declaration: Some(ct_decl),
                },
            ),
        )])),
    });
    let params = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
    });
    let resume_payload_a = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });
    let resume_payload_b = build_hashing_port_payload(HashingPortPayloadOverrides {
        idempotency_key: None,
        envelope: Some(HashingInvocationEnvelope::ResumeByKey),
    });
    let expected_member_source =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::AuditCustodyResponse),
            detail_code: Some(400),
        });
    let expected_conforming_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(expected_member_source),
            unconsumed_single_use_inputs: Vec::new(),
        },
    });
    let expected_rogue_err = HashingError::new(HashingErrorConstructorParams {
        origin: HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            detail: HashingRecoverableRefusalDetail::ReceiptForm {
                slot: HashingReceiptSlot::StageOutputEnvelope(
                    HashingOperationKind::AuditCustodyResponse,
                ),
                expected_form: None,
                received_form: HashingSlotForm::StageOutput(rogue_output_form),
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    });

    // Act
    let conforming_err = call_hashing(&conforming_deps, params.clone(), resume_payload_a)
        .expect_err("ResumeByKey must be refused by conforming port");
    let rogue_err = call_hashing(&rogue_deps, params, resume_payload_b)
        .expect_err("rogue ResumeByKey Ok output must fail closed");

    // Assert
    assert_eq!(conforming_err, expected_conforming_err);
    assert_eq!(
        conforming_err.downcast_member_source::<HashingSyntheticMemberError>(),
        Some(&expected_member_source)
    );
    assert!(
        conforming_err
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
    assert_eq!(rogue_err, expected_rogue_err);
} // call_hashing_propagates_resume_by_key_member_refusal_and_fails_closed_on_rogue_ok_output
