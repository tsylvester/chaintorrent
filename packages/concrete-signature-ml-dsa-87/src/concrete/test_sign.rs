//! Unit tests proving `ISignaturePort::sign` pre-decode receipt refusal, receipt-decode failure, post-decode `S40` provenance refusal, domain-context bounds refusal, and malformed expanded-key refusal with `SingleUseSigningMaterial` move recovery for [`super`] (`CR-03`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::pin::pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use entropy_port::call::{EntropyCallDepsOverrides, EntropyMemberMap, build_entropy_call_deps};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParamsOverrides, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureSignInputSlot, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor, SigningKeyViewOverrides,
    SigningMaterialSlot, SingleUseSigningMaterial, arb_malformed_signature_message_product,
    build_signature_byte_width_bounds, build_signature_message_product,
    build_signature_message_receipt_params, build_signature_message_view,
    build_signature_stage_plan_params, build_signing_key_view, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorCause,
    SignatureErrorConstructorParamsOverrides, SignatureRefusalDetail, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload,
};
use tracing::Level;

use crate::declaration::{
    ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES, ML_DSA_87_KEY_USAGE_ISOLATION, ML_DSA_87_SCHEME_ID,
};
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, MlDsa87ExpandedSigningKeyForm,
    build_ml_dsa_87_error,
};

use super::test::{CapturingSubscriber, poll_immediate};
use super::{
    ML_DSA_87_SIGN_SPAN_NAME, MlDsa87SignatureConcreteConstructorParamsOverrides,
    MlDsa87SignatureConcreteDepsOverrides, build_ml_dsa_87_contract_keypair_fixtures,
    build_ml_dsa_87_signature_concrete, build_ml_dsa_87_signature_concrete_deps,
};

fn assert_sign_member_refusal(
    mut err: SignatureError,
    expected_outer: &SignatureError,
    expected_member: &MlDsa87Error,
    expected_unconsumed: &SingleUseSigningMaterial,
) -> SignatureError {
    assert_eq!(&err, expected_outer);
    assert_eq!(
        err.downcast_member_source::<MlDsa87Error>(),
        Some(expected_member)
    );
    assert_eq!(
        err.take_unconsumed_signing_material().as_ref(),
        Some(expected_unconsumed)
    );
    err
}

/// Covers: CR-03, BRANCH-SIGN-PRE-DECODE-RECEIPT-FORM-REFUSED
/// Contract: sign refuses disallowed operation/key/message receipt forms ahead of decode_receipt and entropy-port invocation, maps message vs signing-key slots exhaustively, recovers SingleUseSigningMaterial by move, and emits a secret-free warn event in ML_DSA_87_SIGN_SPAN_NAME.
/// Arrange: concrete wired with an observed EntropyPortSubstitute, foreign Ed25519 single-use key, mismatched DidRfc9964EmptyContext message, and Verify-operation plan.
/// Act: invoke ISignaturePort::sign across foreign signing key, mismatched message form, and Verify plan inside a CapturingSubscriber.
/// Assert: each refusal equals the whole expected outer SignatureError (ValueRefusal, exact ReceiptFormRefusal slot, stage_idempotency_key, unconsumed SingleUseSigningMaterial), yields the exact SingleUseSigningMaterial by constant-time equality on extraction, makes zero entropy calls, and records three warn events inside ML_DSA_87_SIGN_SPAN_NAME.
#[test]
fn sign_refuses_pre_decode_receipt_forms_with_slot_mapping_and_single_use_recovery() {
    // Arrange
    let substitute = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides::default(),
    ));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
    let verify_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let valid_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides::default());
    let mismatched_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
            view: None,
        });
    let foreign_key_overrides = SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
        view: None,
    };
    let default_key_overrides = SigningKeyConstructorParamsOverrides::default();
    let cases = [
        (
            "BRANCH-SIGN-PRE-DECODE-RECEIPT-FORM-REFUSED:foreign-signing-key",
            1_u8,
            None,
            foreign_key_overrides,
            valid_msg.clone(),
            SignatureSignInputSlot::SigningKey,
        ),
        (
            "BRANCH-SIGN-PRE-DECODE-RECEIPT-FORM-REFUSED:mismatched-message",
            2_u8,
            None,
            default_key_overrides.clone(),
            mismatched_msg,
            SignatureSignInputSlot::MessageTranscript,
        ),
        (
            "BRANCH-SIGN-PRE-DECODE-RECEIPT-FORM-REFUSED:verify-operation-plan",
            3_u8,
            Some(verify_plan),
            default_key_overrides,
            valid_msg,
            SignatureSignInputSlot::SigningKey,
        ),
    ];
    let subscriber = CapturingSubscriber::default();

    // Act
    let actual_outcomes: Vec<_> = tracing::subscriber::with_default(subscriber.clone(), || {
        cases
            .into_iter()
            .map(
                |(case_name, tag, plan_override, key_overrides, message, expected_slot)| {
                    let key = build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
                            ..StageIdempotencyKeyConstructorParamsOverrides::default()
                        },
                    );
                    let err = poll_immediate(pin!(concrete.sign(
                        build_signature_sign_params(SignatureSignParamsOverrides {
                            plan_params: plan_override,
                        }),
                        build_signature_sign_payload(SignatureSignPayloadOverrides {
                            idempotency_key: Some(key),
                            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                                signing_material: Some(SigningMaterialSlot::SingleUse(
                                    build_single_use_signing_material(key_overrides.clone()),
                                )),
                                message: Some(message),
                            })),
                        }),
                    )))
                    .expect_err(case_name);
                    (case_name, key, key_overrides, expected_slot, err)
                },
            )
            .collect()
    });

    // Assert
    assert_eq!(substitute.snapshot().expect("snapshot").total_call_count, 0);
    for (case_name, key, key_overrides, expected_slot, mut err) in actual_outcomes {
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReceiptFormRefusal {
                    expected_slot: expected_slot.into_input_slot(),
                },
            )),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                key_overrides.clone(),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{case_name}");
        assert_eq!(
            err.take_unconsumed_signing_material(),
            Some(build_single_use_signing_material(key_overrides)),
            "{case_name}"
        );
    }
    let trace = subscriber.snapshot();
    assert!(
        trace
            .iter()
            .any(|r| r.kind == "span" && r.name == ML_DSA_87_SIGN_SPAN_NAME)
    );
    assert_eq!(
        trace
            .iter()
            .filter(|r| r.kind == "event" && r.level == Level::WARN)
            .count(),
        3
    );
} // sign_refuses_pre_decode_receipt_forms_with_slot_mapping_and_single_use_recovery

/// Covers: CR-03, BRANCH-SIGN-RECEIPT-DECODE-FAILED
/// Contract: sign wraps malformed message or signing-key receipt decoding errors intact inside MlDsa87ErrorReason::SignatureDeclaration without calling entropy-port and recovers SingleUseSigningMaterial by move.
/// Arrange: concrete with observed EntropyPortSubstitute, valid ML-DSA-87 single-use seed key, and a malformed SignatureMessageProduct under accepted HandshakeAndContentNonEmptyContext descriptor.
/// Act: invoke ISignaturePort::sign over the malformed message product.
/// Assert: equals the whole expected outer SignatureError (ValueRefusal, stage_idempotency_key), downcasts to the whole expected MlDsa87Error wrapping the exact SignatureDeclarationError, extracts the exact SingleUseSigningMaterial by constant-time equality, and makes zero entropy calls.
#[test]
fn sign_wraps_receipt_decode_failure_and_recovers_single_use_material() {
    // Arrange
    let substitute = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides::default(),
    ));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
    );
    let corrupt_msg = arb_malformed_signature_message_product(
        SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
    )
    .new_tree(&mut runner)
    .expect("malformed message tree")
    .current();
    let expected_decl_err = corrupt_msg
        .decode_receipt(build_signature_message_receipt_params(
            SignatureMessageReceiptParamsOverrides {
                accepted_form: Some(
                    SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
                ),
            },
        ))
        .expect_err("corrupt message must fail receipt decode");
    let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SignatureDeclaration(
            expected_decl_err.clone(),
        )),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureDeclaration(expected_decl_err)),
            }),
        ))),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let expected_unconsumed =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());

    // Act
    let err = poll_immediate(pin!(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides::default()),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(
                        SigningKeyConstructorParamsOverrides::default(),
                    ),
                )),
                message: Some(corrupt_msg),
            })),
        }),
    )))
    .expect_err("sign must fail");

    // Assert
    let _err =
        assert_sign_member_refusal(err, &expected_outer, &expected_member, &expected_unconsumed);
    assert_eq!(substitute.snapshot().expect("snapshot").total_call_count, 0);
} // sign_wraps_receipt_decode_failure_and_recovers_single_use_material

/// Covers: CR-03, BRANCH-SIGN-POST-DECODE-PROVENANCE-REFUSED
/// Contract: sign enforces post-decode accept_signature_forms S40 disallowed_component_commitments exclusion ahead of entropy-port invocation and recovers SingleUseSigningMaterial by move.
/// Arrange: concrete with observed EntropyPortSubstitute, valid ML-DSA-87 seed fixture, and Sign stage plan listing the fixture's public_key_commitment in disallowed_component_commitments.
/// Act: invoke ISignaturePort::sign.
/// Assert: equals the whole expected outer SignatureError (ValueRefusal, stage_idempotency_key), downcasts to the whole expected MlDsa87Error carrying CompositeComponentKeyReuseForbidden, extracts the exact SingleUseSigningMaterial by constant-time equality, and makes zero entropy calls.
#[test]
fn sign_refuses_s40_disallowed_component_commitment_post_decode() {
    // Arrange
    let substitute = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides::default(),
    ));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let excluded_commitment = seed_fixture.signing_key_params.view.public_key_commitment;
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        disallowed_component_commitments: Some(BTreeSet::from([excluded_commitment])),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let expected_refusal = SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
        scheme_id: ML_DSA_87_SCHEME_ID,
        isolation: ML_DSA_87_KEY_USAGE_ISOLATION,
    };
    let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SignatureAcceptance(expected_refusal)),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureAcceptance(expected_refusal)),
            }),
        ))),
        unconsumed_signing_material: Some(Some(
            SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
                .expect("single-use key"),
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let expected_unconsumed =
        SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
            .expect("single-use key");

    // Act
    let err = poll_immediate(pin!(
        concrete.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(plan),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                idempotency_key: None,
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::SingleUse(
                        SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
                            .expect("single-use key"),
                    )),
                    message: None,
                })),
            }),
        )
    ))
    .expect_err("sign must fail");

    // Assert
    let _err =
        assert_sign_member_refusal(err, &expected_outer, &expected_member, &expected_unconsumed);
    assert_eq!(substitute.snapshot().expect("snapshot").total_call_count, 0);
} // sign_refuses_s40_disallowed_component_commitment_post_decode

/// Covers: CR-03, BRANCH-SIGN-DOMAIN-CONTEXT-BOUNDS-REFUSED
/// Contract: sign refuses messages whose domain_context length lies outside declared_context_bounds ahead of entropy-port invocation with DomainContextLengthOutOfBounds and recovers SingleUseSigningMaterial by move.
/// Arrange: concrete with observed EntropyPortSubstitute, stage plan narrowing declared_context_bounds to 8..=16 bytes, and valid message carrying a 4-byte domain context.
/// Act: invoke ISignaturePort::sign.
/// Assert: equals the whole expected outer SignatureError (ValueRefusal, stage_idempotency_key), downcasts to the whole expected MlDsa87Error carrying DomainContextLengthOutOfBounds { context_policy: RequiredNonEmpty, actual_bytes: 4 }, extracts the exact SingleUseSigningMaterial by constant-time equality, and makes zero entropy calls.
#[test]
fn sign_refuses_domain_context_outside_declared_bounds() {
    // Arrange
    let substitute = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides::default(),
    ));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        declared_context_bounds: Some(build_signature_byte_width_bounds(
            SignatureByteWidthBoundsConstructorParamsOverrides {
                min_bytes: Some(8),
                max_bytes: Some(16),
            },
        )),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let short_ctx_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    domain_context: Some(b"tiny".to_vec()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            actual_bytes: 4,
        }),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
                    context_policy: SignatureContextPolicy::RequiredNonEmpty,
                    actual_bytes: 4,
                }),
            }),
        ))),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let expected_unconsumed =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());

    // Act
    let err = poll_immediate(pin!(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(plan),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(
                        SigningKeyConstructorParamsOverrides::default(),
                    ),
                )),
                message: Some(short_ctx_msg),
            })),
        }),
    )))
    .expect_err("sign must fail");

    // Assert
    let _err =
        assert_sign_member_refusal(err, &expected_outer, &expected_member, &expected_unconsumed);
    assert_eq!(substitute.snapshot().expect("snapshot").total_call_count, 0);
} // sign_refuses_domain_context_outside_declared_bounds

/// Covers: CR-03, BRANCH-SIGN-MALFORMED-EXPANDED-KEY-REFUSED
/// Contract: sign rejects a 4,896-byte expanded signing key with out-of-range s1/s2 coefficients as MalformedExpandedSigningKey with zero vendor error leakage, zero inner entropy-port calls, and intact SingleUseSigningMaterial recovery.
/// Arrange: concrete with observed EntropyPortSubstitute and a 4,896-byte MlDsa87IdentityExpanded SingleUseSigningMaterial filled with 0xFF (setting 3-bit s1/s2 coefficients to 7 > 2*eta = 4).
/// Act: invoke ISignaturePort::sign.
/// Assert: equals the whole expected outer SignatureError (ValueRefusal, stage_idempotency_key), downcasts to the whole expected MlDsa87Error carrying MalformedExpandedSigningKey { key_form: Identity }, Display omits "fips204", extracts the exact SingleUseSigningMaterial by constant-time equality, and makes zero entropy calls.
#[test]
fn sign_refuses_malformed_expanded_key_without_calling_entropy() {
    // Arrange
    let substitute = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides::default(),
    ));
    let mut members = EntropyMemberMap::new();
    let cloned = Arc::clone(&substitute);
    let handle: Arc<dyn IEntropyPort> = cloned;
    members.insert(EntropyIdentifier::Os, handle);
    let concrete =
        build_ml_dsa_87_signature_concrete(MlDsa87SignatureConcreteConstructorParamsOverrides {
            deps: Some(build_ml_dsa_87_signature_concrete_deps(
                MlDsa87SignatureConcreteDepsOverrides {
                    entropy_deps: Some(build_entropy_call_deps(
                        members,
                        EntropyCallDepsOverrides::default(),
                    )),
                    call_entropy: None,
                },
            )),
            ..MlDsa87SignatureConcreteConstructorParamsOverrides::default()
        });
    let malformed_overrides = SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentityExpanded),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0xFF_u8; ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES]),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    };
    let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::MalformedExpandedSigningKey {
            key_form: MlDsa87ExpandedSigningKeyForm::Identity,
        }),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::MalformedExpandedSigningKey {
                    key_form: MlDsa87ExpandedSigningKeyForm::Identity,
                }),
            }),
        ))),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            malformed_overrides.clone(),
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let expected_unconsumed = build_single_use_signing_material(malformed_overrides.clone());

    // Act
    let raw_err = poll_immediate(pin!(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides::default()),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: None,
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(malformed_overrides),
                )),
                message: None,
            })),
        }),
    )))
    .expect_err("sign must fail");

    // Assert
    let err = assert_sign_member_refusal(
        raw_err,
        &expected_outer,
        &expected_member,
        &expected_unconsumed,
    );
    assert_eq!(substitute.snapshot().expect("snapshot").total_call_count, 0);
    assert!(!err.to_string().contains("fips204"));
} // sign_refuses_malformed_expanded_key_without_calling_entropy
