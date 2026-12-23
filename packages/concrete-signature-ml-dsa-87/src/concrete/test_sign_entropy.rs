//! Unit tests proving `ISignaturePort::sign` inner `entropy-port` fault/unselected/draw-form handling, `Seed` and `Expanded` signing across `Persistent` and `SingleUse` custody, deterministic `InnerFamilyCall` child-key derivation, and secret-free `tracing` captured via `telemetry_capture::capture::arm` for [`super`] (`CR-03@v2`, `E93`).

#![allow(clippy::expect_used)]

use std::pin::pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ChildIdempotencyKeyParams,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use entropy_port::call::{
    EntropyCallDeps, EntropyCallDepsOverrides, EntropyCallParams, EntropyMemberMap,
    build_entropy_call_deps,
};
use entropy_port::declaration::{
    EncodeEntropyDrawParamsOverrides, EntropyDeclarationConstructorParamsOverrides,
    EntropyDrawFormDescriptor, EntropyDrawViewOverrides, EntropyIdentifier, EntropyOutput,
    build_entropy_declaration, build_entropy_draw_product, build_entropy_draw_view,
    wrap_malformed_entropy_draw_product,
};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParams, EntropyRefusalDetail,
    EntropyRefusalParams, EntropySlot,
};
use entropy_port::port::{EntropyCallFuture, EntropyPortParams, EntropyPortPayload, IEntropyPort};
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteFaultKind,
    EntropySubstituteInitialState, EntropySubstituteMemberError, build_entropy_port_substitute,
};
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, DigitalSignatureReceiptParamsOverrides,
    SigningKeyFormDescriptor, SigningKeyProduct, SigningMaterialSlot, SingleUseSigningMaterial,
    VerifyingKeyReceiptParamsOverrides, build_digital_signature_receipt_params,
    build_verifying_key_receipt_params,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorCause,
    SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};
use tracing::Level;

use crate::declaration::{ML_DSA_87_INNER_ENTROPY_DRAW_FORM, ML_DSA_87_SIGNATURE_BYTE_LENGTH};
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, build_ml_dsa_87_error,
};

use super::test::{
    CONCRETE_TELEMETRY_TARGET, assert_telemetry_secret_and_vendor_free, build_observed_concrete,
    encode_hex_pair, poll_immediate,
};
use super::{
    ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL, ML_DSA_87_SIGN_SPAN_NAME, ML_DSA_87_VERIFY_SPAN_NAME,
    MlDsa87SignatureConcreteConstructorParamsOverrides, MlDsa87SignatureConcreteDepsOverrides,
    build_ml_dsa_87_contract_keypair_fixtures, build_ml_dsa_87_signature_concrete,
    build_ml_dsa_87_signature_concrete_deps,
};

fn assert_sign_entropy_refusal(
    case_name: &str,
    mut err: SignatureError,
    expected_outer: &SignatureError,
    expected_member: &MlDsa87Error,
    expected_unconsumed: &SingleUseSigningMaterial,
) -> SignatureError {
    assert_eq!(&err, expected_outer, "{case_name}");
    assert_eq!(
        err.downcast_member_source::<MlDsa87Error>(),
        Some(expected_member),
        "{case_name}"
    );
    assert_eq!(
        err.take_unconsumed_signing_material().as_ref(),
        Some(expected_unconsumed),
        "{case_name}"
    );
    err
}

struct WrongDrawFormEntropyPort {
    draw_len: usize,
}

impl IEntropyPort for WrongDrawFormEntropyPort {
    fn invoke<'a>(
        &'a self,
        _params: EntropyPortParams,
        _payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        let draw_len = self.draw_len;
        let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: draw_len,
            }),
            secret_bytes: Some(vec![0xA5_u8; draw_len]),
        });
        let product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
            form_descriptor: Some(EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: draw_len,
            }),
            view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                random_bytes: Some(secret),
            })),
        });
        Box::pin(std::future::ready(Ok(EntropyOutput {
            random_bytes: product,
        })))
    }
}

fn call_entropy_returns_corrupt_draw<'a>(
    _deps: &'a EntropyCallDeps,
    _params: EntropyCallParams,
    _payload: EntropyPortPayload,
) -> EntropyCallFuture<'a> {
    let raw_encoding = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 8,
        }),
        secret_bytes: Some(vec![0xFF_u8; 8]),
    });
    Box::pin(std::future::ready(Ok(EntropyOutput {
        random_bytes: wrap_malformed_entropy_draw_product(
            ML_DSA_87_INNER_ENTROPY_DRAW_FORM,
            raw_encoding,
        ),
    })))
}

/// Covers: CR-03@v2, BRANCH-SIGN-INNER-ENTROPY-CALL-FAILED@v2
/// Contract: sign preserves inner EntropyError failures (PreEffectFailure from AlwaysUnavailable EntropyPortSubstitute, ValueRefusal from 1..=16-scoped EntropyPortSubstitute, and UnselectedIdentifier from an empty table) unchanged inside MlDsa87ErrorReason::Entropy after passing CT-KEY-COMMIT-V1 commitment verification, maps disposition accurately, preserves nested EntropyError::downcast_member_source, and recovers SingleUseSigningMaterial by move.
/// Arrange: three concretes wired with an AlwaysUnavailable EntropyPortSubstitute, a 1..=16-scoped EntropyPortSubstitute, and an empty EntropyMemberMap (UnselectedIdentifier), paired with a real ML-DSA-87 seed fixture carrying its canonical CT-KEY-COMMIT-V1 commitment.
/// Act: invoke ISignaturePort::sign on each concrete with SingleUseSigningMaterial from the real seed fixture.
/// Assert: each equals the whole expected outer SignatureError, downcasts to the whole expected MlDsa87Error carrying the exact EntropyError (and nested EntropySubstituteMemberError::InjectedFault for AlwaysUnavailable), and extracts the exact SingleUseSigningMaterial by constant-time equality.
#[test]
fn sign_preserves_inner_entropy_errors_and_unselected_identifier_with_single_use_recovery() {
    // Arrange
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let mut pre_effect_members = EntropyMemberMap::new();
    pre_effect_members.insert(
        EntropyIdentifier::Os,
        Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
                ..Default::default()
            },
        )),
    );
    let mut value_refusal_members = EntropyMemberMap::new();
    value_refusal_members.insert(
        EntropyIdentifier::Os,
        Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                declaration: Some(build_entropy_declaration(
                    EntropyDeclarationConstructorParamsOverrides {
                        min_draw_byte_length: Some(1),
                        max_draw_byte_length: Some(16),
                        ..Default::default()
                    },
                )),
                handle_scope: None,
                initial_state: None,
            },
        )),
    );
    let expected_sub_fault = EntropySubstituteMemberError::InjectedFault {
        fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        call_index: 0,
    };
    let make_pre_reason: fn() -> MlDsa87ErrorReason = || {
        MlDsa87ErrorReason::Entropy(EntropyError::from_member_source(
            EntropyMemberSourceParams {
                disposition: EntropyDisposition::PreEffectFailure,
                source: EntropySubstituteMemberError::InjectedFault {
                    fault: EntropySubstituteFaultKind::OsSourceUnavailable,
                    call_index: 0,
                },
            },
        ))
    };
    let make_val_reason: fn() -> MlDsa87ErrorReason = || {
        MlDsa87ErrorReason::Entropy(EntropyError::from_refusal_detail(EntropyRefusalParams {
            disposition: EntropyDisposition::ValueRefusal,
            detail: EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            },
        }))
    };
    let make_unselected_reason: fn() -> MlDsa87ErrorReason = || {
        MlDsa87ErrorReason::Entropy(EntropyError::from_refusal_detail(EntropyRefusalParams {
            disposition: EntropyDisposition::PreEffectFailure,
            detail: EntropyRefusalDetail::UnselectedIdentifier {
                identifier: EntropyIdentifier::Os,
            },
        }))
    };
    let cases = [
        (
            "BRANCH-SIGN-INNER-ENTROPY-CALL-FAILED:always-unavailable",
            pre_effect_members,
            8_u8,
            SignatureDisposition::PreEffectFailure,
            make_pre_reason,
            Some(expected_sub_fault),
        ),
        (
            "BRANCH-SIGN-INNER-ENTROPY-CALL-FAILED:narrow-scope-value-refusal",
            value_refusal_members,
            9_u8,
            SignatureDisposition::ValueRefusal,
            make_val_reason,
            None,
        ),
        (
            "BRANCH-SIGN-INNER-ENTROPY-CALL-FAILED:unselected-identifier",
            EntropyMemberMap::new(),
            10_u8,
            SignatureDisposition::PreEffectFailure,
            make_unselected_reason,
            None,
        ),
    ];

    for (case_name, members, tag, disposition, make_reason, expected_nested_fault) in cases {
        let concrete = build_ml_dsa_87_signature_concrete(
            MlDsa87SignatureConcreteConstructorParamsOverrides {
                deps: Some(build_ml_dsa_87_signature_concrete_deps(
                    MlDsa87SignatureConcreteDepsOverrides {
                        entropy_deps: Some(build_entropy_call_deps(members, Default::default())),
                        call_entropy: None,
                    },
                )),
                ..Default::default()
            },
        );
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        });
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(make_reason()),
        });
        let expected_unconsumed =
            SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
                .expect("expected single-use seed");
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(make_reason()),
                }),
            ))),
            unconsumed_signing_material: Some(Some(
                SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
                    .expect("expected single-use seed"),
            )),
            ..Default::default()
        });

        // Act
        let raw_err = poll_immediate(pin!(
            concrete.sign(
                build_signature_sign_params(Default::default()),
                build_signature_sign_payload(SignatureSignPayloadOverrides {
                    idempotency_key: Some(key),
                    input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                        signing_material: Some(SigningMaterialSlot::SingleUse(
                            SingleUseSigningMaterial::try_new(
                                seed_fixture.signing_key_params.clone()
                            )
                            .expect("single-use seed"),
                        )),
                        message: None,
                    })),
                }),
            )
        ))
        .expect_err(case_name);

        // Assert
        let err = assert_sign_entropy_refusal(
            case_name,
            raw_err,
            &expected_outer,
            &expected_member,
            &expected_unconsumed,
        );
        if let Some(sub_fault) = expected_nested_fault {
            assert_eq!(
                err.downcast_member_source::<MlDsa87Error>()
                    .and_then(MlDsa87Error::entropy_error)
                    .and_then(EntropyError::downcast_member_source::<EntropySubstituteMemberError>),
                Some(&sub_fault),
                "{case_name}"
            );
        }
    }
} // sign_preserves_inner_entropy_errors_and_unselected_identifier_with_single_use_recovery

/// Covers: CR-03@v2, BRANCH-SIGN-ENTROPY-DRAW-FORM-OR-RECEIPT-REFUSED@v2
/// Contract: sign rejects unexpected EntropyDrawFormDescriptor (16B instead of 32B) and corrupt EntropyDrawProduct receipts as PreEffectFailure with UnexpectedEntropyDrawForm / EntropyDeclaration after passing CT-KEY-COMMIT-V1 commitment verification and recovers SingleUseSigningMaterial by move.
/// Arrange: concrete wired with WrongDrawFormEntropyPort(16) and concrete wired with call_entropy_returns_corrupt_draw, paired with a real ML-DSA-87 seed fixture carrying its canonical CT-KEY-COMMIT-V1 commitment.
/// Act: invoke ISignaturePort::sign on both concretes with SingleUseSigningMaterial from the real seed fixture.
/// Assert: both equal their whole expected outer SignatureError (PreEffectFailure), downcast to the whole expected MlDsa87Error (UnexpectedEntropyDrawForm / EntropyDeclaration), and extract the exact SingleUseSigningMaterial by constant-time equality.
#[test]
fn sign_refuses_unexpected_entropy_draw_form_and_corrupt_draw_receipt() {
    // Arrange
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let corrupt_draw = wrap_malformed_entropy_draw_product(
        ML_DSA_87_INNER_ENTROPY_DRAW_FORM,
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 8,
            }),
            secret_bytes: Some(vec![0xFF_u8; 8]),
        }),
    );
    let expected_corrupt_decl_err = corrupt_draw
        .decode_receipt(ML_DSA_87_INNER_ENTROPY_DRAW_FORM)
        .expect_err("corrupt draw product must fail receipt decode");
    let mut wrong_form_members = EntropyMemberMap::new();
    wrong_form_members.insert(
        EntropyIdentifier::Os,
        Arc::new(WrongDrawFormEntropyPort { draw_len: 16 }),
    );
    let wrong_form = EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: 16,
    };
    let cases = [
        (
            "BRANCH-SIGN-ENTROPY-DRAW-FORM-OR-RECEIPT-REFUSED:wrong-draw-form",
            MlDsa87SignatureConcreteDepsOverrides {
                entropy_deps: Some(build_entropy_call_deps(
                    wrong_form_members,
                    EntropyCallDepsOverrides::default(),
                )),
                call_entropy: None,
            },
            11_u8,
            MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                actual_form: wrong_form,
            },
            MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                actual_form: wrong_form,
            },
        ),
        (
            "BRANCH-SIGN-ENTROPY-DRAW-FORM-OR-RECEIPT-REFUSED:corrupt-draw-receipt",
            MlDsa87SignatureConcreteDepsOverrides {
                entropy_deps: None,
                call_entropy: Some(call_entropy_returns_corrupt_draw),
            },
            12_u8,
            MlDsa87ErrorReason::EntropyDeclaration(expected_corrupt_decl_err),
            MlDsa87ErrorReason::EntropyDeclaration(expected_corrupt_decl_err),
        ),
    ];

    for (case_name, deps_overrides, tag, reason_a, reason_b) in cases {
        let concrete = build_ml_dsa_87_signature_concrete(
            MlDsa87SignatureConcreteConstructorParamsOverrides {
                deps: Some(build_ml_dsa_87_signature_concrete_deps(deps_overrides)),
                ..Default::default()
            },
        );
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        });
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(reason_a),
        });
        let expected_unconsumed =
            SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
                .expect("expected single-use seed");
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::PreEffectFailure),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(reason_b),
                }),
            ))),
            unconsumed_signing_material: Some(Some(
                SingleUseSigningMaterial::try_new(seed_fixture.signing_key_params.clone())
                    .expect("expected single-use seed"),
            )),
            ..Default::default()
        });

        // Act
        let err = poll_immediate(pin!(
            concrete.sign(
                build_signature_sign_params(Default::default()),
                build_signature_sign_payload(SignatureSignPayloadOverrides {
                    idempotency_key: Some(key),
                    input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                        signing_material: Some(SigningMaterialSlot::SingleUse(
                            SingleUseSigningMaterial::try_new(
                                seed_fixture.signing_key_params.clone()
                            )
                            .expect("single-use seed"),
                        )),
                        message: None,
                    })),
                }),
            )
        ))
        .expect_err(case_name);

        // Assert
        let _err = assert_sign_entropy_refusal(
            case_name,
            err,
            &expected_outer,
            &expected_member,
            &expected_unconsumed,
        );
    }
} // sign_refuses_unexpected_entropy_draw_form_and_corrupt_draw_receipt

/// Covers: CR-03@v2, E93, BRANCH-SIGN-SEED-KEY-SUCCESS@v2, BRANCH-SIGN-EXPANDED-KEY-SUCCESS@v2
/// Contract: sign verifies CT-KEY-COMMIT-V1 cSHAKE256-512 key commitments, draws 32-byte hedged randomness strictly through injected entropy-port under the deterministic InnerFamilyCall child key, signs both 32-byte Seed and 4,896-byte Expanded keys across Persistent and SingleUse custody into verifiable 4,627-byte DigitalSignatureProduct receipts, and emits secret-free tracing::info! events inside ML_DSA_87_SIGN_SPAN_NAME captured solely via telemetry_capture::capture::arm.
/// Arrange: concrete wired with an observed seeded EntropyPortSubstitute, real ML-DSA-87 Seed and Expanded fixtures, and matching Sign/Verify plans.
/// Act: arm telemetry_capture::capture::arm targeting CONCRETE_TELEMETRY_TARGET, sign with Seed (SingleUse + Persistent) and Expanded (SingleUse + Persistent), verify each emitted signature, and inspect the substitute's recorded calls and captured telemetry.
/// Assert: every signature carries DigitalSignatureFormDescriptor::MlDsa87, SignatureSchemeId::MlDsa87, signer_key_commitment matching its fixture verifying key, and 4,627 signature bytes, verifies Ok, records 4 deterministic InnerFamilyCall entropy draws matching StageIdempotencyKey::derive_child, and emits 4 sign spans, 4 verify spans, 4 sign info events, and 4 verify info events linked to their spans while omitting raw secret bytes and vendor names.
#[test]
fn sign_succeeds_for_seed_and_expanded_keys_across_persistent_and_single_use_custody() {
    // Arrange
    let (substitute, concrete) = build_observed_concrete(None);
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let expanded_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentityExpanded)
        .expect("expanded fixture");

    let cases = [
        (seed_fixture, true, 21_u8),
        (seed_fixture, false, 22_u8),
        (expanded_fixture, true, 23_u8),
        (expanded_fixture, false, 24_u8),
    ];

    // Act
    let capture_guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![CONCRETE_TELEMETRY_TARGET.to_owned()]),
        max_records: Some(32),
    }));
    let results: Vec<_> = cases
        .iter()
        .map(|(fixture, single_use, tag)| {
            let stage_key =
                build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([*tag; CORRELATION_ID_BYTE_LENGTH]),
                    ..Default::default()
                });
            let slot = if *single_use {
                SigningMaterialSlot::SingleUse(
                    SingleUseSigningMaterial::try_new(fixture.signing_key_params.clone())
                        .expect("su"),
                )
            } else {
                SigningMaterialSlot::Persistent(
                    SigningKeyProduct::try_new(fixture.signing_key_params.clone())
                        .expect("persistent"),
                )
            };
            let sign_input = build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(slot),
                message: None,
            });
            let msg = sign_input.message.clone();
            let sig = poll_immediate(pin!(concrete.sign(
                build_signature_sign_params(SignatureSignParamsOverrides::default()),
                build_signature_sign_payload(SignatureSignPayloadOverrides {
                    idempotency_key: Some(stage_key),
                    input: Some(sign_input),
                }),
            )))
            .expect("sign must succeed");
            let ver = poll_immediate(pin!(concrete.verify(
                build_signature_verify_params(SignatureVerifyParamsOverrides::default()),
                build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                    idempotency_key: Some(stage_key),
                    input: Some(build_signature_verify_input(
                        SignatureVerifyInputOverrides {
                            verifying_key: Some(fixture.verifying_key.clone()),
                            message: Some(msg),
                            signature: Some(sig.clone()),
                        }
                    )),
                }),
            )))
            .expect("verify must succeed");
            (sig, ver, fixture.verifying_key.clone(), stage_key)
        })
        .collect();
    let captured = capture_guard.finish();

    // Assert
    let snap = substitute.snapshot().expect("snapshot");
    assert_eq!(snap.total_call_count, 4);
    assert_eq!(snap.emitted_draw_count, 4);
    for (idx, (sig, _ver, vk, stage_key)) in results.iter().enumerate() {
        assert_eq!(
            sig.form_descriptor(),
            DigitalSignatureFormDescriptor::MlDsa87
        );
        let sig_view = sig
            .decode_receipt(build_digital_signature_receipt_params(
                DigitalSignatureReceiptParamsOverrides::default(),
            ))
            .expect("decode sig");
        let vk_view = vk
            .decode_receipt(build_verifying_key_receipt_params(
                VerifyingKeyReceiptParamsOverrides::default(),
            ))
            .expect("decode vk");
        assert_eq!(sig_view.scheme_id, SignatureSchemeId::MlDsa87);
        assert_eq!(sig_view.signer_key_commitment, vk_view.key_commitment);
        assert_eq!(
            sig_view.signature_bytes.len(),
            ML_DSA_87_SIGNATURE_BYTE_LENGTH
        );
        let expected_child = stage_key
            .derive_child(ChildIdempotencyKeyParams {
                child_scope_kind:
                    boundary_wrappers::idempotency_primitives::IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL,
                issued_at_unix_millis: stage_key.issued_at_unix_millis(),
            })
            .expect("derive expected child key");
        assert_eq!(snap.recorded_calls[idx].idempotency_key, expected_child);
    }
    assert_eq!(captured.spans.len(), 8);
    assert_eq!(captured.events.len(), 8);
    let sign_spans: Vec<_> = captured
        .spans
        .iter()
        .filter(|s| s.name == ML_DSA_87_SIGN_SPAN_NAME)
        .collect();
    let verify_spans: Vec<_> = captured
        .spans
        .iter()
        .filter(|s| s.name == ML_DSA_87_VERIFY_SPAN_NAME)
        .collect();
    assert_eq!(sign_spans.len(), 4);
    assert_eq!(verify_spans.len(), 4);
    for span in &captured.spans {
        assert_eq!(span.level, Level::INFO);
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
    }
    for (op_name, op_spans) in [("sign", &sign_spans), ("verify", &verify_spans)] {
        let count = captured
            .events
            .iter()
            .filter(|e| {
                e.level == Level::INFO
                    && e.field("member_id") == Some("ml_dsa_87")
                    && e.field("operation") == Some(op_name)
                    && e.field("outcome") == Some("ok")
                    && e.parent_span_id
                        .is_some_and(|id| op_spans.iter().any(|s| s.id == id))
            })
            .count();
        assert_eq!(count, 4, "expected 4 ok INFO events for {op_name}");
    }
    let seed_raw_bytes = seed_fixture
        .signing_key_params
        .view
        .signing_key_material
        .expose_secret_bytes();
    let (seed_hex_lower, seed_hex_upper) = encode_hex_pair(seed_raw_bytes);
    assert_telemetry_secret_and_vendor_free(
        &captured,
        &[seed_hex_lower.as_str(), seed_hex_upper.as_str()],
    );
} // sign_succeeds_for_seed_and_expanded_keys_across_persistent_and_single_use_custody
