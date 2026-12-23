//! Cryptographic refusal, defensive output-encode/commit, and persistent/single-use success
//! `ISignaturePort::sign` tests for [`super`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseScope, SingleUseWrapperError,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::MIN_ECDSA_P256_SIGNATURE_BYTES;
use signature_port::declaration::{
    DigitalSignatureReceiptParamsOverrides, DigitalSignatureViewOverrides,
    ECDSA_P256_SIGNING_KEY_BYTES, SignatureContextPolicy, SignatureDeclarationError,
    SignatureLayerRole, SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageViewOverrides, SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    build_digital_signature_receipt_params, build_digital_signature_view,
    build_signature_message_product, build_signature_message_view,
    build_signature_stage_plan_params, build_signing_key_product, build_signing_key_view,
    build_single_use_signing_material,
};
use signature_port::error::{
    SignatureErrorCause, SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload,
};
use telemetry_capture::capture::{ArmCaptureParamsOverrides, arm, build_arm_capture_params};

use crate::declaration::{
    P256_KEY_USAGE_ISOLATION, P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNATURE_FORM,
    P256_SIGNING_KEY_FORM,
};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorKind, P256ErrorParamsOverrides,
    P256SignDeclarationStage, P256SignErrorReason, build_p256_error,
};

use super::crypto::frame_p256_transcript;
use super::sign::{commit_single_use_material, encode_digital_signature_output};
use super::test::{CONCRETE_TELEMETRY_TARGET, P256TestKeypair, poll_ready};
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// Covers: CR-03, BRANCH-SIGN-REFUSE-INVALID-SIGNING-KEY-SCALAR
/// Contract: when the decoded 32-byte SEC1 scalar is >= P-256 curve order n, sign confines the vendor scalar refusal into P256SignErrorReason::InvalidSigningKeyScalar and recovers SingleUseSigningMaterial.
/// Arrange: SingleUseSigningMaterial carrying [0xFF; 32] (>= n) and a valid UpstreamIngestEmptyContext message.
/// Act: invoke ISignaturePort::sign under telemetry capture.
/// Assert: returns expected whole SignatureError carrying downcastable whole P256Error with InvalidSigningKeyScalar, recovers intact SingleUseSigningMaterial by move, and emits one WARN event carrying reason_kind == "invalid_signing_key_scalar".
#[test]
fn sign_refuses_scalar_ge_curve_order_and_recovers_single_use() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let invalid_view = build_signing_key_view(SigningKeyViewOverrides {
        scheme_id: Some(P256_SCHEME_ID),
        signing_key_material: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()),
                secret_bytes: Some([0xFF_u8; ECDSA_P256_SIGNING_KEY_BYTES].to_vec()),
            },
        )),
        ..SigningKeyViewOverrides::default()
    });
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![String::from(CONCRETE_TELEMETRY_TARGET)]),
        max_records: Some(32),
    }));
    let outcome = poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(plan),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(P256_SIGNING_KEY_FORM),
                        view: Some(invalid_view.clone()),
                    }),
                )),
                message: Some(msg),
            })),
        }),
    ));
    let telemetry = guard.finish();

    // Assert
    let Err(err) = outcome else {
        unreachable!("scalar >= n must be refused");
    };
    let expected_member = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::InvalidSigningKeyScalar,
            unconsumed_signing_material: None,
        }),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        member_identifier: Some(P256_MEMBER_IDENTIFIER),
        operation: Some(SignatureOperationKind::Sign),
        stage_idempotency_key: Some(Some(stage_key)),
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::InvalidSigningKeyScalar,
                    unconsumed_signing_material: None,
                }),
            }),
        ))),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: Some(invalid_view.clone()),
            },
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source::<P256Error>(),
        Some(&expected_member),
    );
    assert_eq!(
        err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: Some(invalid_view),
            },
        )),
    );
    assert_eq!(telemetry.events.len(), 1);
    assert_eq!(telemetry.events[0].level, tracing::Level::WARN);
    assert_eq!(
        telemetry.events[0].field("reason_kind"),
        Some(P256ErrorKind::InvalidSigningKeyScalar.name()),
    );
} // sign_refuses_scalar_ge_curve_order_and_recovers_single_use

/// Covers: CR-03, LC-13, BRANCH-SIGN-REFUSE-SIGNING-KEY-COMMITMENT-MISMATCH
/// Contract: when a valid signing scalar's SigningKeyView::public_key_commitment matches neither the compressed nor the uncompressed CT-KEY-COMMIT-V1 commitment of its derived public point, sign refuses with SigningKeyCommitmentMismatch and recovers SingleUseSigningMaterial.
/// Arrange: valid P-256 scalar paired with a mismatched 64-byte public_key_commitment.
/// Act: invoke ISignaturePort::sign over SingleUseSigningMaterial.
/// Assert: returns expected whole SignatureError carrying downcastable whole P256Error with SigningKeyCommitmentMismatch and recovers intact SingleUseSigningMaterial.
#[test]
fn sign_refuses_mismatched_signing_key_commitment_and_recovers_single_use() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = P256TestKeypair::default_test_keypair();
    let mut wrong_commitment = keypair.compressed_commitment;
    wrong_commitment[0] ^= 0x01_u8;
    let mismatched_view = build_signing_key_view(SigningKeyViewOverrides {
        scheme_id: Some(P256_SCHEME_ID),
        public_key_commitment: Some(wrong_commitment),
        signing_key_material: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()),
                secret_bytes: Some(keypair.scalar_bytes.to_vec()),
            },
        )),
        ..SigningKeyViewOverrides::default()
    });
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let outcome = poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(plan),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(P256_SIGNING_KEY_FORM),
                        view: Some(mismatched_view.clone()),
                    }),
                )),
                message: Some(msg),
            })),
        }),
    ));

    // Assert
    let Err(err) = outcome else {
        unreachable!("mismatched signing key commitment must fail");
    };
    let expected_member = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: None,
        }),
    });
    let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
        member_identifier: Some(P256_MEMBER_IDENTIFIER),
        operation: Some(SignatureOperationKind::Sign),
        stage_idempotency_key: Some(Some(stage_key)),
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
                    unconsumed_signing_material: None,
                }),
            }),
        ))),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: Some(mismatched_view.clone()),
            },
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source::<P256Error>(),
        Some(&expected_member),
    );
    assert_eq!(
        err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: Some(mismatched_view),
            },
        )),
    );
} // sign_refuses_mismatched_signing_key_commitment_and_recovers_single_use

/// Covers: CR-03, LC08, BRANCH-SIGN-REFUSE-CRYPTOGRAPHIC-SIGNING-FAILURE, BRANCH-SIGN-REFUSE-OUTPUT-ENCODE, BRANCH-SIGN-REFUSE-SINGLE-USE-COMMIT
/// Contract: defensive transcript-framing overflow maps to SigningFailed, DigitalSignatureProduct::try_new failure maps to DigitalSignatureOutputEncode preserving SingleUseSigningMaterial, and SingleUseSigningMaterial::commit refusal maps to SingleUseMaterialCommit preserving SingleUseSigningMaterial intact.
/// Arrange: 256-byte overlong domain_context for frame_p256_transcript, an invalid all-zero signer_key_commitment DigitalSignatureView for encode_digital_signature_output, and SingleUseSigningMaterial with HolderAssistedGrantEmission commit mode for commit_single_use_material.
/// Act: invoke frame_p256_transcript, encode_digital_signature_output, and commit_single_use_material directly.
/// Assert: frame_p256_transcript returns Err(P256SignErrorReason::SigningFailed), encode_digital_signature_output equals expected whole P256Error with DigitalSignatureOutputEncode and ZeroPublicKeyCommitment and recovers SingleUseSigningMaterial, and commit_single_use_material equals expected whole P256Error with SingleUseMaterialCommit and HolderAssistedGrantRefusedForScope and recovers SingleUseSigningMaterial.
#[test]
fn defensive_sign_framing_output_encode_and_commit_refusal_paths_preserve_single_use() {
    // Arrange
    let overlong_ctx = vec![0x41_u8; 256];
    let invalid_output_view = build_digital_signature_view(DigitalSignatureViewOverrides {
        scheme_id: Some(P256_SCHEME_ID),
        layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
        signer_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
        ..DigitalSignatureViewOverrides::default()
    });

    // Act
    let framing_err = frame_p256_transcript(
        SignatureLayerRole::ClaimVoucherAttestation,
        &overlong_ctx,
        b"msg",
    );
    let encode_err = encode_digital_signature_output(
        invalid_output_view,
        SigningMaterialSlot::SingleUse(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: None,
            },
        )),
    );
    let commit_err = commit_single_use_material(
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNING_KEY_FORM),
            view: None,
        }),
        SingleUseCommitMode::HolderAssistedGrantEmission,
    );

    // Assert
    assert_eq!(framing_err, Err(P256SignErrorReason::SigningFailed));

    let Err(encode_p256_err) = encode_err else {
        unreachable!("invalid DigitalSignatureView must fail output encoding");
    };
    let expected_encode_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureDeclaration {
                stage: P256SignDeclarationStage::DigitalSignatureOutputEncode,
                source: SignatureDeclarationError::ZeroPublicKeyCommitment,
            },
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(P256_SIGNING_KEY_FORM),
                    view: None,
                },
            )),
        }),
    });
    assert_eq!(*encode_p256_err, expected_encode_err);
    assert_eq!(
        encode_p256_err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: None,
            },
        )),
    );

    let Err(commit_p256_err) = commit_err else {
        unreachable!("HolderAssistedGrantEmission on Unscoped SingleUseSigningMaterial must fail");
    };
    let expected_commit_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SignatureDeclaration {
                stage: P256SignDeclarationStage::SingleUseMaterialCommit,
                source: SignatureDeclarationError::SingleUseWrapper(
                    SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    },
                ),
            },
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(P256_SIGNING_KEY_FORM),
                    view: None,
                },
            )),
        }),
    });
    assert_eq!(*commit_p256_err, expected_commit_err);
    assert_eq!(
        commit_p256_err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: None,
            },
        )),
    );
} // defensive_sign_framing_output_encode_and_commit_refusal_paths_preserve_single_use

/// Covers: CR-03, IW-07, LC-13, LC08, BRANCH-SIGN-PERSISTENT-SUCCESS, BRANCH-SIGN-SINGLE-USE-SUCCESS
/// Contract: persistent and single-use signing succeed across all four admitted P256 message forms and both compressed- and uncompressed-derived key commitments, emitting deterministic RFC 6979 low-S fixed 64-byte r || s DigitalSignatureProduct receipts.
/// Arrange: built P256SignatureConcrete, valid P-256 keypair, and messages across ClaimVoucherNonEmptyContext, BaseChainExplicitContextIntent, UpstreamIngestEmptyContext, and UpstreamIngestNonEmptyContext.
/// Act: sign each message twice with persistent custody (compressed and uncompressed commitments) and once with single-use custody.
/// Assert: persistent and single-use calls emit identical 64-byte fixed r || s signatures (deterministic RFC 6979) with exact P256_SIGNATURE_FORM, P256_SCHEME_ID, P256_KEY_USAGE_ISOLATION, layer_role, context_policy, and signer_key_commitment.
#[test]
fn sign_succeeds_deterministically_for_persistent_and_single_use_across_all_admitted_forms() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = P256TestKeypair::default_test_keypair();
    let compressed_key_view = build_signing_key_view(SigningKeyViewOverrides {
        scheme_id: Some(P256_SCHEME_ID),
        public_key_commitment: Some(keypair.compressed_commitment),
        signing_key_material: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()),
                secret_bytes: Some(keypair.scalar_bytes.to_vec()),
            },
        )),
        ..SigningKeyViewOverrides::default()
    });
    let uncompressed_key_view = build_signing_key_view(SigningKeyViewOverrides {
        scheme_id: Some(P256_SCHEME_ID),
        public_key_commitment: Some(keypair.uncompressed_commitment),
        signing_key_material: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()),
                secret_bytes: Some(keypair.scalar_bytes.to_vec()),
            },
        )),
        ..SigningKeyViewOverrides::default()
    });
    let cases = [
        (
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            b"chaintorrent.claim-voucher.p256.v1".to_vec(),
            b"voucher-attestation-body".to_vec(),
        ),
        (
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            b"chaintorrent.base.intent.p256.v1".to_vec(),
            b"base-stage1-intent-body".to_vec(),
        ),
        (
            SignatureMessageFormDescriptor::UpstreamIngestEmptyContext,
            Vec::new(),
            b"left-pad@1.3.0:sha512-deterministic-attestation".to_vec(),
        ),
        (
            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext,
            b"chaintorrent.ingest.p256.v1".to_vec(),
            b"upstream-ingest-domain-bound-body".to_vec(),
        ),
    ];
    let receipt_params =
        build_digital_signature_receipt_params(DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(P256_SIGNATURE_FORM),
        });

    for (form, ctx, body) in cases {
        let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    domain_context: Some(ctx),
                    message_bytes: Some(body),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
        let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(form.layer_role()),
            context_policy: Some(form.context_policy()),
            ..SignatureStagePlanParamsInputOverrides::default()
        });

        // Act
        let persistent_compressed = poll_ready(port.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::Persistent(
                        build_signing_key_product(SigningKeyConstructorParamsOverrides {
                            form_descriptor: Some(P256_SIGNING_KEY_FORM),
                            view: Some(compressed_key_view.clone()),
                        }),
                    )),
                    message: Some(msg.clone()),
                })),
                ..SignatureSignPayloadOverrides::default()
            }),
        ));
        let single_use_compressed = poll_ready(port.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::SingleUse(
                        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                            form_descriptor: Some(P256_SIGNING_KEY_FORM),
                            view: Some(compressed_key_view.clone()),
                        }),
                    )),
                    message: Some(msg.clone()),
                })),
                ..SignatureSignPayloadOverrides::default()
            }),
        ));
        let persistent_uncompressed = poll_ready(port.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(plan),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::Persistent(
                        build_signing_key_product(SigningKeyConstructorParamsOverrides {
                            form_descriptor: Some(P256_SIGNING_KEY_FORM),
                            view: Some(uncompressed_key_view.clone()),
                        }),
                    )),
                    message: Some(msg),
                })),
                ..SignatureSignPayloadOverrides::default()
            }),
        ));

        // Assert
        let Ok(sig_p_comp) = persistent_compressed else {
            unreachable!("persistent compressed sign failed for {form:?}");
        };
        let Ok(sig_su_comp) = single_use_compressed else {
            unreachable!("single-use compressed sign failed for {form:?}");
        };
        let Ok(sig_p_uncomp) = persistent_uncompressed else {
            unreachable!("persistent uncompressed sign failed for {form:?}");
        };

        assert_eq!(sig_p_comp, sig_su_comp);
        assert_eq!(sig_p_comp.form_descriptor(), P256_SIGNATURE_FORM);
        let view_comp = match sig_p_comp.decode_receipt(receipt_params) {
            Ok(v) => v,
            Err(err) => unreachable!("emitted signature failed decode: {err}"),
        };
        let view_uncomp = match sig_p_uncomp.decode_receipt(receipt_params) {
            Ok(v) => v,
            Err(err) => unreachable!("emitted uncompressed signature failed decode: {err}"),
        };
        assert_eq!(view_comp.scheme_id, P256_SCHEME_ID);
        assert_eq!(view_comp.usage_isolation, P256_KEY_USAGE_ISOLATION);
        assert_eq!(view_comp.layer_role, form.layer_role());
        assert_eq!(view_comp.context_policy, form.context_policy());
        assert_eq!(
            view_comp.signer_key_commitment,
            keypair.compressed_commitment,
        );
        assert_eq!(
            view_uncomp.signer_key_commitment,
            keypair.uncompressed_commitment,
        );
        assert_eq!(
            view_comp.signature_bytes.len(),
            MIN_ECDSA_P256_SIGNATURE_BYTES
        );
        assert_eq!(view_comp.signature_bytes, view_uncomp.signature_bytes);
    }
} // sign_succeeds_deterministically_for_persistent_and_single_use_across_all_admitted_forms
