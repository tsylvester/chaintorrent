//! Stage-plan context-bound and excluded-commitment `ISignaturePort::sign` refusal tests for
//! [`super`] (`CR-03`, `LC08`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use signature_port::declaration::{
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureStagePlanParamsInputOverrides, SigningKeyConstructorParamsOverrides,
    SigningKeyViewOverrides, SigningMaterialSlot, build_signature_byte_width_bounds,
    build_signature_message_product, build_signature_message_view,
    build_signature_stage_plan_params, build_signing_key_view, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureErrorCause, SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload,
};

use crate::declaration::{P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNING_KEY_FORM};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorParamsOverrides, P256SignErrorReason,
    build_p256_error,
};

use super::test::{P256TestKeypair, poll_ready};
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// Covers: CR-03@v2, LC08, BRANCH-SIGN-REFUSE-CONTEXT-OUTSIDE-STAGE-BOUNDS@v2
/// Contract: when decoded message domain_context falls outside narrowed declared_context_bounds, sign refuses ahead of cryptography with DomainContextOutsideStageBounds and recovers SingleUseSigningMaterial.
/// Arrange: narrowed 8..=16 byte stage plan on BaseChainExplicitContextIntent and messages with 7-byte and 17-byte domain contexts.
/// Act: invoke ISignaturePort::sign for both out-of-bounds context lengths.
/// Assert: both equal expected whole SignatureError and downcastable whole P256Error with DomainContextOutsideStageBounds { min_bytes: 8, max_bytes: 16, actual_bytes } and recover intact SingleUseSigningMaterial.
#[test]
fn sign_refuses_domain_context_outside_narrowed_stage_bounds() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let form = SignatureMessageFormDescriptor::BaseChainExplicitContextIntent;
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        declared_context_bounds: Some(build_signature_byte_width_bounds(
            SignatureByteWidthBoundsConstructorParamsOverrides {
                min_bytes: Some(8),
                max_bytes: Some(16),
            },
        )),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    for actual_len in [7_usize, 17_usize] {
        let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    domain_context: Some(vec![0x42_u8; actual_len]),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });

        // Act
        let outcome = poll_ready(port.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::SingleUse(
                        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                            form_descriptor: Some(P256_SIGNING_KEY_FORM),
                            view: None,
                        }),
                    )),
                    message: Some(msg),
                })),
            }),
        ));

        // Assert
        let Err(err) = outcome else {
            unreachable!("out-of-bounds domain context length {actual_len} must fail");
        };
        let expected_reason = P256SignErrorReason::DomainContextOutsideStageBounds {
            min_bytes: 8,
            max_bytes: 16,
            actual_bytes: actual_len,
        };
        let expected_member = build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Sign {
                reason: expected_reason.clone(),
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
                        reason: expected_reason,
                        unconsumed_signing_material: None,
                    }),
                }),
            ))),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(P256_SIGNING_KEY_FORM),
                    view: None,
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
                    view: None,
                },
            )),
        );
    }
} // sign_refuses_domain_context_outside_narrowed_stage_bounds

/// Covers: CR-03@v2, BRANCH-SIGN-REFUSE-EXCLUDED-KEY-COMMITMENT@v2
/// Contract: when SigningKeyView::public_key_commitment appears in disallowed_component_commitments, sign refuses with ExcludedKeyCommitment and recovers SingleUseSigningMaterial.
/// Arrange: valid P-256 SingleUseSigningMaterial and a stage plan placing its compressed public_key_commitment inside disallowed_component_commitments.
/// Act: invoke ISignaturePort::sign with SingleUseSigningMaterial bound to the excluded commitment.
/// Assert: returns expected whole SignatureError carrying downcastable whole P256Error with ExcludedKeyCommitment and recovers intact SingleUseSigningMaterial.
#[test]
fn sign_refuses_excluded_key_commitment_and_recovers_single_use() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = P256TestKeypair::default_test_keypair();
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        disallowed_component_commitments: Some(BTreeSet::from([keypair.compressed_commitment])),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let excluded_view = build_signing_key_view(SigningKeyViewOverrides {
        scheme_id: Some(P256_SCHEME_ID),
        public_key_commitment: Some(keypair.compressed_commitment),
        ..SigningKeyViewOverrides::default()
    });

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
                        view: Some(excluded_view.clone()),
                    }),
                )),
                message: Some(msg),
            })),
        }),
    ));

    // Assert
    let Err(err) = outcome else {
        unreachable!("excluded commitment must fail");
    };
    let expected_member = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::ExcludedKeyCommitment,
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
                    reason: P256SignErrorReason::ExcludedKeyCommitment,
                    unconsumed_signing_material: None,
                }),
            }),
        ))),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(P256_SIGNING_KEY_FORM),
                view: Some(excluded_view.clone()),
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
                view: Some(excluded_view),
            },
        )),
    );
} // sign_refuses_excluded_key_commitment_and_recovers_single_use
