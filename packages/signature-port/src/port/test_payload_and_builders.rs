//! Unit tests proving `Send + Sync + 'static` thread-safety bounds, form-descriptor-only `Debug` secret redaction on `SignatureSignInput` and `SignatureSignPayload`, and cross-slot scheme/layer/commitment alignment across all six `signature-port/port` builders (`CR-03`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureReceiptParams,
    DigitalSignatureViewOverrides, ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureContextPolicy,
    SignatureLayerRole, SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor, SigningKeyReceiptParams,
    SigningKeyViewOverrides, SigningMaterialSlot, VerifyingKeyReceiptParams,
    build_digital_signature_product, build_digital_signature_view, build_signature_message_product,
    build_signature_stage_plan_params, build_signing_key_product, build_signing_key_view,
    build_single_use_signing_material,
};

use super::{
    SignatureSignInput, SignatureSignInputOverrides, SignatureSignParams,
    SignatureSignParamsOverrides, SignatureSignPayload, SignatureSignPayloadOverrides,
    SignatureSignReturn, SignatureVerifyInput, SignatureVerifyInputOverrides,
    SignatureVerifyParams, SignatureVerifyParamsOverrides, SignatureVerifyPayload,
    SignatureVerifyPayloadOverrides, SignatureVerifyReturn, build_signature_sign_input,
    build_signature_sign_params, build_signature_sign_payload, build_signature_verify_input,
    build_signature_verify_params, build_signature_verify_payload,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-03
/// Contract: every owned port parameter, input, payload, and direct two-arm return type satisfies Send + Sync + 'static, and Debug formatting on SignatureSignInput and SignatureSignPayload renders form descriptors while emitting zero raw secret bytes across Persistent and SingleUse signing material.
/// Arrange: 32-byte SecretWrapper values carrying printable ASCII secret marker bytes inside Persistent SigningKeyProduct and SingleUseSigningMaterial wrapped in SignatureSignInput and SignatureSignPayload.
/// Act: check Send + Sync + 'static bounds and format SignatureSignInput and SignatureSignPayload via Debug ({:?}).
/// Assert: Debug outputs name Persistent/MlDsa87IdentitySeed and SingleUse/MlDsa87PqAnchorSeed while omitting both ASCII secret markers and their decimal byte sequences.
#[test]
fn sign_and_verify_types_satisfy_send_sync_static_and_form_descriptor_only_debug() {
    // Arrange
    assert_send_sync_static::<SignatureSignParams>();
    assert_send_sync_static::<SignatureSignInput>();
    assert_send_sync_static::<SignatureSignPayload>();
    assert_send_sync_static::<SignatureVerifyParams>();
    assert_send_sync_static::<SignatureVerifyInput>();
    assert_send_sync_static::<SignatureVerifyPayload>();
    assert_send_sync_static::<SignatureSignReturn>();
    assert_send_sync_static::<SignatureVerifyReturn>();

    let persistent_secret_marker = b"PERSISTENT-SIGN-SECRET-REDACTED!";
    let single_use_secret_marker = b"SINGLE-USE-SIGN-SECRET-REDACTED!";
    let persistent_key = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
                    }),
                    secret_bytes: Some(persistent_secret_marker.to_vec()),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let single_use_key = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PostQuantumAnchorKey {
                        declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
                    }),
                    secret_bytes: Some(single_use_secret_marker.to_vec()),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let persistent_input = build_signature_sign_input(SignatureSignInputOverrides {
        signing_material: Some(SigningMaterialSlot::Persistent(persistent_key)),
        message: None,
    });
    let single_use_payload = build_signature_sign_payload(SignatureSignPayloadOverrides {
        idempotency_key: None,
        input: Some(build_signature_sign_input(SignatureSignInputOverrides {
            signing_material: Some(SigningMaterialSlot::SingleUse(single_use_key)),
            message: None,
        })),
    });

    // Act
    let persistent_input_debug = format!("{persistent_input:?}");
    let single_use_payload_debug = format!("{single_use_payload:?}");
    let persistent_decimal_bytes = format!("{persistent_secret_marker:?}");
    let single_use_decimal_bytes = format!("{single_use_secret_marker:?}");

    // Assert
    assert!(persistent_input_debug.contains("Persistent"));
    assert!(persistent_input_debug.contains("MlDsa87IdentitySeed"));
    assert!(!persistent_input_debug.contains("PERSISTENT-SIGN-SECRET-REDACTED!"));
    assert!(!persistent_input_debug.contains(&persistent_decimal_bytes));
    assert!(single_use_payload_debug.contains("SingleUse"));
    assert!(single_use_payload_debug.contains("MlDsa87PqAnchorSeed"));
    assert!(!single_use_payload_debug.contains("SINGLE-USE-SIGN-SECRET-REDACTED!"));
    assert!(!single_use_payload_debug.contains(&single_use_decimal_bytes));
} // sign_and_verify_types_satisfy_send_sync_static_and_form_descriptor_only_debug

/// Covers: CR-03
/// Contract: all six port builders default to valid Sign/Verify plan parameters and scheme-, layer-, context-, secret-kind-, and key-commitment-aligned boundary products, including single-field partial overrides across PQ rotation, Base EIP-712 Secp256k1, P-384 upstream ingest, and composite commitments colliding with default component bytes, while SignatureSignParams and SignatureVerifyParams order deterministically in BTreeSet.
/// Arrange: default Overrides and partial single-field Overrides across PqAnchorRotationNonEmptyContext, BaseChainEip712DigestIntent, EcdsaP384IdentityScalar, and CompositeMlDsa87EcdsaP384Sha512 with outer key commitment [0x42; 64].
/// Act: invoke build_signature_sign_params, build_signature_sign_input, build_signature_sign_payload, build_signature_verify_params, build_signature_verify_input, and build_signature_verify_payload, decode the built receipts, and insert distinct Params into BTreeSet.
/// Assert: Sign and Verify params carry their respective operations and order strictly in BTreeSet, and every partial override produces cross-slot products matching scheme_id, layer_role, context_policy, material_kind, and key_commitment.
#[test]
fn port_builders_align_defaults_and_partial_overrides_across_schemes_layers_and_commitments() {
    // Arrange
    let rotation_sign_overrides = SignatureSignParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Sign),
                layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    };
    let ingest_verify_overrides = SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    };

    // Act
    let default_sign_params = build_signature_sign_params(SignatureSignParamsOverrides::default());
    let rotation_sign_params = build_signature_sign_params(rotation_sign_overrides);
    let default_verify_params =
        build_signature_verify_params(SignatureVerifyParamsOverrides::default());
    let ingest_verify_params = build_signature_verify_params(ingest_verify_overrides);
    let default_sign_payload =
        build_signature_sign_payload(SignatureSignPayloadOverrides::default());
    let rotation_msg_only_input = build_signature_sign_input(SignatureSignInputOverrides {
        signing_material: None,
        message: Some(build_signature_message_product(
            SignatureMessageConstructorParamsOverrides {
                form_descriptor: Some(
                    SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
                ),
                view: None,
            },
        )),
    });
    let p384_key_only_input = build_signature_sign_input(SignatureSignInputOverrides {
        signing_material: Some(SigningMaterialSlot::Persistent(build_signing_key_product(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::EcdsaP384IdentityScalar),
                view: None,
            },
        ))),
        message: None,
    });
    let default_verify_payload =
        build_signature_verify_payload(SignatureVerifyPayloadOverrides::default());
    let eip712_msg_only_verify = build_signature_verify_input(SignatureVerifyInputOverrides {
        verifying_key: None,
        message: Some(build_signature_message_product(
            SignatureMessageConstructorParamsOverrides {
                form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainEip712DigestIntent),
                view: None,
            },
        )),
        signature: None,
    });
    let composite_sig_only_verify = build_signature_verify_input(SignatureVerifyInputOverrides {
        verifying_key: None,
        message: None,
        signature: Some(build_digital_signature_product(
            DigitalSignatureConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_digital_signature_view(
                    DigitalSignatureViewOverrides {
                        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                        layer_role: Some(SignatureLayerRole::ChainPqContractSigner),
                        context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                        signer_key_commitment: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..DigitalSignatureViewOverrides::default()
                    },
                )),
            },
        )),
    });
    let rotation_key_view = rotation_msg_only_input
        .signing_material
        .decode_receipt(SigningKeyReceiptParams {
            accepted_form: SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
        })
        .expect("rotation signing key decodes cleanly");
    let composite_vk_view = composite_sig_only_verify
        .verifying_key
        .decode_receipt(VerifyingKeyReceiptParams {
            accepted_form: composite_sig_only_verify.verifying_key.form_descriptor(),
        })
        .expect("composite verifying key decodes cleanly");
    let composite_sig_view = composite_sig_only_verify
        .signature
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: composite_sig_only_verify.signature.form_descriptor(),
        })
        .expect("composite signature decodes cleanly");
    let ordered_sign_params =
        BTreeSet::from([rotation_sign_params.clone(), default_sign_params.clone()]);
    let ordered_verify_params =
        BTreeSet::from([ingest_verify_params.clone(), default_verify_params.clone()]);

    // Assert
    assert_eq!(
        default_sign_params.plan_params.operation(),
        SignatureOperationKind::Sign
    );
    assert_eq!(
        default_verify_params.plan_params.operation(),
        SignatureOperationKind::Verify
    );
    assert_eq!(ordered_sign_params.len(), 2);
    assert_eq!(ordered_verify_params.len(), 2);
    assert!(default_sign_params < rotation_sign_params);
    assert!(default_verify_params < ingest_verify_params);

    assert_eq!(
        default_sign_payload
            .input
            .signing_material
            .form_descriptor(),
        SigningKeyFormDescriptor::MlDsa87IdentitySeed
    );
    assert_eq!(
        default_sign_payload.input.message.form_descriptor(),
        SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
    );
    assert_eq!(
        rotation_msg_only_input.signing_material.form_descriptor(),
        SigningKeyFormDescriptor::MlDsa87PqAnchorSeed
    );
    assert_eq!(
        rotation_msg_only_input
            .signing_material
            .form_descriptor()
            .material_kind(),
        SecretMaterialKind::PostQuantumAnchorKey
    );
    assert_eq!(rotation_key_view.scheme_id, SignatureSchemeId::MlDsa87);
    assert_eq!(
        rotation_key_view
            .signing_key_material
            .form_descriptor()
            .material_kind(),
        SecretMaterialKind::PostQuantumAnchorKey
    );
    assert_eq!(
        p384_key_only_input.message.form_descriptor(),
        SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext
    );
    assert_eq!(
        p384_key_only_input.message.form_descriptor().layer_role(),
        SignatureLayerRole::UpstreamIngestAttestation
    );
    assert_eq!(
        p384_key_only_input
            .message
            .form_descriptor()
            .context_policy(),
        SignatureContextPolicy::RequiredNonEmpty
    );

    assert_eq!(
        default_verify_payload,
        build_signature_verify_payload(SignatureVerifyPayloadOverrides::default())
    );
    assert_eq!(
        eip712_msg_only_verify
            .verifying_key
            .form_descriptor()
            .scheme_id(),
        SignatureSchemeId::Secp256k1
    );
    assert_eq!(
        eip712_msg_only_verify
            .signature
            .form_descriptor()
            .scheme_id(),
        SignatureSchemeId::Secp256k1
    );

    assert_eq!(
        composite_vk_view.key_commitment,
        [0x42_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(
        composite_vk_view.key_commitment,
        composite_sig_view.signer_key_commitment
    );
    assert_eq!(
        composite_sig_view.layer_role,
        SignatureLayerRole::ChainPqContractSigner
    );
    assert_eq!(
        composite_sig_view.context_policy,
        SignatureContextPolicy::RequiredNonEmpty
    );
    assert_eq!(
        composite_sig_only_verify.message.form_descriptor(),
        SignatureMessageFormDescriptor::ChainPqContractIntentNonEmptyContext
    );
} // port_builders_align_defaults_and_partial_overrides_across_schemes_layers_and_commitments
