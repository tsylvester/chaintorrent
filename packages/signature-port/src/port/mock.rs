//! Reusable `test-support` `Overrides` structs and `build_signature_*` builders for [`super`] port parameters, inputs, and payloads.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    CompositeComponentKeyCommitments, DigitalSignatureConstructorParamsOverrides,
    DigitalSignatureProduct, DigitalSignatureReceiptParams, DigitalSignatureViewOverrides,
    SignatureContextPolicy, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureOperationKind, SignatureStagePlanParams,
    SignatureStagePlanParamsInputOverrides, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyProduct, VerifyingKeyReceiptParams, VerifyingKeyViewOverrides,
    build_digital_signature_product, build_digital_signature_view, build_signature_message_product,
    build_signature_stage_plan_params, build_signing_key_product, build_verifying_key_product,
    build_verifying_key_view,
};

use super::interface::{
    SignatureSignInput, SignatureSignParams, SignatureSignPayload, SignatureVerifyInput,
    SignatureVerifyParams, SignatureVerifyPayload,
};

const DEFAULT_VERIFY_KEY_COMMITMENT_BYTE: u8 = 0x31;

/// Optional field overrides for [`build_signature_sign_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureSignParamsOverrides {
    /// Optional replacement [`SignatureStagePlanParams`] (defaults to `Sign` on `HandshakeAndContent` with `RequiredNonEmpty`).
    pub plan_params: Option<SignatureStagePlanParams>,
}

/// Builds valid [`SignatureSignParams`] defaulting `plan_params` via [`build_signature_stage_plan_params`] with `SignatureOperationKind::Sign`.
#[must_use]
pub fn build_signature_sign_params(overrides: SignatureSignParamsOverrides) -> SignatureSignParams {
    SignatureSignParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Sign),
                ..SignatureStagePlanParamsInputOverrides::default()
            })
        }),
    }
}

const fn default_message_form_for_signing_key(
    key_form: SigningKeyFormDescriptor,
) -> SignatureMessageFormDescriptor {
    match key_form {
        SigningKeyFormDescriptor::MlDsa87PqAnchorSeed
        | SigningKeyFormDescriptor::MlDsa87PqAnchorExpanded => {
            SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext
        }
        SigningKeyFormDescriptor::MlDsa87IdentitySeed
        | SigningKeyFormDescriptor::MlDsa87IdentityExpanded
        | SigningKeyFormDescriptor::MlDsa65IdentitySeed
        | SigningKeyFormDescriptor::MlDsa65IdentityExpanded
        | SigningKeyFormDescriptor::CompositeMlDsa87P384Seed
        | SigningKeyFormDescriptor::CompositeMlDsa87P384Expanded
        | SigningKeyFormDescriptor::CompositeMlDsa65P384Seed
        | SigningKeyFormDescriptor::CompositeMlDsa65P384Expanded
        | SigningKeyFormDescriptor::Ed25519IdentitySeed => {
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
        }
        SigningKeyFormDescriptor::Secp256k1IdentityScalar => {
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
        }
        SigningKeyFormDescriptor::EcdsaP256IdentityScalar
        | SigningKeyFormDescriptor::EcdsaP384IdentityScalar => {
            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext
        }
    }
}

fn default_signing_key_form_for_message(
    msg_form: SignatureMessageFormDescriptor,
) -> SigningKeyFormDescriptor {
    let required_material_kind = msg_form.layer_role().required_secret_material_kind();
    SigningKeyFormDescriptor::ALL
        .into_iter()
        .find(|candidate| {
            msg_form.admits_scheme(candidate.scheme_id())
                && candidate.material_kind() == required_material_kind
        })
        .unwrap_or(SigningKeyFormDescriptor::MlDsa87IdentitySeed)
}

/// Optional field overrides for [`build_signature_sign_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SignatureSignInputOverrides {
    /// Optional replacement [`SigningMaterialSlot`] (defaults to persistent scheme-, layer-, and secret-kind-aligned signing key).
    pub signing_material: Option<SigningMaterialSlot>,
    /// Optional replacement [`SignatureMessageProduct`] (defaults to scheme-, layer-, and context-aligned unsigned transcript).
    pub message: Option<SignatureMessageProduct>,
}

/// Builds a valid [`SignatureSignInput`], aligning unspecified `signing_material` or `message` across scheme, layer role, secret material kind, and context policy.
#[must_use]
pub fn build_signature_sign_input(overrides: SignatureSignInputOverrides) -> SignatureSignInput {
    match (overrides.signing_material, overrides.message) {
        (Some(signing_material), Some(message)) => SignatureSignInput {
            signing_material,
            message,
        },
        (Some(signing_material), None) => {
            let msg_form = default_message_form_for_signing_key(signing_material.form_descriptor());
            let message =
                build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                    form_descriptor: Some(msg_form),
                    view: None,
                });
            SignatureSignInput {
                signing_material,
                message,
            }
        }
        (None, Some(message)) => {
            let key_form = default_signing_key_form_for_message(message.form_descriptor());
            let signing_material = SigningMaterialSlot::Persistent(build_signing_key_product(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: None,
                },
            ));
            SignatureSignInput {
                signing_material,
                message,
            }
        }
        (None, None) => SignatureSignInput {
            signing_material: SigningMaterialSlot::Persistent(build_signing_key_product(
                SigningKeyConstructorParamsOverrides::default(),
            )),
            message: build_signature_message_product(
                SignatureMessageConstructorParamsOverrides::default(),
            ),
        },
    }
}

/// Optional field overrides for [`build_signature_sign_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SignatureSignPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`SignatureSignInput`].
    pub input: Option<SignatureSignInput>,
}

/// Builds a valid [`SignatureSignPayload`], defaulting `idempotency_key` via [`build_stage_idempotency_key`] and `input` via [`build_signature_sign_input`].
#[must_use]
pub fn build_signature_sign_payload(
    overrides: SignatureSignPayloadOverrides,
) -> SignatureSignPayload {
    SignatureSignPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides
            .input
            .unwrap_or_else(|| build_signature_sign_input(SignatureSignInputOverrides::default())),
    }
}

/// Optional field overrides for [`build_signature_verify_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureVerifyParamsOverrides {
    /// Optional replacement [`SignatureStagePlanParams`] (defaults to `Verify` on `HandshakeAndContent` with `RequiredNonEmpty`).
    pub plan_params: Option<SignatureStagePlanParams>,
}

/// Builds valid [`SignatureVerifyParams`] defaulting `plan_params` via [`build_signature_stage_plan_params`] with `SignatureOperationKind::Verify`.
#[must_use]
pub fn build_signature_verify_params(
    overrides: SignatureVerifyParamsOverrides,
) -> SignatureVerifyParams {
    SignatureVerifyParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                ..SignatureStagePlanParamsInputOverrides::default()
            })
        }),
    }
}

const fn default_verify_message_form_for_scheme(
    scheme_id: SignatureSchemeId,
) -> SignatureMessageFormDescriptor {
    match scheme_id {
        SignatureSchemeId::MlDsa87
        | SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519 => {
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext
        }
        SignatureSchemeId::Secp256k1 => {
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent
        }
        SignatureSchemeId::EcdsaP256 | SignatureSchemeId::EcdsaP384 => {
            SignatureMessageFormDescriptor::UpstreamIngestNonEmptyContext
        }
    }
}

fn message_form_for_layer_and_policy(
    layer_role: SignatureLayerRole,
    context_policy: SignatureContextPolicy,
) -> SignatureMessageFormDescriptor {
    SignatureMessageFormDescriptor::ALL
        .into_iter()
        .find(|candidate| {
            candidate.layer_role() == layer_role && candidate.context_policy() == context_policy
        })
        .unwrap_or(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext)
}

fn distinct_composite_commitments_for_outer(
    scheme_id: SignatureSchemeId,
    outer_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Option<CompositeComponentKeyCommitments> {
    match SignatureKeyUsageIsolation::for_scheme(scheme_id) {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => None,
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
            let mldsa_candidates = [
                [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                [0x43_u8; BYTES64_IDENTIFIER_BYTES],
            ];
            let mldsa_component_commitment = mldsa_candidates
                .into_iter()
                .find(|candidate| *candidate != outer_commitment)
                .unwrap_or([0x44_u8; BYTES64_IDENTIFIER_BYTES]);
            let p384_candidates = [
                [0x53_u8; BYTES64_IDENTIFIER_BYTES],
                [0x54_u8; BYTES64_IDENTIFIER_BYTES],
            ];
            let p384_component_commitment = p384_candidates
                .into_iter()
                .find(|candidate| {
                    *candidate != outer_commitment && *candidate != mldsa_component_commitment
                })
                .unwrap_or([0x55_u8; BYTES64_IDENTIFIER_BYTES]);
            Some(CompositeComponentKeyCommitments {
                mldsa_component_commitment,
                p384_component_commitment,
            })
        }
    }
}

/// Optional field overrides for [`build_signature_verify_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureVerifyInputOverrides {
    /// Optional replacement [`VerifyingKeyProduct`] (defaults to scheme- and commitment-aligned public verifying key).
    pub verifying_key: Option<VerifyingKeyProduct>,
    /// Optional replacement [`SignatureMessageProduct`] (defaults to scheme-, layer-, and context-aligned unsigned transcript).
    pub message: Option<SignatureMessageProduct>,
    /// Optional replacement [`DigitalSignatureProduct`] (defaults to scheme-, layer-, context-, and commitment-aligned digital signature).
    pub signature: Option<DigitalSignatureProduct>,
}

/// Builds a valid [`SignatureVerifyInput`], aligning unspecified `verifying_key`, `message`, and `signature` across scheme, layer role, context policy, and key commitment.
#[must_use]
pub fn build_signature_verify_input(
    overrides: SignatureVerifyInputOverrides,
) -> SignatureVerifyInput {
    let scheme_id = if let Some(ref vk) = overrides.verifying_key {
        vk.form_descriptor().scheme_id()
    } else if let Some(ref sig) = overrides.signature {
        sig.form_descriptor().scheme_id()
    } else if let Some(ref msg) = overrides.message {
        SignatureSchemeId::ALL
            .into_iter()
            .find(|&candidate| msg.form_descriptor().admits_scheme(candidate))
            .unwrap_or(SignatureSchemeId::MlDsa87)
    } else {
        SignatureSchemeId::MlDsa87
    };

    let vk_commitment = overrides.verifying_key.as_ref().and_then(|vk| {
        vk.decode_receipt(VerifyingKeyReceiptParams {
            accepted_form: vk.form_descriptor(),
        })
        .ok()
        .map(|view| view.key_commitment)
    });
    let sig_view = overrides.signature.as_ref().and_then(|sig| {
        sig.decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: sig.form_descriptor(),
        })
        .ok()
    });

    let key_commitment = vk_commitment
        .or_else(|| sig_view.as_ref().map(|view| view.signer_key_commitment))
        .unwrap_or([DEFAULT_VERIFY_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]);

    let msg_form = if let Some(ref msg) = overrides.message {
        msg.form_descriptor()
    } else if let Some(ref view) = sig_view {
        message_form_for_layer_and_policy(view.layer_role, view.context_policy)
    } else {
        default_verify_message_form_for_scheme(scheme_id)
    };

    let verifying_key = overrides.verifying_key.unwrap_or_else(|| {
        build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                scheme_id: Some(scheme_id),
                usage_isolation: None,
                key_commitment: Some(key_commitment),
                composite_component_commitments: Some(distinct_composite_commitments_for_outer(
                    scheme_id,
                    key_commitment,
                )),
                public_key_bytes: None,
            })),
        })
    });
    let message = overrides.message.unwrap_or_else(|| {
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(msg_form),
            view: None,
        })
    });
    let signature = overrides.signature.unwrap_or_else(|| {
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(scheme_id),
                    usage_isolation: None,
                    layer_role: Some(msg_form.layer_role()),
                    context_policy: Some(msg_form.context_policy()),
                    signer_key_commitment: Some(key_commitment),
                    signature_bytes: None,
                },
            )),
        })
    });

    SignatureVerifyInput {
        verifying_key,
        message,
        signature,
    }
}

/// Optional field overrides for [`build_signature_verify_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureVerifyPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`SignatureVerifyInput`].
    pub input: Option<SignatureVerifyInput>,
}

/// Builds a valid [`SignatureVerifyPayload`], defaulting `idempotency_key` via [`build_stage_idempotency_key`] and `input` via [`build_signature_verify_input`].
#[must_use]
pub fn build_signature_verify_payload(
    overrides: SignatureVerifyPayloadOverrides,
) -> SignatureVerifyPayload {
    SignatureVerifyPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_signature_verify_input(SignatureVerifyInputOverrides::default())
        }),
    }
}
