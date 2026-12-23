//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for message-transcript, digital-signature, and verification-receipt products, stage plan parameters, and static member declarations.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    IntentNonceConstructorParamsOverrides, VoucherNonceConstructorParamsOverrides,
    build_intent_nonce, build_voucher_nonce, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    DigitalSignatureFormDescriptor, SignatureByteWidthBounds, SignatureCollaboratorSet,
    SignatureContextPolicy, SignatureEffectProfile, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureReplayBinding, SignatureVerificationFormDescriptor,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
use super::interface_products::{
    DigitalSignatureConstructorParams, DigitalSignatureProduct, DigitalSignatureReceiptParams,
    DigitalSignatureView, SignatureMemberDeclaration, SignatureMemberDeclarationParams,
    SignatureMessageConstructorParams, SignatureMessageProduct, SignatureMessageReceiptParams,
    SignatureMessageView, SignatureStagePlanParams, SignatureStagePlanParamsInput,
    SignatureVerificationConstructorParams, SignatureVerificationProduct,
    SignatureVerificationReceiptParams, SignatureVerificationView,
};
use super::mock::{
    DEFAULT_BOUNDED_MESSAGE_FILL_BYTE, DEFAULT_DOMAIN_CONTEXT, DEFAULT_MESSAGE_BYTES,
    DEFAULT_PUBLIC_KEY_COMMITMENT_BYTE, DEFAULT_SIGNATURE_BYTE,
};

fn default_message_bytes_for_form(form_descriptor: SignatureMessageFormDescriptor) -> Vec<u8> {
    let bounds = form_descriptor.message_byte_bounds();
    if bounds.contains(DEFAULT_MESSAGE_BYTES.len()) {
        DEFAULT_MESSAGE_BYTES.to_vec()
    } else {
        vec![DEFAULT_BOUNDED_MESSAGE_FILL_BYTE; bounds.min_bytes()]
    }
}

pub(super) fn default_replay_binding_for_layer(
    layer_role: SignatureLayerRole,
) -> SignatureReplayBinding {
    match layer_role.required_replay_keying_mode() {
        None => SignatureReplayBinding::LayerScopedNoCounter,
        Some(ReplayKeyingModeIdentifier::IntentCounter) => {
            SignatureReplayBinding::ExplicitIntentCounter(build_intent_nonce(
                IntentNonceConstructorParamsOverrides::default(),
            ))
        }
        Some(ReplayKeyingModeIdentifier::VoucherIdentifier) => {
            SignatureReplayBinding::ExplicitVoucherIdentifier(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides::default(),
            ))
        }
        Some(ReplayKeyingModeIdentifier::RotationCounter) => {
            SignatureReplayBinding::ExplicitRotationCounter(1)
        }
    }
}

fn default_scheme_message_form(scheme_id: SignatureSchemeId) -> SignatureMessageFormDescriptor {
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

/// Optional field overrides for [`build_signature_message_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureMessageViewOverrides {
    /// Optional replacement [`SignatureLayerRole`].
    pub layer_role: Option<SignatureLayerRole>,
    /// Optional replacement [`SignatureContextPolicy`].
    pub context_policy: Option<SignatureContextPolicy>,
    /// Optional replacement domain-context byte vector.
    pub domain_context: Option<Vec<u8>>,
    /// Optional replacement [`SignatureReplayBinding`].
    pub replay_binding: Option<SignatureReplayBinding>,
    /// Optional replacement unsigned message-transcript byte vector.
    pub message_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`SignatureMessageView`] aligned with `layer_role` and `context_policy`.
pub fn build_signature_message_view(
    overrides: SignatureMessageViewOverrides,
) -> SignatureMessageView {
    let layer_role = overrides
        .layer_role
        .unwrap_or(SignatureLayerRole::HandshakeAndContent);
    let context_policy = overrides.context_policy.unwrap_or_else(|| {
        if layer_role == SignatureLayerRole::DidRfc9964Profile {
            SignatureContextPolicy::EmptyExternalStandard
        } else {
            SignatureContextPolicy::RequiredNonEmpty
        }
    });
    let domain_context = overrides
        .domain_context
        .unwrap_or_else(|| match context_policy {
            SignatureContextPolicy::RequiredNonEmpty => DEFAULT_DOMAIN_CONTEXT.to_vec(),
            SignatureContextPolicy::EmptyExternalStandard => Vec::new(),
        });
    let replay_binding = overrides
        .replay_binding
        .unwrap_or_else(|| default_replay_binding_for_layer(layer_role));
    let message_bytes = overrides.message_bytes.unwrap_or_else(|| {
        match SignatureMessageFormDescriptor::ALL
            .into_iter()
            .find(|candidate| {
                candidate.layer_role() == layer_role && candidate.context_policy() == context_policy
            }) {
            Some(matched_form) => default_message_bytes_for_form(matched_form),
            None => DEFAULT_MESSAGE_BYTES.to_vec(),
        }
    });
    SignatureMessageView {
        layer_role,
        context_policy,
        domain_context,
        replay_binding,
        message_bytes,
    }
}

/// Optional field overrides for [`build_signature_message_constructor_params`] and [`build_signature_message_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureMessageConstructorParamsOverrides {
    /// Optional replacement [`SignatureMessageFormDescriptor`].
    pub form_descriptor: Option<SignatureMessageFormDescriptor>,
    /// Optional replacement [`SignatureMessageView`].
    pub view: Option<SignatureMessageView>,
}

/// Builds valid [`SignatureMessageConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_signature_message_constructor_params(
    overrides: SignatureMessageConstructorParamsOverrides,
) -> SignatureMessageConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view.as_ref()) {
        (Some(explicit_form), Some(_) | None) => explicit_form,
        (None, Some(explicit_view)) => SignatureMessageFormDescriptor::ALL
            .into_iter()
            .find(|candidate| {
                candidate.layer_role() == explicit_view.layer_role
                    && candidate.context_policy() == explicit_view.context_policy
            })
            .unwrap_or(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
        (None, None) => SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_signature_message_view(SignatureMessageViewOverrides {
            layer_role: Some(form_descriptor.layer_role()),
            context_policy: Some(form_descriptor.context_policy()),
            message_bytes: Some(default_message_bytes_for_form(form_descriptor)),
            ..SignatureMessageViewOverrides::default()
        })
    });
    SignatureMessageConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`SignatureMessageProduct`] via [`SignatureMessageProduct::try_new`].
pub fn build_signature_message_product(
    overrides: SignatureMessageConstructorParamsOverrides,
) -> SignatureMessageProduct {
    SignatureMessageProduct::try_new(build_signature_message_constructor_params(overrides)).expect(
        "built SignatureMessageConstructorParams satisfy SignatureMessageProduct invariants",
    )
}

/// Optional field overrides for [`build_signature_message_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureMessageReceiptParamsOverrides {
    /// Optional replacement accepted [`SignatureMessageFormDescriptor`].
    pub accepted_form: Option<SignatureMessageFormDescriptor>,
}

/// Builds [`SignatureMessageReceiptParams`].
pub fn build_signature_message_receipt_params(
    overrides: SignatureMessageReceiptParamsOverrides,
) -> SignatureMessageReceiptParams {
    SignatureMessageReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
    }
}

/// Optional field overrides for [`build_digital_signature_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DigitalSignatureViewOverrides {
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement [`SignatureKeyUsageIsolation`].
    pub usage_isolation: Option<SignatureKeyUsageIsolation>,
    /// Optional replacement [`SignatureLayerRole`].
    pub layer_role: Option<SignatureLayerRole>,
    /// Optional replacement [`SignatureContextPolicy`].
    pub context_policy: Option<SignatureContextPolicy>,
    /// Optional replacement `64`-byte `signer_key_commitment`.
    pub signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `signature_bytes` vector.
    pub signature_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`DigitalSignatureView`] aligned with `scheme_id`.
pub fn build_digital_signature_view(
    overrides: DigitalSignatureViewOverrides,
) -> DigitalSignatureView {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let usage_isolation = overrides
        .usage_isolation
        .unwrap_or_else(|| SignatureKeyUsageIsolation::for_scheme(scheme_id));
    let default_form = default_scheme_message_form(scheme_id);
    let default_layer = default_form.layer_role();
    let default_policy = default_form.context_policy();
    let layer_role = overrides.layer_role.unwrap_or(default_layer);
    let context_policy = overrides.context_policy.unwrap_or_else(|| {
        if layer_role == SignatureLayerRole::DidRfc9964Profile {
            SignatureContextPolicy::EmptyExternalStandard
        } else {
            default_policy
        }
    });
    let sig_len = signature_byte_bounds_for_scheme(scheme_id).min_bytes;
    DigitalSignatureView {
        scheme_id,
        usage_isolation,
        layer_role,
        context_policy,
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or([DEFAULT_PUBLIC_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signature_bytes: overrides
            .signature_bytes
            .unwrap_or_else(|| vec![DEFAULT_SIGNATURE_BYTE; sig_len]),
    }
}

/// Optional field overrides for [`build_digital_signature_constructor_params`] and [`build_digital_signature_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DigitalSignatureConstructorParamsOverrides {
    /// Optional replacement [`DigitalSignatureFormDescriptor`].
    pub form_descriptor: Option<DigitalSignatureFormDescriptor>,
    /// Optional replacement [`DigitalSignatureView`].
    pub view: Option<DigitalSignatureView>,
}

/// Builds valid [`DigitalSignatureConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_digital_signature_constructor_params(
    overrides: DigitalSignatureConstructorParamsOverrides,
) -> DigitalSignatureConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view.as_ref()) {
        (Some(explicit_form), Some(_) | None) => explicit_form,
        (None, Some(explicit_view)) => {
            DigitalSignatureFormDescriptor::for_scheme(explicit_view.scheme_id)
        }
        (None, None) => DigitalSignatureFormDescriptor::MlDsa87,
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_digital_signature_view(DigitalSignatureViewOverrides {
            scheme_id: Some(form_descriptor.scheme_id()),
            ..DigitalSignatureViewOverrides::default()
        })
    });
    DigitalSignatureConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`DigitalSignatureProduct`] via [`DigitalSignatureProduct::try_new`].
pub fn build_digital_signature_product(
    overrides: DigitalSignatureConstructorParamsOverrides,
) -> DigitalSignatureProduct {
    DigitalSignatureProduct::try_new(build_digital_signature_constructor_params(overrides)).expect(
        "built DigitalSignatureConstructorParams satisfy DigitalSignatureProduct invariants",
    )
}

/// Optional field overrides for [`build_digital_signature_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DigitalSignatureReceiptParamsOverrides {
    /// Optional replacement accepted [`DigitalSignatureFormDescriptor`].
    pub accepted_form: Option<DigitalSignatureFormDescriptor>,
}

/// Builds [`DigitalSignatureReceiptParams`].
pub fn build_digital_signature_receipt_params(
    overrides: DigitalSignatureReceiptParamsOverrides,
) -> DigitalSignatureReceiptParams {
    DigitalSignatureReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DigitalSignatureFormDescriptor::MlDsa87),
    }
}

/// Optional field overrides for [`build_signature_verification_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureVerificationViewOverrides {
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement [`SignatureLayerRole`].
    pub layer_role: Option<SignatureLayerRole>,
    /// Optional replacement [`SignatureContextPolicy`].
    pub context_policy: Option<SignatureContextPolicy>,
    /// Optional replacement `64`-byte `verified_key_commitment`.
    pub verified_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`SignatureReplayBinding`].
    pub replay_binding: Option<SignatureReplayBinding>,
}

/// Builds a valid [`SignatureVerificationView`] aligned with `scheme_id` and `layer_role`.
pub fn build_signature_verification_view(
    overrides: SignatureVerificationViewOverrides,
) -> SignatureVerificationView {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let default_form = default_scheme_message_form(scheme_id);
    let default_layer = default_form.layer_role();
    let default_policy = default_form.context_policy();
    let layer_role = overrides.layer_role.unwrap_or(default_layer);
    let context_policy = overrides.context_policy.unwrap_or_else(|| {
        if layer_role == SignatureLayerRole::DidRfc9964Profile {
            SignatureContextPolicy::EmptyExternalStandard
        } else {
            default_policy
        }
    });
    let replay_binding = overrides
        .replay_binding
        .unwrap_or_else(|| default_replay_binding_for_layer(layer_role));
    SignatureVerificationView {
        scheme_id,
        layer_role,
        context_policy,
        verified_key_commitment: overrides
            .verified_key_commitment
            .unwrap_or([DEFAULT_PUBLIC_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        replay_binding,
    }
}

/// Optional field overrides for [`build_signature_verification_constructor_params`] and [`build_signature_verification_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureVerificationConstructorParamsOverrides {
    /// Optional replacement [`SignatureVerificationFormDescriptor`].
    pub form_descriptor: Option<SignatureVerificationFormDescriptor>,
    /// Optional replacement [`SignatureVerificationView`].
    pub view: Option<SignatureVerificationView>,
}

/// Builds valid [`SignatureVerificationConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_signature_verification_constructor_params(
    overrides: SignatureVerificationConstructorParamsOverrides,
) -> SignatureVerificationConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view) {
        (Some(explicit_form), Some(_) | None) => explicit_form,
        (None, Some(explicit_view)) => {
            SignatureVerificationFormDescriptor::for_scheme(explicit_view.scheme_id)
        }
        (None, None) => SignatureVerificationFormDescriptor::MlDsa87,
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_signature_verification_view(SignatureVerificationViewOverrides {
            scheme_id: Some(form_descriptor.scheme_id()),
            ..SignatureVerificationViewOverrides::default()
        })
    });
    SignatureVerificationConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`SignatureVerificationProduct`] via [`SignatureVerificationProduct::try_new`].
pub fn build_signature_verification_product(
    overrides: SignatureVerificationConstructorParamsOverrides,
) -> SignatureVerificationProduct {
    SignatureVerificationProduct::try_new(build_signature_verification_constructor_params(
        overrides,
    ))
    .expect(
        "built SignatureVerificationConstructorParams satisfy SignatureVerificationProduct invariants",
    )
}

/// Optional field overrides for [`build_signature_verification_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureVerificationReceiptParamsOverrides {
    /// Optional replacement accepted [`SignatureVerificationFormDescriptor`].
    pub accepted_form: Option<SignatureVerificationFormDescriptor>,
}

/// Builds [`SignatureVerificationReceiptParams`].
pub fn build_signature_verification_receipt_params(
    overrides: SignatureVerificationReceiptParamsOverrides,
) -> SignatureVerificationReceiptParams {
    SignatureVerificationReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SignatureVerificationFormDescriptor::MlDsa87),
    }
}

/// Optional field overrides for [`build_signature_stage_plan_params_input`] and [`build_signature_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureStagePlanParamsInputOverrides {
    /// Optional replacement [`SignatureOperationKind`].
    pub operation: Option<SignatureOperationKind>,
    /// Optional replacement [`SignatureLayerRole`].
    pub layer_role: Option<SignatureLayerRole>,
    /// Optional replacement [`SignatureContextPolicy`].
    pub context_policy: Option<SignatureContextPolicy>,
    /// Optional replacement [`SignatureByteWidthBounds`] for `declared_context_bounds`.
    pub declared_context_bounds: Option<SignatureByteWidthBounds>,
    /// Optional replacement `Option<ReplayKeyingModeIdentifier>` (outer `Some` overrides presence).
    pub required_replay_mode: Option<Option<ReplayKeyingModeIdentifier>>,
    /// Optional replacement excluded component-commitment ordered set.
    pub disallowed_component_commitments: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds valid [`SignatureStagePlanParamsInput`] aligned with `layer_role` and `context_policy`.
pub fn build_signature_stage_plan_params_input(
    overrides: SignatureStagePlanParamsInputOverrides,
) -> SignatureStagePlanParamsInput {
    let operation = overrides.operation.unwrap_or(SignatureOperationKind::Sign);
    let layer_role = overrides
        .layer_role
        .unwrap_or(SignatureLayerRole::HandshakeAndContent);
    let context_policy = overrides.context_policy.unwrap_or_else(|| {
        if layer_role == SignatureLayerRole::DidRfc9964Profile {
            SignatureContextPolicy::EmptyExternalStandard
        } else {
            SignatureContextPolicy::RequiredNonEmpty
        }
    });
    let declared_context_bounds = overrides
        .declared_context_bounds
        .unwrap_or_else(|| context_policy.context_byte_bounds());
    let required_replay_mode = overrides
        .required_replay_mode
        .unwrap_or_else(|| layer_role.required_replay_keying_mode());
    SignatureStagePlanParamsInput {
        operation,
        layer_role,
        context_policy,
        declared_context_bounds,
        required_replay_mode,
        disallowed_component_commitments: overrides
            .disallowed_component_commitments
            .unwrap_or_default(),
    }
}

/// Builds a real [`SignatureStagePlanParams`] via [`SignatureStagePlanParams::try_new`].
pub fn build_signature_stage_plan_params(
    overrides: SignatureStagePlanParamsInputOverrides,
) -> SignatureStagePlanParams {
    SignatureStagePlanParams::try_new(build_signature_stage_plan_params_input(overrides))
        .expect("built SignatureStagePlanParamsInput satisfies SignatureStagePlanParams invariants")
}

/// Optional field overrides for [`build_signature_member_declaration_params`] and [`build_signature_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureMemberDeclarationParamsOverrides {
    /// Optional replacement [`SignatureIdentifier`].
    pub member_identifier: Option<SignatureIdentifier>,
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement [`SignatureCollaboratorSet`].
    pub collaborator_set: Option<SignatureCollaboratorSet>,
    /// Optional replacement [`SignatureKeyUsageIsolation`].
    pub key_usage_isolation: Option<SignatureKeyUsageIsolation>,
    /// Optional replacement `has_pq_rotation_and_migration_authority` flag.
    pub has_pq_rotation_and_migration_authority: Option<bool>,
    /// Optional replacement `exposes_address_derivation` flag.
    pub exposes_address_derivation: Option<bool>,
    /// Optional replacement `exposes_public_key_recovery` flag.
    pub exposes_public_key_recovery: Option<bool>,
    /// Optional replacement [`SignatureEffectProfile`].
    pub effect_profile: Option<SignatureEffectProfile>,
    /// Optional replacement accepted signing-key forms set.
    pub accepted_signing_key_forms: Option<BTreeSet<SigningKeyFormDescriptor>>,
    /// Optional replacement accepted verifying-key forms set.
    pub accepted_verifying_key_forms: Option<BTreeSet<VerifyingKeyFormDescriptor>>,
    /// Optional replacement accepted message-transcript forms set.
    pub accepted_message_forms: Option<BTreeSet<SignatureMessageFormDescriptor>>,
    /// Optional replacement accepted digital-signature forms set.
    pub accepted_signature_forms: Option<BTreeSet<DigitalSignatureFormDescriptor>>,
    /// Optional replacement emitted [`DigitalSignatureFormDescriptor`].
    pub emitted_signature_form: Option<DigitalSignatureFormDescriptor>,
    /// Optional replacement emitted [`SignatureVerificationFormDescriptor`].
    pub emitted_verification_form: Option<SignatureVerificationFormDescriptor>,
}

/// Builds valid [`SignatureMemberDeclarationParams`] aligned strictly with `scheme_id`.
pub fn build_signature_member_declaration_params(
    overrides: SignatureMemberDeclarationParamsOverrides,
) -> SignatureMemberDeclarationParams {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let member_identifier = overrides
        .member_identifier
        .unwrap_or(SignatureIdentifier::MlDsa87);
    let accepted_signing_key_forms = overrides.accepted_signing_key_forms.unwrap_or_else(|| {
        SigningKeyFormDescriptor::ALL
            .into_iter()
            .filter(|form| form.scheme_id() == scheme_id)
            .collect()
    });
    let accepted_verifying_key_forms = overrides
        .accepted_verifying_key_forms
        .unwrap_or_else(|| BTreeSet::from([VerifyingKeyFormDescriptor::for_scheme(scheme_id)]));
    let accepted_message_forms = overrides.accepted_message_forms.unwrap_or_else(|| {
        SignatureMessageFormDescriptor::ALL
            .into_iter()
            .filter(|form| form.admits_scheme(scheme_id))
            .collect()
    });
    let accepted_signature_forms = overrides
        .accepted_signature_forms
        .unwrap_or_else(|| BTreeSet::from([DigitalSignatureFormDescriptor::for_scheme(scheme_id)]));
    SignatureMemberDeclarationParams {
        member_identifier,
        scheme_id,
        collaborator_set: overrides
            .collaborator_set
            .unwrap_or_else(|| SignatureCollaboratorSet::for_scheme(scheme_id)),
        key_usage_isolation: overrides
            .key_usage_isolation
            .unwrap_or_else(|| SignatureKeyUsageIsolation::for_scheme(scheme_id)),
        has_pq_rotation_and_migration_authority: overrides
            .has_pq_rotation_and_migration_authority
            .unwrap_or_else(|| scheme_id.has_pq_rotation_and_migration_authority()),
        exposes_address_derivation: overrides.exposes_address_derivation.unwrap_or(false),
        exposes_public_key_recovery: overrides.exposes_public_key_recovery.unwrap_or(false),
        effect_profile: overrides
            .effect_profile
            .unwrap_or(SignatureEffectProfile::PureInProcessTransform),
        accepted_signing_key_forms,
        accepted_verifying_key_forms,
        accepted_message_forms,
        accepted_signature_forms,
        emitted_signature_form: overrides
            .emitted_signature_form
            .unwrap_or_else(|| DigitalSignatureFormDescriptor::for_scheme(scheme_id)),
        emitted_verification_form: overrides
            .emitted_verification_form
            .unwrap_or_else(|| SignatureVerificationFormDescriptor::for_scheme(scheme_id)),
    }
}

/// Builds a real [`SignatureMemberDeclaration`] via [`SignatureMemberDeclaration::try_new`].
pub fn build_signature_member_declaration(
    overrides: SignatureMemberDeclarationParamsOverrides,
) -> SignatureMemberDeclaration {
    SignatureMemberDeclaration::try_new(build_signature_member_declaration_params(overrides))
        .expect(
            "built SignatureMemberDeclarationParams satisfy SignatureMemberDeclaration invariants",
        )
}
