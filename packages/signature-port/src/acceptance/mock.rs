//! Reusable `test-support` owned-object `Overrides` and `build_*` builders plus `mock_accept_signature_forms` for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use crate::declaration::{
    CompositeComponentKeyCommitments, DigitalSignatureFormDescriptor, SignatureByteWidthBounds,
    SignatureCollaboratorSet, SignatureContextPolicy, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclaration,
    SignatureMemberDeclarationParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOutputFormInheritance, SignatureStagePlanParams,
    SignatureStagePlanParamsInputOverrides, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
    build_signature_member_declaration, build_signature_stage_plan_params,
};

use super::interface::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureAcceptanceReturn, SignatureAcceptedForms, SignatureEmittedOutputForm,
    SignatureInputForms, SignatureKeyProvenance, SignatureProtocolFormBinding,
    SignatureSignInputForms, SignatureSigningCustodyForm, SignatureVerifyInputForms,
};

const DEFAULT_ACTIVE_KEY_COMMITMENT_BYTE: u8 = 0x31;

const fn default_message_form_for_signing_key(
    signing_key_form: SigningKeyFormDescriptor,
) -> SignatureMessageFormDescriptor {
    match signing_key_form {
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

const fn default_message_form_for_scheme(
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

const fn default_member_identifier_for_scheme(scheme_id: SignatureSchemeId) -> SignatureIdentifier {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => SignatureIdentifier::MlDsa87,
        SignatureSchemeId::MlDsa65 => SignatureIdentifier::MlDsa65,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
            SignatureIdentifier::CompositeMlDsa87P384
        }
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
            SignatureIdentifier::CompositeMlDsa65P384
        }
        SignatureSchemeId::Ed25519 => SignatureIdentifier::Ed25519,
        SignatureSchemeId::Secp256k1 => SignatureIdentifier::Secp256k1,
        SignatureSchemeId::EcdsaP256 => SignatureIdentifier::P256,
        SignatureSchemeId::EcdsaP384 => SignatureIdentifier::P384,
    }
}

/// Optional field overrides for [`build_signature_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`SignatureAcceptanceDeps`].
#[must_use]
pub fn build_signature_acceptance_deps(
    _overrides: SignatureAcceptanceDepsOverrides,
) -> SignatureAcceptanceDeps {
    SignatureAcceptanceDeps {}
}

/// Optional field overrides for [`build_signature_sign_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureSignInputFormsOverrides {
    /// Optional replacement [`SigningKeyFormDescriptor`].
    pub signing_key_form: Option<SigningKeyFormDescriptor>,
    /// Optional replacement [`SignatureSigningCustodyForm`].
    pub signing_custody_form: Option<SignatureSigningCustodyForm>,
    /// Optional replacement [`SignatureMessageFormDescriptor`].
    pub message_form: Option<SignatureMessageFormDescriptor>,
}

/// Builds a valid accepted [`SignatureSignInputForms`] aligned with `signing_key_form`.
#[must_use]
pub fn build_signature_sign_input_forms(
    overrides: SignatureSignInputFormsOverrides,
) -> SignatureSignInputForms {
    let signing_key_form = overrides
        .signing_key_form
        .unwrap_or(SigningKeyFormDescriptor::MlDsa87IdentitySeed);
    let signing_custody_form =
        overrides
            .signing_custody_form
            .unwrap_or_else(|| SignatureSigningCustodyForm::Persistent {
                secret_form: signing_key_form.secret_form_descriptor(),
            });
    let message_form = overrides
        .message_form
        .unwrap_or_else(|| default_message_form_for_signing_key(signing_key_form));
    SignatureSignInputForms {
        signing_key_form,
        signing_custody_form,
        message_form,
    }
}

/// Optional field overrides for [`build_signature_verify_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureVerifyInputFormsOverrides {
    /// Optional replacement [`VerifyingKeyFormDescriptor`].
    pub verifying_key_form: Option<VerifyingKeyFormDescriptor>,
    /// Optional replacement [`SignatureMessageFormDescriptor`].
    pub message_form: Option<SignatureMessageFormDescriptor>,
    /// Optional replacement [`DigitalSignatureFormDescriptor`].
    pub signature_form: Option<DigitalSignatureFormDescriptor>,
}

/// Builds a valid accepted [`SignatureVerifyInputForms`] aligned with `verifying_key_form`.
#[must_use]
pub fn build_signature_verify_input_forms(
    overrides: SignatureVerifyInputFormsOverrides,
) -> SignatureVerifyInputForms {
    let verifying_key_form = overrides
        .verifying_key_form
        .unwrap_or(VerifyingKeyFormDescriptor::MlDsa87);
    let scheme_id = verifying_key_form.scheme_id();
    let message_form = overrides
        .message_form
        .unwrap_or_else(|| default_message_form_for_scheme(scheme_id));
    let signature_form = overrides
        .signature_form
        .unwrap_or_else(|| DigitalSignatureFormDescriptor::for_scheme(scheme_id));
    SignatureVerifyInputForms {
        verifying_key_form,
        message_form,
        signature_form,
    }
}

/// Optional field overrides for [`build_signature_key_provenance`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureKeyProvenanceOverrides {
    /// Optional replacement `64`-byte `active_key_commitment`.
    pub active_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `Option<[u8; BYTES64_IDENTIFIER_BYTES]>` for `signature_signer_commitment` (outer `Some` overrides presence).
    pub signature_signer_commitment: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement `Option<CompositeComponentKeyCommitments>` (outer `Some` overrides presence).
    pub composite_components: Option<Option<CompositeComponentKeyCommitments>>,
    /// Optional replacement ordered set of peer standalone key commitments.
    pub peer_standalone_key_commitments: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement ordered set of peer composite component commitments.
    pub peer_composite_component_commitments: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds a valid standalone [`SignatureKeyProvenance`] with non-zero `active_key_commitment` and empty peer-commitment sets.
#[must_use]
pub fn build_signature_key_provenance(
    overrides: SignatureKeyProvenanceOverrides,
) -> SignatureKeyProvenance {
    SignatureKeyProvenance {
        active_key_commitment: overrides
            .active_key_commitment
            .unwrap_or([DEFAULT_ACTIVE_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signature_signer_commitment: overrides.signature_signer_commitment.unwrap_or(None),
        composite_components: overrides.composite_components.unwrap_or(None),
        peer_standalone_key_commitments: overrides
            .peer_standalone_key_commitments
            .unwrap_or_default(),
        peer_composite_component_commitments: overrides
            .peer_composite_component_commitments
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_signature_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureAcceptanceParamsOverrides {
    /// Optional replacement [`SignatureMemberDeclaration`].
    pub declaration: Option<SignatureMemberDeclaration>,
    /// Optional replacement [`SignatureStagePlanParams`].
    pub plan_params: Option<SignatureStagePlanParams>,
    /// Optional replacement [`SignatureCollaboratorSet`].
    pub collaborator_set: Option<SignatureCollaboratorSet>,
}

/// Builds valid accepted [`SignatureAcceptanceParams`] aligned with `declaration`.
#[must_use]
pub fn build_signature_acceptance_params(
    overrides: SignatureAcceptanceParamsOverrides,
) -> SignatureAcceptanceParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides::default())
    });
    let collaborator_set = overrides
        .collaborator_set
        .unwrap_or_else(|| declaration.collaborator_set());
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        let default_message = default_message_form_for_scheme(declaration.scheme_id());
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            layer_role: Some(default_message.layer_role()),
            context_policy: Some(default_message.context_policy()),
            ..SignatureStagePlanParamsInputOverrides::default()
        })
    });
    SignatureAcceptanceParams {
        declaration,
        plan_params,
        collaborator_set,
    }
}

/// Optional field overrides for [`build_signature_acceptance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureAcceptancePayloadOverrides {
    /// Optional replacement [`SignatureInputForms`].
    pub input_forms: Option<SignatureInputForms>,
    /// Optional replacement `Option<SignatureProtocolFormBinding>` (outer `Some` overrides presence).
    pub protocol_binding: Option<Option<SignatureProtocolFormBinding>>,
    /// Optional replacement `Option<SignatureKeyProvenance>` (outer `Some` overrides presence).
    pub provenance: Option<Option<SignatureKeyProvenance>>,
}

/// Builds a valid accepted [`SignatureAcceptancePayload`] defaulting to `MlDsa87` persistent `Sign`.
#[must_use]
pub fn build_signature_acceptance_payload(
    overrides: SignatureAcceptancePayloadOverrides,
) -> SignatureAcceptancePayload {
    SignatureAcceptancePayload {
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            SignatureInputForms::Sign(build_signature_sign_input_forms(
                SignatureSignInputFormsOverrides::default(),
            ))
        }),
        protocol_binding: overrides.protocol_binding.unwrap_or(None),
        provenance: overrides.provenance.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_signature_accepted_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureAcceptedFormsOverrides {
    /// Optional replacement [`SignatureIdentifier`].
    pub member_identifier: Option<SignatureIdentifier>,
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement [`SignatureCollaboratorSet`].
    pub collaborator_set: Option<SignatureCollaboratorSet>,
    /// Optional replacement [`SignatureKeyUsageIsolation`].
    pub key_usage_isolation: Option<SignatureKeyUsageIsolation>,
    /// Optional replacement [`SignatureLayerRole`].
    pub layer_role: Option<SignatureLayerRole>,
    /// Optional replacement [`SignatureContextPolicy`].
    pub context_policy: Option<SignatureContextPolicy>,
    /// Optional replacement [`SignatureByteWidthBounds`].
    pub declared_context_bounds: Option<SignatureByteWidthBounds>,
    /// Optional replacement `Option<ReplayKeyingModeIdentifier>` (outer `Some` overrides presence).
    pub required_replay_mode: Option<Option<ReplayKeyingModeIdentifier>>,
    /// Optional replacement [`SignatureEmittedOutputForm`].
    pub emitted_form: Option<SignatureEmittedOutputForm>,
    /// Optional replacement [`SignatureOutputFormInheritance`].
    pub output_inheritance: Option<SignatureOutputFormInheritance>,
}

/// Builds a valid [`SignatureAcceptedForms`] aligned with `scheme_id` and `emitted_form`.
#[must_use]
pub fn build_signature_accepted_forms(
    overrides: SignatureAcceptedFormsOverrides,
) -> SignatureAcceptedForms {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let member_identifier = overrides
        .member_identifier
        .unwrap_or_else(|| default_member_identifier_for_scheme(scheme_id));
    let collaborator_set = overrides
        .collaborator_set
        .unwrap_or_else(|| SignatureCollaboratorSet::for_scheme(scheme_id));
    let key_usage_isolation = overrides
        .key_usage_isolation
        .unwrap_or_else(|| SignatureKeyUsageIsolation::for_scheme(scheme_id));
    let default_message = default_message_form_for_scheme(scheme_id);
    let layer_role = overrides
        .layer_role
        .unwrap_or_else(|| default_message.layer_role());
    let context_policy = overrides.context_policy.unwrap_or_else(|| {
        if layer_role == SignatureLayerRole::DidRfc9964Profile {
            SignatureContextPolicy::EmptyExternalStandard
        } else {
            default_message.context_policy()
        }
    });
    let declared_context_bounds = overrides
        .declared_context_bounds
        .unwrap_or_else(|| context_policy.context_byte_bounds());
    let required_replay_mode = overrides
        .required_replay_mode
        .unwrap_or_else(|| layer_role.required_replay_keying_mode());
    let emitted_form = overrides.emitted_form.unwrap_or_else(|| {
        SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::for_scheme(
            scheme_id,
        ))
    });
    let output_inheritance = overrides
        .output_inheritance
        .unwrap_or_else(|| match emitted_form {
            SignatureEmittedOutputForm::DigitalSignature(form) => form.output_inheritance(),
            SignatureEmittedOutputForm::VerificationReceipt(form) => form.output_inheritance(),
        });
    SignatureAcceptedForms {
        member_identifier,
        scheme_id,
        collaborator_set,
        key_usage_isolation,
        layer_role,
        context_policy,
        declared_context_bounds,
        required_replay_mode,
        emitted_form,
        output_inheritance,
    }
}

/// Standalone function mock matching [`super::AcceptSignatureFormsFn`] with zero extra parameters.
pub fn mock_accept_signature_forms(
    _deps: &SignatureAcceptanceDeps,
    _params: SignatureAcceptanceParams,
    _payload: SignatureAcceptancePayload,
) -> SignatureAcceptanceReturn {
    Ok(build_signature_accepted_forms(
        SignatureAcceptedFormsOverrides::default(),
    ))
}
