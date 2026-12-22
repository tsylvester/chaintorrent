//! Reusable `test-support` owned-object `Overrides` and `build_*` builders plus `mock_admit_identity_composition` for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    IdentityInputSlotForms, IdentityMemberDeclaration, IdentityOutputFormInheritance,
    IdentityOutputProperty, IdentityOutputSlotForms, IdentityPlanParams,
    IdentityPlanParamsOverrides, IdentitySlotIdentifier, PublisherAuthorityBindingFormDescriptor,
    build_identity_plan_params,
};

use super::interface::{
    IdentityAcceptanceDeps, IdentityAcceptanceFn, IdentityAcceptanceParams,
    IdentityAcceptancePayload, IdentityAcceptanceReturn,
};

/// Optional field overrides for [`build_identity_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`IdentityAcceptanceDeps`] instance holding zero collaborator handles.
#[must_use]
pub const fn build_identity_acceptance_deps(
    overrides: IdentityAcceptanceDepsOverrides,
) -> IdentityAcceptanceDeps {
    let IdentityAcceptanceDepsOverrides {} = overrides;
    IdentityAcceptanceDeps {}
}

/// Optional field overrides for [`build_identity_acceptance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityAcceptanceParamsOverrides {
    /// Optional replacement [`IdentityPlanParams`] (defaults to `BindPublisherAuthority` on `ChainPq`).
    pub plan_params: Option<IdentityPlanParams>,
}

/// Builds a valid [`IdentityAcceptanceParams`] borrowing the handed `declaration` ahead of `overrides`.
#[must_use]
pub fn build_identity_acceptance_params<'a>(
    declaration: &'a IdentityMemberDeclaration,
    overrides: IdentityAcceptanceParamsOverrides,
) -> IdentityAcceptanceParams<'a> {
    IdentityAcceptanceParams {
        declaration,
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_identity_plan_params(IdentityPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_identity_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdentityAcceptancePayloadOverrides {
    /// Optional replacement [`IdentityInputSlotForms`] (defaults to `PublisherBinding` aligned with [`build_identity_acceptance_params`] defaults).
    pub input_slot_forms: Option<IdentityInputSlotForms>,
}

/// Builds a valid [`IdentityAcceptancePayload`] aligned with default [`build_identity_acceptance_params`] and [`crate::declaration::build_identity_member_declaration`].
#[must_use]
pub fn build_identity_acceptance_payload(
    overrides: IdentityAcceptancePayloadOverrides,
) -> IdentityAcceptancePayload {
    IdentityAcceptancePayload {
        input_slot_forms: overrides.input_slot_forms.unwrap_or(
            IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
        ),
    }
}

/// Standalone function mock matching [`IdentityAcceptanceFn`] with zero extra parameters and returning a valid default [`IdentityOutputSlotForms::PublisherBound`].
pub fn mock_admit_identity_composition(
    _deps: &IdentityAcceptanceDeps,
    _params: IdentityAcceptanceParams<'_>,
    _payload: IdentityAcceptancePayload,
) -> IdentityAcceptanceReturn {
    Ok(IdentityOutputSlotForms::PublisherBound {
        binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
        inherited_properties: BTreeSet::from([
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::BoundPrincipal,
                inherited_from_slot: IdentitySlotIdentifier::Principal,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::HandshakeBinding,
                inherited_from_slot: IdentitySlotIdentifier::HandshakeCommitment,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::PostQuantumAnchor,
                inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::DidProfile,
                inherited_from_slot: IdentitySlotIdentifier::DidDocument,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
            },
            IdentityOutputFormInheritance {
                output_property: IdentityOutputProperty::RecipientEnvelope,
                inherited_from_slot: IdentitySlotIdentifier::PopStatement,
            },
        ]),
    })
}

const _: IdentityAcceptanceFn = mock_admit_identity_composition;
