//! Reusable `test-support` `Option`-override builders and production-typed function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyInputFormDescriptor, CustodyMemberDeclaration,
    CustodyMemberDeclarationOverrides, CustodyOutputFormDescriptor, CustodyStagePlanParams,
    CustodyStagePlanParamsOverrides, build_custody_member_declaration,
    build_custody_stage_plan_params,
};

use super::interface::{
    CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload,
    CustodyAcceptanceReturn,
};

/// Optional field overrides for [`build_custody_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyAcceptanceDepsOverrides;

/// Builds a valid [`CustodyAcceptanceDeps`] holding zero collaborator handles.
#[must_use]
pub const fn build_custody_acceptance_deps(
    _overrides: CustodyAcceptanceDepsOverrides,
) -> CustodyAcceptanceDeps {
    CustodyAcceptanceDeps
}

/// Optional field overrides for [`build_custody_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyAcceptanceParamsOverrides {
    /// Optional replacement [`CustodyMemberDeclaration`].
    pub declaration: Option<CustodyMemberDeclaration>,
    /// Optional replacement [`CustodyStagePlanParams`].
    pub plan_params: Option<CustodyStagePlanParams>,
}

/// Builds a valid [`CustodyAcceptanceParams`] composing [`build_custody_member_declaration`] and [`build_custody_stage_plan_params`].
#[must_use]
pub fn build_custody_acceptance_params(
    overrides: CustodyAcceptanceParamsOverrides,
) -> CustodyAcceptanceParams {
    CustodyAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_custody_member_declaration(CustodyMemberDeclarationOverrides::default())
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_custody_acceptance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyAcceptancePayloadOverrides {
    /// Optional replacement [`CustodyInputFormDescriptor`].
    pub input_form: Option<CustodyInputFormDescriptor>,
    /// Optional replacement `observed_key_scope` (`Some(None)` clears, `Some(Some(scope))` sets).
    pub observed_key_scope: Option<Option<IdempotencyScopeKind>>,
    /// Optional replacement `secret_slot_forms`.
    pub secret_slot_forms: Option<BTreeSet<SecretFormDescriptor>>,
    /// Optional replacement `single_use_issuance_form`.
    pub single_use_issuance_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `envelope_secret_key_forms`.
    pub envelope_secret_key_forms: Option<BTreeSet<EnvelopeSecretKeyFormDescriptor>>,
}

/// Builds a valid [`CustodyAcceptancePayload`] matching default [`build_custody_acceptance_params`] with empty observation sets.
#[must_use]
pub fn build_custody_acceptance_payload(
    overrides: CustodyAcceptancePayloadOverrides,
) -> CustodyAcceptancePayload {
    CustodyAcceptancePayload {
        input_form: overrides.input_form.unwrap_or(
            CustodyInputFormDescriptor::ProvisionRootAuthority {
                blob_version: CustodyBlobVersion::V1,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                signing_scheme: SignatureSchemeId::MlDsa87,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        observed_key_scope: overrides.observed_key_scope.unwrap_or(None),
        secret_slot_forms: overrides.secret_slot_forms.unwrap_or_default(),
        single_use_issuance_form: overrides.single_use_issuance_form.unwrap_or(None),
        envelope_secret_key_forms: overrides.envelope_secret_key_forms.unwrap_or_default(),
    }
}

/// Production-typed function mock implementing [`super::CustodyAcceptanceFn`] with zero extra parameters.
pub fn mock_accept_custody(
    _deps: &CustodyAcceptanceDeps,
    _params: CustodyAcceptanceParams,
    _payload: CustodyAcceptancePayload,
) -> CustodyAcceptanceReturn {
    Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority {
        blob_version: CustodyBlobVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    })
}
