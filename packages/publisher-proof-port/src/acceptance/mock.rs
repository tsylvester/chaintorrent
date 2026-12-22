//! Reusable `test-support` `Overrides` structs, valid-default `build_*` builders, and standalone function mock for [`super`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PublisherProofCrashRepetitionPolicy, PublisherProofEvidenceFormDescriptor,
    PublisherProofFinalityMode, PublisherProofIdentifier, PublisherProofMemberDeclaration,
    PublisherProofMemberDeclarationConstructorParamsOverrides, PublisherProofPlanParams,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
    build_publisher_proof_member_declaration, build_publisher_proof_plan_params,
};

use super::interface::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    PublisherProofAcceptanceReturn, PublisherProofAcceptedForms,
};

const fn default_sigstore_provenance_evidence_form() -> PublisherProofEvidenceFormDescriptor {
    PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    }
}

/// Fieldless overrides struct for [`build_publisher_proof_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofAcceptanceDepsOverrides {}

/// Builds a valid [`PublisherProofAcceptanceDeps`].
#[must_use]
pub const fn build_publisher_proof_acceptance_deps(
    overrides: PublisherProofAcceptanceDepsOverrides,
) -> PublisherProofAcceptanceDeps {
    let PublisherProofAcceptanceDepsOverrides {} = overrides;
    PublisherProofAcceptanceDeps {}
}

/// Optional field overrides for [`build_publisher_proof_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofAcceptanceParamsOverrides {
    /// Optional replacement [`PublisherProofMemberDeclaration`].
    pub declaration: Option<PublisherProofMemberDeclaration>,
    /// Optional replacement [`PublisherProofPlanParams`].
    pub plan_params: Option<PublisherProofPlanParams>,
}

/// Builds a valid [`PublisherProofAcceptanceParams`] composing [`build_publisher_proof_member_declaration`] and [`build_publisher_proof_plan_params`].
#[must_use]
pub fn build_publisher_proof_acceptance_params(
    overrides: PublisherProofAcceptanceParamsOverrides,
) -> PublisherProofAcceptanceParams {
    PublisherProofAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_publisher_proof_member_declaration(
                PublisherProofMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_publisher_proof_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofAcceptancePayloadOverrides {
    /// Optional replacement [`PublisherProofEvidenceFormDescriptor`].
    pub evidence_form: Option<PublisherProofEvidenceFormDescriptor>,
}

/// Builds a valid [`PublisherProofAcceptancePayload`] aligned by default with [`build_publisher_proof_acceptance_params`].
#[must_use]
pub const fn build_publisher_proof_acceptance_payload(
    overrides: PublisherProofAcceptancePayloadOverrides,
) -> PublisherProofAcceptancePayload {
    PublisherProofAcceptancePayload {
        evidence_form: match overrides.evidence_form {
            Some(explicit) => explicit,
            None => default_sigstore_provenance_evidence_form(),
        },
    }
}

/// Optional field overrides for [`build_publisher_proof_accepted_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherProofAcceptedFormsOverrides {
    /// Optional replacement admitted member identifier.
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement admitted evidence form descriptor.
    pub evidence_form: Option<PublisherProofEvidenceFormDescriptor>,
    /// Optional replacement computed verdict form descriptor.
    pub verdict_form: Option<PublisherProofVerdictFormDescriptor>,
    /// Optional replacement declared finality mode.
    pub finality_mode: Option<PublisherProofFinalityMode>,
    /// Optional replacement declared crash-repetition policy.
    pub crash_repetition_policy: Option<PublisherProofCrashRepetitionPolicy>,
    /// Optional replacement effective maximum proof validity window in seconds.
    pub effective_max_proof_validity_window_seconds: Option<u64>,
}

/// Builds a valid [`PublisherProofAcceptedForms`] matching the zero-override defaults of [`build_publisher_proof_acceptance_params`] and [`build_publisher_proof_acceptance_payload`].
#[must_use]
pub fn build_publisher_proof_accepted_forms(
    overrides: PublisherProofAcceptedFormsOverrides,
) -> PublisherProofAcceptedForms {
    let default_plan = build_publisher_proof_plan_params(
        PublisherProofPlanParamsConstructorParamsOverrides::default(),
    );
    let evidence_form = overrides
        .evidence_form
        .unwrap_or_else(default_sigstore_provenance_evidence_form);
    let verdict_form = overrides
        .verdict_form
        .unwrap_or_else(|| evidence_form.emitted_verdict_form());
    PublisherProofAcceptedForms {
        identifier: overrides
            .identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
        evidence_form,
        verdict_form,
        finality_mode: overrides
            .finality_mode
            .unwrap_or(PublisherProofFinalityMode::NonIrreversible),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry),
        effective_max_proof_validity_window_seconds: overrides
            .effective_max_proof_validity_window_seconds
            .unwrap_or_else(|| default_plan.max_proof_validity_window_seconds()),
    }
}

/// Standalone function mock implementing [`super::AdmitPublisherProofCompositionFn`] with zero extra parameters and returning built [`PublisherProofAcceptedForms`] defaults.
pub fn mock_admit_publisher_proof_composition(
    _deps: &PublisherProofAcceptanceDeps,
    _params: PublisherProofAcceptanceParams,
    _payload: PublisherProofAcceptancePayload,
) -> PublisherProofAcceptanceReturn {
    Ok(build_publisher_proof_accepted_forms(
        PublisherProofAcceptedFormsOverrides::default(),
    ))
}
