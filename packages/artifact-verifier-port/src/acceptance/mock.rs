//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone acceptance function mock for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};

use crate::declaration::{
    ArtifactVerifierDeclaration, ArtifactVerifierDeclarationConstructorParamsOverrides,
    ArtifactVerifierIdentifier, ArtifactVerifierInputForms, ArtifactVerifierInputFormsOverrides,
    ArtifactVerifierOutputFormsOverrides, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, build_artifact_verifier_declaration,
    build_artifact_verifier_input_forms, build_artifact_verifier_output_forms,
    build_artifact_verifier_plan_params,
};

use super::interface::{
    ArtifactCrossSlotLineage, ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, ArtifactVerifierAcceptanceReturn,
    ArtifactVerifierCompositionRefusal, ArtifactVerifierCompositionRefusalConstructorParams,
    ArtifactVerifierCompositionRefusalReason, ArtifactVerifierDagProvenance,
};

const DEFAULT_BUNDLE_PROVENANCE_LINEAGE_BYTE: u8 = 0xA1;
const DEFAULT_SIGNER_BUNDLE_LINEAGE_BYTE: u8 = 0xA2;
const DEFAULT_SUITE_PROVENANCE_LINEAGE_BYTE: u8 = 0xA3;

/// Optional field overrides for [`build_artifact_verifier_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`ArtifactVerifierAcceptanceDeps`] instance.
#[must_use]
pub const fn build_artifact_verifier_acceptance_deps(
    overrides: ArtifactVerifierAcceptanceDepsOverrides,
) -> ArtifactVerifierAcceptanceDeps {
    let ArtifactVerifierAcceptanceDepsOverrides {} = overrides;
    ArtifactVerifierAcceptanceDeps {}
}

/// Optional field overrides for [`build_artifact_verifier_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierAcceptanceParamsOverrides {
    /// Optional replacement [`ArtifactVerifierDeclaration`].
    pub declaration: Option<ArtifactVerifierDeclaration>,
    /// Optional replacement [`ArtifactVerifierPlanParams`].
    pub plan_params: Option<ArtifactVerifierPlanParams>,
}

/// Builds a valid [`ArtifactVerifierAcceptanceParams`] composing [`build_artifact_verifier_declaration`] and [`build_artifact_verifier_plan_params`].
#[must_use]
pub fn build_artifact_verifier_acceptance_params(
    overrides: ArtifactVerifierAcceptanceParamsOverrides,
) -> ArtifactVerifierAcceptanceParams {
    ArtifactVerifierAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_cross_slot_lineage`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactCrossSlotLineageOverrides {
    /// Optional replacement primary-slot producer `64`-byte digest.
    pub primary_slot_producer_digest: Option<[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]>,
    /// Optional replacement peer-expected producer `64`-byte digest.
    pub peer_expected_producer_digest: Option<[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]>,
}

/// Builds a valid matching non-zero [`ArtifactCrossSlotLineage`].
#[must_use]
pub fn build_artifact_cross_slot_lineage(
    overrides: ArtifactCrossSlotLineageOverrides,
) -> ArtifactCrossSlotLineage {
    ArtifactCrossSlotLineage {
        primary_slot_producer_digest: overrides
            .primary_slot_producer_digest
            .unwrap_or([DEFAULT_BUNDLE_PROVENANCE_LINEAGE_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        peer_expected_producer_digest: overrides
            .peer_expected_producer_digest
            .unwrap_or([DEFAULT_BUNDLE_PROVENANCE_LINEAGE_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
    }
}

/// Optional field overrides for [`build_artifact_verifier_dag_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierDagProvenanceOverrides {
    /// Optional replacement `bundle_and_provenance_lineage`.
    pub bundle_and_provenance_lineage: Option<Option<ArtifactCrossSlotLineage>>,
    /// Optional replacement `signer_and_bundle_lineage`.
    pub signer_and_bundle_lineage: Option<Option<ArtifactCrossSlotLineage>>,
    /// Optional replacement `suite_and_provenance_lineage`.
    pub suite_and_provenance_lineage: Option<Option<ArtifactCrossSlotLineage>>,
}

/// Builds a valid [`ArtifactVerifierDagProvenance`] with distinct matching non-zero lineages across all three inter-product relations.
#[must_use]
pub fn build_artifact_verifier_dag_provenance(
    overrides: ArtifactVerifierDagProvenanceOverrides,
) -> ArtifactVerifierDagProvenance {
    ArtifactVerifierDagProvenance {
        bundle_and_provenance_lineage: overrides.bundle_and_provenance_lineage.unwrap_or_else(
            || {
                Some(build_artifact_cross_slot_lineage(
                    ArtifactCrossSlotLineageOverrides::default(),
                ))
            },
        ),
        signer_and_bundle_lineage: overrides.signer_and_bundle_lineage.unwrap_or_else(|| {
            Some(build_artifact_cross_slot_lineage(
                ArtifactCrossSlotLineageOverrides {
                    primary_slot_producer_digest: Some(
                        [DEFAULT_SIGNER_BUNDLE_LINEAGE_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                    ),
                    peer_expected_producer_digest: Some(
                        [DEFAULT_SIGNER_BUNDLE_LINEAGE_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                    ),
                },
            ))
        }),
        suite_and_provenance_lineage: overrides.suite_and_provenance_lineage.unwrap_or_else(|| {
            Some(build_artifact_cross_slot_lineage(
                ArtifactCrossSlotLineageOverrides {
                    primary_slot_producer_digest: Some(
                        [DEFAULT_SUITE_PROVENANCE_LINEAGE_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                    ),
                    peer_expected_producer_digest: Some(
                        [DEFAULT_SUITE_PROVENANCE_LINEAGE_BYTE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                    ),
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierAcceptancePayloadOverrides {
    /// Optional replacement [`ArtifactVerifierInputForms`].
    pub input_forms: Option<ArtifactVerifierInputForms>,
    /// Optional replacement [`IdempotencyScopeKind`].
    pub execution_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement optional [`ArtifactVerifierDagProvenance`].
    pub declared_provenance: Option<Option<ArtifactVerifierDagProvenance>>,
}

/// Builds a valid [`ArtifactVerifierAcceptancePayload`] defaulting to `StageExecution` with unconstrained external-intake provenance (`None`).
#[must_use]
pub fn build_artifact_verifier_acceptance_payload(
    overrides: ArtifactVerifierAcceptancePayloadOverrides,
) -> ArtifactVerifierAcceptancePayload {
    ArtifactVerifierAcceptancePayload {
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_artifact_verifier_input_forms(ArtifactVerifierInputFormsOverrides::default())
        }),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(IdempotencyScopeKind::StageExecution),
        declared_provenance: overrides.declared_provenance.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_artifact_verifier_composition_refusal_constructor_params`] and [`build_artifact_verifier_composition_refusal`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
    /// Optional replacement [`ArtifactVerifierIdentifier`].
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement [`ArtifactVerifierCompositionRefusalReason`].
    pub reason: Option<ArtifactVerifierCompositionRefusalReason>,
}

/// Builds valid [`ArtifactVerifierCompositionRefusalConstructorParams`].
#[must_use]
pub fn build_artifact_verifier_composition_refusal_constructor_params(
    overrides: ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
) -> ArtifactVerifierCompositionRefusalConstructorParams {
    ArtifactVerifierCompositionRefusalConstructorParams {
        verifier: overrides
            .verifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
        reason: overrides.reason.unwrap_or(
            ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                execution_scope: IdempotencyScopeKind::SagaRun,
            },
        ),
    }
}

/// Builds a real [`ArtifactVerifierCompositionRefusal`] via [`ArtifactVerifierCompositionRefusal::new`].
#[must_use]
pub fn build_artifact_verifier_composition_refusal(
    overrides: ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
) -> ArtifactVerifierCompositionRefusal {
    ArtifactVerifierCompositionRefusal::new(
        build_artifact_verifier_composition_refusal_constructor_params(overrides),
    )
}

/// Standalone function mock implementing [`super::AdmitArtifactVerifierCompositionFn`] returning canonical fresh-install output forms.
pub fn mock_admit_artifact_verifier_composition(
    _deps: &ArtifactVerifierAcceptanceDeps,
    _params: ArtifactVerifierAcceptanceParams,
    _payload: ArtifactVerifierAcceptancePayload,
) -> ArtifactVerifierAcceptanceReturn {
    Ok(build_artifact_verifier_output_forms(
        ArtifactVerifierOutputFormsOverrides::default(),
    ))
}
