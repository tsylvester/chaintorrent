//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for acceptance inputs, collaborator sets, finality wiring, accepted output forms, and composition admission in [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{
    DeploymentBootstrapInputForm, EscrowKemAndDeliveryInputForm, FirstFinderBootstrapOrigin,
    FirstFinderInnerFamilySelection, FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration,
    FirstFinderStageOutputForm, FirstFinderStagePlanParameters, ForegroundIngestInputForm,
    RegistrationAndSeedingInputForm, build_deployment_bootstrap_input_form,
    build_escrow_kem_and_delivery_input_form, build_first_finder_stage_plan_parameters,
    build_foreground_ingest_input_form, build_registration_and_seeding_input_form,
};

use super::interface::{
    AdmitFirstFinderStageCompositionFn, FirstFinderStageAcceptanceParams,
    FirstFinderStageAcceptanceReturn, FirstFinderStageAcceptedOutputForms,
    FirstFinderStageCollaboratorSet, FirstFinderStageCollaboratorSetParams,
    FirstFinderStageFinalityWiring, FirstFinderStageInputFormBundle,
};

/// Optional field overrides for [`build_first_finder_stage_input_form_bundle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageInputFormBundleOverrides {
    /// Optional replacement foreground ingest input slot form.
    pub foreground_ingest: Option<ForegroundIngestInputForm>,
    /// Optional replacement deployment bootstrap input slot form.
    pub deployment_bootstrap: Option<DeploymentBootstrapInputForm>,
    /// Optional replacement escrow KEM and delivery input slot form.
    pub escrow_kem_and_delivery: Option<EscrowKemAndDeliveryInputForm>,
    /// Optional replacement registration and seeding input slot form.
    pub registration_and_seeding: Option<RegistrationAndSeedingInputForm>,
}

/// Builds a valid [`FirstFinderStageInputFormBundle`] aligned with canonical `PurePostQuantumLattice` / `ChainPq` defaults.
#[must_use]
pub fn build_first_finder_stage_input_form_bundle(
    overrides: FirstFinderStageInputFormBundleOverrides,
) -> FirstFinderStageInputFormBundle {
    FirstFinderStageInputFormBundle {
        foreground_ingest: overrides
            .foreground_ingest
            .unwrap_or_else(|| build_foreground_ingest_input_form(Default::default())),
        deployment_bootstrap: overrides
            .deployment_bootstrap
            .unwrap_or_else(|| build_deployment_bootstrap_input_form(Default::default())),
        escrow_kem_and_delivery: overrides
            .escrow_kem_and_delivery
            .unwrap_or_else(|| build_escrow_kem_and_delivery_input_form(Default::default())),
        registration_and_seeding: overrides
            .registration_and_seeding
            .unwrap_or_else(|| build_registration_and_seeding_input_form(Default::default())),
    }
}

/// Optional field overrides for [`build_first_finder_stage_collaborator_set_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageCollaboratorSetParamsOverrides {
    /// Optional replacement set of wired inner family selections.
    pub selections: Option<BTreeSet<FirstFinderInnerFamilySelection>>,
}

/// Builds valid [`FirstFinderStageCollaboratorSetParams`] defaulting to all `19` [`FirstFinderInnerFamilySelection::ALL`] selections.
#[must_use]
pub fn build_first_finder_stage_collaborator_set_params(
    overrides: FirstFinderStageCollaboratorSetParamsOverrides,
) -> FirstFinderStageCollaboratorSetParams {
    FirstFinderStageCollaboratorSetParams {
        selections: overrides
            .selections
            .unwrap_or_else(|| BTreeSet::from(FirstFinderInnerFamilySelection::ALL)),
    }
}

/// Optional field overrides for [`build_first_finder_stage_collaborator_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageCollaboratorSetOverrides {
    /// Optional replacement set of wired inner family selections.
    pub selections: Option<BTreeSet<FirstFinderInnerFamilySelection>>,
}

/// Builds a valid [`FirstFinderStageCollaboratorSet`] defaulting to all `19` [`FirstFinderInnerFamilySelection::ALL`] selections.
#[must_use]
pub fn build_first_finder_stage_collaborator_set(
    overrides: FirstFinderStageCollaboratorSetOverrides,
) -> FirstFinderStageCollaboratorSet {
    let params = build_first_finder_stage_collaborator_set_params(
        FirstFinderStageCollaboratorSetParamsOverrides {
            selections: overrides.selections,
        },
    );
    FirstFinderStageCollaboratorSet {
        selections: params.selections,
    }
}

/// Optional field overrides for [`build_first_finder_stage_finality_wiring`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageFinalityWiringOverrides {
    /// Optional replacement compensable finalizer wiring assertion.
    pub compensable_finalizer_wired: Option<bool>,
    /// Optional replacement compensable compensation wiring assertion.
    pub compensable_compensation_wired: Option<bool>,
    /// Optional replacement lease-fenced reconciliation wiring assertion.
    pub lease_fenced_reconciliation_wired: Option<bool>,
    /// Optional replacement upstream non-compensable stage presence assertion.
    pub upstream_non_compensable_irreversible_stage_present: Option<bool>,
    /// Optional replacement downstream post-terminal refusal-capable stage assertion.
    pub downstream_refusal_capable_stage_after_terminal: Option<bool>,
}

/// Builds valid [`FirstFinderStageFinalityWiring`] with complete compensable/resumable wiring and zero upstream/downstream finality hazards.
#[must_use]
pub fn build_first_finder_stage_finality_wiring(
    overrides: FirstFinderStageFinalityWiringOverrides,
) -> FirstFinderStageFinalityWiring {
    FirstFinderStageFinalityWiring {
        compensable_finalizer_wired: overrides.compensable_finalizer_wired.unwrap_or(true),
        compensable_compensation_wired: overrides.compensable_compensation_wired.unwrap_or(true),
        lease_fenced_reconciliation_wired: overrides
            .lease_fenced_reconciliation_wired
            .unwrap_or(true),
        upstream_non_compensable_irreversible_stage_present: overrides
            .upstream_non_compensable_irreversible_stage_present
            .unwrap_or(false),
        downstream_refusal_capable_stage_after_terminal: overrides
            .downstream_refusal_capable_stage_after_terminal
            .unwrap_or(false),
    }
}

/// Optional field overrides for [`build_first_finder_stage_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageAcceptanceParamsOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement bundle of four input slot form descriptors.
    pub input_forms: Option<FirstFinderStageInputFormBundle>,
    /// Optional replacement wired collaborator selection set.
    pub collaborators: Option<FirstFinderStageCollaboratorSet>,
    /// Optional replacement pre-fold finality wiring assertions.
    pub finality_wiring: Option<FirstFinderStageFinalityWiring>,
}

/// Builds valid [`FirstFinderStageAcceptanceParams`] taking a handed borrowed [`FirstFinderStageMemberDeclaration`] ahead of `overrides`.
#[must_use]
pub fn build_first_finder_stage_acceptance_params<'a>(
    declaration: &'a FirstFinderStageMemberDeclaration,
    overrides: FirstFinderStageAcceptanceParamsOverrides,
) -> FirstFinderStageAcceptanceParams<'a> {
    FirstFinderStageAcceptanceParams {
        declaration,
        plan_parameters: overrides
            .plan_parameters
            .unwrap_or_else(|| build_first_finder_stage_plan_parameters(Default::default())),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_first_finder_stage_input_form_bundle(Default::default())),
        collaborators: overrides
            .collaborators
            .unwrap_or_else(|| build_first_finder_stage_collaborator_set(Default::default())),
        finality_wiring: overrides
            .finality_wiring
            .unwrap_or_else(|| build_first_finder_stage_finality_wiring(Default::default())),
    }
}

/// Optional field overrides for [`build_first_finder_stage_accepted_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderStageAcceptedOutputFormsOverrides {
    /// Optional replacement admitted member identifier.
    pub member: Option<FirstFinderStageIdentifier>,
    /// Optional replacement admitted bootstrap trigger origin.
    pub origin: Option<FirstFinderBootstrapOrigin>,
    /// Optional replacement admitted compatibility statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement admitted Option C1 commitment scheme identifier.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement admitted `AES-256-CTR` counter layout.
    pub counter_layout: Option<CounterLayout>,
    /// Optional replacement admitted sidecar wrap suite identifier.
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    /// Optional replacement admitted settlement chain-forms profile identifier.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement computed `ForegroundCasServed` output slot form.
    pub foreground_cas_served: Option<FirstFinderStageOutputForm>,
    /// Optional replacement computed `BootstrapCompleted` output slot form.
    pub bootstrap_completed: Option<FirstFinderStageOutputForm>,
    /// Optional replacement computed `BootstrapCheckpointRecorded` output slot form.
    pub bootstrap_checkpoint_recorded: Option<FirstFinderStageOutputForm>,
}

/// Builds a valid [`FirstFinderStageAcceptedOutputForms`] matching the canonical default acceptance output.
#[must_use]
pub fn build_first_finder_stage_accepted_output_forms(
    overrides: FirstFinderStageAcceptedOutputFormsOverrides,
) -> FirstFinderStageAcceptedOutputForms {
    let plan = build_first_finder_stage_plan_parameters(Default::default());
    let inputs = build_first_finder_stage_input_form_bundle(Default::default());

    let default_foreground = FirstFinderStageOutputForm::ForegroundCasServed {
        plaintext_root_form: inputs.foreground_ingest.plaintext_root_form(),
        upstream_attestation_presence: inputs.foreground_ingest.upstream_attestation_presence(),
    };
    let default_completed = FirstFinderStageOutputForm::BootstrapCompleted {
        deployment_id_form: inputs.deployment_bootstrap.deployment_id_form(),
        hash_card_form: inputs.registration_and_seeding.hash_card_form(),
        ciphertext_root_form: inputs.deployment_bootstrap.ciphertext_root_form(),
        sidecar_root_form: inputs.deployment_bootstrap.sidecar_root_form(),
        ciphertext_locator_form: inputs.registration_and_seeding.ciphertext_locator_form(),
        sidecar_locator_form: inputs.registration_and_seeding.sidecar_locator_form(),
        self_grant_envelope_form: inputs.escrow_kem_and_delivery.self_grant_envelope_form(),
        self_grant_interval_form: inputs.escrow_kem_and_delivery.self_grant_interval_form(),
    };
    let default_checkpoint = FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
        outcome_record_version: inputs.registration_and_seeding.outcome_record_version(),
        idempotency_scope: inputs.registration_and_seeding.idempotency_scope(),
        output_slot_custody_mode: inputs.registration_and_seeding.output_slot_custody_mode(),
    };

    FirstFinderStageAcceptedOutputForms {
        member: overrides
            .member
            .unwrap_or(FirstFinderStageIdentifier::Bootstrap),
        origin: overrides.origin.unwrap_or_else(|| plan.origin()),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or_else(|| plan.compatibility_statement_form()),
        commitment_scheme_id: overrides
            .commitment_scheme_id
            .unwrap_or_else(|| plan.commitment_scheme_id()),
        counter_layout: overrides
            .counter_layout
            .unwrap_or_else(|| plan.counter_layout()),
        wrap_suite: overrides.wrap_suite.unwrap_or_else(|| plan.wrap_suite()),
        chain_forms: overrides.chain_forms.unwrap_or_else(|| plan.chain_forms()),
        foreground_cas_served: overrides
            .foreground_cas_served
            .unwrap_or(default_foreground),
        bootstrap_completed: overrides.bootstrap_completed.unwrap_or(default_completed),
        bootstrap_checkpoint_recorded: overrides
            .bootstrap_checkpoint_recorded
            .unwrap_or(default_checkpoint),
    }
}

/// Standalone production-typed function mock matching [`AdmitFirstFinderStageCompositionFn`] with zero extra parameters, returning `Ok(build_first_finder_stage_accepted_output_forms(Default::default()))`.
pub fn mock_admit_first_finder_stage_composition(
    _params: FirstFinderStageAcceptanceParams<'_>,
) -> FirstFinderStageAcceptanceReturn {
    Ok(build_first_finder_stage_accepted_output_forms(
        Default::default(),
    ))
}

const _: AdmitFirstFinderStageCompositionFn = mock_admit_first_finder_stage_composition;
