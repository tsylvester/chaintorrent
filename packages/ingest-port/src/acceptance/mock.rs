//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone acceptance function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    EscrowAuthorityPosture, IngestAttestationSchemePolicy, IngestCallBudget,
    IngestCallBudgetConstructorParamsOverrides, IngestCrashRepetition, IngestCrossSlotRelation,
    IngestEffectPosture, IngestIdentifier, IngestInnerSelection, IngestInputFormBundle,
    IngestInputFormBundleOverrides, IngestInputSlot, IngestMemberDeclaration,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind, IngestOutputFormBundle,
    IngestOutputFormBundleOverrides, IngestOutputInheritance, IngestOutputSlot,
    IngestStagePlanParams, IngestStagePlanParamsOverrides, TarballMutabilityPosture,
    UpstreamTarballSizeCeiling, UpstreamTarballSizeCeilingConstructorParamsOverrides,
    build_ingest_call_budget, build_ingest_input_form_bundle, build_ingest_member_declaration,
    build_ingest_output_form_bundle, build_ingest_stage_plan_params,
    build_upstream_tarball_size_ceiling,
};

use super::interface::{
    IngestAcceptanceDeps, IngestAcceptanceInputForms, IngestAcceptanceParams,
    IngestAcceptancePayload, IngestAcceptanceReturn, IngestAcceptedComposition,
};

/// Fieldless overrides struct for [`build_ingest_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`IngestAcceptanceDeps`] instance.
#[must_use]
pub const fn build_ingest_acceptance_deps(
    overrides: IngestAcceptanceDepsOverrides,
) -> IngestAcceptanceDeps {
    let IngestAcceptanceDepsOverrides {} = overrides;
    IngestAcceptanceDeps {}
}

/// Optional field overrides for [`build_ingest_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestAcceptanceParamsOverrides {
    /// Optional replacement [`IngestMemberDeclaration`].
    pub declaration: Option<IngestMemberDeclaration>,
    /// Optional replacement [`IngestStagePlanParams`].
    pub plan_params: Option<IngestStagePlanParams>,
}

/// Builds valid [`IngestAcceptanceParams`] delegating defaults to [`build_ingest_member_declaration`] and [`build_ingest_stage_plan_params`].
#[must_use]
pub fn build_ingest_acceptance_params(
    overrides: IngestAcceptanceParamsOverrides,
) -> IngestAcceptanceParams {
    IngestAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_ingest_stage_plan_params(IngestStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ingest_acceptance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestAcceptancePayloadOverrides {
    /// Optional replacement [`IngestAcceptanceInputForms`].
    pub input_forms: Option<IngestAcceptanceInputForms>,
    /// Optional replacement [`PlaintextRootDisclosureMode`].
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Optional replacement presented single-use slot map.
    pub presented_single_use_slots:
        Option<BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>>>,
    /// Optional replacement presented secret-wrapper slot map.
    pub presented_secret_slots: Option<BTreeMap<IngestInputSlot, Option<SecretFormDescriptor>>>,
    /// Optional replacement optional [`StageIdempotencyKey`].
    pub execution_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement required attestation signature schemes set.
    pub required_attestation_schemes: Option<BTreeSet<SignatureSchemeId>>,
}

/// Builds a valid [`IngestAcceptancePayload`] defaulting to `FullBundle`, `Public`, zero single-use or secret slots, `None` execution key, and `{EcdsaP256}`.
#[must_use]
pub fn build_ingest_acceptance_payload(
    overrides: IngestAcceptancePayloadOverrides,
) -> IngestAcceptancePayload {
    IngestAcceptancePayload {
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            IngestAcceptanceInputForms::FullBundle(build_ingest_input_form_bundle(
                IngestInputFormBundleOverrides::default(),
            ))
        }),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
        presented_single_use_slots: overrides.presented_single_use_slots.unwrap_or_default(),
        presented_secret_slots: overrides.presented_secret_slots.unwrap_or_default(),
        execution_key: overrides.execution_key.unwrap_or(None),
        required_attestation_schemes: overrides
            .required_attestation_schemes
            .unwrap_or_else(|| BTreeSet::from([SignatureSchemeId::EcdsaP256])),
    }
}

/// Optional field overrides for [`build_ingest_accepted_composition`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestAcceptedCompositionOverrides {
    /// Optional replacement upstream ingest source identifier.
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement package namespace identifier.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement ingest operation kind.
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement active input slot.
    pub active_input_slot: Option<IngestInputSlot>,
    /// Optional replacement active output slot.
    pub active_output_slot: Option<IngestOutputSlot>,
    /// Optional replacement attestation signature-scheme policy.
    pub scheme_policy: Option<IngestAttestationSchemePolicy>,
    /// Optional replacement admitted signature schemes set.
    pub admitted_signature_schemes: Option<BTreeSet<SignatureSchemeId>>,
    /// Optional replacement tarball byte ceiling.
    pub tarball_ceiling: Option<UpstreamTarballSizeCeiling>,
    /// Optional replacement process-boundary call budget.
    pub call_budget: Option<IngestCallBudget>,
    /// Optional replacement tarball mutability posture.
    pub mutability_posture: Option<TarballMutabilityPosture>,
    /// Optional replacement TLS 1.3 profile form descriptor.
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement Option C1 plaintext commitment scheme.
    pub commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement Option C1 plaintext disclosure mode.
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Optional replacement canonical `DeploymentId` form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement canonical `ParameterSetDigest` form descriptor.
    pub parameter_set_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement escrow authority posture.
    pub authority_posture: Option<EscrowAuthorityPosture>,
    /// Optional replacement accepted input form bundle.
    pub accepted_input_forms: Option<IngestInputFormBundle>,
    /// Optional replacement projected output form bundle.
    pub output_forms: Option<IngestOutputFormBundle>,
    /// Optional replacement admitted output-slot inheritances.
    pub output_inheritances: Option<BTreeSet<IngestOutputInheritance>>,
    /// Optional replacement admitted cross-slot relations.
    pub cross_slot_relations: Option<BTreeSet<IngestCrossSlotRelation>>,
    /// Optional replacement admitted fixed inner selections.
    pub fixed_inner_selections: Option<BTreeSet<IngestInnerSelection>>,
    /// Optional replacement read-only effect posture.
    pub effect_posture: Option<IngestEffectPosture>,
    /// Optional replacement crash-repetition safety posture.
    pub crash_repetition: Option<IngestCrashRepetition>,
    /// Optional replacement optional narrowed execution key.
    pub admitted_execution_key: Option<Option<ExecutionStageIdempotencyKey>>,
}

/// Builds a valid [`IngestAcceptedComposition`] matching the default [`build_ingest_acceptance_params`] and [`build_ingest_acceptance_payload`] result.
#[must_use]
pub fn build_ingest_accepted_composition(
    overrides: IngestAcceptedCompositionOverrides,
) -> IngestAcceptedComposition {
    let default_declaration = build_ingest_member_declaration(
        IngestMemberDeclarationConstructorParamsOverrides::default(),
    );
    IngestAcceptedComposition {
        source_id: overrides.source_id.unwrap_or(IngestIdentifier::Npm),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IngestOperationKind::FetchUpstreamTarball),
        active_input_slot: overrides
            .active_input_slot
            .unwrap_or(IngestInputSlot::TarballFetchRequest),
        active_output_slot: overrides
            .active_output_slot
            .unwrap_or(IngestOutputSlot::VerifiedUpstreamTarball),
        scheme_policy: overrides
            .scheme_policy
            .unwrap_or(IngestAttestationSchemePolicy::EcdsaP256Only),
        admitted_signature_schemes: overrides
            .admitted_signature_schemes
            .unwrap_or_else(|| BTreeSet::from([SignatureSchemeId::EcdsaP256])),
        tarball_ceiling: overrides.tarball_ceiling.unwrap_or_else(|| {
            build_upstream_tarball_size_ceiling(
                UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
            )
        }),
        call_budget: overrides.call_budget.unwrap_or_else(|| {
            build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides::default())
        }),
        mutability_posture: overrides
            .mutability_posture
            .unwrap_or(TarballMutabilityPosture::ImmutableBytesRequired),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        commitment_scheme: overrides
            .commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        authority_posture: overrides
            .authority_posture
            .unwrap_or(EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant),
        accepted_input_forms: overrides.accepted_input_forms.unwrap_or_else(|| {
            build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default())
        }),
        output_forms: overrides.output_forms.unwrap_or_else(|| {
            build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default())
        }),
        output_inheritances: overrides
            .output_inheritances
            .unwrap_or_else(|| default_declaration.output_inheritances().clone()),
        cross_slot_relations: overrides
            .cross_slot_relations
            .unwrap_or_else(|| default_declaration.cross_slot_relations().clone()),
        fixed_inner_selections: overrides
            .fixed_inner_selections
            .unwrap_or_else(|| default_declaration.fixed_inner_selections().clone()),
        effect_posture: overrides
            .effect_posture
            .unwrap_or(IngestEffectPosture::ReadOnlyNonIrreversible),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(IngestCrashRepetition::SafeReadOnlyRepeatable),
        admitted_execution_key: overrides.admitted_execution_key.unwrap_or(None),
    }
}

/// Standalone function mock implementing [`super::AdmitIngestCompositionFn`] with zero extra parameters.
pub fn mock_admit_ingest_composition(
    _deps: &IngestAcceptanceDeps,
    _params: IngestAcceptanceParams,
    _payload: IngestAcceptancePayload,
) -> IngestAcceptanceReturn {
    Ok(build_ingest_accepted_composition(
        IngestAcceptedCompositionOverrides::default(),
    ))
}
