//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    NAMESPACE_ID_BYTE_LENGTH, PackageHostCrashRepetition, PackageHostCrossSlotRelation,
    PackageHostEffectPosture, PackageHostIdentifier, PackageHostInnerSelection,
    PackageHostInputFormBundle, PackageHostInputFormBundleOverrides, PackageHostInputSlot,
    PackageHostMemberDeclaration, PackageHostMemberDeclarationConstructorParamsOverrides,
    PackageHostOperationKind, PackageHostOutputFormBundle, PackageHostOutputFormBundleOverrides,
    PackageHostOutputInheritance, PackageHostOutputSlot, PackageHostStagePlanParams,
    PackageHostStagePlanParamsOverrides, build_package_host_input_form_bundle,
    build_package_host_member_declaration, build_package_host_output_form_bundle,
    build_package_host_stage_plan_params,
};

use super::interface::{
    PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload,
    PackageHostAcceptanceReturn, PackageHostAcceptedForms, PackageHostUnknownRefusalReasonError,
};

const DEFAULT_UNRECOGNIZED_REFUSAL_REASON_NAME: &str =
    "unknown_package_host_composition_refusal_reason";

/// Fieldless overrides struct for [`build_package_host_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostAcceptanceDepsOverrides;

/// Builds a valid [`PackageHostAcceptanceDeps`].
#[must_use]
pub const fn build_package_host_acceptance_deps(
    overrides: PackageHostAcceptanceDepsOverrides,
) -> PackageHostAcceptanceDeps {
    let PackageHostAcceptanceDepsOverrides = overrides;
    PackageHostAcceptanceDeps
}

/// Optional field overrides for [`build_package_host_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostAcceptanceParamsOverrides {
    /// Optional replacement [`PackageHostStagePlanParams`].
    pub plan_params: Option<PackageHostStagePlanParams>,
    /// Optional replacement expected `32`-byte namespace tag.
    pub expected_namespace_id: Option<[u8; NAMESPACE_ID_BYTE_LENGTH]>,
    /// Optional replacement [`PlaintextRootDisclosureMode`].
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Optional replacement expected fixed inner collaborator selections.
    pub expected_inner_selections: Option<BTreeSet<PackageHostInnerSelection>>,
}

/// Builds valid [`PackageHostAcceptanceParams`] defaulting all stage plan and namespace fields over [`crate::declaration`] builders.
#[must_use]
pub fn build_package_host_acceptance_params(
    overrides: PackageHostAcceptanceParamsOverrides,
) -> PackageHostAcceptanceParams {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides::default())
    });
    let expected_namespace_id = overrides
        .expected_namespace_id
        .unwrap_or_else(|| plan_params.namespace.namespace_id_bytes32());
    let expected_inner_selections = overrides
        .expected_inner_selections
        .unwrap_or_else(|| PackageHostInnerSelection::ALL.into_iter().collect());
    PackageHostAcceptanceParams {
        plan_params,
        expected_namespace_id,
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
        expected_inner_selections,
    }
}

/// Optional field overrides for [`build_package_host_acceptance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostAcceptancePayloadOverrides {
    /// Optional replacement [`PackageHostInputFormBundle`].
    pub input_forms: Option<PackageHostInputFormBundle>,
    /// Optional replacement offered single-use input-slot descriptor map.
    pub offered_single_use_forms: Option<BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>>,
    /// Optional replacement optional [`StageIdempotencyKey`].
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds valid [`PackageHostAcceptancePayload`] taking the handed `declaration` borrow ahead of `overrides` and defaulting slot forms via [`crate::declaration`].
#[must_use]
pub fn build_package_host_acceptance_payload<'a>(
    declaration: &'a PackageHostMemberDeclaration,
    overrides: PackageHostAcceptancePayloadOverrides,
) -> PackageHostAcceptancePayload<'a> {
    PackageHostAcceptancePayload {
        declaration,
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides::default())
        }),
        offered_single_use_forms: overrides.offered_single_use_forms.unwrap_or_default(),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_package_host_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostAcceptedFormsOverrides {
    /// Optional replacement member identifier.
    pub member_identifier: Option<PackageHostIdentifier>,
    /// Optional replacement stage operation kind.
    pub operation_kind: Option<PackageHostOperationKind>,
    /// Optional replacement active input slot.
    pub active_input_slot: Option<PackageHostInputSlot>,
    /// Optional replacement active output slot.
    pub active_output_slot: Option<PackageHostOutputSlot>,
    /// Optional replacement computed output form bundle.
    pub output_forms: Option<PackageHostOutputFormBundle>,
    /// Optional replacement declared output inheritances.
    pub output_inheritances: Option<BTreeSet<PackageHostOutputInheritance>>,
    /// Optional replacement verified cross-slot relations.
    pub verified_relations: Option<BTreeSet<PackageHostCrossSlotRelation>>,
    /// Optional replacement fixed inner selections.
    pub fixed_inner_selections: Option<BTreeSet<PackageHostInnerSelection>>,
    /// Optional replacement effect posture.
    pub effect_posture: Option<PackageHostEffectPosture>,
    /// Optional replacement crash repetition posture.
    pub crash_repetition: Option<PackageHostCrashRepetition>,
    /// Optional replacement optional narrowed [`ExecutionStageIdempotencyKey`].
    pub admitted_execution_key: Option<Option<ExecutionStageIdempotencyKey>>,
}

/// Builds valid [`PackageHostAcceptedForms`] aligned with default [`build_package_host_member_declaration`], [`build_package_host_acceptance_params`], and [`build_package_host_acceptance_payload`].
#[must_use]
pub fn build_package_host_accepted_forms(
    overrides: PackageHostAcceptedFormsOverrides,
) -> PackageHostAcceptedForms {
    let default_declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    PackageHostAcceptedForms {
        member_identifier: overrides
            .member_identifier
            .unwrap_or_else(|| default_declaration.identifier()),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PackageHostOperationKind::ServeLoopbackRequest),
        active_input_slot: overrides
            .active_input_slot
            .unwrap_or(PackageHostInputSlot::LoopbackInboundRequest),
        active_output_slot: overrides
            .active_output_slot
            .unwrap_or(PackageHostOutputSlot::LoopbackOutboundResponse),
        output_forms: overrides.output_forms.unwrap_or_else(|| {
            build_package_host_output_form_bundle(PackageHostOutputFormBundleOverrides::default())
        }),
        output_inheritances: overrides
            .output_inheritances
            .unwrap_or_else(|| default_declaration.output_inheritances().clone()),
        verified_relations: overrides
            .verified_relations
            .unwrap_or_else(|| default_declaration.cross_slot_relations().clone()),
        fixed_inner_selections: overrides
            .fixed_inner_selections
            .unwrap_or_else(|| default_declaration.fixed_inner_selections().clone()),
        effect_posture: overrides
            .effect_posture
            .unwrap_or_else(|| default_declaration.effect_posture()),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or_else(|| default_declaration.crash_repetition()),
        admitted_execution_key: overrides.admitted_execution_key.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_package_host_unknown_refusal_reason_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostUnknownRefusalReasonErrorOverrides {
    /// Optional replacement unrecognized refusal-reason spelling.
    pub unrecognized_name: Option<String>,
}

/// Builds a valid [`PackageHostUnknownRefusalReasonError`].
#[must_use]
pub fn build_package_host_unknown_refusal_reason_error(
    overrides: PackageHostUnknownRefusalReasonErrorOverrides,
) -> PackageHostUnknownRefusalReasonError {
    PackageHostUnknownRefusalReasonError {
        unrecognized_name: overrides
            .unrecognized_name
            .unwrap_or_else(|| DEFAULT_UNRECOGNIZED_REFUSAL_REASON_NAME.to_owned()),
    }
}

/// Production-typed standalone function mock conforming to [`super::AcceptPackageHostFn`] with zero extra parameters.
pub fn mock_accept_package_host(
    _deps: &PackageHostAcceptanceDeps,
    _params: PackageHostAcceptanceParams,
    _payload: PackageHostAcceptancePayload<'_>,
) -> PackageHostAcceptanceReturn {
    Ok(build_package_host_accepted_forms(
        PackageHostAcceptedFormsOverrides::default(),
    ))
}
