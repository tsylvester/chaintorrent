//! Reusable `test-support` `Overrides` structs and valid-default `build_*` builders for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor,
    LifecycleCrashRepetitionBehavior, LifecycleFinalityDeclaration, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleInheritedFieldBinding, LifecycleInputFormBundle,
    LifecycleLockScope, LifecycleMemberDeclaration, LifecycleMemberDeclarationParamsOverrides,
    LifecycleOperationKind, LifecycleOutcomeFormDescriptor, LifecyclePrivilegeScope,
    LifecycleSlotRelation, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParamsOverrides,
    LifecycleTargetKind, build_lifecycle_finality_declaration, build_lifecycle_member_declaration,
    build_lifecycle_stage_plan_params,
};

use super::interface::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleAcceptanceReturn, LifecycleAcceptedForms,
};

/// Fieldless overrides struct for [`build_lifecycle_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleAcceptanceDepsOverrides;

/// Builds a valid [`LifecycleAcceptanceDeps`].
#[must_use]
pub const fn build_lifecycle_acceptance_deps(
    overrides: LifecycleAcceptanceDepsOverrides,
) -> LifecycleAcceptanceDeps {
    let LifecycleAcceptanceDepsOverrides = overrides;
    LifecycleAcceptanceDeps
}

/// Optional field overrides for [`build_lifecycle_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleAcceptanceParamsOverrides {
    /// Optional replacement [`LifecycleMemberDeclaration`].
    pub declaration: Option<LifecycleMemberDeclaration>,
    /// Optional replacement [`LifecycleStagePlanParams`].
    pub plan_params: Option<LifecycleStagePlanParams>,
}

/// Builds a valid [`LifecycleAcceptanceParams`] composing [`build_lifecycle_member_declaration`] and [`build_lifecycle_stage_plan_params`].
#[must_use]
pub fn build_lifecycle_acceptance_params(
    overrides: LifecycleAcceptanceParamsOverrides,
) -> LifecycleAcceptanceParams {
    LifecycleAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default())
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleAcceptancePayloadOverrides {
    /// Optional replacement per-slot [`LifecycleInputFormBundle`].
    pub input_forms: Option<LifecycleInputFormBundle>,
    /// Optional replacement single-use form descriptor (`None` auto-aligns with `input_forms.authorization_slot`, `Some(None)` clears it, and `Some(Some(descriptor))` overrides it).
    pub received_single_use_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds a valid [`LifecycleAcceptancePayload`] aligned by default with [`build_lifecycle_stage_plan_params`].
#[must_use]
pub fn build_lifecycle_acceptance_payload(
    overrides: LifecycleAcceptancePayloadOverrides,
) -> LifecycleAcceptancePayload {
    let input_forms = overrides.input_forms.unwrap_or_else(|| {
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
            .expected_input_forms()
    });
    let received_single_use_form = match overrides.received_single_use_form {
        Some(explicit) => explicit,
        None => match input_forms.authorization_slot {
            LifecycleAuthorizationSlotForm::Absent => None,
            LifecycleAuthorizationSlotForm::Required(auth_form) => {
                Some(auth_form.single_use_form_descriptor())
            }
        },
    };
    LifecycleAcceptancePayload {
        input_forms,
        received_single_use_form,
    }
}

/// Optional field overrides for [`build_lifecycle_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleAcceptedFormsOverrides {
    /// Optional replacement lifecycle member identifier.
    pub member: Option<LifecycleIdentifier>,
    /// Optional replacement operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement target resource kind.
    pub target_kind: Option<LifecycleTargetKind>,
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement single-instance lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement principal identifier form descriptor.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement compatibility suite form descriptor (`Some(None)` clears it).
    pub suite_id_form: Option<Option<CompatibilitySuiteIdFormDescriptor>>,
    /// Optional replacement daemon binary root codec (`Some(None)` clears it).
    pub binary_root_codec: Option<Option<MerkleCodecKind>>,
    /// Optional replacement daemon binary root form (`Some(None)` clears it).
    pub binary_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement accepted command form descriptor.
    pub accepted_command_form: Option<LifecycleCommandFormDescriptor>,
    /// Optional replacement accepted authorization slot form descriptor.
    pub accepted_authorization_slot: Option<LifecycleAuthorizationSlotForm>,
    /// Optional replacement accepted single-use wrapper form descriptor (`Some(None)` clears it).
    pub accepted_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement single-use commit mode (`Some(None)` clears it).
    pub single_use_commit_mode: Option<Option<SingleUseCommitMode>>,
    /// Optional replacement single-use secret custody class (`Some(None)` clears it).
    pub single_use_secret_custody_class: Option<Option<SecretCustodyClass>>,
    /// Optional replacement enforced cross-slot relation (`Some(None)` clears it).
    pub enforced_slot_relation: Option<Option<LifecycleSlotRelation>>,
    /// Optional replacement stage finality declaration (`Some(None)` clears it).
    pub stage_finality: Option<Option<LifecycleFinalityDeclaration>>,
    /// Optional replacement compensation-and-finalizer wiring flag.
    pub requires_compensation_and_finalizer: Option<bool>,
    /// Optional replacement crash-repetition behavior.
    pub crash_repetition_behavior: Option<LifecycleCrashRepetitionBehavior>,
    /// Optional replacement admitted execution scope set.
    pub admitted_execution_scopes: Option<BTreeSet<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement settled output-slot custody mode (`Some(None)` clears it).
    pub settled_output_slot_custody: Option<Option<OutputSlotCustodyMode>>,
    /// Optional replacement computed outcome form descriptor.
    pub computed_outcome_form: Option<LifecycleOutcomeFormDescriptor>,
    /// Optional replacement inherited output field bindings slice.
    pub inherited_output_fields: Option<&'static [LifecycleInheritedFieldBinding]>,
}

/// Builds a valid [`LifecycleAcceptedForms`] matching the default output of [`super::accept_lifecycle`].
#[must_use]
pub fn build_lifecycle_accepted_forms(
    overrides: LifecycleAcceptedFormsOverrides,
) -> LifecycleAcceptedForms {
    let default_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default());
    let default_command_form = default_plan.expected_command_form();
    let default_authorization_slot = default_plan.authorization_slot();
    let default_single_use_form = match default_authorization_slot {
        LifecycleAuthorizationSlotForm::Absent => None,
        LifecycleAuthorizationSlotForm::Required(auth_form) => {
            Some(auth_form.single_use_form_descriptor())
        }
    };
    let default_outcome_form = default_plan.computed_outcome_form();

    LifecycleAcceptedForms {
        member: overrides.member.unwrap_or(LifecycleIdentifier::Systemd),
        operation: overrides.operation.unwrap_or(default_plan.operation()),
        target_kind: overrides
            .target_kind
            .unwrap_or(default_plan.operation().target_kind()),
        host_platform: overrides
            .host_platform
            .unwrap_or(default_plan.host_platform()),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(default_plan.privilege_scope()),
        lock_scope: overrides.lock_scope.unwrap_or(default_plan.lock_scope()),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(default_plan.principal_id_form()),
        suite_id_form: overrides
            .suite_id_form
            .unwrap_or(default_command_form.suite_id_form()),
        binary_root_codec: overrides
            .binary_root_codec
            .unwrap_or(Some(default_plan.binary_root_codec())),
        binary_root_form: overrides
            .binary_root_form
            .unwrap_or(default_command_form.binary_root_form()),
        accepted_command_form: overrides
            .accepted_command_form
            .unwrap_or(default_command_form),
        accepted_authorization_slot: overrides
            .accepted_authorization_slot
            .unwrap_or(default_authorization_slot),
        accepted_single_use_form: overrides
            .accepted_single_use_form
            .unwrap_or(default_single_use_form),
        single_use_commit_mode: overrides
            .single_use_commit_mode
            .unwrap_or(Some(SingleUseCommitMode::DurableStoreCustody)),
        single_use_secret_custody_class: overrides.single_use_secret_custody_class.unwrap_or(None),
        enforced_slot_relation: overrides.enforced_slot_relation.unwrap_or(Some(
            LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
        )),
        stage_finality: overrides
            .stage_finality
            .unwrap_or_else(|| Some(build_lifecycle_finality_declaration(Default::default()))),
        requires_compensation_and_finalizer: overrides
            .requires_compensation_and_finalizer
            .unwrap_or(true),
        crash_repetition_behavior: overrides
            .crash_repetition_behavior
            .unwrap_or(LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState),
        admitted_execution_scopes: overrides.admitted_execution_scopes.unwrap_or_else(|| {
            BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ])
        }),
        settled_output_slot_custody: overrides
            .settled_output_slot_custody
            .unwrap_or(Some(OutputSlotCustodyMode::PublicMultiUse)),
        computed_outcome_form: overrides
            .computed_outcome_form
            .unwrap_or(default_outcome_form),
        inherited_output_fields: overrides
            .inherited_output_fields
            .unwrap_or(default_outcome_form.inherited_fields()),
    }
}

/// Standalone function mock implementing [`super::LifecycleAcceptanceFn`] with zero extra parameters or configuration state.
pub fn mock_accept_lifecycle(
    _deps: &LifecycleAcceptanceDeps,
    _params: LifecycleAcceptanceParams,
    _payload: LifecycleAcceptancePayload,
) -> LifecycleAcceptanceReturn {
    Ok(build_lifecycle_accepted_forms(
        LifecycleAcceptedFormsOverrides::default(),
    ))
}
