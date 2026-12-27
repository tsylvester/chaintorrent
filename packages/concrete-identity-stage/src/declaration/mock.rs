//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

use identity_stage_port::declaration::{
    IdentityStageOperationKind, IdentityStagePlanParameters, IdentityStageSideEffectDeclaration,
};

use crate::settings::IdentityStageSettings;

use super::account_lifecycle_side_effect_for_operation;
use super::interface::{AccountLifecycleAdmittedPlan, AccountLifecyclePlanAdmissionParams};

/// Optional field overrides for [`build_account_lifecycle_plan_admission_params`] (both fields are handed borrows).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AccountLifecyclePlanAdmissionParamsOverrides;

/// Builds a valid [`AccountLifecyclePlanAdmissionParams`] from handed `settings` and `plan_params` borrows in field order.
#[must_use]
pub fn build_account_lifecycle_plan_admission_params<'a>(
    settings: &'a IdentityStageSettings,
    plan_params: &'a IdentityStagePlanParameters,
    _overrides: AccountLifecyclePlanAdmissionParamsOverrides,
) -> AccountLifecyclePlanAdmissionParams<'a> {
    AccountLifecyclePlanAdmissionParams {
        settings,
        plan_params,
    }
}

/// Optional field overrides for [`build_account_lifecycle_admitted_plan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AccountLifecycleAdmittedPlanOverrides {
    /// Optional replacement [`IdentityStageOperationKind`].
    pub operation_kind: Option<IdentityStageOperationKind>,
    /// Optional replacement [`IdentityStageSideEffectDeclaration`].
    pub side_effect_declaration: Option<IdentityStageSideEffectDeclaration>,
}

/// Builds a valid [`AccountLifecycleAdmittedPlan`] defaulting to `BindIdentity` and its static side-effect declaration.
#[must_use]
pub fn build_account_lifecycle_admitted_plan(
    overrides: AccountLifecycleAdmittedPlanOverrides,
) -> AccountLifecycleAdmittedPlan {
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(IdentityStageOperationKind::BindIdentity);
    AccountLifecycleAdmittedPlan {
        operation_kind,
        side_effect_declaration: overrides
            .side_effect_declaration
            .unwrap_or_else(|| account_lifecycle_side_effect_for_operation(operation_kind)),
    }
}
