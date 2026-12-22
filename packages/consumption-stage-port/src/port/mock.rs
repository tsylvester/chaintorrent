//! Reusable `test-support` `Option`-override parameter builder for [`ConsumptionStagePortParams`].

use crate::declaration::{
    ConsumptionStagePlanParams, ConsumptionStagePlanParamsConstructorParamsOverrides,
    build_consumption_stage_plan_params,
};

use super::interface::ConsumptionStagePortParams;

/// Optional field overrides for [`build_consumption_stage_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionStagePortParamsOverrides {
    /// Optional replacement fold-admitted [`ConsumptionStagePlanParams`].
    pub plan_params: Option<ConsumptionStagePlanParams>,
}

/// Builds valid [`ConsumptionStagePortParams`], delegating omitted `plan_params` to [`build_consumption_stage_plan_params`].
#[must_use]
pub fn build_consumption_stage_port_params(
    overrides: ConsumptionStagePortParamsOverrides,
) -> ConsumptionStagePortParams {
    ConsumptionStagePortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}
