//! Public collaborator map, call parameters, and family-call function-pointer signature alias for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};

use crate::declaration::{
    ConsumptionStageIdentifier, ConsumptionStagePayload, ConsumptionStagePlanParams,
};
use crate::port::{ConsumptionStageCallFuture, IConsumptionStagePort};

/// Collaborator map holding solely the dynamically dispatchable [`IConsumptionStagePort`] members invoked by [`super::call_consumption_stage`] with zero concrete or adapter types (`EC-03`..`EC-08`, `CR-07`).
pub struct ConsumptionStageCallDeps {
    /// Registered `consumption-stage-port` member trait objects keyed by closed [`ConsumptionStageIdentifier`].
    pub members: BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>>,
}

impl Debug for ConsumptionStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("ConsumptionStageCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

/// Family-call dispatch parameters pairing the closed target member identifier with fold-admitted [`ConsumptionStagePlanParams`] (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-08`, `XA-06`, `XA-10`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumptionStageCallParams {
    /// Closed `consumption-stage-port` member identifier selected for dispatch.
    pub identifier: ConsumptionStageIdentifier,
    /// Fold-admitted stage plan parameters governing operation, receipt forms, quorum, backoff, zeroization, and batch limits.
    pub plan_params: ConsumptionStagePlanParams,
}

/// Named function-pointer signature alias for [`super::call_consumption_stage`], returning [`ConsumptionStageCallFuture`] directly with zero per-function wrapper struct.
pub type ConsumptionStageCallFn = for<'a> fn(
    &'a ConsumptionStageCallDeps,
    ConsumptionStageCallParams,
    ConsumptionStagePayload,
) -> ConsumptionStageCallFuture<'a>;
