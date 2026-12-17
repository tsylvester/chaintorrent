//! Reusable `test-support` parameter and payload builders for [`super`].

use crate::declaration::{
    TransportExecutionContext, TransportExecutionContextOverrides, TransportStagePlanParams,
    TransportStagePlanParamsOverrides, TransportTransferEnvelope,
    TransportTransferEnvelopeOverrides, build_transport_execution_context,
    build_transport_stage_plan_params, build_transport_transfer_envelope,
};

use super::interface::{TransportPortParams, TransportPortPayload};

/// Optional field overrides for [`build_transport_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportPortParamsOverrides {
    /// Optional replacement [`TransportStagePlanParams`].
    pub plan_params: Option<TransportStagePlanParams>,
}

/// Builds a valid [`TransportPortParams`] defaulting to `AcquireVerifiedPieces` aligned with [`build_transport_port_payload`].
#[must_use]
pub fn build_transport_port_params(overrides: TransportPortParamsOverrides) -> TransportPortParams {
    TransportPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_transport_port_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportPortPayloadOverrides {
    /// Optional replacement [`TransportExecutionContext`].
    pub execution_context: Option<TransportExecutionContext>,
    /// Optional replacement [`TransportTransferEnvelope`].
    pub envelope: Option<TransportTransferEnvelope>,
}

/// Builds a valid [`TransportPortPayload`] whose default `AcquireVerifiedPieces` envelope form equals [`build_transport_port_params`]'s `plan_params.expected_input_form()`.
#[must_use]
pub fn build_transport_port_payload(
    overrides: TransportPortPayloadOverrides,
) -> TransportPortPayload {
    TransportPortPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_transport_execution_context(TransportExecutionContextOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_transport_transfer_envelope(TransportTransferEnvelopeOverrides::default())
        }),
    }
}
