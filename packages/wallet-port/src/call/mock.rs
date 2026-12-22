//! Reusable `test-support` owned-object `Overrides` and `build_*` builders plus standalone function mocks for [`super`].

use crate::declaration::{
    WalletExecutionContext, WalletExecutionContextConstructorParamsOverrides, WalletIdentifier,
    WalletInputOverrides, WalletMemberDeclaration,
    WalletMemberDeclarationConstructorParamsOverrides, WalletOutputOverrides,
    WalletStagePlanParams, WalletStagePlanParamsConstructorParamsOverrides,
    build_wallet_execution_context, build_wallet_input, build_wallet_member_declaration,
    build_wallet_output, build_wallet_stage_plan_params,
};
use crate::port::WalletInvocationEnvelope;

use super::interface::{
    WalletCallDeps, WalletCallFuture, WalletCallParams, WalletCallPayload, WalletMemberMap,
    WalletPortHandle, WalletRegisteredMember,
};

pub use super::mock_contract::{
    WalletConsumerAdmittedCaseOverrides, WalletConsumerContractDepsOverrides,
    WalletConsumerContractParamsOverrides, WalletConsumerContractPayloadOverrides,
    WalletConsumerContractSuccessReturnOverrides, WalletConsumerRefusalCaseOverrides,
    WalletConsumerRegressionCaseOverrides, WalletConsumerSecretFixtureOverrides,
    WalletConsumerTicketFixtureOverrides, WalletProducerContractDepsOverrides,
    WalletProducerContractParamsOverrides, WalletProducerContractPayloadOverrides,
    WalletProducerContractSuccessReturnOverrides, WalletProducerRegressionCaseOverrides,
    build_wallet_consumer_admitted_case, build_wallet_consumer_contract_deps,
    build_wallet_consumer_contract_params, build_wallet_consumer_contract_payload,
    build_wallet_consumer_contract_success_return, build_wallet_consumer_refusal_case,
    build_wallet_consumer_regression_case, build_wallet_consumer_secret_fixture,
    build_wallet_consumer_ticket_fixture, build_wallet_producer_contract_deps,
    build_wallet_producer_contract_params, build_wallet_producer_contract_payload,
    build_wallet_producer_contract_success_return, build_wallet_producer_regression_case,
    mock_run_wallet_consumer_contract, mock_run_wallet_producer_contract,
};

/// Optional field overrides for [`build_wallet_registered_member`] (handed `port` supplied as leading argument).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletRegisteredMemberOverrides {
    /// Optional replacement static member declaration.
    pub declaration: Option<WalletMemberDeclaration>,
}

/// Builds a [`WalletRegisteredMember`] pairing handed `port` with a valid [`WalletMemberDeclaration`].
#[must_use]
pub fn build_wallet_registered_member(
    port: WalletPortHandle,
    overrides: WalletRegisteredMemberOverrides,
) -> WalletRegisteredMember {
    let declaration =
        overrides.declaration.unwrap_or_else(|| {
            build_wallet_member_declaration(
                WalletMemberDeclarationConstructorParamsOverrides::default(),
            )
        });
    WalletRegisteredMember { declaration, port }
}

/// Optional field overrides for [`build_wallet_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct WalletCallDepsOverrides {
    /// Optional replacement registered-member map (defaults to empty `BTreeMap` per `IW-07` local-custody profile).
    pub members: Option<WalletMemberMap>,
}

/// Builds a [`WalletCallDeps`] defaulting `members` to an empty `BTreeMap`.
#[must_use]
pub fn build_wallet_call_deps(overrides: WalletCallDepsOverrides) -> WalletCallDeps {
    WalletCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_wallet_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletCallParamsOverrides {
    /// Optional replacement target external wallet member identifier.
    pub identifier: Option<WalletIdentifier>,
    /// Optional replacement fold-admitted stage plan parameters.
    pub plan_params: Option<WalletStagePlanParams>,
}

/// Builds a valid [`WalletCallParams`] aligning `identifier` with `plan_params.expected_session_form().wallet_identifier()` by default.
#[must_use]
pub fn build_wallet_call_params(overrides: WalletCallParamsOverrides) -> WalletCallParams {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides::default())
    });
    let identifier = overrides
        .identifier
        .unwrap_or_else(|| plan_params.expected_session_form().wallet_identifier());
    WalletCallParams {
        identifier,
        plan_params,
    }
}

/// Optional field overrides for [`build_wallet_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletCallPayloadOverrides {
    /// Optional replacement execution context.
    pub execution_context: Option<WalletExecutionContext>,
    /// Optional replacement non-irreversible invocation envelope.
    pub envelope: Option<WalletInvocationEnvelope>,
}

/// Builds a valid move-only [`WalletCallPayload`] defaulting to `WalletInvocationEnvelope::Fresh(build_wallet_input(Default::default()))`.
#[must_use]
pub fn build_wallet_call_payload(overrides: WalletCallPayloadOverrides) -> WalletCallPayload {
    WalletCallPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_wallet_execution_context(
                WalletExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            WalletInvocationEnvelope::Fresh(build_wallet_input(WalletInputOverrides::default()))
        }),
    }
}

/// Standalone function mock implementing [`super::WalletCallFn`] with identical signature and zero extra parameters.
pub fn mock_call_wallet<'a>(
    _deps: &'a WalletCallDeps,
    _params: WalletCallParams,
    _payload: WalletCallPayload,
) -> WalletCallFuture<'a> {
    Box::pin(async move { Ok(build_wallet_output(WalletOutputOverrides::default())) })
}
