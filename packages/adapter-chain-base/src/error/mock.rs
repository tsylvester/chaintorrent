//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and inner-cause fixture builders for [`super`].

#![allow(clippy::expect_used)]

use chain_port::declaration::ChainOperation;
use chain_port::error::{
    ChainDisposition, ChainErrorOverrides, ChainRecoveredSingleUseInput,
    ChainRecoveredSingleUseInputOverrides, build_chain_error,
    build_chain_recovered_single_use_input,
};
use chain_port::ledger_views::ChainReadObservationContext;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use envelope_port::error::{EnvelopeErrorConstructorParamsOverrides, build_envelope_error};
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use proof_port::error::{DeliveryProofErrorOverrides, build_delivery_proof_error};
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};

use crate::settings::BaseEndpointRole;

use super::interface::{
    BaseChainError, BaseChainErrorConstructorParams, BaseChainErrorDetail, BaseHttpStatusCode,
    BaseIntoChainErrorParams, BaseIntoChainErrorWithRecoveryParams, BaseRpcTransportReason,
    BaseSingleUseRecoveryDisallowedError, BaseSingleUseRecoveryDisallowedParts,
};

const DEFAULT_HTTP_STATUS_CODE: u16 = 503_u16;
const DEFAULT_RPC_ATTEMPTS_MADE: u8 = 3_u8;

/// Optional field overrides for [`build_base_http_status_code`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseHttpStatusCodeOverrides {
    /// Optional replacement HTTP status code (`100_u16..=599_u16`).
    pub status_code: Option<u16>,
}

/// Builds a validated [`BaseHttpStatusCode`] defaulting to `503`.
#[must_use]
pub fn build_base_http_status_code(overrides: BaseHttpStatusCodeOverrides) -> BaseHttpStatusCode {
    BaseHttpStatusCode::try_new(overrides.status_code.unwrap_or(DEFAULT_HTTP_STATUS_CODE))
        .expect("built BaseHttpStatusCode status_code lies within 100..=599")
}

/// Optional field overrides for [`build_base_chain_error_constructor_params`] and [`build_base_chain_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BaseChainErrorConstructorParamsOverrides {
    /// Optional replacement [`ChainOperation`].
    pub operation: Option<ChainOperation>,
    /// Optional replacement [`BaseChainErrorDetail`].
    pub detail: Option<BaseChainErrorDetail>,
}

/// Builds valid [`BaseChainErrorConstructorParams`] defaulting to `EvaluateAuthorization` with `RpcTransport` `RetryBudgetExhausted`.
#[must_use]
pub fn build_base_chain_error_constructor_params(
    overrides: BaseChainErrorConstructorParamsOverrides,
) -> BaseChainErrorConstructorParams {
    BaseChainErrorConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(ChainOperation::EvaluateAuthorization),
        detail: overrides
            .detail
            .unwrap_or_else(|| BaseChainErrorDetail::RpcTransport {
                endpoint_role: BaseEndpointRole::QuorumRpc,
                reason: BaseRpcTransportReason::RetryBudgetExhausted,
                attempts_made: DEFAULT_RPC_ATTEMPTS_MADE,
                http_status_code: Some(build_base_http_status_code(
                    BaseHttpStatusCodeOverrides::default(),
                )),
                json_rpc_code: None,
            }),
    }
}

/// Builds a real pointer-sized [`BaseChainError`] via [`BaseChainError::new`].
#[must_use]
pub fn build_base_chain_error(
    overrides: BaseChainErrorConstructorParamsOverrides,
) -> BaseChainError {
    BaseChainError::new(build_base_chain_error_constructor_params(overrides))
}

/// Optional field overrides for [`build_base_into_chain_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseIntoChainErrorParamsOverrides {
    /// Optional replacement `Option<ChainReadObservationContext>` (`Some(None)` clears, `Some(Some(ctx))` sets).
    pub observation_context: Option<Option<ChainReadObservationContext>>,
}

/// Builds valid [`BaseIntoChainErrorParams`] defaulting to `observation_context: None`.
#[must_use]
pub fn build_base_into_chain_error_params(
    overrides: BaseIntoChainErrorParamsOverrides,
) -> BaseIntoChainErrorParams {
    BaseIntoChainErrorParams {
        observation_context: overrides.observation_context.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_base_into_chain_error_with_recovery_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BaseIntoChainErrorWithRecoveryParamsOverrides {
    /// Optional replacement `Option<ChainReadObservationContext>`.
    pub observation_context: Option<Option<ChainReadObservationContext>>,
    /// Optional replacement move-only [`ChainRecoveredSingleUseInput`].
    pub recovered_input: Option<ChainRecoveredSingleUseInput>,
}

/// Builds valid [`BaseIntoChainErrorWithRecoveryParams`] composing [`build_chain_recovered_single_use_input`].
#[must_use]
pub fn build_base_into_chain_error_with_recovery_params(
    overrides: BaseIntoChainErrorWithRecoveryParamsOverrides,
) -> BaseIntoChainErrorWithRecoveryParams {
    BaseIntoChainErrorWithRecoveryParams {
        observation_context: overrides.observation_context.unwrap_or(None),
        recovered_input: overrides.recovered_input.unwrap_or_else(|| {
            build_chain_recovered_single_use_input(ChainRecoveredSingleUseInputOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_base_single_use_recovery_disallowed_parts`] and [`build_base_single_use_recovery_disallowed_error`].
#[derive(Debug, Default)]
pub struct BaseSingleUseRecoveryDisallowedPartsOverrides {
    /// Optional replacement post-effect or ambiguous in-flight [`ChainDisposition`].
    pub disposition: Option<ChainDisposition>,
    /// Optional replacement [`BaseChainError`].
    pub error: Option<BaseChainError>,
    /// Optional replacement move-only [`ChainRecoveredSingleUseInput`].
    pub recovered_input: Option<ChainRecoveredSingleUseInput>,
}

/// Builds valid [`BaseSingleUseRecoveryDisallowedParts`] defaulting to a `SettledPostEffectFailure` inner clock error.
#[must_use]
pub fn build_base_single_use_recovery_disallowed_parts(
    overrides: BaseSingleUseRecoveryDisallowedPartsOverrides,
) -> BaseSingleUseRecoveryDisallowedParts {
    let error = overrides.error.unwrap_or_else(|| {
        build_base_clock_chain_error(
            ChainOperation::EstimateFeeAndResources,
            ClockOperationKind::RetryBackoffWait,
            ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                ..ClockErrorConstructorParamsOverrides::default()
            },
        )
    });
    let disposition = overrides
        .disposition
        .unwrap_or_else(|| error.recommended_chain_disposition());
    BaseSingleUseRecoveryDisallowedParts {
        disposition,
        error,
        recovered_input: overrides.recovered_input.unwrap_or_else(|| {
            build_chain_recovered_single_use_input(ChainRecoveredSingleUseInputOverrides::default())
        }),
    }
}

/// Builds a move-only [`BaseSingleUseRecoveryDisallowedError`] from [`build_base_single_use_recovery_disallowed_parts`].
#[must_use]
pub fn build_base_single_use_recovery_disallowed_error(
    overrides: BaseSingleUseRecoveryDisallowedPartsOverrides,
) -> BaseSingleUseRecoveryDisallowedError {
    let parts = build_base_single_use_recovery_disallowed_parts(overrides);
    BaseSingleUseRecoveryDisallowedError {
        disposition: parts.disposition,
        error: parts.error,
        recovered_input: parts.recovered_input,
    }
}

/// Builds a [`BaseChainError`] wrapping an inner [`clock_port::error::ClockError`] from [`build_clock_error`].
#[must_use]
pub fn build_base_clock_chain_error(
    operation: ChainOperation,
    clock_operation: ClockOperationKind,
    overrides: ClockErrorConstructorParamsOverrides,
) -> BaseChainError {
    BaseChainError::new(BaseChainErrorConstructorParams {
        operation,
        detail: BaseChainErrorDetail::Clock {
            operation: clock_operation,
            source: build_clock_error(overrides),
        },
    })
}

/// Builds a [`BaseChainError`] wrapping an inner [`hashing_port::error::HashingError`] from [`build_hashing_error`].
#[must_use]
pub fn build_base_hashing_chain_error(
    operation: ChainOperation,
    overrides: HashingErrorConstructorParamsOverrides,
) -> BaseChainError {
    BaseChainError::new(BaseChainErrorConstructorParams {
        operation,
        detail: BaseChainErrorDetail::Hashing(build_hashing_error(overrides)),
    })
}

/// Builds a [`BaseChainError`] wrapping an inner [`signature_port::error::SignatureError`] from [`build_signature_error`].
#[must_use]
pub fn build_base_signature_chain_error(
    operation: ChainOperation,
    overrides: SignatureErrorConstructorParamsOverrides,
) -> BaseChainError {
    BaseChainError::new(BaseChainErrorConstructorParams {
        operation,
        detail: BaseChainErrorDetail::Signature(build_signature_error(overrides)),
    })
}

/// Builds a [`BaseChainError`] wrapping an inner [`envelope_port::error::EnvelopeError`] from [`build_envelope_error`].
#[must_use]
pub fn build_base_envelope_chain_error(
    operation: ChainOperation,
    overrides: EnvelopeErrorConstructorParamsOverrides,
) -> BaseChainError {
    BaseChainError::new(BaseChainErrorConstructorParams {
        operation,
        detail: BaseChainErrorDetail::Envelope(build_envelope_error(overrides)),
    })
}

/// Builds a [`BaseChainError`] wrapping an inner [`proof_port::error::DeliveryProofError`] from [`build_delivery_proof_error`].
#[must_use]
pub fn build_base_delivery_proof_chain_error(
    operation: ChainOperation,
    overrides: DeliveryProofErrorOverrides,
) -> BaseChainError {
    BaseChainError::new(BaseChainErrorConstructorParams {
        operation,
        detail: BaseChainErrorDetail::DeliveryProof(build_delivery_proof_error(overrides)),
    })
}

/// Builds a [`BaseChainError`] wrapping an inner [`chain_port::error::ChainError`] from [`build_chain_error`].
#[must_use]
pub fn build_base_inner_chain_error(
    operation: ChainOperation,
    overrides: ChainErrorOverrides,
) -> BaseChainError {
    BaseChainError::new(BaseChainErrorConstructorParams {
        operation,
        detail: BaseChainErrorDetail::Chain(Box::new(build_chain_error(overrides))),
    })
}
