//! Reusable `test-support` builders and production-typed function mocks for [`super`].

use std::future::ready;

use crate::declaration::{
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherIdentifier,
    AtRestCipherPlanParams, AtRestContextFormDescriptor, AtRestInputSlotForms,
};
use crate::port::{
    AtRestCipherCallFuture, AtRestCipherOutput, AtRestCipherPayload,
    AtRestCipherPortParamsOverrides, build_at_rest_cipher_port_params, build_at_rest_seal_output,
};

use super::interface::{
    AtRestCipherCallDeps, AtRestCipherCallParams, AtRestCipherPortBindings,
    AtRestConsumerContractDeps, AtRestConsumerContractFuture, AtRestConsumerContractParams,
    AtRestConsumerContractPayload, AtRestConsumerContractSuccessReturn,
    AtRestConsumerRegressionCase, AtRestProducerContractDeps, AtRestProducerContractFuture,
    AtRestProducerContractParams, AtRestProducerContractPayload,
    AtRestProducerContractSuccessReturn,
};

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x3C_u8; 32];

/// Fieldless overrides struct for handed-collaborator builder [`build_at_rest_cipher_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestCipherCallDepsOverrides;

/// Builds [`AtRestCipherCallDeps`] from caller-injected [`AtRestCipherPortBindings`], keeping `call` acyclic above downstream `port_substitute`.
#[must_use]
pub fn build_at_rest_cipher_call_deps(
    members: AtRestCipherPortBindings,
    _overrides: AtRestCipherCallDepsOverrides,
) -> AtRestCipherCallDeps {
    AtRestCipherCallDeps { members }
}

/// Optional field overrides for [`build_at_rest_cipher_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtRestCipherCallParamsOverrides {
    /// Optional replacement [`AtRestCipherIdentifier`].
    pub identifier: Option<AtRestCipherIdentifier>,
    /// Optional replacement [`AtRestCipherPlanParams`].
    pub plan_params: Option<AtRestCipherPlanParams>,
    /// Optional replacement [`AtRestInputSlotForms`].
    pub expected_input_slots: Option<AtRestInputSlotForms>,
}

/// Builds a valid [`AtRestCipherCallParams`] with `plan_params` and `expected_input_slots` aligned by operation and purpose.
#[must_use]
pub fn build_at_rest_cipher_call_params(
    overrides: AtRestCipherCallParamsOverrides,
) -> AtRestCipherCallParams {
    let port_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: overrides.plan_params,
        expected_input_slots: overrides.expected_input_slots,
    });
    AtRestCipherCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(AtRestCipherIdentifier::Aes256Gcm),
        plan_params: port_params.plan_params,
        expected_input_slots: port_params.expected_input_slots,
    }
}

/// Fieldless overrides struct for handed-collaborator builder [`build_at_rest_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestProducerContractDepsOverrides;

/// Builds [`AtRestProducerContractDeps`] from caller-injected [`AtRestCipherCallDeps`].
#[must_use]
pub fn build_at_rest_producer_contract_deps(
    call_deps: AtRestCipherCallDeps,
    _overrides: AtRestProducerContractDepsOverrides,
) -> AtRestProducerContractDeps {
    AtRestProducerContractDeps { call_deps }
}

/// Optional field overrides for [`build_at_rest_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestProducerContractParamsOverrides {
    /// Optional replacement [`AtRestCipherIdentifier`].
    pub identifier: Option<AtRestCipherIdentifier>,
    /// Optional replacement [`AtRestCipherDeclaration`].
    pub declaration: Option<AtRestCipherDeclaration>,
    /// Optional replacement positive per-form case count.
    pub cases_per_form: Option<u32>,
}

/// Builds a valid [`AtRestProducerContractParams`] defaulting `declaration` via infallible [`AtRestCipherDeclaration::canonical_for_member`].
#[must_use]
pub fn build_at_rest_producer_contract_params(
    overrides: AtRestProducerContractParamsOverrides,
) -> AtRestProducerContractParams {
    let identifier = overrides
        .identifier
        .unwrap_or(AtRestCipherIdentifier::Aes256Gcm);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
            identifier,
        })
    });
    AtRestProducerContractParams {
        identifier,
        declaration,
        cases_per_form: overrides.cases_per_form.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_at_rest_producer_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestProducerContractPayloadOverrides {
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`AtRestProducerContractPayload`] with a deterministic non-zero `32`-byte seed.
#[must_use]
pub fn build_at_rest_producer_contract_payload(
    overrides: AtRestProducerContractPayloadOverrides,
) -> AtRestProducerContractPayload {
    AtRestProducerContractPayload {
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_at_rest_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestProducerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`AtRestProducerContractSuccessReturn`] defaulting to `1` verified case.
#[must_use]
pub fn build_at_rest_producer_contract_success_return(
    overrides: AtRestProducerContractSuccessReturnOverrides,
) -> AtRestProducerContractSuccessReturn {
    AtRestProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Fieldless overrides struct for handed-collaborator builder [`build_at_rest_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestConsumerContractDepsOverrides;

/// Builds [`AtRestConsumerContractDeps`] from caller-injected [`AtRestCipherCallDeps`].
#[must_use]
pub fn build_at_rest_consumer_contract_deps(
    call_deps: AtRestCipherCallDeps,
    _overrides: AtRestConsumerContractDepsOverrides,
) -> AtRestConsumerContractDeps {
    AtRestConsumerContractDeps { call_deps }
}

/// Optional field overrides for [`build_at_rest_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestConsumerRegressionCaseOverrides {
    /// Optional replacement [`AtRestContextFormDescriptor`].
    pub context_form: Option<AtRestContextFormDescriptor>,
    /// Optional replacement corrupted associated-data context bytes.
    pub corrupted_context_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`AtRestConsumerRegressionCase`] defaulting to a truncated `HolderKeyringRootEvm` frame.
#[must_use]
pub fn build_at_rest_consumer_regression_case(
    overrides: AtRestConsumerRegressionCaseOverrides,
) -> AtRestConsumerRegressionCase {
    AtRestConsumerRegressionCase {
        context_form: overrides
            .context_form
            .unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm),
        corrupted_context_bytes: overrides
            .corrupted_context_bytes
            .unwrap_or_else(|| vec![0_u8]),
    }
}

/// Optional field overrides for [`build_at_rest_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestConsumerContractParamsOverrides {
    /// Optional replacement [`AtRestCipherIdentifier`].
    pub identifier: Option<AtRestCipherIdentifier>,
    /// Optional replacement [`AtRestCipherDeclaration`].
    pub declaration: Option<AtRestCipherDeclaration>,
    /// Optional replacement positive per-form case count.
    pub cases_per_form: Option<u32>,
}

/// Builds a valid [`AtRestConsumerContractParams`] defaulting `declaration` via infallible [`AtRestCipherDeclaration::canonical_for_member`].
#[must_use]
pub fn build_at_rest_consumer_contract_params(
    overrides: AtRestConsumerContractParamsOverrides,
) -> AtRestConsumerContractParams {
    let identifier = overrides
        .identifier
        .unwrap_or(AtRestCipherIdentifier::Aes256Gcm);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
            identifier,
        })
    });
    AtRestConsumerContractParams {
        identifier,
        declaration,
        cases_per_form: overrides.cases_per_form.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_at_rest_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestConsumerContractPayloadOverrides {
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement ordered persisted regression fixtures.
    pub regressions: Option<Vec<AtRestConsumerRegressionCase>>,
}

/// Builds a valid [`AtRestConsumerContractPayload`] with deterministic seed and empty regression list by default.
#[must_use]
pub fn build_at_rest_consumer_contract_payload(
    overrides: AtRestConsumerContractPayloadOverrides,
) -> AtRestConsumerContractPayload {
    AtRestConsumerContractPayload {
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        regressions: overrides.regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_at_rest_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`AtRestConsumerContractSuccessReturn`] defaulting to `1` verified case.
#[must_use]
pub fn build_at_rest_consumer_contract_success_return(
    overrides: AtRestConsumerContractSuccessReturnOverrides,
) -> AtRestConsumerContractSuccessReturn {
    AtRestConsumerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Production-typed function mock matching [`super::AtRestCipherCallFn`] with zero extra parameters.
pub fn mock_call_at_rest_cipher<'a>(
    _deps: &'a AtRestCipherCallDeps,
    _params: AtRestCipherCallParams,
    _payload: AtRestCipherPayload,
) -> AtRestCipherCallFuture<'a> {
    Box::pin(ready(Ok(AtRestCipherOutput::SealedCiphertext(
        build_at_rest_seal_output(Default::default()),
    ))))
}

/// Production-typed function mock matching [`super::AtRestProducerContractFn`] with zero extra parameters.
pub fn mock_run_at_rest_cipher_producer_contract<'a>(
    _deps: &'a AtRestProducerContractDeps,
    _params: AtRestProducerContractParams,
    _payload: AtRestProducerContractPayload,
) -> AtRestProducerContractFuture<'a> {
    Box::pin(ready(Ok(build_at_rest_producer_contract_success_return(
        Default::default(),
    ))))
}

/// Production-typed function mock matching [`super::AtRestConsumerContractFn`] with zero extra parameters.
pub fn mock_run_at_rest_cipher_consumer_contract<'a>(
    _deps: &'a AtRestConsumerContractDeps,
    _params: AtRestConsumerContractParams,
    _payload: AtRestConsumerContractPayload,
) -> AtRestConsumerContractFuture<'a> {
    Box::pin(ready(Ok(build_at_rest_consumer_contract_success_return(
        Default::default(),
    ))))
}
