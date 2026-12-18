//! Reusable `test-support` handed-collaborator and owned-object builders and production-signature function mocks for [`super`].

use std::fmt::{Debug, Formatter};
use std::future::ready;

use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpointOverrides, build_ipv4_peer_endpoint,
};

use crate::declaration::{
    TransportDeclaration, TransportDeclarationOverrides, TransportExecutionContext,
    TransportExecutionContextOverrides, TransportFamilyOutputOverrides, TransportFormSampleParams,
    TransportFormSampleParamsOverrides, TransportHolderScope, TransportIdentifier,
    TransportStagePlanParams, TransportStagePlanParamsOverrides, TransportTransferEnvelope,
    TransportTransferEnvelopeOverrides, build_transport_declaration,
    build_transport_execution_context, build_transport_family_output,
    build_transport_form_sample_params, build_transport_stage_plan_params,
    build_transport_transfer_envelope,
};
use crate::port::SharedTransportPort;

use super::interface::{
    TransportCallDeps, TransportCallFuture, TransportCallParams, TransportCallPayload,
    TransportMemberMap,
};
use super::interface_contract::{
    RunTransportConsumerContractDeps, RunTransportConsumerContractFuture,
    RunTransportConsumerContractParams, RunTransportConsumerContractPayload,
    RunTransportConsumerContractSuccessReturn, RunTransportProducerContractDeps,
    RunTransportProducerContractFuture, RunTransportProducerContractParams,
    RunTransportProducerContractPayload, RunTransportProducerContractSuccessReturn,
};

const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] = b"chaintorrent-transport-call-fp-k";
const DEFAULT_VERIFIED_ADMITTED_FORM_COUNT: usize = 3;
const DEFAULT_VERIFIED_OUTPUT_SAMPLE_COUNT: usize = 6;
const DEFAULT_VERIFIED_ACCEPTED_SAMPLE_COUNT: usize = 6;
const DEFAULT_VERIFIED_EXACT_BOUND_SAMPLE_COUNT: usize = 3;
const DEFAULT_VERIFIED_UNACCEPTED_REFUSAL_COUNT: usize = 4;
const DEFAULT_VERIFIED_OUT_OF_BOUNDS_REFUSAL_COUNT: usize = 3;
const DEFAULT_VERIFIED_MALFORMED_REFUSAL_COUNT: usize = 6;
const DEFAULT_VERIFIED_FINGERPRINT_CHECK_COUNT: usize = 3;

/// Optional field overrides for [`build_transport_call_deps`] (`members` is passed as a handed leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportCallDepsOverrides;

/// Builds a valid [`TransportCallDeps`] over a handed [`TransportMemberMap`] without manufacturing a stateless stub port.
#[must_use]
pub fn build_transport_call_deps(
    members: TransportMemberMap,
    overrides: TransportCallDepsOverrides,
) -> TransportCallDeps {
    let _ = overrides;
    TransportCallDeps { members }
}

/// Optional field overrides for [`build_transport_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportCallParamsOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement [`TransportStagePlanParams`].
    pub plan_params: Option<TransportStagePlanParams>,
}

/// Builds a valid [`TransportCallParams`] defaulting to [`TransportIdentifier::Rqbit`] and `AcquireVerifiedPieces` aligned with [`build_transport_call_payload`].
#[must_use]
pub fn build_transport_call_params(overrides: TransportCallParamsOverrides) -> TransportCallParams {
    TransportCallParams {
        identifier: overrides.identifier.unwrap_or(TransportIdentifier::Rqbit),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_transport_call_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportCallPayloadOverrides {
    /// Optional replacement [`TransportExecutionContext`].
    pub execution_context: Option<TransportExecutionContext>,
    /// Optional replacement [`TransportTransferEnvelope`].
    pub envelope: Option<TransportTransferEnvelope>,
}

/// Builds a valid [`TransportCallPayload`] whose default `AcquireVerifiedPieces` envelope form equals [`build_transport_call_params`]'s `plan_params.expected_input_form()`.
#[must_use]
pub fn build_transport_call_payload(
    overrides: TransportCallPayloadOverrides,
) -> TransportCallPayload {
    TransportCallPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_transport_execution_context(TransportExecutionContextOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_transport_transfer_envelope(TransportTransferEnvelopeOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_run_transport_producer_contract_deps`] (`call_deps` is passed as a handed leading parameter).
#[derive(Clone, Default)]
pub struct RunTransportProducerContractDepsOverrides {
    /// Optional replacement `Option<SharedTransportPort>` companion seeder handle.
    pub peer_seed_port: Option<Option<SharedTransportPort>>,
}

impl Debug for RunTransportProducerContractDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let override_has_port = self.peer_seed_port.as_ref().map(Option::is_some);
        f.debug_struct("RunTransportProducerContractDepsOverrides")
            .field("peer_seed_port", &override_has_port)
            .finish()
    }
}

/// Builds [`RunTransportProducerContractDeps`] over handed [`TransportCallDeps`] with optional `peer_seed_port` override.
#[must_use]
pub fn build_run_transport_producer_contract_deps(
    call_deps: TransportCallDeps,
    overrides: RunTransportProducerContractDepsOverrides,
) -> RunTransportProducerContractDeps {
    RunTransportProducerContractDeps {
        call_deps,
        peer_seed_port: overrides.peer_seed_port.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_run_transport_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportProducerContractParamsOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement [`TransportDeclaration`].
    pub declaration: Option<TransportDeclaration>,
    /// Optional replacement `Option<TransportHolderScope>`.
    pub holder_scope: Option<Option<TransportHolderScope>>,
    /// Optional replacement [`TransportFormSampleParams`].
    pub sample_params: Option<TransportFormSampleParams>,
}

/// Builds valid [`RunTransportProducerContractParams`] keeping `declaration.identifier()` aligned with `identifier` by default.
#[must_use]
pub fn build_run_transport_producer_contract_params(
    overrides: RunTransportProducerContractParamsOverrides,
) -> RunTransportProducerContractParams {
    let identifier = overrides.identifier.unwrap_or(TransportIdentifier::Rqbit);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_transport_declaration(TransportDeclarationOverrides {
            identifier: Some(identifier),
            ..Default::default()
        })
    });
    RunTransportProducerContractParams {
        identifier,
        declaration,
        holder_scope: overrides.holder_scope.unwrap_or(None),
        sample_params: overrides.sample_params.unwrap_or_else(|| {
            build_transport_form_sample_params(TransportFormSampleParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_run_transport_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunTransportProducerContractPayloadOverrides {
    /// Optional replacement [`TransportExecutionContext`].
    pub execution_context: Option<TransportExecutionContext>,
    /// Optional replacement arrival-ordered [`CandidatePeerEndpoint`] seeder endpoints.
    pub seed_peer_endpoints: Option<Vec<CandidatePeerEndpoint>>,
}

/// Builds valid [`RunTransportProducerContractPayload`] with a policy-admitted global-unicast IPv4 seeder endpoint default.
#[must_use]
pub fn build_run_transport_producer_contract_payload(
    overrides: RunTransportProducerContractPayloadOverrides,
) -> RunTransportProducerContractPayload {
    RunTransportProducerContractPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_transport_execution_context(TransportExecutionContextOverrides::default())
        }),
        seed_peer_endpoints: overrides.seed_peer_endpoints.unwrap_or_else(|| {
            vec![CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                Ipv4PeerEndpointOverrides::default(),
            ))]
        }),
    }
}

/// Optional field overrides for [`build_run_transport_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportProducerContractSuccessReturnOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement verified admitted-form count.
    pub verified_admitted_form_count: Option<usize>,
    /// Optional replacement verified output-sample count.
    pub verified_output_sample_count: Option<usize>,
}

/// Builds [`RunTransportProducerContractSuccessReturn`] with documented positive defaults.
#[must_use]
pub fn build_run_transport_producer_contract_success_return(
    overrides: RunTransportProducerContractSuccessReturnOverrides,
) -> RunTransportProducerContractSuccessReturn {
    RunTransportProducerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(TransportIdentifier::Rqbit),
        verified_admitted_form_count: overrides
            .verified_admitted_form_count
            .unwrap_or(DEFAULT_VERIFIED_ADMITTED_FORM_COUNT),
        verified_output_sample_count: overrides
            .verified_output_sample_count
            .unwrap_or(DEFAULT_VERIFIED_OUTPUT_SAMPLE_COUNT),
    }
}

/// Optional field overrides for [`build_run_transport_consumer_contract_deps`] (`call_deps` is passed as a handed leading parameter).
#[derive(Clone, Default)]
pub struct RunTransportConsumerContractDepsOverrides {
    /// Optional replacement `Option<SharedTransportPort>` companion seeder handle.
    pub peer_seed_port: Option<Option<SharedTransportPort>>,
}

impl Debug for RunTransportConsumerContractDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let override_has_port = self.peer_seed_port.as_ref().map(Option::is_some);
        f.debug_struct("RunTransportConsumerContractDepsOverrides")
            .field("peer_seed_port", &override_has_port)
            .finish()
    }
}

/// Builds [`RunTransportConsumerContractDeps`] over handed [`TransportCallDeps`] with optional `peer_seed_port` override.
#[must_use]
pub fn build_run_transport_consumer_contract_deps(
    call_deps: TransportCallDeps,
    overrides: RunTransportConsumerContractDepsOverrides,
) -> RunTransportConsumerContractDeps {
    RunTransportConsumerContractDeps {
        call_deps,
        peer_seed_port: overrides.peer_seed_port.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_run_transport_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportConsumerContractParamsOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement [`TransportDeclaration`].
    pub declaration: Option<TransportDeclaration>,
    /// Optional replacement `Option<TransportHolderScope>`.
    pub holder_scope: Option<Option<TransportHolderScope>>,
    /// Optional replacement [`TransportFormSampleParams`].
    pub sample_params: Option<TransportFormSampleParams>,
}

/// Builds valid [`RunTransportConsumerContractParams`] keeping `declaration.identifier()` aligned with `identifier` by default.
#[must_use]
pub fn build_run_transport_consumer_contract_params(
    overrides: RunTransportConsumerContractParamsOverrides,
) -> RunTransportConsumerContractParams {
    let identifier = overrides.identifier.unwrap_or(TransportIdentifier::Rqbit);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_transport_declaration(TransportDeclarationOverrides {
            identifier: Some(identifier),
            ..Default::default()
        })
    });
    RunTransportConsumerContractParams {
        identifier,
        declaration,
        holder_scope: overrides.holder_scope.unwrap_or(None),
        sample_params: overrides.sample_params.unwrap_or_else(|| {
            build_transport_form_sample_params(TransportFormSampleParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_run_transport_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunTransportConsumerContractPayloadOverrides {
    /// Optional replacement [`TransportExecutionContext`].
    pub execution_context: Option<TransportExecutionContext>,
    /// Optional replacement arrival-ordered [`CandidatePeerEndpoint`] seeder endpoints.
    pub seed_peer_endpoints: Option<Vec<CandidatePeerEndpoint>>,
    /// Optional replacement `KMAC256` PRF key byte vector.
    pub fingerprint_digest_key: Option<Vec<u8>>,
    /// Optional replacement `Option<SecretWrapper>` fingerprint secret context.
    pub fingerprint_secret_context: Option<Option<SecretWrapper>>,
}

/// Builds valid [`RunTransportConsumerContractPayload`] composing [`build_secret_wrapper`] for secret-safe fingerprinting checks.
#[must_use]
pub fn build_run_transport_consumer_contract_payload(
    overrides: RunTransportConsumerContractPayloadOverrides,
) -> RunTransportConsumerContractPayload {
    RunTransportConsumerContractPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_transport_execution_context(TransportExecutionContextOverrides::default())
        }),
        seed_peer_endpoints: overrides.seed_peer_endpoints.unwrap_or_else(|| {
            vec![CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                Ipv4PeerEndpointOverrides::default(),
            ))]
        }),
        fingerprint_digest_key: overrides
            .fingerprint_digest_key
            .unwrap_or_else(|| DEFAULT_FINGERPRINT_DIGEST_KEY.to_vec()),
        fingerprint_secret_context: overrides.fingerprint_secret_context.unwrap_or_else(|| {
            Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_run_transport_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement verified accepted-sample count.
    pub verified_accepted_sample_count: Option<usize>,
    /// Optional replacement verified exact-bound sample count.
    pub verified_exact_bound_sample_count: Option<usize>,
    /// Optional replacement verified unaccepted-refusal count.
    pub verified_unaccepted_refusal_count: Option<usize>,
    /// Optional replacement verified out-of-bounds refusal count.
    pub verified_out_of_bounds_refusal_count: Option<usize>,
    /// Optional replacement verified malformed-refusal count.
    pub verified_malformed_refusal_count: Option<usize>,
    /// Optional replacement verified fingerprint-check count.
    pub verified_fingerprint_check_count: Option<usize>,
}

/// Builds [`RunTransportConsumerContractSuccessReturn`] with documented positive defaults.
#[must_use]
pub fn build_run_transport_consumer_contract_success_return(
    overrides: RunTransportConsumerContractSuccessReturnOverrides,
) -> RunTransportConsumerContractSuccessReturn {
    RunTransportConsumerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(TransportIdentifier::Rqbit),
        verified_accepted_sample_count: overrides
            .verified_accepted_sample_count
            .unwrap_or(DEFAULT_VERIFIED_ACCEPTED_SAMPLE_COUNT),
        verified_exact_bound_sample_count: overrides
            .verified_exact_bound_sample_count
            .unwrap_or(DEFAULT_VERIFIED_EXACT_BOUND_SAMPLE_COUNT),
        verified_unaccepted_refusal_count: overrides
            .verified_unaccepted_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_UNACCEPTED_REFUSAL_COUNT),
        verified_out_of_bounds_refusal_count: overrides
            .verified_out_of_bounds_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_OUT_OF_BOUNDS_REFUSAL_COUNT),
        verified_malformed_refusal_count: overrides
            .verified_malformed_refusal_count
            .unwrap_or(DEFAULT_VERIFIED_MALFORMED_REFUSAL_COUNT),
        verified_fingerprint_check_count: overrides
            .verified_fingerprint_check_count
            .unwrap_or(DEFAULT_VERIFIED_FINGERPRINT_CHECK_COUNT),
    }
}

/// Production-signature function mock matching [`super::CallTransportFn`].
pub fn mock_call_transport<'a>(
    _deps: &'a TransportCallDeps,
    _params: TransportCallParams,
    _payload: TransportCallPayload,
) -> TransportCallFuture<'a> {
    Box::pin(ready(Ok(build_transport_family_output(
        TransportFamilyOutputOverrides::default(),
    ))))
}

/// Production-signature function mock matching [`super::RunTransportProducerContractFn`].
pub fn mock_run_transport_producer_contract<'a>(
    _deps: &'a RunTransportProducerContractDeps,
    _params: RunTransportProducerContractParams,
    _payload: RunTransportProducerContractPayload,
) -> RunTransportProducerContractFuture<'a> {
    Box::pin(ready(Ok(
        build_run_transport_producer_contract_success_return(
            RunTransportProducerContractSuccessReturnOverrides::default(),
        ),
    )))
}

/// Production-signature function mock matching [`super::RunTransportConsumerContractFn`].
pub fn mock_run_transport_consumer_contract<'a>(
    _deps: &'a RunTransportConsumerContractDeps,
    _params: RunTransportConsumerContractParams,
    _payload: RunTransportConsumerContractPayload,
) -> RunTransportConsumerContractFuture<'a> {
    Box::pin(ready(Ok(
        build_run_transport_consumer_contract_success_return(
            RunTransportConsumerContractSuccessReturnOverrides::default(),
        ),
    )))
}
