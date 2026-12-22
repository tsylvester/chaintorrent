//! Reusable `test-support` builders and standalone function mocks for producer-contract and consumer-contract runners in [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use crate::declaration::{
    WalletExecutionContext, WalletExecutionContextConstructorParamsOverrides, WalletIdentifier,
    WalletOperationKind, WalletSessionBinding, WalletSessionBindingConstructorParamsOverrides,
    WalletSigningRequest, WalletSigningRequestConstructorParamsOverrides, WalletStagePlanParams,
    WalletStagePlanParamsConstructorParamsOverrides, build_wallet_execution_context,
    build_wallet_session_binding, build_wallet_signing_request, build_wallet_stage_plan_params,
};

use super::interface::WalletCallDeps;
use super::interface_contract::{
    MIN_WALLET_CONTRACT_PROPTEST_CASES, WalletConsumerAdmittedCase, WalletConsumerContractCheck,
    WalletConsumerContractDeps, WalletConsumerContractFuture, WalletConsumerContractParams,
    WalletConsumerContractPayload, WalletConsumerContractSuccessReturn, WalletConsumerRefusalCase,
    WalletConsumerRegressionCase, WalletConsumerSample, WalletConsumerSecretFixture,
    WalletConsumerTicketFixture, WalletProducerContractCheck, WalletProducerContractDeps,
    WalletProducerContractFuture, WalletProducerContractParams, WalletProducerContractPayload,
    WalletProducerContractSuccessReturn, WalletProducerRegressionCase,
};
use super::mock::{WalletCallDepsOverrides, build_wallet_call_deps};

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x42_u8; 32];
const DEFAULT_PRESENCE_TICKET_BYTES: [u8; 16] = [0x7A_u8; 16];
const DEFAULT_SESSION_AUTH_BYTES: [u8; 16] = [0x5B_u8; 16];

/// Optional field overrides for [`build_wallet_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct WalletProducerContractDepsOverrides {
    /// Optional replacement family call dependencies.
    pub call_deps: Option<WalletCallDeps>,
}

/// Builds a [`WalletProducerContractDeps`].
#[must_use]
pub fn build_wallet_producer_contract_deps(
    overrides: WalletProducerContractDepsOverrides,
) -> WalletProducerContractDeps {
    WalletProducerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_wallet_call_deps(WalletCallDepsOverrides::default())),
    }
}

/// Optional field overrides for [`build_wallet_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletProducerContractParamsOverrides {
    /// Optional replacement target member identifier.
    pub identifier: Option<WalletIdentifier>,
    /// Optional replacement seeded case count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`WalletProducerContractParams`].
#[must_use]
pub fn build_wallet_producer_contract_params(
    overrides: WalletProducerContractParamsOverrides,
) -> WalletProducerContractParams {
    WalletProducerContractParams {
        identifier: overrides.identifier.unwrap_or(WalletIdentifier::Eip1193),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(MIN_WALLET_CONTRACT_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_wallet_producer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletProducerRegressionCaseOverrides {
    /// Optional replacement producer check identifier.
    pub check: Option<WalletProducerContractCheck>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<WalletStagePlanParams>,
    /// Optional replacement execution context.
    pub execution_context: Option<WalletExecutionContext>,
    /// Optional replacement session binding.
    pub session_binding: Option<WalletSessionBinding>,
    /// Optional replacement optional signing request.
    pub signing_request: Option<Option<WalletSigningRequest>>,
    /// Optional replacement optional signer handshake key commitment.
    pub signer_key_commitment: Option<Option<HandshakeKeyCommitment>>,
    /// Optional replacement optional post-quantum anchor commitment.
    pub pq_rotation_anchor: Option<Option<PqKeyCommitment>>,
    /// Optional replacement optional presence-ticket bytes.
    pub presence_ticket_bytes: Option<Option<Vec<u8>>>,
    /// Optional replacement optional transport verification secret bytes.
    pub session_auth_bytes: Option<Option<Vec<u8>>>,
}

/// Builds a valid [`WalletProducerRegressionCase`].
#[must_use]
pub fn build_wallet_producer_regression_case(
    overrides: WalletProducerRegressionCaseOverrides,
) -> WalletProducerRegressionCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides::default())
    });
    let default_signing_request = plan_params.expected_signing_request_form().map(|req_form| {
        build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
            form_descriptor: Some(req_form),
            view: None,
        })
    });
    WalletProducerRegressionCase {
        check: overrides
            .check
            .unwrap_or(WalletProducerContractCheck::SignExplicitNonceIntentOutput),
        session_binding: overrides.session_binding.unwrap_or_else(|| {
            build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
                form_descriptor: Some(plan_params.expected_session_form()),
                view: None,
            })
        }),
        signing_request: overrides.signing_request.unwrap_or(default_signing_request),
        plan_params,
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_wallet_execution_context(
                WalletExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or(None),
        pq_rotation_anchor: overrides.pq_rotation_anchor.unwrap_or(None),
        presence_ticket_bytes: overrides.presence_ticket_bytes.unwrap_or(None),
        session_auth_bytes: overrides.session_auth_bytes.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_wallet_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletProducerContractPayloadOverrides {
    /// Optional replacement optional connected active session binding.
    pub active_session: Option<Option<WalletSessionBinding>>,
    /// Optional replacement regression case sequence.
    pub regression_cases: Option<Vec<WalletProducerRegressionCase>>,
}

/// Builds a [`WalletProducerContractPayload`].
#[must_use]
pub fn build_wallet_producer_contract_payload(
    overrides: WalletProducerContractPayloadOverrides,
) -> WalletProducerContractPayload {
    WalletProducerContractPayload {
        active_session: overrides.active_session.unwrap_or(None),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_wallet_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletProducerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<u32>,
}

/// Builds a [`WalletProducerContractSuccessReturn`].
#[must_use]
pub fn build_wallet_producer_contract_success_return(
    overrides: WalletProducerContractSuccessReturnOverrides,
) -> WalletProducerContractSuccessReturn {
    WalletProducerContractSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(MIN_WALLET_CONTRACT_PROPTEST_CASES),
    }
}

/// Standalone function mock implementing [`super::WalletProducerContractFn`] with identical signature and zero extra parameters.
pub fn mock_run_wallet_producer_contract<'a>(
    _deps: &'a WalletProducerContractDeps,
    _params: WalletProducerContractParams,
    _payload: WalletProducerContractPayload,
) -> WalletProducerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_wallet_producer_contract_success_return(
            WalletProducerContractSuccessReturnOverrides::default(),
        ))
    })
}

/// Optional field overrides for [`build_wallet_consumer_ticket_fixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletConsumerTicketFixtureOverrides {
    /// Optional replacement single-use form descriptor.
    pub form_descriptor: Option<SingleUseFormDescriptor>,
    /// Optional replacement raw single-use payload bytes.
    pub payload_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`WalletConsumerTicketFixture`] defaulting to a `16`-byte `PresenceConfirmationNonce`.
#[must_use]
pub fn build_wallet_consumer_ticket_fixture(
    overrides: WalletConsumerTicketFixtureOverrides,
) -> WalletConsumerTicketFixture {
    let payload_bytes = overrides
        .payload_bytes
        .unwrap_or_else(|| DEFAULT_PRESENCE_TICKET_BYTES.to_vec());
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: payload_bytes.len(),
            });
    WalletConsumerTicketFixture {
        form_descriptor,
        payload_bytes,
    }
}

/// Optional field overrides for [`build_wallet_consumer_secret_fixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletConsumerSecretFixtureOverrides {
    /// Optional replacement secret form descriptor.
    pub form_descriptor: Option<SecretFormDescriptor>,
    /// Optional replacement raw secret bytes.
    pub secret_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`WalletConsumerSecretFixture`] defaulting to a `16`-byte `VerificationSecret`.
#[must_use]
pub fn build_wallet_consumer_secret_fixture(
    overrides: WalletConsumerSecretFixtureOverrides,
) -> WalletConsumerSecretFixture {
    let secret_bytes = overrides
        .secret_bytes
        .unwrap_or_else(|| DEFAULT_SESSION_AUTH_BYTES.to_vec());
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: secret_bytes.len(),
            });
    WalletConsumerSecretFixture {
        form_descriptor,
        secret_bytes,
    }
}

/// Optional field overrides for [`build_wallet_consumer_admitted_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletConsumerAdmittedCaseOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<WalletStagePlanParams>,
    /// Optional replacement session binding.
    pub session_binding: Option<WalletSessionBinding>,
    /// Optional replacement optional signing request.
    pub signing_request: Option<Option<WalletSigningRequest>>,
    /// Optional replacement optional signer handshake key commitment.
    pub signer_key_commitment: Option<Option<HandshakeKeyCommitment>>,
    /// Optional replacement optional post-quantum anchor commitment.
    pub pq_rotation_anchor: Option<Option<PqKeyCommitment>>,
    /// Optional replacement optional presence-ticket bytes.
    pub presence_ticket_bytes: Option<Option<Vec<u8>>>,
    /// Optional replacement optional session-auth bytes.
    pub session_auth_bytes: Option<Option<Vec<u8>>>,
}

/// Builds a valid [`WalletConsumerAdmittedCase`].
#[must_use]
pub fn build_wallet_consumer_admitted_case(
    overrides: WalletConsumerAdmittedCaseOverrides,
) -> WalletConsumerAdmittedCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides::default())
    });
    let default_signing_request = plan_params.expected_signing_request_form().map(|req_form| {
        build_wallet_signing_request(WalletSigningRequestConstructorParamsOverrides {
            form_descriptor: Some(req_form),
            view: None,
        })
    });
    WalletConsumerAdmittedCase {
        session_binding: overrides.session_binding.unwrap_or_else(|| {
            build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
                form_descriptor: Some(plan_params.expected_session_form()),
                view: None,
            })
        }),
        signing_request: overrides.signing_request.unwrap_or(default_signing_request),
        plan_params,
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or(None),
        pq_rotation_anchor: overrides.pq_rotation_anchor.unwrap_or(None),
        presence_ticket_bytes: overrides.presence_ticket_bytes.unwrap_or(None),
        session_auth_bytes: overrides.session_auth_bytes.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_wallet_consumer_refusal_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletConsumerRefusalCaseOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<WalletStagePlanParams>,
    /// Optional replacement input operation kind.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement session binding.
    pub session_binding: Option<WalletSessionBinding>,
    /// Optional replacement optional signing request.
    pub signing_request: Option<Option<WalletSigningRequest>>,
    /// Optional replacement optional signer handshake key commitment.
    pub signer_key_commitment: Option<Option<HandshakeKeyCommitment>>,
    /// Optional replacement optional post-quantum anchor commitment.
    pub pq_rotation_anchor: Option<Option<PqKeyCommitment>>,
    /// Optional replacement optional presence-ticket fixture.
    pub presence_ticket: Option<Option<WalletConsumerTicketFixture>>,
    /// Optional replacement optional session-auth secret fixture.
    pub session_auth: Option<Option<WalletConsumerSecretFixture>>,
}

/// Builds a [`WalletConsumerRefusalCase`] defaulting to a mismatched input operation with a valid recoverable `presence_ticket`.
#[must_use]
pub fn build_wallet_consumer_refusal_case(
    overrides: WalletConsumerRefusalCaseOverrides,
) -> WalletConsumerRefusalCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides::default())
    });
    let default_operation = match plan_params.operation() {
        WalletOperationKind::InspectActiveSession => WalletOperationKind::SignExplicitNonceIntent,
        WalletOperationKind::SignExplicitNonceIntent => WalletOperationKind::InspectActiveSession,
    };
    WalletConsumerRefusalCase {
        operation: overrides.operation.unwrap_or(default_operation),
        session_binding: overrides.session_binding.unwrap_or_else(|| {
            build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
                form_descriptor: Some(plan_params.expected_session_form()),
                view: None,
            })
        }),
        signing_request: overrides.signing_request.unwrap_or(None),
        plan_params,
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or(None),
        pq_rotation_anchor: overrides.pq_rotation_anchor.unwrap_or(None),
        presence_ticket: overrides.presence_ticket.unwrap_or_else(|| {
            Some(build_wallet_consumer_ticket_fixture(
                WalletConsumerTicketFixtureOverrides::default(),
            ))
        }),
        session_auth: overrides.session_auth.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_wallet_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletConsumerRegressionCaseOverrides {
    /// Optional replacement consumer check identifier.
    pub check: Option<WalletConsumerContractCheck>,
    /// Optional replacement execution context.
    pub execution_context: Option<WalletExecutionContext>,
    /// Optional replacement consumer sample sum.
    pub sample: Option<WalletConsumerSample>,
}

/// Builds a valid [`WalletConsumerRegressionCase`].
#[must_use]
pub fn build_wallet_consumer_regression_case(
    overrides: WalletConsumerRegressionCaseOverrides,
) -> WalletConsumerRegressionCase {
    WalletConsumerRegressionCase {
        check: overrides
            .check
            .unwrap_or(WalletConsumerContractCheck::UnacceptedDescriptorVariantsRefused),
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_wallet_execution_context(
                WalletExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        sample: overrides.sample.unwrap_or_else(|| {
            WalletConsumerSample::ExpectedValueRefusal(Box::new(
                build_wallet_consumer_refusal_case(WalletConsumerRefusalCaseOverrides::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_wallet_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct WalletConsumerContractDepsOverrides {
    /// Optional replacement family call dependencies.
    pub call_deps: Option<WalletCallDeps>,
}

/// Builds a [`WalletConsumerContractDeps`].
#[must_use]
pub fn build_wallet_consumer_contract_deps(
    overrides: WalletConsumerContractDepsOverrides,
) -> WalletConsumerContractDeps {
    WalletConsumerContractDeps {
        call_deps: overrides
            .call_deps
            .unwrap_or_else(|| build_wallet_call_deps(WalletCallDepsOverrides::default())),
    }
}

/// Optional field overrides for [`build_wallet_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletConsumerContractParamsOverrides {
    /// Optional replacement target member identifier.
    pub identifier: Option<WalletIdentifier>,
    /// Optional replacement seeded case count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds a valid [`WalletConsumerContractParams`].
#[must_use]
pub fn build_wallet_consumer_contract_params(
    overrides: WalletConsumerContractParamsOverrides,
) -> WalletConsumerContractParams {
    WalletConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(WalletIdentifier::Eip1193),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(MIN_WALLET_CONTRACT_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_wallet_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletConsumerContractPayloadOverrides {
    /// Optional replacement optional connected active session binding.
    pub active_session: Option<Option<WalletSessionBinding>>,
    /// Optional replacement regression case sequence.
    pub regression_cases: Option<Vec<WalletConsumerRegressionCase>>,
}

/// Builds a [`WalletConsumerContractPayload`].
#[must_use]
pub fn build_wallet_consumer_contract_payload(
    overrides: WalletConsumerContractPayloadOverrides,
) -> WalletConsumerContractPayload {
    WalletConsumerContractPayload {
        active_session: overrides.active_session.unwrap_or(None),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_wallet_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<u32>,
}

/// Builds a [`WalletConsumerContractSuccessReturn`].
#[must_use]
pub fn build_wallet_consumer_contract_success_return(
    overrides: WalletConsumerContractSuccessReturnOverrides,
) -> WalletConsumerContractSuccessReturn {
    WalletConsumerContractSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(MIN_WALLET_CONTRACT_PROPTEST_CASES),
    }
}

/// Standalone function mock implementing [`super::WalletConsumerContractFn`] with identical signature and zero extra parameters.
pub fn mock_run_wallet_consumer_contract<'a>(
    _deps: &'a WalletConsumerContractDeps,
    _params: WalletConsumerContractParams,
    _payload: WalletConsumerContractPayload,
) -> WalletConsumerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_wallet_consumer_contract_success_return(
            WalletConsumerContractSuccessReturnOverrides::default(),
        ))
    })
}
