//! Single-case async executor [`run_single_consumer_case`] for [`super::contract_consumer`].

use crate::declaration::{WalletIdentifier, WalletInput};
use crate::error::WalletDisposition;
use crate::port::WalletInvocationEnvelope;

use super::contract_fixtures::{
    materialize_presence_ticket_bytes, materialize_secret_fixture, materialize_session_auth_bytes,
    materialize_ticket_fixture,
};
use super::dispatch::call_wallet;
use super::interface::{WalletCallDeps, WalletCallParams, WalletCallPayload};
use super::interface_contract::{
    WalletConsumerContractError, WalletConsumerRegressionCase, WalletConsumerSample,
};

pub(super) async fn run_single_consumer_case(
    call_deps: &WalletCallDeps,
    identifier: WalletIdentifier,
    case: &WalletConsumerRegressionCase,
) -> Result<(), WalletConsumerContractError> {
    let check = case.check;
    match &case.sample {
        WalletConsumerSample::AdmittedBoundaryCase(admitted) => {
            let presence_ticket = match admitted.presence_ticket_bytes.as_deref() {
                Some(bytes) => {
                    Some(materialize_presence_ticket_bytes(bytes).map_err(|reason| {
                        WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                    })?)
                }
                None => None,
            };
            let session_auth_token = match admitted.session_auth_bytes.as_deref() {
                Some(bytes) => Some(materialize_session_auth_bytes(bytes).map_err(|reason| {
                    WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                })?),
                None => None,
            };
            let payload = WalletCallPayload {
                execution_context: case.execution_context,
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: admitted.plan_params.operation(),
                    session_binding: admitted.session_binding.clone(),
                    signing_request: admitted.signing_request.clone(),
                    signer_key_commitment: admitted.signer_key_commitment.clone(),
                    pq_rotation_anchor: admitted.pq_rotation_anchor.clone(),
                    presence_ticket,
                    session_auth_token,
                }),
            };
            let _output = call_wallet(
                call_deps,
                WalletCallParams {
                    identifier,
                    plan_params: admitted.plan_params.clone(),
                },
                payload,
            )
            .await
            .map_err(|err| {
                WalletConsumerContractError::AcceptedBoundOrFormRefused {
                    check,
                    disposition: err.disposition(),
                    failed_capability: err.failed_capability(),
                }
            })?;
            Ok(())
        }
        WalletConsumerSample::ExpectedValueRefusal(refusal) => {
            let (presence_ticket, expected_ticket) = match refusal.presence_ticket.as_ref() {
                Some(fixture) => {
                    let inbound = materialize_ticket_fixture(fixture).map_err(|reason| {
                        WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                    })?;
                    let expected = materialize_ticket_fixture(fixture).map_err(|reason| {
                        WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                    })?;
                    (Some(inbound), Some(expected))
                }
                None => (None, None),
            };
            let session_auth_token = match refusal.session_auth.as_ref() {
                Some(fixture) => Some(materialize_secret_fixture(fixture).map_err(|reason| {
                    WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                })?),
                None => None,
            };
            let payload = WalletCallPayload {
                execution_context: case.execution_context,
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: refusal.operation,
                    session_binding: refusal.session_binding.clone(),
                    signing_request: refusal.signing_request.clone(),
                    signer_key_commitment: refusal.signer_key_commitment.clone(),
                    pq_rotation_anchor: refusal.pq_rotation_anchor.clone(),
                    presence_ticket,
                    session_auth_token,
                }),
            };
            match call_wallet(
                call_deps,
                WalletCallParams {
                    identifier,
                    plan_params: refusal.plan_params.clone(),
                },
                payload,
            )
            .await
            {
                Ok(output) => Err(
                    WalletConsumerContractError::UnacceptedOrMalformedSucceeded {
                        check,
                        operation: output.operation,
                    },
                ),
                Err(err) => {
                    if err.disposition() != WalletDisposition::ValueRefusal {
                        return Err(WalletConsumerContractError::UnexpectedRefusalDisposition {
                            check,
                            actual_disposition: err.disposition(),
                        });
                    }
                    if let Some(expected) = expected_ticket {
                        let expected_form = expected.form_descriptor();
                        let recovered = err.into_unconsumed_presence_ticket();
                        if recovered.as_ref() != Some(&expected) {
                            return Err(
                                WalletConsumerContractError::UnconsumedPresenceTicketLostOrAltered {
                                    check,
                                    expected_form,
                                    actual_form: recovered.map(|ticket| ticket.form_descriptor()),
                                },
                            );
                        }
                    }
                    Ok(())
                }
            }
        }
    }
}
