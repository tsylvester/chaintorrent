//! Reusable four-slot port-contract runner [`run_publisher_proof_port_contract`] executed over [`super::InMemoryPublisherProofPortSubstitute`] and real `Provenance` / `MaintainerOauth` adapters (`PC-01`, `PC-02`, `PC-03`).

use crate::acceptance::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    admit_publisher_proof_composition,
};
use crate::call::{PublisherProofCallParams, PublisherProofCallPayload, call_publisher_proof};
use crate::declaration::{PublisherProofEvidenceReceiptParams, PublisherProofVerdictReceiptParams};
use crate::error::PublisherProofDisposition;
use crate::port::{PublisherProofPortParams, PublisherProofPortPayload};

use super::contract_checks::{
    assert_error_no_leak, assert_no_diagnostic_leak, check_outer_edge_scenarios,
    check_strength_and_posture, check_unselected_and_cancel_drop, extract_oauth_token_bytes,
    verify_verdict_invariants,
};
use super::interface::{PublisherProofOuterEdgeScenario, PublisherProofPortContractCheck};
use super::interface_contract::{
    PublisherProofPortContractDeps, PublisherProofPortContractError,
    PublisherProofPortContractFuture, PublisherProofPortContractParams,
    PublisherProofPortContractPayload, PublisherProofPortContractSuccessReturn,
    RunPublisherProofPortContractFn,
};

/// Reusable four-slot port-contract runner verifying valid proofs, idempotent repeatability, secret-free diagnostics, strength/availability precedence, authority-posture separation, revoked/invalid refusals, outer-edge scenarios, unselected-identifier refusal, and cancel-safe drop strictly over `dyn IPublisherProofPort` handles (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, BRANCH-PORT-CONTRACT-MEMBER-NOT-REGISTERED
/// // Contract: run_publisher_proof_port_contract fails closed with MemberNotRegistered when the target identifier is absent from deps.call_deps.members.
/// // Arrange: empty PublisherProofPortContractDeps, Provenance params, and default non-empty payload.
/// // Act: invoke run_publisher_proof_port_contract and poll the returned Send future to Ready.
/// // Assert: returns Err(PublisherProofPortContractError::MemberNotRegistered { identifier: Provenance }).
/// use std::task::{Context, Poll, Waker};
///
/// use publisher_proof_port::declaration::PublisherProofIdentifier;
/// use publisher_proof_port::port_substitute::{
///     PublisherProofPortContractDepsOverrides, PublisherProofPortContractError,
///     PublisherProofPortContractParamsOverrides, PublisherProofPortContractPayloadOverrides,
///     build_publisher_proof_port_contract_deps, build_publisher_proof_port_contract_params,
///     build_publisher_proof_port_contract_payload, run_publisher_proof_port_contract,
/// };
///
/// // Arrange
/// let deps = build_publisher_proof_port_contract_deps(
///     PublisherProofPortContractDepsOverrides::default(),
/// );
/// let params = build_publisher_proof_port_contract_params(
///     PublisherProofPortContractParamsOverrides::default(),
/// );
/// let payload = build_publisher_proof_port_contract_payload(
///     PublisherProofPortContractPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_publisher_proof_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("port contract future unexpectedly returned Pending"),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(PublisherProofPortContractError::MemberNotRegistered {
///         identifier: PublisherProofIdentifier::Provenance,
///     })
/// );
/// ```
pub fn run_publisher_proof_port_contract<'a>(
    deps: &'a PublisherProofPortContractDeps,
    params: PublisherProofPortContractParams,
    payload: PublisherProofPortContractPayload,
) -> PublisherProofPortContractFuture<'a> {
    Box::pin(async move {
        let Some(registered) = deps.call_deps.members.get(&params.identifier) else {
            return Err(PublisherProofPortContractError::MemberNotRegistered {
                identifier: params.identifier,
            });
        };
        if registered.declaration.identifier() != params.identifier {
            return Err(PublisherProofPortContractError::MemberNotRegistered {
                identifier: params.identifier,
            });
        }

        if payload.valid_cases.is_empty() {
            return Err(PublisherProofPortContractError::EmptyValidCases);
        }
        if payload.revoked_or_invalid_cases.is_empty() {
            return Err(PublisherProofPortContractError::EmptyRefusalCases);
        }
        for scenario in PublisherProofOuterEdgeScenario::ALL {
            if !deps.outer_edge_refusal_ports.contains_key(&scenario) {
                return Err(
                    PublisherProofPortContractError::MissingOuterEdgeScenarioPort { scenario },
                );
            }
        }

        let mut valid_cases_verified = 0_usize;
        let mut first_token_bytes = Vec::new();

        for (index, case) in payload.valid_cases.iter().enumerate() {
            let check = PublisherProofPortContractCheck::ValidVerification;
            let evidence_form = case.evidence.form_descriptor();
            let accepted = admit_publisher_proof_composition(
                &PublisherProofAcceptanceDeps {},
                PublisherProofAcceptanceParams {
                    declaration: registered.declaration.clone(),
                    plan_params: case.plan_params,
                },
                PublisherProofAcceptancePayload { evidence_form },
            )
            .map_err(|_| PublisherProofPortContractError::ValidCaseRejected {
                check,
                evidence_form,
                disposition: PublisherProofDisposition::ValueRefusal,
            })?;

            let evidence_view = case
                .evidence
                .decode_receipt(PublisherProofEvidenceReceiptParams {
                    accepted_form: accepted.evidence_form,
                })
                .map_err(
                    |_| PublisherProofPortContractError::VerdictInvariantViolation {
                        check,
                        expected_form: accepted.verdict_form,
                    },
                )?;
            let token_bytes = extract_oauth_token_bytes(&evidence_view);
            if index == 0 {
                first_token_bytes = token_bytes.to_vec();
            }

            let call_payload = PublisherProofCallPayload {
                idempotency_key: payload.idempotency_key,
                evidence: case.evidence.clone(),
            };
            assert_no_diagnostic_leak(check, &format!("{call_payload:?}"), token_bytes)?;

            let verdict = match call_publisher_proof(
                &deps.call_deps,
                PublisherProofCallParams {
                    identifier: params.identifier,
                    plan_params: case.plan_params,
                },
                call_payload,
            )
            .await
            {
                Ok(verdict) => verdict,
                Err(error) => {
                    assert_error_no_leak(check, &error, token_bytes)?;
                    return Err(PublisherProofPortContractError::ValidCaseRejected {
                        check,
                        evidence_form,
                        disposition: error.disposition(),
                    });
                }
            };
            assert_no_diagnostic_leak(check, &format!("{verdict:?}"), token_bytes)?;

            let verdict_view = verdict
                .decode_receipt(PublisherProofVerdictReceiptParams {
                    accepted_form: accepted.verdict_form,
                })
                .map_err(
                    |error| PublisherProofPortContractError::VerdictDecodeFailed {
                        check,
                        expected_form: accepted.verdict_form,
                        error,
                    },
                )?;

            verify_verdict_invariants(
                check,
                accepted.verdict_form,
                accepted.effective_max_proof_validity_window_seconds,
                case.expected_min_covered_versions,
                &evidence_view,
                &verdict_view,
            )?;

            let repeat_check = PublisherProofPortContractCheck::IdempotentRepeatability;
            let repeat_verdict = match registered
                .port
                .verify_proof(
                    PublisherProofPortParams {
                        plan_params: case.plan_params,
                    },
                    PublisherProofPortPayload {
                        idempotency_key: payload.idempotency_key,
                        evidence: case.evidence.clone(),
                    },
                )
                .await
            {
                Ok(repeat_verdict) => repeat_verdict,
                Err(error) => {
                    assert_error_no_leak(repeat_check, &error, token_bytes)?;
                    return Err(PublisherProofPortContractError::ValidCaseRejected {
                        check: repeat_check,
                        evidence_form,
                        disposition: error.disposition(),
                    });
                }
            };
            assert_no_diagnostic_leak(repeat_check, &format!("{repeat_verdict:?}"), token_bytes)?;
            if repeat_verdict != verdict {
                return Err(
                    PublisherProofPortContractError::NonDeterministicRepeatVerdict {
                        evidence_form,
                    },
                );
            }

            valid_cases_verified = valid_cases_verified.saturating_add(1);
        }

        check_strength_and_posture(
            &deps.call_deps,
            registered,
            params.identifier,
            payload.idempotency_key,
            &payload.valid_cases,
            &first_token_bytes,
        )
        .await?;

        let mut refusal_cases_verified = 0_usize;
        let refusal_check = PublisherProofPortContractCheck::RevokedAndInvalidRefusal;
        for case in &payload.revoked_or_invalid_cases {
            let evidence_form = case.evidence.form_descriptor();
            let decoded_token = case
                .evidence
                .decode_receipt(PublisherProofEvidenceReceiptParams {
                    accepted_form: evidence_form,
                })
                .ok();
            let token_bytes = decoded_token
                .as_ref()
                .map_or(&[][..], extract_oauth_token_bytes);

            match call_publisher_proof(
                &deps.call_deps,
                PublisherProofCallParams {
                    identifier: params.identifier,
                    plan_params: case.plan_params,
                },
                PublisherProofCallPayload {
                    idempotency_key: payload.idempotency_key,
                    evidence: case.evidence.clone(),
                },
            )
            .await
            {
                Ok(_) => {
                    return Err(PublisherProofPortContractError::InvalidCaseAdmitted {
                        check: refusal_check,
                        evidence_form,
                    });
                }
                Err(error) => {
                    assert_error_no_leak(refusal_check, &error, token_bytes)?;
                    if error.disposition() != PublisherProofDisposition::ValueRefusal {
                        return Err(
                            PublisherProofPortContractError::UnexpectedFailureDisposition {
                                check: refusal_check,
                                expected_disposition: PublisherProofDisposition::ValueRefusal,
                                actual_disposition: error.disposition(),
                            },
                        );
                    }
                }
            }
            refusal_cases_verified = refusal_cases_verified.saturating_add(1);
        }

        let first_valid = &payload.valid_cases[0];
        let outer_edge_scenarios_verified = check_outer_edge_scenarios(
            &deps.outer_edge_refusal_ports,
            payload.idempotency_key,
            first_valid,
            &first_token_bytes,
        )
        .await?;

        check_unselected_and_cancel_drop(
            registered,
            params.identifier,
            payload.idempotency_key,
            first_valid,
            &first_token_bytes,
        )
        .await?;

        Ok(PublisherProofPortContractSuccessReturn {
            identifier: params.identifier,
            valid_cases_verified,
            refusal_cases_verified,
            outer_edge_scenarios_verified,
        })
    })
}

const _: RunPublisherProofPortContractFn = run_publisher_proof_port_contract;
