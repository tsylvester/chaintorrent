//! Reusable async `test-support` port-contract runner (`run_artifact_verifier_port_contract`) for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use subtle::ConstantTimeEq as _;

use crate::call::{
    ArtifactVerifierAcceptedContractCase, ArtifactVerifierCallDeps, ArtifactVerifierCallParams,
    ArtifactVerifierCallPayload, ArtifactVerifierConsumerContractDeps,
    ArtifactVerifierConsumerContractParams, ArtifactVerifierInputDecodeFailure,
    ArtifactVerifierProducerContractDeps, ArtifactVerifierProducerContractError,
    ArtifactVerifierProducerContractParams, ArtifactVerifierProducerContractPayload,
    ArtifactVerifierValueRefusalContractCase, call_artifact_verifier,
    run_artifact_verifier_consumer_contract, run_artifact_verifier_producer_contract,
};
use crate::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactVerifierIdentifier,
    SignedArtifactBundleReceiptParams, SignerTimestampDecision, TrustedSignerKeyId,
    TrustedSignerKeyIdConstructorParams,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
    ArtifactVerifierRefusalDetail,
};

use super::interface::{ArtifactVerifierPortContractCaseGroup, KeyFingerprintTrackingExpectation};
use super::interface_contract::{
    ArtifactVerifierKeyReplayContractCase, ArtifactVerifierPortContractDeps,
    ArtifactVerifierPortContractError, ArtifactVerifierPortContractFuture,
    ArtifactVerifierPortContractParams, ArtifactVerifierPortContractPayload,
    ArtifactVerifierPortContractSuccessReturn,
};

struct ExpectedTicketSnapshot {
    form: SingleUseFormDescriptor,
    bytes: Vec<u8>,
}

struct PortContractStepFailure {
    error: Box<ArtifactVerifierPortContractError>,
}

impl PortContractStepFailure {
    fn new(error: ArtifactVerifierPortContractError) -> Self {
        Self {
            error: Box::new(error),
        }
    }

    fn into_inner(self) -> ArtifactVerifierPortContractError {
        *self.error
    }
}

struct RefusalCallCheck<'a> {
    call_deps: &'a ArtifactVerifierCallDeps,
    verifier: ArtifactVerifierIdentifier,
    group: ArtifactVerifierPortContractCaseGroup,
    case_index: usize,
    case: ArtifactVerifierValueRefusalContractCase,
}

pub(super) const fn checked_add_port_count(current: usize, delta: usize) -> Option<usize> {
    current.checked_add(delta)
}

fn increment_port_count(counter: &mut usize) -> Result<(), PortContractStepFailure> {
    *counter = checked_add_port_count(*counter, 1).ok_or_else(|| {
        PortContractStepFailure::new(ArtifactVerifierPortContractError::CounterOverflow)
    })?;
    Ok(())
}

fn snapshot_ticket(ticket: Option<&SingleUseWrapper>) -> Option<ExpectedTicketSnapshot> {
    ticket.map(|wrapper| ExpectedTicketSnapshot {
        form: wrapper.form_descriptor(),
        bytes: wrapper.expose_secret_bytes().to_vec(),
    })
}

fn verify_recovered_ticket(
    group: ArtifactVerifierPortContractCaseGroup,
    case_index: usize,
    expected: Option<ExpectedTicketSnapshot>,
    error: ArtifactVerifierError,
    recovered_tickets: &mut usize,
) -> Result<(), PortContractStepFailure> {
    let expected_ticket_form = expected.as_ref().map(|snap| snap.form);
    let split = error.split_unconsumed_single_use_ticket();
    let recovered_ticket_form = split
        .unconsumed_single_use_ticket
        .as_ref()
        .map(SingleUseWrapper::form_descriptor);
    match (expected, split.unconsumed_single_use_ticket) {
        (None, None) => Ok(()),
        (Some(snap), Some(recovered))
            if recovered.form_descriptor() == snap.form
                && bool::from(snap.bytes.as_slice().ct_eq(recovered.expose_secret_bytes())) =>
        {
            increment_port_count(recovered_tickets)
        }
        (Some(_), Some(_) | None) | (None, Some(_)) => Err(PortContractStepFailure::new(
            ArtifactVerifierPortContractError::SingleUseRecoveryViolation {
                group,
                case_index,
                expected_ticket_form,
                recovered_ticket_form,
            },
        )),
    }
}

fn validate_historical_fixtures(
    cases: &[ArtifactVerifierAcceptedContractCase],
) -> Result<(), PortContractStepFailure> {
    for (case_index, case) in cases.iter().enumerate() {
        let bundle_view = case
            .input
            .signed_bundle
            .decode_receipt(SignedArtifactBundleReceiptParams {
                accepted_form: case.input.signed_bundle.form_descriptor(),
            })
            .map_err(|err| {
                PortContractStepFailure::new(
                    ArtifactVerifierPortContractError::HistoricalFixtureDecode {
                        case_index,
                        detail: ArtifactVerifierInputDecodeFailure::SignedBundle(err),
                    },
                )
            })?;
        let provenance_view = case
            .input
            .provenance_bundle
            .decode_receipt(ArtifactProvenanceBundleReceiptParams {
                accepted_form: case.input.provenance_bundle.form_descriptor(),
            })
            .map_err(|err| {
                PortContractStepFailure::new(
                    ArtifactVerifierPortContractError::HistoricalFixtureDecode {
                        case_index,
                        detail: ArtifactVerifierInputDecodeFailure::ProvenanceBundle(err),
                    },
                )
            })?;
        let decision = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
            scheme_id: bundle_view.signer_scheme,
            key_commitment: bundle_view.signer_key_commitment,
        })
        .ok()
        .and_then(|key_id| case.plan_params.trusted_signers().get(&key_id))
        .map(|rule| rule.evaluate_signing_time(provenance_view.signed_at_unix_millis));
        if decision != Some(SignerTimestampDecision::HistoricalWindowAdmitted) {
            return Err(PortContractStepFailure::new(
                ArtifactVerifierPortContractError::HistoricalFixtureNotRetiredHistorical {
                    case_index,
                },
            ));
        }
    }
    Ok(())
}

fn validate_replay_fixtures(
    tracking: KeyFingerprintTrackingExpectation,
    cases: &[ArtifactVerifierKeyReplayContractCase],
) -> Result<(), PortContractStepFailure> {
    for (case_index, case) in cases.iter().enumerate() {
        match tracking {
            KeyFingerprintTrackingExpectation::TracksSeenExecutionKeys => {
                if case.conflicting_fingerprint_case.is_none() {
                    return Err(PortContractStepFailure::new(
                        ArtifactVerifierPortContractError::MissingConflictingFingerprintCase {
                            case_index,
                        },
                    ));
                }
            }
            KeyFingerprintTrackingExpectation::StatelessAcrossCalls => {
                if case.conflicting_fingerprint_case.is_some() {
                    return Err(PortContractStepFailure::new(
                        ArtifactVerifierPortContractError::UnexpectedConflictingFingerprintCase {
                            case_index,
                        },
                    ));
                }
            }
        }
        if case.initial_accepted_case.execution_context
            != case.matching_replay_case.execution_context
        {
            return Err(PortContractStepFailure::new(
                ArtifactVerifierPortContractError::ReplayKeyMismatchInFixture { case_index },
            ));
        }
        if let Some(conflict) = case.conflicting_fingerprint_case.as_ref() {
            let initial_ctx = case.initial_accepted_case.execution_context;
            let conflict_ctx = conflict.execution_context;
            if conflict_ctx.execution_idempotency_key() != initial_ctx.execution_idempotency_key()
                || conflict_ctx.input_fingerprint() == initial_ctx.input_fingerprint()
            {
                return Err(PortContractStepFailure::new(
                    ArtifactVerifierPortContractError::ReplayKeyMismatchInFixture { case_index },
                ));
            }
        }
    }
    Ok(())
}

fn refusal_error_matches_group(
    group: ArtifactVerifierPortContractCaseGroup,
    verifier: ArtifactVerifierIdentifier,
    error: &ArtifactVerifierError,
) -> bool {
    match group {
        ArtifactVerifierPortContractCaseGroup::RevokedOrExpiredSigner
        | ArtifactVerifierPortContractCaseGroup::HistoricalRotatedKey => {
            error.disposition() == ArtifactVerifierDisposition::ValueRefusal
                && error.recovery_action()
                    == ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
        }
        ArtifactVerifierPortContractCaseGroup::ForgedOrTamperedArtifact => {
            error.disposition() == ArtifactVerifierDisposition::ValueRefusal
                && error.recovery_action()
                    == ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
                && error.member_source().is_some()
        }
        ArtifactVerifierPortContractCaseGroup::IdempotentKeyReplay => {
            error.disposition() == ArtifactVerifierDisposition::ValueRefusal
                && error.refusal_detail()
                    == Some(&ArtifactVerifierRefusalDetail::KeyPayloadMismatch)
                && error.recovery_action() == ArtifactVerifierRecoveryAction::IssueFreshExecutionKey
        }
        ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure => {
            error.disposition() == ArtifactVerifierDisposition::PreEffectFailure
                && error.recovery_action()
                    == ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
                && error.verifier() == Some(verifier)
                && Error::source(error).is_some()
        }
    }
}

async fn verify_refusal_call(
    check: RefusalCallCheck<'_>,
    recovered_tickets: &mut usize,
) -> Result<(), PortContractStepFailure> {
    let expected_ticket = snapshot_ticket(check.case.input.single_use_ticket.as_ref());
    let outcome = call_artifact_verifier(
        check.call_deps,
        ArtifactVerifierCallParams {
            identifier: check.verifier,
            plan_params: check.case.plan_params,
        },
        ArtifactVerifierCallPayload {
            execution_context: check.case.execution_context,
            input: check.case.input,
        },
    )
    .await;
    let error = match outcome {
        Ok(output) => {
            return Err(PortContractStepFailure::new(
                ArtifactVerifierPortContractError::RefusalCaseUnexpectedlySucceeded {
                    group: check.group,
                    case_index: check.case_index,
                    output,
                },
            ));
        }
        Err(err) => err,
    };
    if !refusal_error_matches_group(check.group, check.verifier, &error) {
        return Err(PortContractStepFailure::new(
            ArtifactVerifierPortContractError::RefusalCaseWrongError {
                group: check.group,
                case_index: check.case_index,
                error,
            },
        ));
    }
    verify_recovered_ticket(
        check.group,
        check.case_index,
        expected_ticket,
        error,
        recovered_tickets,
    )
}

async fn run_revoked_or_forged_group(
    deps: &ArtifactVerifierPortContractDeps,
    verifier: ArtifactVerifierIdentifier,
    group: ArtifactVerifierPortContractCaseGroup,
    cases: Vec<ArtifactVerifierValueRefusalContractCase>,
    recovered_tickets: &mut usize,
) -> Result<usize, PortContractStepFailure> {
    let mut verified_count: usize = 0;
    for (case_index, case) in cases.into_iter().enumerate() {
        verify_refusal_call(
            RefusalCallCheck {
                call_deps: &deps.call_deps,
                verifier,
                group,
                case_index,
                case,
            },
            recovered_tickets,
        )
        .await?;
        increment_port_count(&mut verified_count)?;
    }
    Ok(verified_count)
}

async fn run_replay_accepted_step(
    deps: &ArtifactVerifierPortContractDeps,
    verifier: ArtifactVerifierIdentifier,
    case_index: usize,
    is_replay_call: bool,
    accepted_case: ArtifactVerifierAcceptedContractCase,
) -> Result<(), PortContractStepFailure> {
    run_artifact_verifier_producer_contract(
        &ArtifactVerifierProducerContractDeps {
            call_deps: deps.call_deps.clone(),
        },
        ArtifactVerifierProducerContractParams { verifier },
        ArtifactVerifierProducerContractPayload {
            cases: vec![accepted_case],
        },
    )
    .await
    .map(|_| ())
    .map_err(|prod_err| match prod_err {
        ArtifactVerifierProducerContractError::UnexpectedCallFailure { error, .. } => {
            PortContractStepFailure::new(
                ArtifactVerifierPortContractError::ReplayAcceptedCaseFailed {
                    case_index,
                    is_replay_call,
                    error,
                },
            )
        }
        violation @ (ArtifactVerifierProducerContractError::EmptyCaseList
        | ArtifactVerifierProducerContractError::UnregisteredVerifier { .. }
        | ArtifactVerifierProducerContractError::CaseRejectedByAcceptance { .. }
        | ArtifactVerifierProducerContractError::InvalidAcceptedInput { .. }
        | ArtifactVerifierProducerContractError::OutputFormMismatch { .. }
        | ArtifactVerifierProducerContractError::OutputAttestationDecode { .. }
        | ArtifactVerifierProducerContractError::AttestationViewViolation { .. }
        | ArtifactVerifierProducerContractError::SingleUseCommitMismatch { .. }
        | ArtifactVerifierProducerContractError::CaseCounterOverflow) => {
            PortContractStepFailure::new(
                ArtifactVerifierPortContractError::ReplayOutputConformanceViolation {
                    case_index,
                    is_replay_call,
                    violation,
                },
            )
        }
    })
}

async fn run_replay_group(
    deps: &ArtifactVerifierPortContractDeps,
    verifier: ArtifactVerifierIdentifier,
    cases: Vec<ArtifactVerifierKeyReplayContractCase>,
    recovered_tickets: &mut usize,
) -> Result<usize, PortContractStepFailure> {
    let mut verified_count: usize = 0;
    for (case_index, case) in cases.into_iter().enumerate() {
        run_replay_accepted_step(
            deps,
            verifier,
            case_index,
            false,
            case.initial_accepted_case,
        )
        .await?;
        run_replay_accepted_step(deps, verifier, case_index, true, case.matching_replay_case)
            .await?;
        if let Some(conflict_case) = case.conflicting_fingerprint_case {
            verify_refusal_call(
                RefusalCallCheck {
                    call_deps: &deps.call_deps,
                    verifier,
                    group: ArtifactVerifierPortContractCaseGroup::IdempotentKeyReplay,
                    case_index,
                    case: conflict_case,
                },
                recovered_tickets,
            )
            .await?;
        }
        increment_port_count(&mut verified_count)?;
    }
    Ok(verified_count)
}

/// Reusable async `test-support` port-contract runner verifying consumer baseline, `RetiredHistorical` rotated-key attestations (`XA-08`), revoked/expired signer refusals, forged/tampered artifact refusals (`SI-04`, `S30`), execution-key replay/conflict semantics, outer-edge `PreEffectFailure` opaque member-source attribution, and exact unconsumed `SingleUseWrapper` move recovery.
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-ALL-OBLIGATIONS-VERIFIED
/// // Contract: run_artifact_verifier_port_contract verifies all mandatory consumer, historical-key, revocation, forgery, key-replay, and outer-edge PreEffectFailure obligations against InMemoryArtifactVerifierPortSubstitute.
/// // Arrange: default port-contract deps, Sigstore TracksSeenExecutionKeys params, and complete default port-contract payload.
/// // Act: poll run_artifact_verifier_port_contract to completion.
/// // Assert: returns Ok with exact verified case counts across every group and recovered_port_single_use_ticket_count == 4.
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use artifact_verifier_port::port_substitute::{
///     ArtifactVerifierPortContractDepsOverrides, ArtifactVerifierPortContractParamsOverrides,
///     ArtifactVerifierPortContractPayloadOverrides, build_artifact_verifier_port_contract_deps,
///     build_artifact_verifier_port_contract_params, build_artifact_verifier_port_contract_payload,
///     run_artifact_verifier_port_contract,
/// };
///
/// // Arrange
/// let deps = build_artifact_verifier_port_contract_deps(
///     ArtifactVerifierPortContractDepsOverrides::default(),
/// );
/// let params = build_artifact_verifier_port_contract_params(
///     ArtifactVerifierPortContractParamsOverrides::default(),
/// );
/// let payload = build_artifact_verifier_port_contract_payload(
///     ArtifactVerifierPortContractPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_artifact_verifier_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let summary = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(res) => Some(res?),
///     Poll::Pending => None,
/// }
/// .expect("in-memory substitute port contract resolves immediately");
///
/// // Assert
/// assert_eq!(summary.consumer_summary.accepted_case_count, 1);
/// assert_eq!(summary.historical_rotated_key_case_count, 1);
/// assert_eq!(summary.revoked_or_expired_signer_case_count, 1);
/// assert_eq!(summary.forged_or_tampered_artifact_case_count, 1);
/// assert_eq!(summary.idempotent_key_replay_case_count, 1);
/// assert_eq!(summary.pre_effect_failure_case_count, 1);
/// assert_eq!(summary.recovered_port_single_use_ticket_count, 4);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_artifact_verifier_port_contract<'a>(
    deps: &'a ArtifactVerifierPortContractDeps,
    params: ArtifactVerifierPortContractParams,
    payload: ArtifactVerifierPortContractPayload,
) -> ArtifactVerifierPortContractFuture<'a> {
    Box::pin(async move {
        if deps.call_deps.get(params.verifier).is_none() {
            return Err(
                ArtifactVerifierPortContractError::UnregisteredOperationalVerifier {
                    verifier: params.verifier,
                },
            );
        }
        if deps
            .pre_effect_failure_call_deps
            .get(params.verifier)
            .is_none()
        {
            return Err(
                ArtifactVerifierPortContractError::UnregisteredPreEffectVerifier {
                    verifier: params.verifier,
                },
            );
        }
        for (is_empty, group) in [
            (
                payload.historical_rotated_key_cases.is_empty(),
                ArtifactVerifierPortContractCaseGroup::HistoricalRotatedKey,
            ),
            (
                payload.revoked_or_expired_signer_cases.is_empty(),
                ArtifactVerifierPortContractCaseGroup::RevokedOrExpiredSigner,
            ),
            (
                payload.forged_or_tampered_artifact_cases.is_empty(),
                ArtifactVerifierPortContractCaseGroup::ForgedOrTamperedArtifact,
            ),
            (
                payload.idempotent_key_replay_cases.is_empty(),
                ArtifactVerifierPortContractCaseGroup::IdempotentKeyReplay,
            ),
            (
                payload.pre_effect_failure_cases.is_empty(),
                ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure,
            ),
        ] {
            if is_empty {
                return Err(ArtifactVerifierPortContractError::EmptyCaseGroup { group });
            }
        }

        validate_historical_fixtures(&payload.historical_rotated_key_cases)
            .map_err(PortContractStepFailure::into_inner)?;
        validate_replay_fixtures(
            params.fingerprint_tracking,
            &payload.idempotent_key_replay_cases,
        )
        .map_err(PortContractStepFailure::into_inner)?;

        let consumer_summary = run_artifact_verifier_consumer_contract(
            &ArtifactVerifierConsumerContractDeps {
                call_deps: deps.call_deps.clone(),
            },
            ArtifactVerifierConsumerContractParams {
                verifier: params.verifier,
            },
            payload.consumer_contract,
        )
        .await
        .map_err(ArtifactVerifierPortContractError::ConsumerObligation)?;

        let historical_summary = run_artifact_verifier_producer_contract(
            &ArtifactVerifierProducerContractDeps {
                call_deps: deps.call_deps.clone(),
            },
            ArtifactVerifierProducerContractParams {
                verifier: params.verifier,
            },
            ArtifactVerifierProducerContractPayload {
                cases: payload.historical_rotated_key_cases,
            },
        )
        .await
        .map_err(ArtifactVerifierPortContractError::HistoricalKeyProducerObligation)?;

        let mut recovered_port_single_use_ticket_count: usize = 0;

        let revoked_or_expired_signer_case_count = run_revoked_or_forged_group(
            deps,
            params.verifier,
            ArtifactVerifierPortContractCaseGroup::RevokedOrExpiredSigner,
            payload.revoked_or_expired_signer_cases,
            &mut recovered_port_single_use_ticket_count,
        )
        .await
        .map_err(PortContractStepFailure::into_inner)?;

        let forged_or_tampered_artifact_case_count = run_revoked_or_forged_group(
            deps,
            params.verifier,
            ArtifactVerifierPortContractCaseGroup::ForgedOrTamperedArtifact,
            payload.forged_or_tampered_artifact_cases,
            &mut recovered_port_single_use_ticket_count,
        )
        .await
        .map_err(PortContractStepFailure::into_inner)?;

        let idempotent_key_replay_case_count = run_replay_group(
            deps,
            params.verifier,
            payload.idempotent_key_replay_cases,
            &mut recovered_port_single_use_ticket_count,
        )
        .await
        .map_err(PortContractStepFailure::into_inner)?;

        let mut pre_effect_failure_case_count: usize = 0;
        for (case_index, case) in payload.pre_effect_failure_cases.into_iter().enumerate() {
            verify_refusal_call(
                RefusalCallCheck {
                    call_deps: &deps.pre_effect_failure_call_deps,
                    verifier: params.verifier,
                    group: ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure,
                    case_index,
                    case: ArtifactVerifierValueRefusalContractCase {
                        plan_params: case.plan_params,
                        execution_context: case.execution_context,
                        input: case.input,
                    },
                },
                &mut recovered_port_single_use_ticket_count,
            )
            .await
            .map_err(PortContractStepFailure::into_inner)?;
            increment_port_count(&mut pre_effect_failure_case_count)
                .map_err(PortContractStepFailure::into_inner)?;
        }

        Ok(ArtifactVerifierPortContractSuccessReturn {
            consumer_summary,
            historical_rotated_key_case_count: historical_summary.verified_case_count,
            revoked_or_expired_signer_case_count,
            forged_or_tampered_artifact_case_count,
            idempotent_key_replay_case_count,
            pre_effect_failure_case_count,
            recovered_port_single_use_ticket_count,
        })
    })
}
