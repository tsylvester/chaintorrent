//! Reusable `test-support` producer-contract runner [`run_publisher_proof_producer_contract`] verifying accepted forms, receipt decoding, inherited-field/window invariants, and deterministic re-encoding for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::acceptance::{
    PublisherProofAcceptanceDeps, PublisherProofAcceptanceParams, PublisherProofAcceptancePayload,
    admit_publisher_proof_composition,
};
use crate::declaration::{
    MIN_PROOF_VALIDITY_WINDOW_SECONDS, PublisherProofEvidenceProduct,
    PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView, PublisherProofIdentifier,
    PublisherProofMemberDeclaration, PublisherProofPlanParams,
    PublisherProofVerdictConstructorParams, PublisherProofVerdictFormDescriptor,
    PublisherProofVerdictProduct, PublisherProofVerdictReceiptParams, PublisherProofVerdictView,
    arb_publisher_proof_evidence_product_for_form,
};
use crate::error::PublisherProofDisposition;

use super::contract_types::{
    derived_seed, lookup_registered_member, materialize_proptest_samples, plan_params_for_form,
};
use super::dispatch::call_publisher_proof;
use super::interface::{
    PublisherProofCallDeps, PublisherProofCallParams, PublisherProofCallPayload,
};
use super::interface_contract::{
    PublisherProofContractCheck, PublisherProofContractDeps, PublisherProofContractError,
    PublisherProofContractFuture, PublisherProofContractPayload,
    PublisherProofContractSuccessReturn, PublisherProofProducerContractParams,
    RunPublisherProofProducerContractFn,
};

fn verify_verdict_invariants(
    expected_form: PublisherProofVerdictFormDescriptor,
    effective_max_window_seconds: u64,
    evidence_view: &PublisherProofEvidenceView,
    verdict_view: &PublisherProofVerdictView,
) -> Result<(), PublisherProofContractError> {
    let check = PublisherProofContractCheck::ProducerAcceptedFormVerdict;
    let violation = Err(PublisherProofContractError::VerdictInvariantViolation {
        check,
        expected_form,
    });
    match (evidence_view, verdict_view) {
        (
            PublisherProofEvidenceView::SigstoreProvenance(ev),
            PublisherProofVerdictView::Provenance(verdict),
        ) => {
            let Some(span) = verdict
                .expires_at_unix_seconds
                .checked_sub(verdict.verified_at_unix_seconds)
            else {
                return violation;
            };
            let matches = verdict.purpose == ev.purpose
                && verdict.authority_posture == ev.purpose.required_authority_posture()
                && verdict.proof_class == expected_form.proof_class()
                && verdict.claimant_principal == ev.claimant_principal
                && verdict.package_namespace == ev.package_namespace
                && verdict.package_name == ev.package_name
                && verdict.upstream_attestation_presence == ev.upstream_attestation_presence
                && span >= MIN_PROOF_VALIDITY_WINDOW_SECONDS
                && span <= effective_max_window_seconds;
            if matches { Ok(()) } else { violation }
        }
        (
            PublisherProofEvidenceView::MaintainerOauth(ev),
            PublisherProofVerdictView::MaintainerOauth(verdict),
        ) => {
            let Some(span) = verdict
                .expires_at_unix_seconds
                .checked_sub(verdict.verified_at_unix_seconds)
            else {
                return violation;
            };
            let matches = verdict.purpose == ev.purpose
                && verdict.authority_posture == ev.purpose.required_authority_posture()
                && verdict.proof_class == expected_form.proof_class()
                && verdict.claimant_principal == ev.claimant_principal
                && verdict.package_namespace == ev.package_namespace
                && verdict.package_name == ev.package_name
                && verdict.upstream_attestation_presence == ev.upstream_attestation_presence
                && span >= MIN_PROOF_VALIDITY_WINDOW_SECONDS
                && span <= effective_max_window_seconds;
            if matches { Ok(()) } else { violation }
        }
        (
            PublisherProofEvidenceView::SigstoreProvenance(_),
            PublisherProofVerdictView::MaintainerOauth(_),
        )
        | (
            PublisherProofEvidenceView::MaintainerOauth(_),
            PublisherProofVerdictView::Provenance(_),
        ) => violation,
    }
}

pub(super) fn verify_verdict_reencode(
    verdict_form: PublisherProofVerdictFormDescriptor,
    emitted_verdict: &PublisherProofVerdictProduct,
    verdict_view: PublisherProofVerdictView,
) -> Result<(), PublisherProofContractError> {
    let check = PublisherProofContractCheck::ProducerVerdictReencodeDeterminism;
    let reencoded = PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
        form_descriptor: verdict_form,
        view: verdict_view,
    })
    .map_err(
        |_| PublisherProofContractError::NonDeterministicVerdictReencode {
            check,
            verdict_form,
        },
    )?;
    if &reencoded != emitted_verdict {
        return Err(
            PublisherProofContractError::NonDeterministicVerdictReencode {
                check,
                verdict_form,
            },
        );
    }
    Ok(())
}

async fn verify_producer_sample(
    call_deps: &PublisherProofCallDeps,
    declaration: &PublisherProofMemberDeclaration,
    identifier: PublisherProofIdentifier,
    idempotency_key: ExecutionStageIdempotencyKey,
    plan_params: PublisherProofPlanParams,
    sample: PublisherProofEvidenceProduct,
) -> Result<(), PublisherProofContractError> {
    let check = PublisherProofContractCheck::ProducerAcceptedFormVerdict;
    let evidence_form = sample.form_descriptor();
    let accepted = admit_publisher_proof_composition(
        &PublisherProofAcceptanceDeps {},
        PublisherProofAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        PublisherProofAcceptancePayload { evidence_form },
    )
    .map_err(|_| PublisherProofContractError::AcceptedFormRejected {
        check,
        evidence_form,
        disposition: PublisherProofDisposition::ValueRefusal,
    })?;

    let verdict = call_publisher_proof(
        call_deps,
        PublisherProofCallParams {
            identifier,
            plan_params,
        },
        PublisherProofCallPayload {
            idempotency_key,
            evidence: sample.clone(),
        },
    )
    .await
    .map_err(|error| PublisherProofContractError::AcceptedFormRejected {
        check,
        evidence_form,
        disposition: error.disposition(),
    })?;

    let verdict_view = verdict
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: accepted.verdict_form,
        })
        .map_err(|error| PublisherProofContractError::VerdictDecodeFailed {
            check,
            expected_form: accepted.verdict_form,
            error,
        })?;

    let evidence_view = sample
        .decode_receipt(PublisherProofEvidenceReceiptParams {
            accepted_form: evidence_form,
        })
        .map_err(|_| PublisherProofContractError::VerdictInvariantViolation {
            check,
            expected_form: accepted.verdict_form,
        })?;

    verify_verdict_invariants(
        accepted.verdict_form,
        accepted.effective_max_proof_validity_window_seconds,
        &evidence_view,
        &verdict_view,
    )?;

    verify_verdict_reencode(accepted.verdict_form, &verdict, verdict_view)?;
    Ok(())
}

/// Reusable `test-support` producer-contract runner verifying every accepted form in the target member's [`PublisherProofMemberDeclaration`] over persisted valid regressions (replayed first) and deterministic seeded samples (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-PRODUCER-CONTRACT-INVALID-SAMPLE-COUNT
/// // Contract: run_publisher_proof_producer_contract fails closed on zero samples_per_form ahead of invoking any port.
/// // Arrange: default empty contract deps, producer params with samples_per_form == 0, and default contract payload.
/// // Act: invoke run_publisher_proof_producer_contract and poll the returned Send future to Ready.
/// // Assert: returns Err(InvalidSampleCount { check: ProducerAcceptedFormVerdict, requested_samples: 0 }).
/// use std::task::{Context, Poll, Waker};
///
/// use publisher_proof_port::call::{
///     PublisherProofContractCheck, PublisherProofContractDepsOverrides,
///     PublisherProofContractError, PublisherProofContractPayloadOverrides,
///     PublisherProofProducerContractParamsOverrides, build_publisher_proof_contract_deps,
///     build_publisher_proof_contract_payload, build_publisher_proof_producer_contract_params,
///     run_publisher_proof_producer_contract,
/// };
///
/// // Arrange
/// let deps = build_publisher_proof_contract_deps(PublisherProofContractDepsOverrides::default());
/// let params = build_publisher_proof_producer_contract_params(
///     PublisherProofProducerContractParamsOverrides {
///         samples_per_form: Some(0),
///         ..Default::default()
///     },
/// );
/// let payload =
///     build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());
///
/// // Act
/// let mut fut = run_publisher_proof_producer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("producer contract future unexpectedly returned Pending"),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(PublisherProofContractError::InvalidSampleCount {
///         check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
///         requested_samples: 0,
///     })
/// );
/// ```
pub fn run_publisher_proof_producer_contract<'a>(
    deps: &'a PublisherProofContractDeps,
    params: PublisherProofProducerContractParams,
    payload: PublisherProofContractPayload,
) -> PublisherProofContractFuture<'a> {
    Box::pin(async move {
        if params.samples_per_form == 0 {
            return Err(PublisherProofContractError::InvalidSampleCount {
                check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
                requested_samples: 0,
            });
        }

        let registered = lookup_registered_member(deps, params.identifier)?;
        let declaration = registered.declaration.clone();
        let max_window = declaration.max_supported_validity_window_seconds();
        let mut cases_verified = 0_usize;
        let mut forms_verified = 0_usize;

        for regression in payload.persisted_valid_regressions {
            let evidence_form = regression.form_descriptor();
            if !declaration.accepts_evidence_form(evidence_form) {
                continue;
            }
            let plan_params = plan_params_for_form(&declaration, evidence_form, max_window)
                .map_err(|_| PublisherProofContractError::AcceptedFormRejected {
                    check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
                    evidence_form,
                    disposition: PublisherProofDisposition::ValueRefusal,
                })?;
            verify_producer_sample(
                &deps.call_deps,
                &declaration,
                params.identifier,
                payload.idempotency_key,
                plan_params,
                regression,
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for (form_index, &evidence_form) in declaration.accepted_evidence_forms().iter().enumerate()
        {
            let plan_params = plan_params_for_form(&declaration, evidence_form, max_window)
                .map_err(|_| PublisherProofContractError::AcceptedFormRejected {
                    check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
                    evidence_form,
                    disposition: PublisherProofDisposition::ValueRefusal,
                })?;
            let samples = materialize_proptest_samples(
                arb_publisher_proof_evidence_product_for_form(evidence_form),
                params.samples_per_form,
                derived_seed(params.seed, 0x11, form_index),
            );
            for sample in samples {
                verify_producer_sample(
                    &deps.call_deps,
                    &declaration,
                    params.identifier,
                    payload.idempotency_key,
                    plan_params,
                    sample,
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
            forms_verified = forms_verified.saturating_add(1);
        }

        Ok(PublisherProofContractSuccessReturn {
            identifier: params.identifier,
            cases_verified,
            forms_verified,
        })
    })
}

const _: RunPublisherProofProducerContractFn = run_publisher_proof_producer_contract;
