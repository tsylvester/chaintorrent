//! Reusable four-slot port-contract test runner [`run_claim_verifier_port_contract`] with `KMAC256` single-use move-recovery verification and direct `tracing` telemetry for [`super`].

use std::collections::BTreeSet;
use std::time::Instant;

use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, IntentVoucherKeyedDigestParams,
};
use protocol_products::key_commitment::SignatureSchemeId;
use tracing::Instrument;

use crate::call::{
    ClaimVerifierCallParams, ClaimVerifierConsumerContractDeps,
    ClaimVerifierConsumerContractParams, call_claim_verifier, run_claim_verifier_consumer_contract,
};
use crate::declaration::{
    ClaimVerifierOperationKind, ClaimVerifierOutputBody, ClaimVerifierPayload,
    ClaimVerifierPayloadBody, VerifierKeyStatus,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierRecoveryAction, ClaimVerifierUnconsumedInput,
};

use super::contract_round_trip::run_round_trip_section;
use super::interface::ClaimVerifierOuterEdgeRefusalKind;
use super::interface_contract::{
    ClaimVerifierPortContractDeps, ClaimVerifierPortContractError, ClaimVerifierPortContractFn,
    ClaimVerifierPortContractFuture, ClaimVerifierPortContractParams,
    ClaimVerifierPortContractPayload, ClaimVerifierPortContractReturn,
    ClaimVerifierPortContractSection, ClaimVerifierPortContractSuccessReturn,
    ClaimVerifierPortKeyLifecycleCase, ClaimVerifierPortKeyQueryCase,
    ClaimVerifierPortLifecycleOutcome, ClaimVerifierPortOuterEdgeRefusalCase,
};

pub(super) const PORT_RECOVERY_DIGEST_KEY: &[u8] =
    b"chaintorrent.claim-verifier.port-contract.recovery.key.v1";
const PORT_RECOVERY_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.claim-verifier.port-contract.recovery.v1";
const PORT_REQUEST_RECOVERY_CONTEXT: &[u8] = b"port_voucher_request";
pub(super) const PORT_VERIFY_RECOVERY_CONTEXT: &[u8] = b"port_voucher_verification";

fn elapsed_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

pub(super) enum PreCallSingleUseFingerprint {
    VoucherRequest {
        form_descriptor: SingleUseFormDescriptor,
        digest: Option<KeyedDigest>,
    },
    KeyQuery,
    VoucherVerification {
        form_descriptor: ClaimVoucherFormDescriptor,
        digest: Option<KeyedDigest>,
    },
}

impl PreCallSingleUseFingerprint {
    fn capture(payload: &ClaimVerifierPayload) -> Self {
        match &payload.body {
            ClaimVerifierPayloadBody::VoucherRequest(req) => {
                let raw = req.raw_proof_material();
                let digest = raw
                    .keyed_digest(KeyedDigestParams {
                        digest_key: PORT_RECOVERY_DIGEST_KEY,
                        customization: PORT_RECOVERY_DIGEST_CUSTOMIZATION,
                        context: PORT_REQUEST_RECOVERY_CONTEXT,
                    })
                    .ok();
                Self::VoucherRequest {
                    form_descriptor: raw.form_descriptor(),
                    digest,
                }
            }
            ClaimVerifierPayloadBody::KeyQuery(_) => Self::KeyQuery,
            ClaimVerifierPayloadBody::VoucherVerification(verify) => {
                Self::capture_voucher(verify.voucher())
            }
        }
    }

    pub(super) fn capture_voucher(voucher: &ClaimVoucherProduct) -> Self {
        let digest = voucher
            .keyed_digest(IntentVoucherKeyedDigestParams {
                digest_key: PORT_RECOVERY_DIGEST_KEY,
                context: PORT_VERIFY_RECOVERY_CONTEXT,
            })
            .ok();
        Self::VoucherVerification {
            form_descriptor: voucher.form_descriptor(),
            digest,
        }
    }

    const fn operation_kind(&self) -> ClaimVerifierOperationKind {
        match self {
            Self::VoucherRequest { .. } => ClaimVerifierOperationKind::RequestVoucher,
            Self::KeyQuery => ClaimVerifierOperationKind::QueryKeys,
            Self::VoucherVerification { .. } => ClaimVerifierOperationKind::VerifyVoucher,
        }
    }

    fn check_recovered(&self, unconsumed: ClaimVerifierUnconsumedInput) -> bool {
        match (self, unconsumed) {
            (
                Self::VoucherRequest {
                    form_descriptor,
                    digest: Some(expected_digest),
                },
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered)),
            ) => {
                recovered.form_descriptor() == *form_descriptor
                    && recovered
                        .keyed_digest(KeyedDigestParams {
                            digest_key: PORT_RECOVERY_DIGEST_KEY,
                            customization: PORT_RECOVERY_DIGEST_CUSTOMIZATION,
                            context: PORT_REQUEST_RECOVERY_CONTEXT,
                        })
                        .ok()
                        == Some(*expected_digest)
            }
            (Self::KeyQuery, ClaimVerifierUnconsumedInput::KeyQuery) => true,
            (
                Self::VoucherVerification {
                    form_descriptor,
                    digest: Some(expected_digest),
                },
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered)),
            ) => {
                recovered.form_descriptor() == *form_descriptor
                    && recovered
                        .keyed_digest(IntentVoucherKeyedDigestParams {
                            digest_key: PORT_RECOVERY_DIGEST_KEY,
                            context: PORT_VERIFY_RECOVERY_CONTEXT,
                        })
                        .ok()
                        == Some(*expected_digest)
            }
            (
                Self::VoucherRequest { .. },
                ClaimVerifierUnconsumedInput::VoucherRequest(None)
                | ClaimVerifierUnconsumedInput::KeyQuery
                | ClaimVerifierUnconsumedInput::VoucherVerification(_),
            )
            | (
                Self::VoucherRequest { digest: None, .. },
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(_)),
            )
            | (
                Self::KeyQuery,
                ClaimVerifierUnconsumedInput::VoucherRequest(_)
                | ClaimVerifierUnconsumedInput::VoucherVerification(_),
            )
            | (
                Self::VoucherVerification { .. },
                ClaimVerifierUnconsumedInput::VoucherVerification(None)
                | ClaimVerifierUnconsumedInput::VoucherRequest(_)
                | ClaimVerifierUnconsumedInput::KeyQuery,
            )
            | (
                Self::VoucherVerification { digest: None, .. },
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(_)),
            ) => false,
        }
    }
}

fn check_section_coverage(
    deps: &ClaimVerifierPortContractDeps,
    payload: &ClaimVerifierPortContractPayload,
) -> Result<(), ClaimVerifierPortContractError> {
    for section in ClaimVerifierPortContractSection::ALL {
        let is_empty = match section {
            ClaimVerifierPortContractSection::ConsumerContract => false,
            ClaimVerifierPortContractSection::KeyQuery => payload.key_query_cases.is_empty(),
            ClaimVerifierPortContractSection::RoundTrip => payload.round_trip_cases.is_empty(),
            ClaimVerifierPortContractSection::KeyLifecycle => {
                payload.key_lifecycle_cases.is_empty()
            }
            ClaimVerifierPortContractSection::OuterEdgeRefusal => {
                payload.outer_edge_refusal_cases.is_empty()
            }
        };
        if is_empty {
            return Err(ClaimVerifierPortContractError::EmptySection { section });
        }
    }
    let covered_refusals: BTreeSet<ClaimVerifierOuterEdgeRefusalKind> = payload
        .outer_edge_refusal_cases
        .iter()
        .map(|case| case.refusal_kind)
        .collect();
    for refusal_kind in ClaimVerifierOuterEdgeRefusalKind::ALL {
        if !covered_refusals.contains(&refusal_kind) {
            return Err(
                ClaimVerifierPortContractError::MissingOuterEdgeRefusalCoverage { refusal_kind },
            );
        }
        if !deps.outer_edge_refusal_deps.contains_key(&refusal_kind) {
            return Err(
                ClaimVerifierPortContractError::MissingOuterEdgeRefusalCollaborator {
                    refusal_kind,
                },
            );
        }
    }
    Ok(())
}

async fn run_key_query_section(
    deps: &ClaimVerifierPortContractDeps,
    params: &ClaimVerifierPortContractParams,
    cases: Vec<ClaimVerifierPortKeyQueryCase>,
) -> Result<usize, ClaimVerifierPortContractError> {
    let expected_member = params.declaration.member_id();
    let count = cases.len();
    for (case_index, case) in cases.into_iter().enumerate() {
        let actual_member = case.plan_params.member_id();
        if actual_member != expected_member {
            return Err(ClaimVerifierPortContractError::PlanMemberMismatch {
                section: ClaimVerifierPortContractSection::KeyQuery,
                case_index,
                expected_member,
                actual_member,
            });
        }
        let output = call_claim_verifier(
            &deps.call_deps,
            ClaimVerifierCallParams {
                plan_params: case.plan_params,
            },
            ClaimVerifierPayload {
                context: case.call_context,
                body: ClaimVerifierPayloadBody::KeyQuery(case.query_input),
            },
        )
        .await
        .map_err(|error| ClaimVerifierPortContractError::KeyQueryFailed { case_index, error })?;
        let ClaimVerifierOutputBody::QueriedKeys(queried) = output.body else {
            return Err(ClaimVerifierPortContractError::KeyQueryOutputMismatch { case_index });
        };
        let observed_statuses: BTreeSet<VerifierKeyStatus> = queried
            .keys()
            .records()
            .values()
            .map(|r| r.status())
            .collect();
        let observed_schemes: BTreeSet<SignatureSchemeId> = queried
            .keys()
            .records()
            .values()
            .map(|r| r.scheme_id())
            .collect();
        if !case.expected_statuses.is_subset(&observed_statuses)
            || !case.expected_schemes.is_subset(&observed_schemes)
        {
            return Err(ClaimVerifierPortContractError::KeyQueryOutputMismatch { case_index });
        }
    }
    Ok(count)
}

async fn run_key_lifecycle_section(
    deps: &ClaimVerifierPortContractDeps,
    params: &ClaimVerifierPortContractParams,
    cases: Vec<ClaimVerifierPortKeyLifecycleCase>,
) -> Result<usize, ClaimVerifierPortContractError> {
    let expected_member = params.declaration.member_id();
    let count = cases.len();
    for (case_index, case) in cases.into_iter().enumerate() {
        let actual_member = case.plan_params.member_id();
        if actual_member != expected_member {
            return Err(ClaimVerifierPortContractError::PlanMemberMismatch {
                section: ClaimVerifierPortContractSection::KeyLifecycle,
                case_index,
                expected_member,
                actual_member,
            });
        }
        match case.expected_outcome {
            ClaimVerifierPortLifecycleOutcome::Admitted => {
                call_claim_verifier(
                    &deps.call_deps,
                    ClaimVerifierCallParams {
                        plan_params: case.plan_params,
                    },
                    case.payload,
                )
                .await
                .map_err(|error| {
                    ClaimVerifierPortContractError::KeyLifecycleUnexpectedError {
                        case_index,
                        error,
                    }
                })?;
            }
            ClaimVerifierPortLifecycleOutcome::RefusedValue => {
                let fp = PreCallSingleUseFingerprint::capture(&case.payload);
                match call_claim_verifier(
                    &deps.call_deps,
                    ClaimVerifierCallParams {
                        plan_params: case.plan_params,
                    },
                    case.payload,
                )
                .await
                {
                    Ok(_) => {
                        return Err(
                            ClaimVerifierPortContractError::KeyLifecycleUnexpectedSuccess {
                                case_index,
                            },
                        );
                    }
                    Err(error) => {
                        if error.disposition() != ClaimVerifierDisposition::ValueRefusal {
                            return Err(
                                ClaimVerifierPortContractError::KeyLifecycleUnexpectedError {
                                    case_index,
                                    error,
                                },
                            );
                        }
                        if !fp.check_recovered(error.into_unconsumed()) {
                            return Err(
                                ClaimVerifierPortContractError::UnconsumedInputNotRecovered {
                                    section: ClaimVerifierPortContractSection::KeyLifecycle,
                                    case_index,
                                    operation_kind: fp.operation_kind(),
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(count)
}

async fn run_outer_edge_refusal_section(
    deps: &ClaimVerifierPortContractDeps,
    params: &ClaimVerifierPortContractParams,
    cases: Vec<ClaimVerifierPortOuterEdgeRefusalCase>,
) -> Result<usize, ClaimVerifierPortContractError> {
    let expected_member = params.declaration.member_id();
    let count = cases.len();
    for (case_index, case) in cases.into_iter().enumerate() {
        let actual_member = case.plan_params.member_id();
        if actual_member != expected_member {
            return Err(ClaimVerifierPortContractError::PlanMemberMismatch {
                section: ClaimVerifierPortContractSection::OuterEdgeRefusal,
                case_index,
                expected_member,
                actual_member,
            });
        }
        let Some(refusal_deps) = deps.outer_edge_refusal_deps.get(&case.refusal_kind) else {
            return Err(
                ClaimVerifierPortContractError::MissingOuterEdgeRefusalCollaborator {
                    refusal_kind: case.refusal_kind,
                },
            );
        };
        let fp = PreCallSingleUseFingerprint::capture(&case.payload);
        match call_claim_verifier(
            refusal_deps,
            ClaimVerifierCallParams {
                plan_params: case.plan_params,
            },
            case.payload,
        )
        .await
        {
            Ok(_) => {
                return Err(ClaimVerifierPortContractError::OuterEdgeUnexpectedSuccess {
                    case_index,
                    refusal_kind: case.refusal_kind,
                });
            }
            Err(error) => {
                if error.disposition() != ClaimVerifierDisposition::PreEffectFailure
                    || error.member_source().is_none()
                    || error.recovery_action()
                        != ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit
                {
                    return Err(ClaimVerifierPortContractError::OuterEdgeUnexpectedError {
                        case_index,
                        refusal_kind: case.refusal_kind,
                        error,
                    });
                }
                if !fp.check_recovered(error.into_unconsumed()) {
                    return Err(
                        ClaimVerifierPortContractError::UnconsumedInputNotRecovered {
                            section: ClaimVerifierPortContractSection::OuterEdgeRefusal,
                            case_index,
                            operation_kind: fp.operation_kind(),
                        },
                    );
                }
            }
        }
    }
    Ok(count)
}

async fn run_port_contract_inner(
    deps: &ClaimVerifierPortContractDeps,
    params: ClaimVerifierPortContractParams,
    payload: ClaimVerifierPortContractPayload,
) -> ClaimVerifierPortContractReturn {
    check_section_coverage(deps, &payload)?;
    let consumer_deps = ClaimVerifierConsumerContractDeps {
        call_deps: deps.call_deps.clone(),
    };
    let consumer_contract = run_claim_verifier_consumer_contract(
        &consumer_deps,
        ClaimVerifierConsumerContractParams {
            declaration: params.declaration.clone(),
            bound_signature_schemes: params.bound_signature_schemes.clone(),
        },
        payload.consumer_contract_payload,
    )
    .await
    .map_err(ClaimVerifierPortContractError::ConsumerContractFailure)?;

    let key_query_cases_verified =
        run_key_query_section(deps, &params, payload.key_query_cases).await?;
    let round_trip_cases_verified =
        run_round_trip_section(deps, &params, payload.round_trip_cases).await?;
    let key_lifecycle_cases_verified =
        run_key_lifecycle_section(deps, &params, payload.key_lifecycle_cases).await?;
    let outer_edge_refusal_cases_verified =
        run_outer_edge_refusal_section(deps, &params, payload.outer_edge_refusal_cases).await?;

    Ok(ClaimVerifierPortContractSuccessReturn {
        consumer_contract,
        key_query_cases_verified,
        round_trip_cases_verified,
        key_lifecycle_cases_verified,
        outer_edge_refusal_cases_verified,
    })
}

/// Reusable four-slot port-contract test runner verifying consumer conformance, key discovery, issuance-verification-replay round trips (exact and signature-malleated), key rotation/revocation lifecycle transitions, and all four outer-edge `PreEffectFailure` refusals with intact single-use move recovery across any `Arc<dyn IClaimVerifierPort>` implementation (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-07, XA-11, X33, BRANCH-PORT-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE
/// // Contract: run_claim_verifier_port_contract refuses empty sections in ClaimVerifierPortContractSection::ALL order.
/// // Arrange: default port-contract deps/params and a payload whose key_query_cases is empty.
/// // Act: invoke run_claim_verifier_port_contract and poll the returned Send future once.
/// // Assert: returns Err(EmptySection { section: ClaimVerifierPortContractSection::KeyQuery }).
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use claim_verifier_port::port_substitute::{
///     ClaimVerifierPortContractDepsOverrides, ClaimVerifierPortContractError,
///     ClaimVerifierPortContractParamsOverrides, ClaimVerifierPortContractPayloadOverrides,
///     ClaimVerifierPortContractSection, build_claim_verifier_port_contract_deps,
///     build_claim_verifier_port_contract_params, build_claim_verifier_port_contract_payload,
///     run_claim_verifier_port_contract,
/// };
///
/// // Arrange
/// let deps = build_claim_verifier_port_contract_deps(
///     ClaimVerifierPortContractDepsOverrides::default(),
/// );
/// let params = build_claim_verifier_port_contract_params(
///     ClaimVerifierPortContractParamsOverrides::default(),
/// );
/// let payload = build_claim_verifier_port_contract_payload(
///     ClaimVerifierPortContractPayloadOverrides {
///         key_query_cases: Some(Vec::new()),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let mut fut = run_claim_verifier_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match Future::poll(fut.as_mut(), &mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("empty port contract future unexpectedly pending"),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(ClaimVerifierPortContractError::EmptySection {
///         section: ClaimVerifierPortContractSection::KeyQuery,
///     })
/// );
/// ```
pub fn run_claim_verifier_port_contract<'a>(
    deps: &'a ClaimVerifierPortContractDeps,
    params: ClaimVerifierPortContractParams,
    payload: ClaimVerifierPortContractPayload,
) -> ClaimVerifierPortContractFuture<'a> {
    let member_name = params.declaration.member_id().name();
    let span = tracing::info_span!(
        "claim_verifier_port.run_claim_verifier_port_contract",
        member = member_name,
    );
    Box::pin(
        async move {
            let started_at = Instant::now();
            let result = run_port_contract_inner(deps, params, payload).await;
            let duration_micros = elapsed_micros(started_at);
            match &result {
                Ok(summary) => {
                    tracing::info!(
                        member = member_name,
                        key_query_cases_verified = summary.key_query_cases_verified,
                        round_trip_cases_verified = summary.round_trip_cases_verified,
                        key_lifecycle_cases_verified = summary.key_lifecycle_cases_verified,
                        outer_edge_refusal_cases_verified =
                            summary.outer_edge_refusal_cases_verified,
                        duration_micros = duration_micros,
                        "claim_verifier port contract verified"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        member = member_name,
                        error = %error,
                        duration_micros = duration_micros,
                        "claim_verifier port contract failed"
                    );
                }
            }
            result
        }
        .instrument(span),
    )
}

const _: ClaimVerifierPortContractFn = run_claim_verifier_port_contract;
