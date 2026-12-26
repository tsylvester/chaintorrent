//! Reusable `test-support` consumer-contract runner [`run_claim_verifier_consumer_contract`] and `KMAC256` single-use recovery verification helpers for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, IntentVoucherKeyedDigestParams,
};

use crate::acceptance::{
    ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
    admit_claim_verifier_composition,
};
use crate::declaration::{
    ClaimVerifierOperationKind, ClaimVerifierPayload, ClaimVerifierPayloadBody,
};
use crate::error::{ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierUnconsumedInput};

use super::call_claim_verifier;
use super::contract_producer::run_claim_verifier_producer_contract;
use super::interface::ClaimVerifierCallParams;
use super::interface_contract::{
    ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractError,
    ClaimVerifierConsumerContractFn, ClaimVerifierConsumerContractFuture,
    ClaimVerifierConsumerContractParams, ClaimVerifierConsumerContractPayload,
    ClaimVerifierConsumerContractSection, ClaimVerifierConsumerContractSuccessReturn,
    ClaimVerifierProducerContractDeps, ClaimVerifierProducerContractParams,
    ClaimVerifierProducerContractPayload,
};

const RECOVERY_DIGEST_KEY: &[u8] = b"chaintorrent.claim-verifier.consumer-contract.recovery.key.v1";
const RECOVERY_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.claim-verifier.consumer-contract.recovery.v1";
const REQUEST_RECOVERY_CONTEXT: &[u8] = b"voucher_request";
const VERIFY_RECOVERY_CONTEXT: &[u8] = b"voucher_verification";

enum PreCallSingleUseFingerprint {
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
                        digest_key: RECOVERY_DIGEST_KEY,
                        customization: RECOVERY_DIGEST_CUSTOMIZATION,
                        context: REQUEST_RECOVERY_CONTEXT,
                    })
                    .ok();
                Self::VoucherRequest {
                    form_descriptor: raw.form_descriptor(),
                    digest,
                }
            }
            ClaimVerifierPayloadBody::KeyQuery(_) => Self::KeyQuery,
            ClaimVerifierPayloadBody::VoucherVerification(verify) => {
                let voucher = verify.voucher();
                let digest = voucher
                    .keyed_digest(IntentVoucherKeyedDigestParams {
                        digest_key: RECOVERY_DIGEST_KEY,
                        context: VERIFY_RECOVERY_CONTEXT,
                    })
                    .ok();
                Self::VoucherVerification {
                    form_descriptor: voucher.form_descriptor(),
                    digest,
                }
            }
        }
    }

    const fn operation_kind(&self) -> ClaimVerifierOperationKind {
        match self {
            Self::VoucherRequest { .. } => ClaimVerifierOperationKind::RequestVoucher,
            Self::KeyQuery => ClaimVerifierOperationKind::QueryKeys,
            Self::VoucherVerification { .. } => ClaimVerifierOperationKind::VerifyVoucher,
        }
    }

    fn verify_recovered(
        &self,
        section: ClaimVerifierConsumerContractSection,
        case_index: usize,
        error: ClaimVerifierError,
    ) -> Result<(), ClaimVerifierConsumerContractError> {
        if error.disposition() != ClaimVerifierDisposition::ValueRefusal {
            return Err(
                ClaimVerifierConsumerContractError::UnexpectedErrorDisposition {
                    section,
                    case_index,
                    expected_disposition: ClaimVerifierDisposition::ValueRefusal,
                    error,
                },
            );
        }
        let unconsumed = error.into_unconsumed();
        let recovered_ok = match (self, unconsumed) {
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
                            digest_key: RECOVERY_DIGEST_KEY,
                            customization: RECOVERY_DIGEST_CUSTOMIZATION,
                            context: REQUEST_RECOVERY_CONTEXT,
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
                            digest_key: RECOVERY_DIGEST_KEY,
                            context: VERIFY_RECOVERY_CONTEXT,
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
        };
        if !recovered_ok {
            return Err(
                ClaimVerifierConsumerContractError::UnconsumedInputNotRecovered {
                    section,
                    case_index,
                    operation_kind: self.operation_kind(),
                },
            );
        }
        Ok(())
    }
}

/// Reusable `test-support` four-slot consumer-contract runner proving accepted forms pass producer conformance, unaccepted/out-of-bounds form descriptors are refused, and malformed encodings, revoked keys (`PC-07`), and explicit `VoucherNonce` replays (`X33`) fail with `ValueRefusal` while returning every unconsumed single-use input intact by move (`PC-06`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-06@v2, BRANCH-CONSUMER-EMPTY-SECTION
/// // Contract: run_claim_verifier_consumer_contract checks empty sections in ClaimVerifierConsumerContractSection::ALL order and returns EmptySection { section: Accepted } when accepted_cases is empty.
/// // Arrange: default consumer contract deps/params and a payload whose accepted_cases is empty.
/// // Act: invoke run_claim_verifier_consumer_contract and poll the returned Send future once.
/// // Assert: returns Err(EmptySection { section: ClaimVerifierConsumerContractSection::Accepted }).
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use claim_verifier_port::call::{
///     ClaimVerifierConsumerContractDepsOverrides, ClaimVerifierConsumerContractError,
///     ClaimVerifierConsumerContractParamsOverrides, ClaimVerifierConsumerContractPayloadOverrides,
///     ClaimVerifierConsumerContractSection, build_claim_verifier_consumer_contract_deps,
///     build_claim_verifier_consumer_contract_params, build_claim_verifier_consumer_contract_payload,
///     run_claim_verifier_consumer_contract,
/// };
///
/// // Arrange
/// let deps = build_claim_verifier_consumer_contract_deps(
///     ClaimVerifierConsumerContractDepsOverrides::default(),
/// );
/// let params = build_claim_verifier_consumer_contract_params(
///     ClaimVerifierConsumerContractParamsOverrides::default(),
/// );
/// let payload = build_claim_verifier_consumer_contract_payload(
///     ClaimVerifierConsumerContractPayloadOverrides {
///         accepted_cases: Some(Vec::new()),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let mut fut = run_claim_verifier_consumer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match Future::poll(fut.as_mut(), &mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("empty consumer contract future unexpectedly pending"),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(ClaimVerifierConsumerContractError::EmptySection {
///         section: ClaimVerifierConsumerContractSection::Accepted,
///     })
/// );
/// ```
pub fn run_claim_verifier_consumer_contract<'a>(
    deps: &'a ClaimVerifierConsumerContractDeps,
    params: ClaimVerifierConsumerContractParams,
    payload: ClaimVerifierConsumerContractPayload,
) -> ClaimVerifierConsumerContractFuture<'a> {
    Box::pin(async move {
        for section in ClaimVerifierConsumerContractSection::ALL {
            let is_empty = match section {
                ClaimVerifierConsumerContractSection::Accepted => payload.accepted_cases.is_empty(),
                ClaimVerifierConsumerContractSection::RefusedForm => {
                    payload.refused_form_cases.is_empty()
                }
                ClaimVerifierConsumerContractSection::ValueRefusal => {
                    payload.value_refusal_cases.is_empty()
                }
            };
            if is_empty {
                return Err(ClaimVerifierConsumerContractError::EmptySection { section });
            }
        }

        let producer_deps = ClaimVerifierProducerContractDeps {
            call_deps: deps.call_deps.clone(),
        };
        let producer_success = run_claim_verifier_producer_contract(
            &producer_deps,
            ClaimVerifierProducerContractParams {
                declaration: params.declaration.clone(),
                bound_signature_schemes: params.bound_signature_schemes.clone(),
            },
            ClaimVerifierProducerContractPayload {
                cases: payload.accepted_cases,
            },
        )
        .await
        .map_err(ClaimVerifierConsumerContractError::ProducerContractFailure)?;

        let expected_member = params.declaration.member_id();
        let acceptance_deps = ClaimVerifierAcceptanceDeps {};

        let refused_form_cases_verified = payload.refused_form_cases.len();
        for (case_index, case) in payload.refused_form_cases.into_iter().enumerate() {
            let actual_member = case.plan_params.member_id();
            if actual_member != expected_member {
                return Err(ClaimVerifierConsumerContractError::PlanMemberMismatch {
                    section: ClaimVerifierConsumerContractSection::RefusedForm,
                    case_index,
                    expected_member,
                    actual_member,
                });
            }
            if let Ok(computed_output_form) = admit_claim_verifier_composition(
                &acceptance_deps,
                ClaimVerifierAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params: case.plan_params.clone(),
                    bound_signature_schemes: params.bound_signature_schemes.clone(),
                },
                ClaimVerifierAcceptancePayload {
                    input_form: case.input_form,
                    key_status_expectation: case.key_status_expectation,
                },
            ) {
                return Err(
                    ClaimVerifierConsumerContractError::RefusedFormUnexpectedlyAdmitted {
                        case_index,
                        computed_output_form,
                    },
                );
            }

            if let Some(runtime_payload) = case.runtime_payload {
                let actual_input_form = runtime_payload.input_form_descriptor();
                if actual_input_form != case.input_form {
                    return Err(
                        ClaimVerifierConsumerContractError::RefusedFormRuntimePayloadFormMismatch {
                            case_index,
                            expected_input_form: case.input_form,
                            actual_input_form,
                        },
                    );
                }
                let fingerprint = PreCallSingleUseFingerprint::capture(&runtime_payload);
                match call_claim_verifier(
                    &deps.call_deps,
                    ClaimVerifierCallParams {
                        plan_params: case.plan_params,
                    },
                    runtime_payload,
                )
                .await
                {
                    Ok(output) => {
                        return Err(
                            ClaimVerifierConsumerContractError::RefusedFormUnexpectedSuccess {
                                case_index,
                                output_form: output.output_form_descriptor(),
                            },
                        );
                    }
                    Err(error) => {
                        fingerprint.verify_recovered(
                            ClaimVerifierConsumerContractSection::RefusedForm,
                            case_index,
                            error,
                        )?;
                    }
                }
            }
        }

        let value_refusal_cases_verified = payload.value_refusal_cases.len();
        for (case_index, case) in payload.value_refusal_cases.into_iter().enumerate() {
            let actual_member = case.plan_params.member_id();
            if actual_member != expected_member {
                return Err(ClaimVerifierConsumerContractError::PlanMemberMismatch {
                    section: ClaimVerifierConsumerContractSection::ValueRefusal,
                    case_index,
                    expected_member,
                    actual_member,
                });
            }
            if let Err(refusal) = admit_claim_verifier_composition(
                &acceptance_deps,
                ClaimVerifierAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params: case.plan_params.clone(),
                    bound_signature_schemes: params.bound_signature_schemes.clone(),
                },
                ClaimVerifierAcceptancePayload {
                    input_form: case.payload.input_form_descriptor(),
                    key_status_expectation: case.key_status_expectation,
                },
            ) {
                return Err(
                    ClaimVerifierConsumerContractError::ValueRefusalAcceptanceRefused {
                        case_index,
                        refusal,
                    },
                );
            }
            let fingerprint = PreCallSingleUseFingerprint::capture(&case.payload);
            match call_claim_verifier(
                &deps.call_deps,
                ClaimVerifierCallParams {
                    plan_params: case.plan_params,
                },
                case.payload,
            )
            .await
            {
                Ok(output) => {
                    return Err(
                        ClaimVerifierConsumerContractError::ValueRefusalUnexpectedSuccess {
                            case_index,
                            output_form: output.output_form_descriptor(),
                        },
                    );
                }
                Err(error) => {
                    fingerprint.verify_recovered(
                        ClaimVerifierConsumerContractSection::ValueRefusal,
                        case_index,
                        error,
                    )?;
                }
            }
        }

        Ok(ClaimVerifierConsumerContractSuccessReturn {
            accepted_cases_verified: producer_success.cases_verified,
            refused_form_cases_verified,
            value_refusal_cases_verified,
        })
    })
}

const _: ClaimVerifierConsumerContractFn = run_claim_verifier_consumer_contract;
