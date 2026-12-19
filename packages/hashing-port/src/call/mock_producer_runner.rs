//! Reusable producer-contract test runner [`run_hashing_producer_contract`] replaying persisted regression cases ahead
//! of seeded `proptest` generation (`FileFailurePersistence::SourceParallel("proptest-regressions")`) across all
//! accepted `hashing-port` operations.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, MerkleCustodyChallengeProduct,
};

use crate::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use crate::declaration::{
    DecodeHashingBytes64DigestParams, DecodeHashingCustodyAuditOutcomeParams,
    DecodeHashingSecretXofOutputParams, DecodeHashingVerifiedBytesParams,
    DecodeHashingXofOutputParams, HashingDigestOutput, HashingInput, HashingOperationKind,
    HashingOutput, HashingStagePlanParams, HashingXofOutputEnvelope,
};
use crate::error::{HashingReceiptSlot, HashingRefusalDetail};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::call_hashing;
use super::interface::{HashingCallDeps, HashingCallParams};
use super::mock_contract_impls::{
    build_single_member_call_deps, enumerate_accepted_merkle_profiles,
};
use super::mock_contract_interface::{
    HashingProducerContractCheck, HashingProducerContractDeps, HashingProducerContractError,
    HashingProducerContractParams, HashingProducerContractPayload, HashingProducerContractReturn,
    HashingProducerContractSuccessReturn,
};
use super::mock_producer_digest::run_digest_and_xof_producer_profiles;
use super::mock_producer_merkle::run_one_merkle_profile;

pub(super) fn checked_producer_tally_pub(
    total: &mut usize,
    addend: usize,
    operation: HashingOperationKind,
) -> Result<(), HashingProducerContractError> {
    checked_producer_tally(total, addend, operation)
}

fn checked_producer_tally(
    total: &mut usize,
    addend: usize,
    operation: HashingOperationKind,
) -> Result<(), HashingProducerContractError> {
    *total = total
        .checked_add(addend)
        .ok_or_else(|| HashingProducerContractError {
            failed_check: HashingProducerContractCheck::NoAcceptedOperationCovered,
            operation,
            detail: String::from("producer cases_verified overflowed usize"),
        })?;
    Ok(())
}

pub(super) fn invoke_and_verify_producer_case(
    call_deps: &HashingCallDeps,
    declaration: &crate::declaration::HashingMemberDeclaration,
    plan_params: HashingStagePlanParams,
    payload: HashingPortPayload,
    explicit_challenge_request: Option<&MerkleCustodyChallengeProduct>,
) -> Result<HashingOutput, HashingProducerContractError> {
    let operation = plan_params.operation_kind();
    let Some(input_form) = payload.input_form() else {
        return Err(HashingProducerContractError {
            failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
            operation,
            detail: String::from("producer contract requires Fresh input envelope"),
        });
    };
    let inferred_request = match explicit_challenge_request {
        Some(req) => Some(req.clone()),
        None => match &payload.envelope {
            HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
                challenge_request,
                ..
            }) => Some(challenge_request.clone()),
            HashingInvocationEnvelope::Fresh(
                HashingInput::CommitMerkle { .. }
                | HashingInput::ExtractVerifiedSlice { .. }
                | HashingInput::VerifySliceProof { .. }
                | HashingInput::AuditCustodyResponse { .. }
                | HashingInput::DigestBytes64 { .. }
                | HashingInput::ExpandXof { .. },
            )
            | HashingInvocationEnvelope::ResumeByKey => None,
        },
    };
    let expected_output_form = accept_hashing_forms(
        &HashingAcceptanceDeps,
        HashingAcceptanceParams {
            member_declaration: declaration.clone(),
            stage_params: plan_params.clone(),
        },
        HashingAcceptancePayload { input_form },
    )
    .map_err(|refusal| HashingProducerContractError {
        failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
        operation,
        detail: format!("producer case failed pre-dispatch acceptance: {refusal}"),
    })?;

    let output = call_hashing(
        call_deps,
        HashingCallParams {
            identifier: declaration.identifier(),
            plan_params,
        },
        payload,
    )
    .map_err(|err| {
        let detail = match err.refusal_detail() {
            Some(HashingRefusalDetail::ReceiptFormRefusal {
                slot: HashingReceiptSlot::StageOutputEnvelope(_),
                expected_form: Some(_),
                ..
            }) => String::from("emitted HashingOutput::form() disagreed with expected form"),
            None
            | Some(
                HashingRefusalDetail::ReceiptFormRefusal {
                    slot:
                        HashingReceiptSlot::InputSlot(_)
                        | HashingReceiptSlot::StageInputEnvelope(_),
                    ..
                }
                | HashingRefusalDetail::ReceiptFormRefusal {
                    slot: HashingReceiptSlot::StageOutputEnvelope(_),
                    expected_form: None,
                    ..
                }
                | HashingRefusalDetail::UnselectedIdentifier { .. }
                | HashingRefusalDetail::ReplayedFailure { .. }
                | HashingRefusalDetail::LiveLeaseConflict
                | HashingRefusalDetail::KeyPayloadMismatch
                | HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => format!(
                "call_hashing failed on accepted input (disposition={}): {err}",
                err.disposition().name()
            ),
        };
        HashingProducerContractError {
            failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
            operation,
            detail,
        }
    })?;

    if output.form() != expected_output_form {
        return Err(HashingProducerContractError {
            failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
            operation,
            detail: String::from("emitted HashingOutput::form() disagreed with expected form"),
        });
    }

    match &output {
        HashingOutput::CommitMerkle { root, outboard } => {
            let root_form = root.form();
            root.decode_receipt(DecodeMerkleRootParams {
                accepted_form: root_form,
            })
            .map_err(|e| HashingProducerContractError {
                failed_check: HashingProducerContractCheck::MerkleOutputReceiptConformance,
                operation,
                detail: format!("CommitMerkle root decode_receipt failed: {e}"),
            })?;
            if let Some(out_prod) = outboard {
                let out_form = out_prod.form();
                out_prod
                    .decode_receipt(DecodeMerkleOutboardParams {
                        accepted_form: out_form,
                    })
                    .map_err(|e| HashingProducerContractError {
                        failed_check: HashingProducerContractCheck::MerkleOutputReceiptConformance,
                        operation,
                        detail: format!("CommitMerkle outboard decode_receipt failed: {e}"),
                    })?;
            }
        }
        HashingOutput::ExtractVerifiedSlice { verified_slice } => {
            let accepted_form = verified_slice.form();
            verified_slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams { accepted_form })
                .map_err(|e| HashingProducerContractError {
                    failed_check: HashingProducerContractCheck::MerkleOutputReceiptConformance,
                    operation,
                    detail: format!("ExtractVerifiedSlice decode_receipt failed: {e}"),
                })?;
        }
        HashingOutput::VerifySliceProof { verified_bytes } => {
            let accepted_form = verified_bytes.form();
            verified_bytes
                .decode_receipt(DecodeHashingVerifiedBytesParams { accepted_form })
                .map_err(|e| HashingProducerContractError {
                    failed_check:
                        HashingProducerContractCheck::SingleFamilyOutputReceiptConformance,
                    operation,
                    detail: format!("VerifySliceProof decode_receipt failed: {e}"),
                })?;
        }
        HashingOutput::AnswerCustodyChallenge { audit_packet } => {
            let accepted_form = audit_packet.form();
            audit_packet
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form,
                    expected_request: inferred_request.as_ref(),
                })
                .map_err(|e| HashingProducerContractError {
                    failed_check: HashingProducerContractCheck::MerkleOutputReceiptConformance,
                    operation,
                    detail: format!("AnswerCustodyChallenge decode_receipt failed: {e}"),
                })?;
        }
        HashingOutput::AuditCustodyResponse { outcome } => {
            let accepted_form = outcome.form();
            outcome
                .decode_receipt(DecodeHashingCustodyAuditOutcomeParams { accepted_form })
                .map_err(|e| HashingProducerContractError {
                    failed_check:
                        HashingProducerContractCheck::SingleFamilyOutputReceiptConformance,
                    operation,
                    detail: format!("AuditCustodyResponse decode_receipt failed: {e}"),
                })?;
        }
        HashingOutput::DigestBytes64 { digest } => match digest {
            HashingDigestOutput::PublicDigest(prod) => {
                let accepted_form = prod.form();
                prod.decode_receipt(DecodeHashingBytes64DigestParams { accepted_form })
                    .map_err(|e| HashingProducerContractError {
                        failed_check:
                            HashingProducerContractCheck::SingleFamilyOutputReceiptConformance,
                        operation,
                        detail: format!("PublicDigest decode_receipt failed: {e}"),
                    })?;
            }
            HashingDigestOutput::SecretDigest(prod) => {
                let accepted_form = prod.form();
                prod.decode_receipt(DecodeHashingSecretXofOutputParams { accepted_form })
                    .map_err(|e| HashingProducerContractError {
                        failed_check:
                            HashingProducerContractCheck::SingleFamilyOutputReceiptConformance,
                        operation,
                        detail: format!("SecretDigest decode_receipt failed: {e}"),
                    })?;
            }
        },
        HashingOutput::ExpandXof { xof_output } => match xof_output {
            HashingXofOutputEnvelope::PublicStream(prod) => {
                let accepted_form = prod.form();
                prod.decode_receipt(DecodeHashingXofOutputParams { accepted_form })
                    .map_err(|e| HashingProducerContractError {
                        failed_check:
                            HashingProducerContractCheck::SingleFamilyOutputReceiptConformance,
                        operation,
                        detail: format!("PublicStream XOF decode_receipt failed: {e}"),
                    })?;
            }
            HashingXofOutputEnvelope::SecretStream(prod) => {
                let accepted_form = prod.form();
                prod.decode_receipt(DecodeHashingSecretXofOutputParams { accepted_form })
                    .map_err(|e| HashingProducerContractError {
                        failed_check:
                            HashingProducerContractCheck::SingleFamilyOutputReceiptConformance,
                        operation,
                        detail: format!("SecretStream XOF decode_receipt failed: {e}"),
                    })?;
            }
        },
    }
    Ok(output)
}

pub(super) fn run_seeded_producer_proptest_pub<T, F>(
    params: HashingProducerContractParams,
    fallback_operation: HashingOperationKind,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> Result<usize, HashingProducerContractError>
where
    T: std::fmt::Debug + 'static,
    F: Fn(T) -> Result<usize, HashingProducerContractError>,
{
    run_seeded_producer_proptest(params, fallback_operation, strategy, check_fn)
}

fn run_seeded_producer_proptest<T, F>(
    params: HashingProducerContractParams,
    fallback_operation: HashingOperationKind,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> Result<usize, HashingProducerContractError>
where
    T: std::fmt::Debug + 'static,
    F: Fn(T) -> Result<usize, HashingProducerContractError>,
{
    let config = Config {
        cases: params.generated_cases_per_operation,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let per_sample_calls = std::cell::Cell::new(0_usize);
    match runner.run(&strategy, |sample| match check_fn(sample) {
        Ok(verified) => {
            per_sample_calls.set(per_sample_calls.get().saturating_add(verified));
            Ok(())
        }
        Err(err) => Err(TestCaseError::fail(err.to_string())),
    }) {
        Ok(()) => Ok(per_sample_calls.get()),
        Err(TestError::Fail(reason, shrunk)) => {
            check_fn(shrunk)?;
            Err(HashingProducerContractError {
                failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
                operation: fallback_operation,
                detail: reason.to_string(),
            })
        }
        Err(TestError::Abort(reason)) => Err(HashingProducerContractError {
            failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
            operation: fallback_operation,
            detail: reason.to_string(),
        }),
    }
}

/// Reusable four-slot producer-contract test runner verifying every emitted [`HashingOutput`] matches its computed
/// [`crate::declaration::HashingOutputForm`] and passes its owning `decode_receipt` conformance check.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-PRODUCER-CONTRACT-ZERO-CASE-BUDGET-REFUSED
/// // Contract: run_hashing_producer_contract refuses a zero generated_cases_per_operation budget ahead of running cases.
/// // Arrange: a stub IHashingPort, built producer-contract deps, and generated_cases_per_operation 0.
/// // Act: invoke run_hashing_producer_contract.
/// // Assert: returns Err(HashingProducerContractError) equal to the expected whole NoAcceptedOperationCovered CommitMerkle zero-budget error.
/// use std::sync::Arc;
/// use hashing_port::call::{
///     HashingProducerContractCheck, HashingProducerContractError,
///     HashingProducerContractParamsOverrides, build_hashing_producer_contract_deps,
///     build_hashing_producer_contract_params, build_hashing_producer_contract_payload,
///     run_hashing_producer_contract,
/// };
/// use hashing_port::declaration::HashingOperationKind;
/// use hashing_port::port::{
///     HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort,
/// };
///
/// struct UnusedPort;
/// impl IHashingPort for UnusedPort {
///     fn invoke(&self, _params: HashingPortParams, _payload: HashingPortPayload) -> HashingPortReturn {
///         unreachable!("zero budget refuses before invocation")
///     }
/// }
///
/// // Arrange
/// let deps = build_hashing_producer_contract_deps(Arc::new(UnusedPort), Default::default());
/// let params = build_hashing_producer_contract_params(HashingProducerContractParamsOverrides {
///     seed: None,
///     generated_cases_per_operation: Some(0),
/// });
/// let payload = build_hashing_producer_contract_payload(Default::default());
///
/// // Act
/// let err = run_hashing_producer_contract(&deps, params, payload)
///     .expect_err("zero generation budget must fail");
///
/// // Assert
/// assert_eq!(
///     err,
///     HashingProducerContractError {
///         failed_check: HashingProducerContractCheck::NoAcceptedOperationCovered,
///         operation: HashingOperationKind::CommitMerkle,
///         detail: String::from("generated_cases_per_operation must be >= 1"),
///     }
/// );
/// ```
pub fn run_hashing_producer_contract(
    deps: &HashingProducerContractDeps,
    params: HashingProducerContractParams,
    payload: HashingProducerContractPayload,
) -> HashingProducerContractReturn {
    if params.generated_cases_per_operation == 0 {
        return Err(HashingProducerContractError {
            failed_check: HashingProducerContractCheck::NoAcceptedOperationCovered,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from("generated_cases_per_operation must be >= 1"),
        });
    }

    let call_deps = build_single_member_call_deps(&deps.declaration, &deps.port);
    let mut cases_verified = 0_usize;

    for reg_case in payload.regression_cases {
        let op = reg_case.plan_params.operation_kind();
        let _ = invoke_and_verify_producer_case(
            &call_deps,
            &deps.declaration,
            reg_case.plan_params,
            reg_case.payload,
            reg_case.challenge_request_context.as_ref(),
        )?;
        checked_producer_tally(&mut cases_verified, 1, op)?;
    }

    let mut generated_verified = 0_usize;
    for profile in enumerate_accepted_merkle_profiles(&deps.declaration) {
        let verified = run_one_merkle_profile(&call_deps, &deps.declaration, params, profile)?;
        checked_producer_tally(
            &mut generated_verified,
            verified,
            HashingOperationKind::CommitMerkle,
        )?;
    }

    let digest_verified =
        run_digest_and_xof_producer_profiles(&call_deps, &deps.declaration, params)?;
    checked_producer_tally(
        &mut generated_verified,
        digest_verified,
        HashingOperationKind::DigestBytes64,
    )?;

    if generated_verified == 0 {
        return Err(HashingProducerContractError {
            failed_check: HashingProducerContractCheck::NoAcceptedOperationCovered,
            operation: HashingOperationKind::CommitMerkle,
            detail: String::from("zero accepted producer operations were covered"),
        });
    }

    checked_producer_tally(
        &mut cases_verified,
        generated_verified,
        HashingOperationKind::CommitMerkle,
    )?;
    Ok(HashingProducerContractSuccessReturn { cases_verified })
}
