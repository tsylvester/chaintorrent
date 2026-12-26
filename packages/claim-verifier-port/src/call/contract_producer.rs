//! Reusable `test-support` producer-contract runner [`run_claim_verifier_producer_contract`] and per-operation receipt-decode and metadata conformance checks for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EvmBytes20PrincipalView, ParameterSetDigest,
    ParameterSetDigestReceiptParams, PrincipalId, PrincipalIdReceiptParams, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    ClaimVoucherReceiptParams, ClaimVoucherView,
};

use crate::acceptance::{
    ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
    admit_claim_verifier_composition,
};
use crate::declaration::{
    ClaimVerifierOperationKind, ClaimVerifierOutput, ClaimVerifierOutputBody,
    ClaimVerifierOutputFormDescriptor, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    IssuedClaimVoucherOutput, VerifiedClaimVoucherOutput, VerifierKeyQueryOutput,
};

use super::call_claim_verifier;
use super::interface::ClaimVerifierCallParams;
use super::interface_contract::{
    ClaimVerifierProducerContractDeps, ClaimVerifierProducerContractError,
    ClaimVerifierProducerContractFn, ClaimVerifierProducerContractFuture,
    ClaimVerifierProducerContractParams, ClaimVerifierProducerContractPayload,
    ClaimVerifierProducerContractSuccessReturn,
};

struct VoucherRequestSnapshot {
    expected_proof_material_form: SingleUseFormDescriptor,
    chain_id: Caip2ChainId,
    registry_contract: PrincipalId,
    claimant_identity: PrincipalId,
    claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    claimant_param_set_digest: ParameterSetDigest,
    proof_class: ClaimProofClassIdentifier,
}

struct KeyQuerySnapshot {
    filter_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

enum ProducerInputSnapshot {
    VoucherRequest(VoucherRequestSnapshot),
    KeyQuery(KeyQuerySnapshot),
    VoucherVerification,
}

fn snapshot_input(payload: &ClaimVerifierPayload) -> ProducerInputSnapshot {
    match &payload.body {
        ClaimVerifierPayloadBody::VoucherRequest(req) => {
            ProducerInputSnapshot::VoucherRequest(VoucherRequestSnapshot {
                expected_proof_material_form: req.raw_proof_material().form_descriptor(),
                chain_id: req.chain_id().clone(),
                registry_contract: req.registry_contract().clone(),
                claimant_identity: req.claimant_identity().clone(),
                claimant_pq_commitment: *req.claimant_pq_commitment(),
                claimant_param_set_digest: req.claimant_param_set_digest().clone(),
                proof_class: req.proof_class(),
            })
        }
        ClaimVerifierPayloadBody::KeyQuery(query) => {
            ProducerInputSnapshot::KeyQuery(KeyQuerySnapshot {
                filter_verifier_key_id: query.filter_verifier_key_id().copied(),
            })
        }
        ClaimVerifierPayloadBody::VoucherVerification(_) => {
            ProducerInputSnapshot::VoucherVerification
        }
    }
}

fn verify_issued_voucher_conformance(
    case_index: usize,
    call_timestamp_unix_seconds: u64,
    max_voucher_ttl_seconds: u64,
    snapshot: &VoucherRequestSnapshot,
    issued: &IssuedClaimVoucherOutput,
) -> Result<(), ClaimVerifierProducerContractError> {
    let actual_commit_form = issued.proof_material_commit_receipt().form_descriptor;
    if actual_commit_form != snapshot.expected_proof_material_form {
        return Err(
            ClaimVerifierProducerContractError::ProofMaterialCommitReceiptMismatch {
                case_index,
                expected_form: snapshot.expected_proof_material_form,
                actual_form: actual_commit_form,
            },
        );
    }

    let decoded_view = issued
        .voucher()
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: issued.output_form().voucher_form,
        })
        .map_err(
            |reason| ClaimVerifierProducerContractError::VoucherDecodeFailed {
                case_index,
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                reason,
            },
        )?;
    let _ = decoded_view
        .encode_unsigned_voucher_preimage()
        .map_err(
            |reason| ClaimVerifierProducerContractError::VoucherDecodeFailed {
                case_index,
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                reason,
            },
        )?;

    let metadata_err = || ClaimVerifierProducerContractError::VoucherMetadataMismatch {
        case_index,
        operation_kind: ClaimVerifierOperationKind::RequestVoucher,
    };
    let registry_view = snapshot
        .registry_contract
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: snapshot.registry_contract.form_descriptor(),
        })
        .map_err(|_| metadata_err())?;
    let claimant_view = snapshot
        .claimant_identity
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: snapshot.claimant_identity.form_descriptor(),
        })
        .map_err(|_| metadata_err())?;
    let param_set_view = snapshot
        .claimant_param_set_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: snapshot.claimant_param_set_digest.form_descriptor(),
        })
        .map_err(|_| metadata_err())?;

    let dedup = issued.deduplication_identity();
    if dedup.chain_id() != &snapshot.chain_id
        || dedup.registry_contract() != &snapshot.registry_contract
    {
        return Err(metadata_err());
    }

    let pq_key = issued.signing_pq_key();
    if !pq_key.admits_issuance_at(call_timestamp_unix_seconds) {
        return Err(metadata_err());
    }

    match decoded_view {
        ClaimVoucherView::BaseDualSigned(dual) => {
            let ttl = dual
                .expires_at_unix_seconds
                .checked_sub(dual.issued_at_unix_seconds)
                .ok_or_else(metadata_err)?;
            let Some(classical_key) = issued.signing_classical_key() else {
                return Err(metadata_err());
            };
            let matches_all = issued.output_form().voucher_form
                == ClaimVoucherFormDescriptor::BaseDualSigned
                && snapshot.chain_id.namespace() == Caip2ChainNamespace::Eip155
                && snapshot.chain_id.chain_id() == dual.chain_id
                && registry_view
                    == PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: dual.registry_contract,
                    })
                && claimant_view
                    == PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: dual.claimant_identity,
                    })
                && dual.voucher_nonce == dedup.voucher_nonce()
                && dual.verifier_key_id == *dedup.verifier_key_id()
                && dual.claimant_pq_commitment == snapshot.claimant_pq_commitment
                && dual.claimant_param_set_digest == param_set_view.bytes
                && dual.proof_class == snapshot.proof_class
                && dual.proof_class == issued.output_form().proof_class
                && dual.claim_set_root == issued.claim_set_root().into_merkle_root()
                && ttl > 0
                && ttl <= max_voucher_ttl_seconds
                && *pq_key.verifier_key_id() == dual.verifier_key_id
                && pq_key.scheme_id() == dual.pq_verifier_scheme
                && *pq_key.key_commitment() == dual.pq_verifier_key_commitment
                && classical_key.admits_issuance_at(call_timestamp_unix_seconds)
                && *classical_key.verifier_key_id() == dual.classical_verifier_key_id
                && classical_key.scheme_id() == dual.classical_verifier_scheme
                && *classical_key.key_commitment() == dual.classical_verifier_key_commitment
                && classical_key.verifier_key_id() != pq_key.verifier_key_id();
            if !matches_all {
                return Err(metadata_err());
            }
        }
        ClaimVoucherView::PqPureMlDsa87(pq) => {
            let ttl = pq
                .expires_at_unix_seconds
                .checked_sub(pq.issued_at_unix_seconds)
                .ok_or_else(metadata_err)?;
            let matches_all = issued.output_form().voucher_form
                == ClaimVoucherFormDescriptor::PqPureMlDsa87
                && snapshot.chain_id.namespace() == Caip2ChainNamespace::ChainPq
                && snapshot.chain_id.chain_id() == pq.chain_id
                && registry_view
                    == PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.registry_contract,
                    })
                && claimant_view
                    == PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.claimant_identity,
                    })
                && pq.voucher_nonce == dedup.voucher_nonce()
                && pq.verifier_key_id == *dedup.verifier_key_id()
                && pq.claimant_pq_commitment == snapshot.claimant_pq_commitment
                && pq.claimant_param_set_digest == param_set_view.bytes
                && pq.proof_class == snapshot.proof_class
                && pq.proof_class == issued.output_form().proof_class
                && pq.claim_set_root == issued.claim_set_root().into_merkle_root()
                && ttl > 0
                && ttl <= max_voucher_ttl_seconds
                && *pq_key.verifier_key_id() == pq.verifier_key_id
                && pq_key.scheme_id() == pq.pq_verifier_scheme
                && *pq_key.key_commitment() == pq.pq_verifier_key_commitment
                && issued.signing_classical_key().is_none();
            if !matches_all {
                return Err(metadata_err());
            }
        }
    }
    Ok(())
}

fn verify_queried_keys_conformance(
    case_index: usize,
    snapshot: &KeyQuerySnapshot,
    queried: &VerifierKeyQueryOutput,
) -> Result<(), ClaimVerifierProducerContractError> {
    if let Some(expected_key_id) = snapshot.filter_verifier_key_id
        && queried
            .keys()
            .records()
            .values()
            .any(|record| *record.verifier_key_id() != expected_key_id)
    {
        return Err(ClaimVerifierProducerContractError::QueriedKeysFilterMismatch { case_index });
    }
    Ok(())
}

fn verify_verified_voucher_conformance(
    case_index: usize,
    call_timestamp_unix_seconds: u64,
    allow_rotated_keys_for_verification: bool,
    verified: &VerifiedClaimVoucherOutput,
) -> Result<(), ClaimVerifierProducerContractError> {
    let decoded_view = verified
        .voucher()
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: verified.output_form().voucher_form,
        })
        .map_err(
            |reason| ClaimVerifierProducerContractError::VoucherDecodeFailed {
                case_index,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                reason,
            },
        )?;
    let _ = decoded_view
        .encode_unsigned_voucher_preimage()
        .map_err(
            |reason| ClaimVerifierProducerContractError::VoucherDecodeFailed {
                case_index,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                reason,
            },
        )?;

    let metadata_err = || ClaimVerifierProducerContractError::VoucherMetadataMismatch {
        case_index,
        operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
    };
    let dedup = verified.deduplication_identity();
    let dedup_registry_view = dedup
        .registry_contract()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: dedup.registry_contract().form_descriptor(),
        })
        .map_err(|_| metadata_err())?;
    let pq_key = verified.verified_pq_key();

    match decoded_view {
        ClaimVoucherView::BaseDualSigned(dual) => {
            let Some(classical_key) = verified.verified_classical_key() else {
                return Err(metadata_err());
            };
            let matches_all = verified.output_form().voucher_form
                == ClaimVoucherFormDescriptor::BaseDualSigned
                && dedup.chain_id().namespace() == Caip2ChainNamespace::Eip155
                && dedup.chain_id().chain_id() == dual.chain_id
                && dedup_registry_view
                    == PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: dual.registry_contract,
                    })
                && dual.voucher_nonce == dedup.voucher_nonce()
                && dual.verifier_key_id == *dedup.verifier_key_id()
                && dual.proof_class == verified.proof_class()
                && dual.claim_set_root == verified.claim_set_root().into_merkle_root()
                && *pq_key.verifier_key_id() == dual.verifier_key_id
                && pq_key.scheme_id() == dual.pq_verifier_scheme
                && *pq_key.key_commitment() == dual.pq_verifier_key_commitment
                && pq_key.admits_verification_at(
                    dual.issued_at_unix_seconds,
                    dual.expires_at_unix_seconds,
                    call_timestamp_unix_seconds,
                    allow_rotated_keys_for_verification,
                )
                && *classical_key.verifier_key_id() == dual.classical_verifier_key_id
                && classical_key.scheme_id() == dual.classical_verifier_scheme
                && *classical_key.key_commitment() == dual.classical_verifier_key_commitment
                && classical_key.verifier_key_id() != pq_key.verifier_key_id()
                && classical_key.admits_verification_at(
                    dual.issued_at_unix_seconds,
                    dual.expires_at_unix_seconds,
                    call_timestamp_unix_seconds,
                    allow_rotated_keys_for_verification,
                );
            if !matches_all {
                return Err(metadata_err());
            }
        }
        ClaimVoucherView::PqPureMlDsa87(pq) => {
            let matches_all = verified.output_form().voucher_form
                == ClaimVoucherFormDescriptor::PqPureMlDsa87
                && dedup.chain_id().namespace() == Caip2ChainNamespace::ChainPq
                && dedup.chain_id().chain_id() == pq.chain_id
                && dedup_registry_view
                    == PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.registry_contract,
                    })
                && pq.voucher_nonce == dedup.voucher_nonce()
                && pq.verifier_key_id == *dedup.verifier_key_id()
                && pq.proof_class == verified.proof_class()
                && pq.claim_set_root == verified.claim_set_root().into_merkle_root()
                && *pq_key.verifier_key_id() == pq.verifier_key_id
                && pq_key.scheme_id() == pq.pq_verifier_scheme
                && *pq_key.key_commitment() == pq.pq_verifier_key_commitment
                && pq_key.admits_verification_at(
                    pq.issued_at_unix_seconds,
                    pq.expires_at_unix_seconds,
                    call_timestamp_unix_seconds,
                    allow_rotated_keys_for_verification,
                )
                && verified.verified_classical_key().is_none();
            if !matches_all {
                return Err(metadata_err());
            }
        }
    }
    Ok(())
}

struct CaseConformanceContext {
    case_index: usize,
    call_timestamp_unix_seconds: u64,
    max_voucher_ttl_seconds: u64,
    allow_rotated_keys_for_verification: bool,
    expected_output_form: ClaimVerifierOutputFormDescriptor,
}

fn verify_output_conformance(
    ctx: CaseConformanceContext,
    snapshot: &ProducerInputSnapshot,
    output: &ClaimVerifierOutput,
) -> Result<(), ClaimVerifierProducerContractError> {
    match (snapshot, &output.body) {
        (
            ProducerInputSnapshot::VoucherRequest(req_snap),
            ClaimVerifierOutputBody::IssuedVoucher(issued),
        ) => verify_issued_voucher_conformance(
            ctx.case_index,
            ctx.call_timestamp_unix_seconds,
            ctx.max_voucher_ttl_seconds,
            req_snap,
            issued,
        ),
        (
            ProducerInputSnapshot::KeyQuery(query_snap),
            ClaimVerifierOutputBody::QueriedKeys(queried),
        ) => verify_queried_keys_conformance(ctx.case_index, query_snap, queried),
        (
            ProducerInputSnapshot::VoucherVerification,
            ClaimVerifierOutputBody::VerifiedVoucher(verified),
        ) => verify_verified_voucher_conformance(
            ctx.case_index,
            ctx.call_timestamp_unix_seconds,
            ctx.allow_rotated_keys_for_verification,
            verified,
        ),
        (
            ProducerInputSnapshot::VoucherRequest(_),
            ClaimVerifierOutputBody::QueriedKeys(_) | ClaimVerifierOutputBody::VerifiedVoucher(_),
        )
        | (
            ProducerInputSnapshot::KeyQuery(_),
            ClaimVerifierOutputBody::IssuedVoucher(_) | ClaimVerifierOutputBody::VerifiedVoucher(_),
        )
        | (
            ProducerInputSnapshot::VoucherVerification,
            ClaimVerifierOutputBody::IssuedVoucher(_) | ClaimVerifierOutputBody::QueriedKeys(_),
        ) => Err(ClaimVerifierProducerContractError::OutputFormMismatch {
            case_index: ctx.case_index,
            expected_form: ctx.expected_output_form,
            actual_form: output.output_form_descriptor(),
        }),
    }
}

/// Reusable `test-support` four-slot producer-contract runner proving every emitted [`ClaimVerifierOutput`] matches `admit_claim_verifier_composition` and passes receipt-decode, key-status, `PC-06` commit-receipt, and `X33` preimage conformance across all accepted input forms (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-06@v2, BRANCH-PRODUCER-EMPTY-CASES
/// // Contract: run_claim_verifier_producer_contract refuses an empty cases vector with ClaimVerifierProducerContractError::EmptyCases.
/// // Arrange: default ClaimVerifierProducerContractDeps and ClaimVerifierProducerContractParams paired with an empty cases Vec.
/// // Act: invoke run_claim_verifier_producer_contract and poll the returned Send future once.
/// // Assert: returns Err(ClaimVerifierProducerContractError::EmptyCases).
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use claim_verifier_port::call::{
///     ClaimVerifierProducerContractDepsOverrides, ClaimVerifierProducerContractError,
///     ClaimVerifierProducerContractParamsOverrides, ClaimVerifierProducerContractPayload,
///     build_claim_verifier_producer_contract_deps, build_claim_verifier_producer_contract_params,
///     run_claim_verifier_producer_contract,
/// };
///
/// // Arrange
/// let deps = build_claim_verifier_producer_contract_deps(
///     ClaimVerifierProducerContractDepsOverrides::default(),
/// );
/// let params = build_claim_verifier_producer_contract_params(
///     ClaimVerifierProducerContractParamsOverrides::default(),
/// );
/// let payload = ClaimVerifierProducerContractPayload { cases: Vec::new() };
///
/// // Act
/// let mut fut = run_claim_verifier_producer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match Future::poll(fut.as_mut(), &mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("empty producer contract future unexpectedly pending"),
/// };
///
/// // Assert
/// assert_eq!(outcome, Err(ClaimVerifierProducerContractError::EmptyCases));
/// ```
pub fn run_claim_verifier_producer_contract<'a>(
    deps: &'a ClaimVerifierProducerContractDeps,
    params: ClaimVerifierProducerContractParams,
    payload: ClaimVerifierProducerContractPayload,
) -> ClaimVerifierProducerContractFuture<'a> {
    Box::pin(async move {
        if payload.cases.is_empty() {
            return Err(ClaimVerifierProducerContractError::EmptyCases);
        }
        let cases_verified = payload.cases.len();
        let expected_member = params.declaration.member_id();
        let acceptance_deps = ClaimVerifierAcceptanceDeps {};

        for (case_index, case) in payload.cases.into_iter().enumerate() {
            let actual_member = case.plan_params.member_id();
            if actual_member != expected_member {
                return Err(ClaimVerifierProducerContractError::PlanMemberMismatch {
                    case_index,
                    expected_member,
                    actual_member,
                });
            }
            let expected_output_form = admit_claim_verifier_composition(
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
            )
            .map_err(|refusal| {
                ClaimVerifierProducerContractError::AcceptanceRefused {
                    case_index,
                    refusal,
                }
            })?;

            let call_timestamp_unix_seconds = case.payload.context.call_timestamp_unix_seconds();
            let max_voucher_ttl_seconds = case.plan_params.max_voucher_ttl_seconds();
            let allow_rotated_keys_for_verification =
                case.plan_params.allow_rotated_keys_for_verification();
            let snapshot = snapshot_input(&case.payload);

            let output = call_claim_verifier(
                &deps.call_deps,
                ClaimVerifierCallParams {
                    plan_params: case.plan_params,
                },
                case.payload,
            )
            .await
            .map_err(|error| ClaimVerifierProducerContractError::ClaimVerifier {
                case_index,
                error,
            })?;

            let actual_form = output.output_form_descriptor();
            if actual_form != expected_output_form {
                return Err(ClaimVerifierProducerContractError::OutputFormMismatch {
                    case_index,
                    expected_form: expected_output_form,
                    actual_form,
                });
            }

            verify_output_conformance(
                CaseConformanceContext {
                    case_index,
                    call_timestamp_unix_seconds,
                    max_voucher_ttl_seconds,
                    allow_rotated_keys_for_verification,
                    expected_output_form,
                },
                &snapshot,
                &output,
            )?;
        }

        Ok(ClaimVerifierProducerContractSuccessReturn { cases_verified })
    })
}

const _: ClaimVerifierProducerContractFn = run_claim_verifier_producer_contract;
