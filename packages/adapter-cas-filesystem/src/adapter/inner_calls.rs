//! Bounded-deadline awaiting, inner-port error lifting, and `hashing-port` family-call helpers for [`super`].

use std::future::Future;
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{CasOperationKind, CasPrimaryIrreversibleOperationKind};
use cas_port::error::{
    CasDisposition, CasDispositionNarrowing, CasError, CasIrreversibleOperationTarget,
    CasPostCustodyDisposition, CasPreEffectDisposition,
};
use filesystem_port::error::FilesystemError;
use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingInput, HashingOutput, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    HashingStagePlanParams,
};
use hashing_port::error::HashingError;
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::merkle_commitment::{
    MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleOutboardProduct, MerkleRootForm,
    MerkleRootProduct, MerkleVerifiedSliceProduct,
};
use storage_port::error::StorageError;
use tracing::Instrument;

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;
use crate::error::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasPostCustodyErrorParams, FilesystemCasPreEffectErrorParams,
    map_filesystem_disposition, map_hashing_disposition, map_idempotency_store_disposition,
    map_storage_disposition,
};

use super::interface::{
    FILESYSTEM_CAS_SPAN_INNER_CALL, FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapter,
};

/// Narrowing helper mapping a mutating [`CasOperationKind`] onto [`CasIrreversibleOperationTarget`].
pub(super) fn to_irreversible_target(
    operation: CasOperationKind,
) -> Option<CasIrreversibleOperationTarget> {
    match operation {
        CasOperationKind::CommitArtifact => Some(CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::CommitArtifact,
        )),
        CasOperationKind::PinProject => Some(CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::PinProject,
        )),
        CasOperationKind::UnpinProject => Some(CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::UnpinProject,
        )),
        CasOperationKind::FinalizeCommit => Some(CasIrreversibleOperationTarget::FinalizeCommit),
        CasOperationKind::CompensateCommit => {
            Some(CasIrreversibleOperationTarget::CompensateCommit)
        }
        CasOperationKind::EnforceQuotaEviction => {
            Some(CasIrreversibleOperationTarget::EnforceQuotaEviction)
        }
        CasOperationKind::ServeHit | CasOperationKind::InspectCachePolicy => None,
    }
}

/// Awaits `fut` inside `FILESYSTEM_CAS_SPAN_INNER_CALL` under `deadline` via `tokio::time::timeout` when a Tokio runtime is active (`RO-04`, `RO-05@v2`, `XA-03@v3`).
pub(super) async fn await_inner_call_with_deadline<F, T>(
    deadline: Duration,
    operation: CasOperationKind,
    inner_family: &'static str,
    inner_operation: &'static str,
    post_custody: bool,
    ticket: Option<SingleUseWrapper>,
    fut: F,
) -> Result<(T, Option<SingleUseWrapper>), Box<CasError>>
where
    F: Future<Output = T>,
{
    let span = tracing::info_span!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        FILESYSTEM_CAS_SPAN_INNER_CALL,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = operation.name(),
        inner_family,
        inner_operation,
    );
    let timed = async move {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::time::timeout(deadline, fut).await.map_err(|_| ())
        } else {
            Ok(fut.await)
        }
    }
    .instrument(span)
    .await;

    match timed {
        Ok(value) => Ok((value, ticket)),
        Err(()) => {
            tracing::warn!(
                target: FILESYSTEM_CAS_TRACING_TARGET,
                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                operation = operation.name(),
                inner_family,
                inner_operation,
                setting = "call_deadline_millis",
                cause_kind = "boundary_failure",
                "cas inner call deadline expired",
            );
            let cause = FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
            };
            let adapter_err = match (post_custody, to_irreversible_target(operation)) {
                (true, Some(target)) => {
                    FilesystemCasError::from_post_custody(FilesystemCasPostCustodyErrorParams {
                        disposition: CasPostCustodyDisposition::AmbiguousInFlightFailure,
                        operation: target,
                        cause,
                    })
                }
                _ => FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation,
                    cause,
                    unconsumed_single_use_ticket: ticket,
                }),
            };
            Err(Box::new(adapter_err.into_cas_error()))
        }
    }
}

pub(super) fn lift_adapter_cause(
    operation: CasOperationKind,
    disposition: CasDisposition,
    cause: FilesystemCasErrorCause,
    post_custody: bool,
    ticket: Option<SingleUseWrapper>,
) -> Box<CasError> {
    let adapter_err = match (
        disposition.into_narrowing(),
        post_custody,
        to_irreversible_target(operation),
    ) {
        (CasDispositionNarrowing::PostCustody(post_disp), _, Some(target)) => {
            FilesystemCasError::from_post_custody(FilesystemCasPostCustodyErrorParams {
                disposition: post_disp,
                operation: target,
                cause,
            })
        }
        (_, true, Some(target)) => {
            FilesystemCasError::from_post_custody(FilesystemCasPostCustodyErrorParams {
                disposition: CasPostCustodyDisposition::AmbiguousInFlightFailure,
                operation: target,
                cause,
            })
        }
        (CasDispositionNarrowing::PreEffect(pre_disp), false, _) => {
            FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                disposition: pre_disp,
                operation,
                cause,
                unconsumed_single_use_ticket: ticket,
            })
        }
        (CasDispositionNarrowing::PostCustody(_), _, None) => {
            FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                disposition: CasPreEffectDisposition::PreEffectFailure,
                operation,
                cause,
                unconsumed_single_use_ticket: ticket,
            })
        }
        (CasDispositionNarrowing::PreEffect(pre_disp), true, None) => {
            FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                disposition: pre_disp,
                operation,
                cause,
                unconsumed_single_use_ticket: ticket,
            })
        }
    };
    tracing::warn!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = operation.name(),
        disposition = adapter_err.disposition().name(),
        cause_kind = adapter_err.cause_kind().name(),
        recovery_action = adapter_err.recovery_action().name(),
        "cas inner port error lifted",
    );
    Box::new(adapter_err.into_cas_error())
}

/// Preserves [`FilesystemError`] unchanged inside [`FilesystemCasError`] and lifts into [`CasError`].
pub(super) fn lift_filesystem_error(
    operation: CasOperationKind,
    err: FilesystemError,
    post_custody: bool,
    ticket: Option<SingleUseWrapper>,
) -> Box<CasError> {
    let disposition = map_filesystem_disposition(err.disposition());
    lift_adapter_cause(
        operation,
        disposition,
        FilesystemCasErrorCause::Filesystem(Box::new(err)),
        post_custody,
        ticket,
    )
}

/// Preserves [`IdempotencyStoreError`] unchanged inside [`FilesystemCasError`] and lifts into [`CasError`].
pub(super) fn lift_idempotency_store_error(
    operation: CasOperationKind,
    err: IdempotencyStoreError,
    post_custody: bool,
    ticket: Option<SingleUseWrapper>,
) -> Box<CasError> {
    let disposition = map_idempotency_store_disposition(err.disposition());
    lift_adapter_cause(
        operation,
        disposition,
        FilesystemCasErrorCause::IdempotencyStore(Box::new(err)),
        post_custody,
        ticket,
    )
}

/// Preserves [`HashingError`] unchanged inside [`FilesystemCasError`] and lifts into [`CasError`].
pub(super) fn lift_hashing_error(
    operation: CasOperationKind,
    err: HashingError,
    ticket: Option<SingleUseWrapper>,
) -> Box<CasError> {
    let disposition = map_hashing_disposition(err.disposition());
    lift_adapter_cause(
        operation,
        disposition,
        FilesystemCasErrorCause::Hashing(Box::new(err)),
        false,
        ticket,
    )
}

/// Preserves [`StorageError`] unchanged inside [`FilesystemCasError`] and lifts into [`CasError`].
pub(super) fn lift_storage_error(
    operation: CasOperationKind,
    err: StorageError,
    post_custody: bool,
    ticket: Option<SingleUseWrapper>,
) -> Box<CasError> {
    let disposition = map_storage_disposition(err.disposition());
    lift_adapter_cause(
        operation,
        disposition,
        FilesystemCasErrorCause::Storage(Box::new(err)),
        post_custody,
        ticket,
    )
}

fn hashing_unexpected_err(
    identifier: hashing_port::declaration::HashingIdentifier,
    disposition: hashing_port::error::HashingRecoverableDisposition,
) -> HashingError {
    hashing_port::error::HashingError::new(hashing_port::error::HashingErrorConstructorParams {
        origin: hashing_port::error::HashingErrorOrigin::PreEffectRefusal {
            disposition,
            detail: hashing_port::error::HashingRecoverableRefusalDetail::UnselectedIdentifier {
                identifier,
            },
            unconsumed_single_use_inputs: Vec::new(),
        },
    })
}

/// Invokes `call_hashing(VerifySliceProof)` inside `FILESYSTEM_CAS_SPAN_INNER_CALL` (`PR-04`).
pub(super) fn invoke_hashing_verify_slice(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    expected_root: MerkleRootProduct,
    candidate_slice: MerkleVerifiedSliceProduct,
) -> Result<(), HashingError> {
    let span = tracing::info_span!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        FILESYSTEM_CAS_SPAN_INNER_CALL,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = CasOperationKind::CommitArtifact.name(),
        inner_family = "hashing",
        inner_operation = "verify_slice_proof",
    );
    let _entered = span.enter();
    let max_slice = u32::try_from(MAX_VERIFIED_SLICE_BYTES).unwrap_or(1_048_576);
    let _out = call_hashing(
        &adapter.deps.hashing_deps,
        HashingCallParams {
            identifier: adapter.deps.hashing_identifier,
            plan_params: HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: max_slice,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                expected_root,
                candidate_slice,
                verification_secret: None,
            }),
        },
    )?;
    Ok(())
}

/// Invokes `call_hashing(CommitMerkle)` inside `FILESYSTEM_CAS_SPAN_INNER_CALL`.
pub(super) fn invoke_hashing_commit_merkle(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    stage_key: StageIdempotencyKey,
    codec_kind: MerkleCodecKind,
    payload_bytes: Vec<u8>,
    emit_outboard: bool,
) -> Result<(MerkleRootProduct, Option<MerkleOutboardProduct>), HashingError> {
    let span = tracing::info_span!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        FILESYSTEM_CAS_SPAN_INNER_CALL,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = operation.name(),
        inner_family = "hashing",
        inner_operation = "commit_merkle",
    );
    let _entered = span.enter();
    let max_payload_bytes = u32::try_from(payload_bytes.len())
        .unwrap_or(u32::MAX)
        .max(1);
    let byte_product = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::AsServedPlaintext,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::AsServedPlaintext,
            payload_bytes,
        },
    })
    .map_err(|_| {
        hashing_unexpected_err(
            adapter.deps.hashing_identifier,
            hashing_port::error::HashingRecoverableDisposition::ValueRefusal,
        )
    })?;
    let out = call_hashing(
        &adapter.deps.hashing_deps,
        HashingCallParams {
            identifier: adapter.deps.hashing_identifier,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
                emit_outboard,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: byte_product,
                verification_secret: None,
            }),
        },
    )?;
    match out {
        HashingOutput::CommitMerkle { root, outboard } => Ok((root, outboard)),
        HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => Err(hashing_unexpected_err(
            adapter.deps.hashing_identifier,
            hashing_port::error::HashingRecoverableDisposition::PreEffectFailure,
        )),
    }
}

/// Invokes `call_hashing(ExtractVerifiedSlice)` to re-encode a verified slice in `codec_kind` for `ServeHit` (`PR-06`).
pub(super) fn invoke_hashing_extract_slice(
    adapter: &FilesystemCasAdapter,
    stage_key: StageIdempotencyKey,
    object_bytes: Vec<u8>,
    outboard: MerkleOutboardProduct,
    slice_start: u64,
    slice_byte_length: u32,
) -> Result<MerkleVerifiedSliceProduct, HashingError> {
    let span = tracing::info_span!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        FILESYSTEM_CAS_SPAN_INNER_CALL,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = CasOperationKind::ServeHit.name(),
        inner_family = "hashing",
        inner_operation = "extract_verified_slice",
    );
    let _entered = span.enter();
    let max_payload_bytes = u32::try_from(object_bytes.len()).unwrap_or(u32::MAX).max(1);
    let max_slice_bytes = slice_byte_length.max(1);
    let obj_prod = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::AsServedPlaintext,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::AsServedPlaintext,
            payload_bytes: object_bytes,
        },
    })
    .map_err(|_| {
        hashing_unexpected_err(
            adapter.deps.hashing_identifier,
            hashing_port::error::HashingRecoverableDisposition::PreEffectFailure,
        )
    })?;
    let range_prod = HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
        form: HashingSliceRangeForm { max_slice_bytes },
        view: HashingSliceRangeView {
            slice_start,
            slice_byte_length,
        },
    })
    .map_err(|_| {
        hashing_unexpected_err(
            adapter.deps.hashing_identifier,
            hashing_port::error::HashingRecoverableDisposition::PreEffectFailure,
        )
    })?;
    let out = call_hashing(
        &adapter.deps.hashing_deps,
        HashingCallParams {
            identifier: adapter.deps.hashing_identifier,
            plan_params: HashingStagePlanParams::ExtractVerifiedSlice { max_slice_bytes },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                object_bytes: obj_prod,
                outboard,
                slice_range: range_prod,
                verification_secret: None,
            }),
        },
    )?;
    match out {
        HashingOutput::ExtractVerifiedSlice { verified_slice } => Ok(verified_slice),
        HashingOutput::CommitMerkle { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => Err(hashing_unexpected_err(
            adapter.deps.hashing_identifier,
            hashing_port::error::HashingRecoverableDisposition::PreEffectFailure,
        )),
    }
}
