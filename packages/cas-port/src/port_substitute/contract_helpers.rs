//! Safe `std::task::Wake` synchronous polling and shared fixture, subject-preparation, and assertion helpers for [`super::run_cas_port_contract`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::call::{CasCallDeps, CasCallParams, CasVerifiedTarballFixture, call_cas};
use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasIdentifier, CasOperationKind, CasPinFormDescriptor,
    CasProjectPinId, CasProjectPinIdConstructorParams, CasQuotaFormDescriptor, CasStagePlanParams,
    CasSymlinkPolicyForm,
};
use crate::error::CasError;
use crate::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasInput,
    CasInvocationEnvelope, CasOperationInput, CasOutput, CasProjectPinSlot,
};

use super::interface::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload, CasPortContractCheck,
    CasPortContractHarnessError, CasPortContractRunnerDeps, CasPortContractRunnerParams,
    CasPortContractSubjectScenario, CasPortContractViolation, PrepareCasPortContractSubjectParams,
    PrepareCasPortContractSubjectPayload, PreparedCasPortContractSubject,
};

struct ThreadParkWaker {
    thread: Thread,
}

impl Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

/// Polls any `Future` synchronously using `std::task::Wake` thread parking with zero `unsafe_code`.
pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::from(Arc::new(ThreadParkWaker {
        thread: thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);
    loop {
        match Pin::as_mut(&mut pinned).poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}

pub(super) fn prepare_subject(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    check: CasPortContractCheck,
    scenario: CasPortContractSubjectScenario,
) -> Result<PreparedCasPortContractSubject, CasPortContractViolation> {
    deps.subject_factory
        .prepare_port_contract_subject(
            PrepareCasPortContractSubjectParams {
                scenario,
                initial_unix_millis: params.initial_unix_millis,
                lease_duration_millis: params.lease_duration_millis,
            },
            PrepareCasPortContractSubjectPayload,
        )
        .map_err(|source| CasPortContractViolation::SubjectPreparation { check, source })
}

pub(super) fn advance_subject_clock(
    clock_driver: &super::interface::SharedCasPortContractClock,
    check: CasPortContractCheck,
    delta_millis: u64,
) -> Result<u64, CasPortContractViolation> {
    clock_driver
        .advance_subject_clock(
            AdvanceCasContractClockParams { delta_millis },
            AdvanceCasContractClockPayload,
        )
        .map_err(|source| CasPortContractViolation::ClockAdvancement { check, source })
}

pub(super) fn call_deps_from_subject(
    subject: PreparedCasPortContractSubject,
) -> (CasIdentifier, CasCallDeps) {
    let id = subject.call_member.declaration.identifier();
    let deps = CasCallDeps {
        members: BTreeMap::from([(id, subject.call_member)]),
    };
    (id, deps)
}

pub(super) fn make_contract_stage_key(
    check: CasPortContractCheck,
    scope_kind: IdempotencyScopeKind,
    seed: [u8; 32],
    counter: u64,
    issued_at_unix_millis: u64,
) -> Result<StageIdempotencyKey, CasPortContractViolation> {
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let counter_bytes = counter.to_le_bytes();
    for (idx, byte) in correlation_id.iter_mut().enumerate() {
        *byte = seed[idx % 32] ^ counter_bytes[idx % 8];
    }
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 1_u8;
    }
    for (idx, byte) in stage_identity_digest.iter_mut().enumerate() {
        *byte =
            seed[(idx.saturating_add(7)) % 32] ^ counter_bytes[(idx.saturating_add(3)) % 8] ^ 0x5A;
    }
    if stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
        stage_identity_digest[0] = 1_u8;
    }
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::IdempotencyPrimitive(err)),
    })
}

pub(super) fn make_contract_ticket(
    check: CasPortContractCheck,
    bytes: &[u8],
) -> Result<SingleUseWrapper, CasPortContractViolation> {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::SingleUseWrapper(err)),
    })
}

pub(super) fn make_contract_pin_id(
    check: CasPortContractCheck,
    fill: u8,
) -> Result<CasProjectPinId, CasPortContractViolation> {
    let mut bytes = [fill; BYTES64_IDENTIFIER_BYTES];
    if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        bytes[0] = 1_u8;
    }
    CasProjectPinId::try_new(CasProjectPinIdConstructorParams { bytes }).map_err(|err| {
        CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::CasDeclaration(Box::new(err))),
        }
    })
}

pub(super) fn make_contract_deployment_id(
    check: CasPortContractCheck,
    fill: u8,
) -> Result<DeploymentId, CasPortContractViolation> {
    let mut bytes = [fill; BYTES64_IDENTIFIER_BYTES];
    if bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        bytes[0] = 1_u8;
    }
    DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes },
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::DeploymentIdentity(Box::new(
            err,
        ))),
    })
}

pub(super) fn make_root_product_for_codec(
    check: CasPortContractCheck,
    root: CtMerkle512Root,
    codec_kind: MerkleCodecKind,
) -> Result<MerkleRootProduct, CasPortContractViolation> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic {
            root: root.into_merkle_root(),
        },
    })
    .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
        check,
        source: Box::new(CasPortContractHarnessError::MerkleCommitment(Box::new(err))),
    })
}

pub(super) fn make_perturbed_root(
    check: CasPortContractCheck,
    root: CtMerkle512Root,
) -> Result<CtMerkle512Root, CasPortContractViolation> {
    let mut bytes = *root.as_bytes();
    bytes[0] = bytes[0].wrapping_add(1_u8);
    if bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
        bytes[0] = 1_u8;
    }
    CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes }).map_err(|err| {
        CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::MerkleCommitment(Box::new(err))),
        }
    })
}

pub(super) const fn make_plan(
    operation: CasOperationKind,
    finality: Option<CasFinalityMode>,
    quota_form: CasQuotaFormDescriptor,
    eviction_form: CasEvictionFormDescriptor,
) -> CasStagePlanParams {
    let (finalizer_wired, compensation_wired) = match finality {
        Some(CasFinalityMode::Compensable) => (true, true),
        Some(CasFinalityMode::Resumable | CasFinalityMode::Terminal) | None => (false, false),
    };
    let declared_tarball_byte_ceiling = match quota_form {
        CasQuotaFormDescriptor::UnboundedRetention => None,
        CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
            Some(max_retained_bytes.get())
        }
    };
    CasStagePlanParams {
        operation,
        requested_finality: finality,
        finalizer_wired,
        compensation_wired,
        admit_crash_repetition: false,
        quota_form,
        eviction_form,
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        declared_tarball_byte_ceiling,
    }
}

pub(super) fn make_commit_input(
    fixture: &CasVerifiedTarballFixture,
    provenance: CasCommitProvenanceInput,
    pin_slot: CasProjectPinSlot,
) -> CasOperationInput {
    CasOperationInput::CommitArtifact(CasCommitArtifactInput {
        target_root: fixture.target_root.clone(),
        tarball_outboard: fixture.tarball_outboard.clone(),
        tarball_slices: fixture.tarball_slices.clone(),
        commit_provenance: provenance,
        pin_slot,
    })
}

pub(super) fn call_cas_expect_ok(
    call_deps: &CasCallDeps,
    identifier: CasIdentifier,
    check: CasPortContractCheck,
    plan_params: CasStagePlanParams,
    payload: CasCallPayload,
) -> Result<CasOutput, CasPortContractViolation> {
    let operation = plan_params.operation;
    let output = block_on_future(call_cas(
        call_deps,
        CasCallParams {
            identifier,
            plan_params,
        },
        payload,
    ))
    .map_err(|source| CasPortContractViolation::UnexpectedCasCallError {
        check,
        operation,
        source: Box::new(source),
    })?;
    output
        .validate_receipt()
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::CasPortValidation(Box::new(
                err,
            ))),
        })?;
    Ok(output)
}

pub(super) fn call_cas_expect_err(
    call_deps: &CasCallDeps,
    identifier: CasIdentifier,
    check: CasPortContractCheck,
    plan_params: CasStagePlanParams,
    payload: CasCallPayload,
) -> Result<CasError, CasPortContractViolation> {
    let operation = plan_params.operation;
    match block_on_future(call_cas(
        call_deps,
        CasCallParams {
            identifier,
            plan_params,
        },
        payload,
    )) {
        Ok(_) => Err(CasPortContractViolation::ExpectedRefusalMissing { check, operation }),
        Err(err) => Ok(err),
    }
}

pub(super) fn fresh_payload(
    key: StageIdempotencyKey,
    operation_input: CasOperationInput,
    ticket: Option<SingleUseWrapper>,
) -> CasCallPayload {
    CasCallPayload {
        idempotency_key: key,
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input,
            single_use_ticket: ticket,
        })),
    }
}

pub(super) fn unpinned_slot() -> CasProjectPinSlot {
    CasProjectPinSlot {
        pin_form: CasPinFormDescriptor::Unpinned,
        project_pin_id: None,
    }
}
