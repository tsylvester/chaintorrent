//! Unit-test module hub and shared fixture helpers for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, build_deployment_id};

use crate::call::{CasVerifiedTarballFixture, build_cas_verified_tarball_fixture_corpus};
use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasOperationKind, CasProjectPinId, CasProjectPinIdConstructorParams,
    CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
use crate::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasInput,
    CasInvocationEnvelope, CasOperationInput, CasProjectPinSlot,
};

pub(super) const TEST_BASE_TS: u64 = 1_700_000_000_000;

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("substitute future must resolve immediately"),
    }
}

pub(super) fn make_stage_key(scope: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: scope,
        correlation_id: [tag.max(1); CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1).max(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: TEST_BASE_TS,
    })
    .expect("valid test stage key")
}

pub(super) fn make_public_ticket(marker: &[u8]) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: marker.len(),
        },
        material: SingleUseMaterial::Public(marker.to_vec()),
    })
    .expect("valid public ticket")
}

pub(super) fn make_pin_id(fill: u8) -> CasProjectPinId {
    CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
        bytes: [fill.max(1); BYTES64_IDENTIFIER_BYTES],
    })
    .expect("valid pin id")
}

pub(super) fn make_plan(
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
    reauthorizable: Option<bool>,
    pin_slot: CasProjectPinSlot,
) -> CasOperationInput {
    let commit_provenance = match reauthorizable {
        None => CasCommitProvenanceInput::PublicUpstreamIngest,
        Some(reauthorizable_after_eviction) => {
            CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                deployment_id: build_deployment_id(Default::default()),
                reauthorizable_after_eviction,
            }
        }
    };
    CasOperationInput::CommitArtifact(CasCommitArtifactInput {
        target_root: fixture.target_root.clone(),
        tarball_outboard: fixture.tarball_outboard.clone(),
        tarball_slices: fixture.tarball_slices.clone(),
        commit_provenance,
        pin_slot,
    })
}

pub(super) fn make_fresh_payload(
    scope: IdempotencyScopeKind,
    tag: u8,
    operation_input: CasOperationInput,
    ticket: Option<SingleUseWrapper>,
) -> CasCallPayload {
    CasCallPayload {
        idempotency_key: make_stage_key(scope, tag),
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input,
            single_use_ticket: ticket,
        })),
    }
}

pub(super) fn corpus_fixtures() -> Vec<CasVerifiedTarballFixture> {
    build_cas_verified_tarball_fixture_corpus()
}
