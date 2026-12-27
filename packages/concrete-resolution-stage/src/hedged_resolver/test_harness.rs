//! Shared deterministic test-only CAS and ingest port stubs, call counters, and single-threaded runtime runner for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::{Future, pending, ready};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cas_port::call::{
    CasCallDeps, CasCallDepsOverrides, CasRegisteredMemberOverrides, build_cas_call_deps,
    build_cas_registered_member,
};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasHitAccessBoundaryForm, CasIdentifier, CasOperationKind,
    CasRootFormDescriptor, CasSymlinkPolicyForm,
};
use cas_port::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use cas_port::port::{
    CasCallFuture, CasCallPayload, CasCommitArtifactOutputOverrides, CasOutput, CasPortParams,
    CasServeHitOutput, CasServedTarball, ICasPort, build_cas_commit_artifact_output,
};
use ingest_port::call::{
    IngestCallDeps, IngestCallDepsOverrides, IngestRegisteredMemberOverrides,
    build_ingest_call_deps, build_ingest_registered_member,
};
use ingest_port::declaration::{
    IngestIdentifier, UpstreamTarballFormDescriptor,
    UpstreamTarballProductConstructorParamsOverrides, UpstreamTarballView,
    VerifiedUpstreamTarballViewOverrides, build_upstream_tarball_product,
    build_verified_upstream_tarball_view,
};
use ingest_port::error::{
    IngestError, IngestFailedCapability, IngestRecoveryAction, PreEffectIngestDisposition,
    PreEffectMemberIngestErrorParams, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams,
};
use ingest_port::port::{
    IIngestPort, IngestCallFuture, IngestOutput, IngestPortParams, IngestPortPayload,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdView, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleOutboardForm,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    build_ct_merkle_512_root, build_merkle_outboard_product, build_merkle_outboard_view,
    build_merkle_root_product, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};

pub(super) use super::test_harness_local::{
    ClockStubBehavior, HashingStubBehavior, StorageStubBehavior, make_clock_deps,
    make_hashing_deps, make_storage_deps,
};

#[derive(Clone, Copy, Debug)]
struct SyntheticStubError;

impl std::fmt::Display for SyntheticStubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("synthetic_stub_error")
    }
}

impl std::error::Error for SyntheticStubError {}

/// Executes a test future on a single-threaded current-thread Tokio runtime without real-time waits.
pub(super) fn run_future<F: Future>(fut: F) -> Result<F::Output, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|err| format!("tokio current-thread runtime build failed: {err}"))?;
    Ok(rt.block_on(fut))
}

/// Deterministic non-zero `CtMerkle512Root` fixture filled with `fill`.
pub(super) fn root_with_byte(fill: u8) -> CtMerkle512Root {
    build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([fill; MERKLE_ROOT_BYTE_LENGTH]),
    })
}

/// Deterministic non-zero `DeploymentId` fixture filled with `fill`.
pub(super) fn deployment_id_with_byte(fill: u8) -> DeploymentId {
    build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [fill; BYTES64_IDENTIFIER_BYTES],
        }),
        ..DeploymentIdConstructorParamsOverrides::default()
    })
}

#[derive(Clone, Copy)]
pub(super) enum CasStubBehavior {
    ServeValidHit(CtMerkle512Root),
    ServeInvalidReceipt(CtMerkle512Root),
    ServeIsolationViolation,
    MissThenCommitOk(CtMerkle512Root),
    PendingServeHit,
    FatalServeError,
}

pub(super) struct StubCasPort {
    pub(super) behavior: CasStubBehavior,
    pub(super) calls: Arc<AtomicUsize>,
}

impl ICasPort for StubCasPort {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        let behavior = self.behavior;
        let op = params.plan_params.operation;
        let ticket = payload.into_unconsumed_single_use_ticket();
        match (op, behavior) {
            (CasOperationKind::ServeHit, CasStubBehavior::ServeValidHit(root)) => {
                let codec_kind = MerkleCodecKind::FieldFrame;
                let tarball_bytes = 4_096_u64;
                let merkle_root = root.into_merkle_root();
                let committed_root =
                    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                        form: Some(MerkleRootForm::PlaintextPublic { codec_kind }),
                        view: Some(MerkleRootView::PlaintextPublic { root: merkle_root }),
                    });
                let tarball_outboard = build_merkle_outboard_product(
                    MerkleOutboardProductConstructorParamsOverrides {
                        form: Some(MerkleOutboardForm::PlaintextPublic { codec_kind }),
                        view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                            root: Some(merkle_root),
                            total_byte_length: Some(tarball_bytes),
                            ..MerkleOutboardViewOverrides::default()
                        })),
                    },
                );
                let tarball_slice = build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(MerkleVerifiedSliceForm::PlaintextPublic { codec_kind }),
                        view: Some(build_merkle_verified_slice_view(
                            MerkleVerifiedSliceViewOverrides {
                                root: Some(merkle_root),
                                total_byte_length: Some(tarball_bytes),
                                slice_start: Some(0_u64),
                                ..MerkleVerifiedSliceViewOverrides::default()
                            },
                        )),
                    },
                );
                let output = CasOutput::ServeHit(CasServeHitOutput {
                    served_tarball: CasServedTarball {
                        committed_root,
                        verified_root: root,
                        root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                            codec_kind,
                        },
                        tarball_outboard,
                        tarball_slices: vec![tarball_slice],
                        tarball_byte_length: tarball_bytes,
                        hit_access_boundary:
                            cas_port::declaration::CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
                        symlink_policy: cas_port::declaration::CasZeroSymlinkGuarantee::ZeroSymlinks,
                    },
                });
                Box::pin(ready(Ok(output)))
            }
            (CasOperationKind::ServeHit, CasStubBehavior::ServeInvalidReceipt(root)) => {
                let codec_kind = MerkleCodecKind::FieldFrame;
                let merkle_root = root.into_merkle_root();
                let committed_root =
                    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                        form: Some(MerkleRootForm::PlaintextPublic { codec_kind }),
                        view: Some(MerkleRootView::PlaintextPublic { root: merkle_root }),
                    });
                let tarball_outboard = build_merkle_outboard_product(
                    MerkleOutboardProductConstructorParamsOverrides {
                        form: Some(MerkleOutboardForm::PlaintextPublic { codec_kind }),
                        view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                            root: Some(merkle_root),
                            total_byte_length: Some(4_096_u64),
                            ..MerkleOutboardViewOverrides::default()
                        })),
                    },
                );
                let output = CasOutput::ServeHit(CasServeHitOutput {
                    served_tarball: CasServedTarball {
                        committed_root,
                        verified_root: root,
                        root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                            codec_kind,
                        },
                        tarball_outboard,
                        tarball_slices: Vec::new(),
                        tarball_byte_length: 4_096_u64,
                        hit_access_boundary:
                            cas_port::declaration::CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
                        symlink_policy: cas_port::declaration::CasZeroSymlinkGuarantee::ZeroSymlinks,
                    },
                });
                Box::pin(ready(Ok(output)))
            }
            (CasOperationKind::ServeHit, CasStubBehavior::ServeIsolationViolation) => {
                let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::ServeHit,
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasTicketEligibleRefusalDetail::PolicyViolation {
                        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                        ciphertext_isolation:
                            CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                        hit_access_boundary:
                            CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                    },
                    unconsumed_single_use_ticket: ticket,
                });
                Box::pin(ready(Err(err)))
            }
            (CasOperationKind::ServeHit, CasStubBehavior::MissThenCommitOk(root)) => {
                let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation: CasOperationKind::ServeHit,
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasTicketEligibleRefusalDetail::ArtifactNotFound { target_root: root },
                    unconsumed_single_use_ticket: ticket,
                });
                Box::pin(ready(Err(err)))
            }
            (CasOperationKind::ServeHit, CasStubBehavior::PendingServeHit) => Box::pin(pending()),
            (CasOperationKind::CommitArtifact, CasStubBehavior::MissThenCommitOk(_))
            | (CasOperationKind::CommitArtifact, CasStubBehavior::ServeValidHit(_))
            | (CasOperationKind::CommitArtifact, CasStubBehavior::PendingServeHit) => {
                let output = CasOutput::CommitArtifact(build_cas_commit_artifact_output(
                    CasCommitArtifactOutputOverrides::default(),
                ));
                Box::pin(ready(Ok(output)))
            }
            (CasOperationKind::ServeHit, CasStubBehavior::FatalServeError)
            | (
                CasOperationKind::CommitArtifact,
                CasStubBehavior::ServeInvalidReceipt(_)
                | CasStubBehavior::ServeIsolationViolation
                | CasStubBehavior::FatalServeError,
            )
            | (
                CasOperationKind::FinalizeCommit
                | CasOperationKind::CompensateCommit
                | CasOperationKind::PinProject
                | CasOperationKind::UnpinProject
                | CasOperationKind::EnforceQuotaEviction
                | CasOperationKind::InspectCachePolicy,
                CasStubBehavior::ServeValidHit(_)
                | CasStubBehavior::ServeInvalidReceipt(_)
                | CasStubBehavior::ServeIsolationViolation
                | CasStubBehavior::MissThenCommitOk(_)
                | CasStubBehavior::PendingServeHit
                | CasStubBehavior::FatalServeError,
            ) => {
                let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation: op,
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
                    unconsumed_single_use_ticket: ticket,
                });
                Box::pin(ready(Err(err)))
            }
        }
    }
}

pub(super) fn make_cas_deps(behavior: CasStubBehavior) -> (CasCallDeps, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let member = build_cas_registered_member(
        Box::new(StubCasPort {
            behavior,
            calls: Arc::clone(&calls),
        }),
        CasRegisteredMemberOverrides::default(),
    );
    let deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(CasIdentifier::Filesystem, member)])),
    });
    (deps, calls)
}

#[derive(Clone, Copy)]
pub(super) enum IngestStubBehavior {
    ServeTarball(CtMerkle512Root),
    UnavailablePreEffect,
    FatalValueRefusal,
}

struct StubIngestPort {
    behavior: IngestStubBehavior,
    calls: Arc<AtomicUsize>,
}

impl IIngestPort for StubIngestPort {
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        payload: IngestPortPayload,
    ) -> IngestCallFuture<'a> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        let behavior = self.behavior;
        let plan = params.plan_params;
        match behavior {
            IngestStubBehavior::ServeTarball(root) => {
                let verified_form = UpstreamTarballFormDescriptor::VerifiedTarball {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    tarball_ceiling: plan.tarball_ceiling,
                    mutability_posture: plan.mutability_posture,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                };
                let view =
                    build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides {
                        asset_root: Some(root),
                        ..VerifiedUpstreamTarballViewOverrides::default()
                    });
                let product = build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides {
                        form_descriptor: Some(verified_form),
                        view: Some(UpstreamTarballView::VerifiedTarball(view)),
                    },
                );
                Box::pin(ready(Ok(IngestOutput::VerifiedUpstreamTarball(product))))
            }
            IngestStubBehavior::UnavailablePreEffect => {
                let err =
                    IngestError::from_pre_effect_member_source(PreEffectMemberIngestErrorParams {
                        source_id: plan.source_id,
                        operation_kind: plan.operation_kind,
                        stage_idempotency_key: Some(payload.stage_idempotency_key),
                        disposition: PreEffectIngestDisposition::PreEffectFailure,
                        failed_capability: IngestFailedCapability::UpstreamTransport,
                        recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
                        member_source: Box::new(SyntheticStubError),
                        unconsumed_single_use_inputs: BTreeMap::new(),
                    });
                Box::pin(ready(Err(err)))
            }
            IngestStubBehavior::FatalValueRefusal => {
                let err =
                    IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                        source_id: plan.source_id,
                        operation_kind: plan.operation_kind,
                        stage_idempotency_key: Some(payload.stage_idempotency_key),
                        detail: RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                            source_id: plan.source_id,
                        },
                        unconsumed_single_use_inputs: BTreeMap::new(),
                    });
                Box::pin(ready(Err(err)))
            }
        }
    }
}

pub(super) fn make_ingest_deps(behavior: IngestStubBehavior) -> (IngestCallDeps, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let member = build_ingest_registered_member(
        Arc::new(StubIngestPort {
            behavior,
            calls: Arc::clone(&calls),
        }),
        IngestRegisteredMemberOverrides::default(),
    );
    let deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, member)]),
        IngestCallDepsOverrides::default(),
    );
    (deps, calls)
}
